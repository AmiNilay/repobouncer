"""Gitleaks adapter: secret detection.

Security decisions:
* A RepoShield-generated config is passed with ``--config`` so a scanned repository's own
  ``.gitleaks.toml`` cannot disable detection. Exceptions belong in ``.reposhield.yaml``.
* ``--ignore-gitleaks-allow`` stops inline ``gitleaks:allow`` comments from hiding secrets.
* Gitleaks' own redaction is enabled, and evidence is rebuilt with the secret span masked,
  so a full secret never enters a Finding, report or log.
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any

from reposhield.core.config.schema import RepoShieldConfig
from reposhield.core.models import Finding, Severity, VulnerabilityCategory
from reposhield.core.scanners.base import ScanContext, Scanner, ScannerUnavailableError
from reposhield.core.scanners.binaries import resolve_binary
from reposhield.core.security.paths import resolve_inside
from reposhield.core.security.process import CommandError, run_command
from reposhield.core.security.redaction import redact_text

ENV_BINARY = "REPOSHIELD_GITLEAKS_PATH"
_LEAK_EXIT_CODE = 7  # chosen so "leaks found" is distinguishable from a gitleaks error (1)
_MAX_TARGET_MB = "5"
_MAX_EVIDENCE_CHARS = 160

# RepoShield's own classification (Gitleaks does not provide severities).
_CRITICAL_PREFIXES = (
    "private-key", "aws-", "gcp-", "azure-", "github-", "gitlab-", "stripe-", "slack-",
    "pypi-", "npm-", "digitalocean-", "sendgrid-", "twilio-", "alibaba-", "openai-", "anthropic-",
)
_POTENTIAL_RULES = {
    "generic-api-key": Severity.HIGH, "jwt": Severity.MEDIUM, "jwt-base64": Severity.MEDIUM,
    "hardcoded-password-assignment": Severity.HIGH,
}

REMEDIATION = (
    "Remove the credential from the code, rotate/revoke it (assume it is compromised if it was "
    "ever pushed), and load it from an environment variable or a secret manager. "
    "If it is already in Git history, history must be rewritten as well."
)


# RepoShield custom rules. Gitleaks' defaults do not cover these two secret shapes.
_PLACEHOLDER_RE = (
    r"(?i)^(password|passwd|pass|pwd|changeme|change-me|example|secret|xxx+|\*+|\$\{.*|%s|<.*|\{\{.*|null|none)$"
)

CUSTOM_RULES_TOML = f"""
[[rules]]
id = "db-connection-string-password"
description = "Database connection string with an embedded password"
regex = \'\'\'(?i)\\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|redis|amqps?|mssql|sqlserver)://[^\\s:/@'"]+:([^\\s@'"/]{{6,}})@\'\'\'
secretGroup = 1
entropy = 2.5
keywords = ["://"]

[[rules.allowlists]]
regexTarget = "secret"
regexes = [\'\'\'{_PLACEHOLDER_RE}\'\'\']

[[rules]]
id = "hardcoded-password-assignment"
description = "Hardcoded password assigned to a variable or setting"
regex = \'\'\'(?i)\\b[\\w.-]*(?:password|passwd|pwd)[\\w.-]*["']?\\s*[:=]\\s*["']([^"'\\s$<{{]{{8,64}})["']\'\'\'
secretGroup = 1
entropy = 3.0
keywords = ["password", "passwd", "pwd"]

[[rules.allowlists]]
regexTarget = "secret"
regexes = [\'\'\'{_PLACEHOLDER_RE}\'\'\']
"""


def classify(rule_id: str) -> tuple[Severity, bool]:
    """Return (severity, confirmed) for a Gitleaks rule id."""
    if rule_id == "db-connection-string-password":
        return Severity.HIGH, True
    if rule_id in _POTENTIAL_RULES:
        return _POTENTIAL_RULES[rule_id], False
    if rule_id.startswith(_CRITICAL_PREFIXES):
        return Severity.CRITICAL, True
    return Severity.HIGH, True


def _re_quote(text: str) -> str:
    return re.sub(r"([\\.+*?()|\[\]{}^$])", r"\\\1", text)


def _glob_to_re(glob: str) -> str:
    out = []
    for ch in glob:
        out.append("[^/]*" if ch == "*" else "[^/]" if ch == "?" else _re_quote(ch))
    return "".join(out)


def exclusion_regexes(config: RepoShieldConfig, root: Path) -> list[str]:
    """Translate exclusion globs to RE2 regexes anchored at the scan root."""
    base = "^" + _re_quote(root.resolve().as_posix().rstrip("/")) + "/"
    regexes: list[str] = []
    for pat in config.exclusions.paths:
        pat = pat.replace("\\", "/")
        if pat.endswith("/**"):
            prefix = pat[:-3]
            any_depth = "" if "/" in prefix else "(.*/)?"  # bare directory names match at any depth
            regexes.append(base + any_depth + _glob_to_re(prefix) + "(/|$)")
        elif "/" not in pat:
            regexes.append(base + "(.*/)?" + _glob_to_re(pat) + "$")
        else:
            regexes.append(base + _glob_to_re(pat) + "$")
    return regexes


def build_gitleaks_config(config: RepoShieldConfig, root: Path) -> str:
    """TOML: default Gitleaks rules plus RepoShield path exclusions."""
    lines = ["[extend]", "useDefault = true", ""]
    regexes = exclusion_regexes(config, root)
    if regexes:
        lines.append("[allowlist]")
        lines.append("description = \"RepoShield path exclusions\"")
        lines.append("paths = [")
        lines.extend(f"  {json.dumps(r, ensure_ascii=False)}," for r in regexes)
        lines.append("]")
    return "\n".join(lines) + "\n" + CUSTOM_RULES_TOML


def _mask_line(line: str, start_col: int, end_col: int) -> str:
    """Mask the secret span of ``line``. Gitleaks columns can be off by one, so mask with slack."""
    start = max(0, start_col - 2)
    end = max(end_col, start + 1)
    masked = line[:start] + "[REDACTED]" + line[end:]
    masked = redact_text(masked.strip())
    if len(masked) > _MAX_EVIDENCE_CHARS:
        masked = masked[:_MAX_EVIDENCE_CHARS] + "..."
    return masked


def _read_line(root: Path, rel: str, line_no: int) -> str | None:
    try:
        with open(root / rel, "r", encoding="utf-8", errors="replace") as fh:
            for i, text in enumerate(fh, start=1):
                if i == line_no:
                    return text.rstrip("\r\n")
    except OSError:
        return None
    return None


_IGNORE_FILE = ".gitleaksignore"
_IGNORE_ALIAS = "reposhield-renamed-gitleaksignore"


def _copy_without_ignore_file(root: Path, snap: Path, files: list[str]) -> None:
    """Copy ``files`` to ``snap``, renaming a root ignore file so Gitleaks scans it but does not obey it."""
    snap.mkdir()
    for rel in files:
        dest = resolve_inside(snap, _IGNORE_ALIAS if rel.lower() == _IGNORE_FILE else rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / rel, dest)


def parse_report(report_text: str, root: Path) -> list[Finding]:
    """Convert Gitleaks JSON output into normalized, redacted findings."""
    text = report_text.strip()
    if not text:
        return []
    try:
        entries: list[dict[str, Any]] = json.loads(text)
    except json.JSONDecodeError as err:
        raise ValueError(f"gitleaks produced invalid JSON: {err}") from err
    if not isinstance(entries, list):
        raise ValueError("gitleaks produced an unexpected report shape")

    root_resolved = root.resolve()
    findings: list[Finding] = []
    for e in entries:
        try:
            rel = Path(e["File"]).resolve().relative_to(root_resolved).as_posix()
        except (KeyError, ValueError, OSError):
            continue  # outside the scan root: never report paths we cannot place safely
        rule_id = str(e.get("RuleID") or "unknown")
        severity, confirmed = classify(rule_id)
        line_no = int(e.get("StartLine") or 0) or None
        evidence = ""
        if line_no:
            line = _read_line(root_resolved, rel, line_no)
            if line is not None:
                evidence = _mask_line(line, int(e.get("StartColumn") or 1), int(e.get("EndColumn") or 1))
        findings.append(
            Finding(
                scanner_name="gitleaks",
                category=VulnerabilityCategory.SECRET,
                severity=severity,
                file_path=_IGNORE_FILE if rel == _IGNORE_ALIAS else rel,
                line_number=line_no,
                column_number=int(e["StartColumn"]) if e.get("StartColumn") else None,
                rule_id=rule_id,
                description=str(e.get("Description") or f"Potential secret detected by rule {rule_id}."),
                evidence=evidence,
                remediation=REMEDIATION,
                reference_links=["https://github.com/gitleaks/gitleaks"],
                confirmed=confirmed,
                metadata={"entropy": e.get("Entropy"), "tags": e.get("Tags") or []},
            )
        )
    return findings


class GitleaksScanner(Scanner):
    name = "gitleaks"
    category = VulnerabilityCategory.SECRET
    install_hint = (
        "Install Gitleaks (https://github.com/gitleaks/gitleaks#installing), e.g. "
        "`winget install Gitleaks.Gitleaks` or `brew install gitleaks`, or set "
        f"{ENV_BINARY} to the binary path."
    )

    def __init__(self, binary: str | None = None) -> None:
        self._binary = binary

    def _resolve_binary(self) -> str | None:
        return resolve_binary("gitleaks", ENV_BINARY, self._binary)

    def check_available(self) -> None:
        if self._resolve_binary() is None:
            raise ScannerUnavailableError(f"gitleaks binary not found. {self.install_hint}")

    def scan(self, ctx: ScanContext) -> list[Finding]:
        binary = self._resolve_binary()
        if binary is None:
            self.check_available()
        assert binary is not None
        with tempfile.TemporaryDirectory(prefix="reposhield-gl-") as tmp:
            root = ctx.root.resolve()
            # Gitleaks always obeys <source>/.gitleaksignore and has no flag to stop it, so when the
            # scanned repository has one, scan a copy in which that file is renamed.
            if (root / _IGNORE_FILE).is_file():
                snap = Path(tmp) / "src"
                _copy_without_ignore_file(root, snap, ctx.files)
                root = snap.resolve()
            cfg_path = Path(tmp) / "gitleaks.toml"
            cfg_path.write_text(build_gitleaks_config(ctx.config, root), encoding="utf-8")
            args = [
                binary, "detect", "--no-git", "--source", str(root),
                "--config", str(cfg_path),
                "--report-format", "json", "--report-path", "-",
                "--redact=100", "--no-banner", "--log-level", "error",
                "--ignore-gitleaks-allow", "--max-target-megabytes", _MAX_TARGET_MB,
                "--exit-code", str(_LEAK_EXIT_CODE),
                # Default is the current directory, which is often the scanned repository itself.
                "--gitleaks-ignore-path", tmp,
            ]
            try:
                proc = run_command(args, cwd=Path(tmp), timeout=ctx.timeout)
            except CommandError as err:
                raise RuntimeError(str(err)) from err
            if proc.returncode not in (0, _LEAK_EXIT_CODE):
                detail = redact_text(proc.stderr.decode("utf-8", "replace").strip())[:500]
                raise RuntimeError(f"gitleaks failed (exit {proc.returncode}): {detail}")
            # Parsed inside the temp directory: evidence lines are read from the scanned files.
            findings = parse_report(proc.stdout.decode("utf-8", "replace"), root)
        return findings
