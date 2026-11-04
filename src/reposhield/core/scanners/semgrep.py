"""Semgrep adapter: static application security testing.

Hardening decisions (each verified against the real tool):
* ``--project-root`` pins the project root to the scan directory (otherwise Semgrep walks up to
  any parent Git repo, which is both slow and wrong).
* ``--no-git-ignore`` and ``--x-ignore-semgrepignore-files`` stop a scanned repository's own
  ``.gitignore`` / ``.semgrepignore`` from hiding code from the scan. Exclusions are configured in
  ``.reposhield.yaml`` instead (auditable).
* ``--metrics=off`` and no version check: nothing but rule-pack downloads leaves the machine,
  and no source code is ever uploaded.
* Rule packs are limited to registry identifiers (``p/...`` / ``r/...``) so a repository's config
  cannot point Semgrep at arbitrary URLs or local rule files.
"""
from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from reposhield.core.models import Finding, Severity, VulnerabilityCategory
from reposhield.core.scanners.base import ScanContext, Scanner, ScannerUnavailableError
from reposhield.core.scanners.binaries import resolve_binary
from reposhield.core.security.process import CommandError, run_command
from reposhield.core.security.redaction import redact_text

ENV_BINARY = "REPOSHIELD_SEMGREP_PATH"
SUPPORTED_SUFFIXES = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java")
_RULESET = re.compile(r"^[pr]/[A-Za-z0-9_.\-/]{1,100}$")
_MAX_EVIDENCE = 200
_MAX_BYTES = "1000000"

REMEDIATION = (
    "Review the flagged code and apply the fix described in the rule message and references. "
    "Static analysis can produce false positives; if this is one, record an audited exception "
    "in .reposhield.yaml."
)


def validate_rulesets(rulesets: list[str]) -> list[str]:
    bad = [r for r in rulesets if not _RULESET.match(r)]
    if bad:
        raise ValueError(f"Invalid semgrep ruleset(s) {bad}: only registry packs like 'p/python' are allowed")
    if not rulesets:
        raise ValueError("No semgrep rulesets configured")
    return rulesets


def map_severity(semgrep_severity: str, metadata: dict[str, Any]) -> Severity:
    """ERROR->HIGH (CRITICAL when rule impact and confidence are both HIGH), WARNING->MEDIUM, INFO->LOW."""
    sev = semgrep_severity.upper()
    if sev == "ERROR":
        impact = str(metadata.get("impact", "")).upper()
        conf = str(metadata.get("confidence", "")).upper()
        return Severity.CRITICAL if (impact == "HIGH" and conf == "HIGH") else Severity.HIGH
    if sev == "WARNING":
        return Severity.MEDIUM
    return Severity.LOW


def _as_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value] if isinstance(value, list) else []


def _source_line(root: Path, rel: str, line_no: int) -> str:
    try:
        with open(root / rel, "r", encoding="utf-8", errors="replace") as fh:
            for i, text in enumerate(fh, start=1):
                if i == line_no:
                    out = redact_text(text.strip())
                    return out[:_MAX_EVIDENCE] + ("..." if len(out) > _MAX_EVIDENCE else "")
    except OSError:
        pass
    return ""


def parse_semgrep_report(report_text: str, root: Path) -> list[Finding]:
    """Convert Semgrep JSON into findings; non-security rules (best practice) are dropped."""
    try:
        data = json.loads(report_text)
    except json.JSONDecodeError as err:
        raise ValueError(f"semgrep produced invalid JSON: {err}") from err
    errors = [e for e in data.get("errors") or [] if str(e.get("level", "")).lower() == "error"]
    results = data.get("results") or []
    if errors and not results:
        raise RuntimeError("semgrep reported errors: " + "; ".join(str(e.get("message", e))[:200] for e in errors[:3]))

    findings: list[Finding] = []
    for r in results:
        extra = r.get("extra") or {}
        meta: dict[str, Any] = extra.get("metadata") or {}
        if meta.get("category") not in (None, "security"):
            continue
        raw_path = str(r.get("path", "")).replace("\\", "/")
        p = PurePosixPath(raw_path)
        if p.is_absolute() or ".." in p.parts or not raw_path:
            continue
        rel = p.as_posix()
        line = int((r.get("start") or {}).get("line") or 0) or None
        col = int((r.get("start") or {}).get("col") or 0) or None
        confidence = str(meta.get("confidence", "")).upper()
        refs = [u for u in _as_list(meta.get("references")) if u.startswith("https://")][:4]
        for key in ("source", "shortlink"):
            if str(meta.get(key, "")).startswith("https://"):
                refs.append(str(meta[key]))
        findings.append(Finding(
            scanner_name="semgrep",
            category=VulnerabilityCategory.SAST,
            severity=map_severity(str(extra.get("severity", "INFO")), meta),
            file_path=rel,
            line_number=line,
            column_number=col,
            rule_id=str(r.get("check_id", "semgrep-rule")),
            description=str(extra.get("message", "Potentially insecure code pattern.")).strip()[:400],
            evidence=_source_line(root, rel, line) if line else "",
            remediation=REMEDIATION,
            reference_links=list(dict.fromkeys(refs)),
            confirmed=(confidence == "HIGH"),
            metadata={
                "cwe": _as_list(meta.get("cwe")), "owasp": _as_list(meta.get("owasp")),
                "confidence": confidence or None, "impact": meta.get("impact"),
                "likelihood": meta.get("likelihood"), "semgrep_severity": extra.get("severity"),
                "vulnerability_class": _as_list(meta.get("vulnerability_class")),
            },
        ))
    return findings


def exclude_args(patterns: list[str]) -> list[str]:
    args: list[str] = []
    for pat in patterns:
        pat = pat.replace("\\", "/")
        args += ["--exclude", pat.removesuffix("/**")]
    return args


class SemgrepScanner(Scanner):
    name = "semgrep"
    category = VulnerabilityCategory.SAST
    install_hint = (
        "Install Semgrep (https://semgrep.dev/docs/getting-started/), e.g. `pip install semgrep` "
        f"(on Windows use WSL/Docker if the native build fails), or set {ENV_BINARY}."
    )

    def __init__(self, binary: str | None = None) -> None:
        self._binary = binary

    def check_available(self) -> None:
        if resolve_binary("semgrep", ENV_BINARY, self._binary) is None:
            raise ScannerUnavailableError(f"semgrep binary not found. {self.install_hint}")

    def scan(self, ctx: ScanContext) -> list[Finding]:
        binary = resolve_binary("semgrep", ENV_BINARY, self._binary)
        if binary is None:
            self.check_available()
        assert binary is not None
        if not any(f.lower().endswith(SUPPORTED_SUFFIXES) for f in ctx.files):
            return []  # nothing Semgrep can analyze: skip the slow rule download
        rulesets = validate_rulesets(list(ctx.config.scanners.semgrep_rulesets))
        root = ctx.root.resolve()
        args = [binary, "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
                "--no-git-ignore", "--x-ignore-semgrepignore-files", "--project-root", str(root),
                "--max-target-bytes", _MAX_BYTES]
        for rs in rulesets:
            args += ["--config", rs]
        for suffix in SUPPORTED_SUFFIXES:
            args += ["--include", f"*{suffix}"]
        args += exclude_args(ctx.config.exclusions.paths)
        args.append(".")
        env = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "SEMGREP_SEND_METRICS": "off",
               "SEMGREP_ENABLE_VERSION_CHECK": "0"}
        try:
            proc = run_command(args, cwd=root, timeout=ctx.timeout, env=env)
        except CommandError as err:
            raise RuntimeError(str(err)) from err
        if proc.returncode != 0:
            detail = redact_text(proc.stderr.decode("utf-8", "replace").strip())[-500:]
            raise RuntimeError(f"semgrep failed (exit {proc.returncode}): {detail}")
        return parse_semgrep_report(proc.stdout.decode("utf-8", "replace"), root)
