"""Semgrep adapter: static application security testing.

Design (each point verified against the real tool):
* Files to analyze are copied into an isolated temporary snapshot (outside any Git repository) and Semgrep
  scans that. Semgrep's file discovery otherwise depends on the project's Git state: with ``--include`` it
  silently skipped every nested file in a real Git repository, and it honors a repo's own ``.gitignore`` /
  ``.semgrepignore`` (which could hide code). A snapshot makes coverage deterministic and tamper-resistant.
  Exclusions are applied by RepoShield's own matcher before copying.
* ``--project-root`` pins the root to the snapshot; ``GIT_CEILING_DIRECTORIES`` stops any Git discovery above it.
* ``--metrics=off`` and no version check: nothing but rule-pack downloads leaves the machine; source is never uploaded.
* Rule packs are limited to registry identifiers (``p/...`` / ``r/...``) so a repository's config cannot point
  Semgrep at arbitrary URLs or local rule files.
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

from reposhield.core.models import Finding, Severity, VulnerabilityCategory
from reposhield.core.scanners.base import ScanContext, Scanner, ScannerUnavailableError
from reposhield.core.scanners.binaries import resolve_binary
from reposhield.core.security.paths import UnsafePathError, resolve_inside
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


def analyzed_file_count(report_text: str) -> int | None:
    """Number of files Semgrep reports as analyzed, or None if the report does not say."""
    try:
        scanned = json.loads(report_text).get("paths", {}).get("scanned")
    except (json.JSONDecodeError, AttributeError):
        return None
    return len(scanned) if isinstance(scanned, list) else None


def coverage_notice(analyzed: int, given: int) -> Finding:
    """A visible finding when Semgrep analyzed fewer files than it was given: never under-scan silently."""
    severity = Severity.INFO if analyzed * 2 >= given else Severity.MEDIUM
    return Finding(
        scanner_name="semgrep", category=VulnerabilityCategory.SAST, severity=severity, file_path="(repository)",
        rule_id="semgrep-partial-coverage", confirmed=False,
        description=(f"Semgrep analyzed {analyzed} of {given} source files; the rest were skipped (no rules for their "
                     "language in the configured packs, parse failures, or a tooling problem)."),
        remediation="Make sure scanners.semgrep_rulesets covers every language you use; investigate if the gap is unexpected.",
    )


def _copy_snapshot(root: Path, snap: Path, files: list[str]) -> int:
    """Copy ``files`` (repo-relative) into ``snap``; skip symlinks, oversized and unreadable files."""
    copied = 0
    for rel in files:
        src = root / rel
        try:
            if src.is_symlink() or src.stat().st_size > int(_MAX_BYTES):
                continue
            dest = resolve_inside(snap, rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
            copied += 1
        except (OSError, UnsafePathError):
            continue
    return copied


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
        supported = [f for f in ctx.files if f.lower().endswith(SUPPORTED_SUFFIXES)]
        if not supported:
            return []  # nothing Semgrep can analyze: skip the slow rule download
        rulesets = validate_rulesets(list(ctx.config.scanners.semgrep_rulesets))
        root = ctx.root.resolve()
        env = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "SEMGREP_SEND_METRICS": "off",
               "SEMGREP_ENABLE_VERSION_CHECK": "0"}
        with tempfile.TemporaryDirectory(prefix="reposhield-sg-") as tmp:
            snap = Path(tmp).resolve()
            copied = _copy_snapshot(root, snap, supported)
            if copied == 0:
                return []
            args = [binary, "scan", "--json", "--quiet", "--metrics=off", "--disable-version-check",
                    "--no-git-ignore", "--x-ignore-semgrepignore-files", "--disable-nosem", "--project-root", str(snap),
                    "--max-target-bytes", _MAX_BYTES]
            for rs in rulesets:
                args += ["--config", rs]
            args.append(".")
            env["GIT_CEILING_DIRECTORIES"] = str(snap.parent)
            try:
                proc = run_command(args, cwd=snap, timeout=ctx.timeout, env=env)
            except CommandError as err:
                raise RuntimeError(str(err)) from err
        if proc.returncode != 0:
            detail = redact_text(proc.stderr.decode("utf-8", "replace").strip())[-500:]
            raise RuntimeError(f"semgrep failed (exit {proc.returncode}): {detail}")
        text = proc.stdout.decode("utf-8", "replace")
        findings = parse_semgrep_report(text, root)  # evidence is read from the real tree
        analyzed = analyzed_file_count(text)
        if analyzed is not None and analyzed < copied:
            findings.append(coverage_notice(analyzed, copied))
        return findings
