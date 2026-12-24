"""OSV-Scanner adapter: vulnerable third-party dependencies.

Privacy note: OSV-Scanner queries osv.dev (and deps.dev for transitive resolution of
requirements.txt) with package names and versions. No source code is sent.

Severity is never invented: it comes from the advisory's CVSS score (standard CVSS v3 bands),
else the advisory's own qualitative severity, else it is reported as unknown (INFO).
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

from reposhield.core.models import Finding, Severity, VulnerabilityCategory
from reposhield.core.scanners.base import ScanContext, Scanner, ScannerUnavailableError
from reposhield.core.scanners.binaries import resolve_binary
from reposhield.core.security.process import CommandError, run_command
from reposhield.core.security.redaction import redact_text

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - exercised on 3.10
    import tomli as tomllib  # type: ignore[no-redef]

ENV_BINARY = "REPOSHIELD_OSV_PATH"
_REQ_NAME = re.compile(r"^(?:.*[-_.])?requirements(?:[-_.].*)?\.txt$", re.IGNORECASE)
_LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock",
    "poetry.lock", "pipfile.lock", "uv.lock",
}
_NPM_LOCKS = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock"}
_PEP508_PIN = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([A-Za-z0-9][A-Za-z0-9.+!_-]*)\s*(?:;.*)?$")
_POETRY_EXACT = re.compile(r"^=?\s*(\d+(?:\.\d+)*(?:[.-]?[A-Za-z0-9]+)*)$")


def cvss_to_severity(score: float) -> Severity | None:
    """Standard CVSS qualitative bands. None when there is no usable score."""
    if score <= 0:
        return None
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def severity_for(group: dict[str, Any], vuln: dict[str, Any]) -> tuple[Severity, str, float | None]:
    """Return (severity, source, cvss_score). Unknown data yields (INFO, 'unknown', None)."""
    try:
        score = float(group.get("max_severity") or 0)
    except (TypeError, ValueError):
        score = 0.0
    sev = cvss_to_severity(score)
    if sev is not None:
        return sev, "cvss", score
    label = (vuln.get("database_specific") or {}).get("severity")
    if isinstance(label, str) and label.strip().upper() in {"CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"}:
        return Severity.from_string(label), "advisory", None
    return Severity.INFO, "unknown", None


def _norm_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def affected_info(vuln: dict[str, Any], name: str, ecosystem: str) -> tuple[list[str], list[str]]:
    """Return (affected range strings, fixed versions) for this package from the advisory."""
    ranges: list[str] = []
    fixed: list[str] = []
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if _norm_name(str(pkg.get("name", ""))) != _norm_name(name):
            continue
        if pkg.get("ecosystem") and pkg["ecosystem"] != ecosystem:
            continue
        for rng in aff.get("ranges") or []:
            if rng.get("type") not in {"ECOSYSTEM", "SEMVER"}:
                continue
            start: str | None = None
            for ev in rng.get("events") or []:
                if "introduced" in ev:
                    start = ev["introduced"]
                elif "fixed" in ev or "last_affected" in ev:
                    end_kind, end = ("fixed", ev["fixed"]) if "fixed" in ev else ("last_affected", ev["last_affected"])
                    lower = f">={start}" if start not in (None, "0") else ""
                    upper = f"<{end}" if end_kind == "fixed" else f"<={end}"
                    ranges.append(", ".join(x for x in (lower, upper) if x))
                    if end_kind == "fixed" and end not in fixed:
                        fixed.append(end)
                    start = None
            if start is not None:
                ranges.append(f">={start}" if start != "0" else "all versions")
    return list(dict.fromkeys(ranges)), fixed


def _summary(vuln: dict[str, Any]) -> str:
    text = str(vuln.get("summary") or "").strip()
    if not text:
        first_lines = str(vuln.get("details") or "").strip().splitlines()
        text = first_lines[0] if first_lines else ""
    return (text or "No description provided by the advisory.")[:240]


def parse_osv_report(report_text: str, path_map: dict[str, str]) -> list[Finding]:
    """Convert OSV-Scanner JSON into findings. ``path_map`` maps scanned paths to display paths."""
    text = report_text.strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except json.JSONDecodeError as err:
        raise ValueError(f"osv-scanner produced invalid JSON: {err}") from err
    findings: list[Finding] = []
    for result in data.get("results") or []:
        src = str((result.get("source") or {}).get("path", ""))
        display = path_map.get(os.path.normcase(str(Path(src).resolve())))
        if display is None:
            continue
        for pkg_entry in result.get("packages") or []:
            pkg = pkg_entry.get("package") or {}
            name, version, eco = str(pkg.get("name", "")), str(pkg.get("version", "")), str(pkg.get("ecosystem", ""))
            vulns = {v.get("id"): v for v in pkg_entry.get("vulnerabilities") or []}
            for group in pkg_entry.get("groups") or []:
                members = [vulns[i] for i in group.get("ids") or [] if i in vulns]
                if not members:
                    continue
                vuln = next((v for v in members if str(v.get("id", "")).startswith("GHSA-")), members[0])
                ids = list(dict.fromkeys([*(group.get("ids") or []), *(group.get("aliases") or [])]))
                primary = next((i for i in ids if i.startswith("CVE-")), None) \
                    or next((i for i in ids if i.startswith("GHSA-")), None) or str(vuln.get("id"))
                severity, sev_source, score = severity_for(group, vuln)
                ranges, fixed = affected_info(vuln, name, eco)
                links = [f"https://osv.dev/{vuln.get('id')}"]
                links += [r["url"] for r in vuln.get("references") or [] if str(r.get("url", "")).startswith("https://")][:4]
                sev_note = "" if sev_source != "unknown" else " Severity: not provided by the advisory data."
                remediation = (
                    f"Upgrade {name} to a fixed release ({', '.join(fixed)}); pick the one on your major "
                    f"version line and re-run your tests."
                    if fixed else
                    f"No fixed version is listed in the advisory data for {name}. Check the advisory links "
                    f"for mitigations or consider an alternative package."
                )
                findings.append(Finding(
                    scanner_name="osv-scanner",
                    category=VulnerabilityCategory.DEPENDENCY,
                    severity=severity,
                    file_path=display,
                    rule_id=primary,
                    description=f"{name} {version} is affected by {', '.join(ids[:4])}: {_summary(vuln)}.{sev_note}",
                    evidence=f"{name}=={version} ({eco})",
                    remediation=remediation,
                    reference_links=list(dict.fromkeys(links)),
                    confirmed=True,
                    metadata={
                        "package": name, "version": version, "ecosystem": eco,
                        "identifiers": ids, "aliases": ids, "affected_ranges": ranges,
                        "fixed_versions": fixed, "severity_source": sev_source, "cvss_score": score,
                    },
                ))
    return findings


def extract_pyproject_pins(text: str) -> tuple[list[tuple[str, str]], int]:
    """Return ([(name, exact_version)], unpinned_count) from a pyproject.toml document."""
    doc = tomllib.loads(text)
    reqs: list[str] = list((doc.get("project") or {}).get("dependencies") or [])
    for group in ((doc.get("project") or {}).get("optional-dependencies") or {}).values():
        reqs.extend(group)
    for group in (doc.get("dependency-groups") or {}).values():
        reqs.extend(r for r in group if isinstance(r, str))
    pins: list[tuple[str, str]] = []
    unpinned = 0
    for r in reqs:
        m = _PEP508_PIN.match(r)
        if m and "*" not in m.group(2):
            pins.append((m.group(1), m.group(2)))
        else:
            unpinned += 1
    poetry = ((doc.get("tool") or {}).get("poetry") or {})
    poetry_deps: dict[str, Any] = dict(poetry.get("dependencies") or {})
    for grp in (poetry.get("group") or {}).values():
        poetry_deps.update(grp.get("dependencies") or {})
    for pname, spec in poetry_deps.items():
        if pname.lower() == "python":
            continue
        ver = spec if isinstance(spec, str) else (spec.get("version") if isinstance(spec, dict) else None)
        m2 = _POETRY_EXACT.match(ver) if isinstance(ver, str) else None
        if m2:
            pins.append((pname, m2.group(1)))
        else:
            unpinned += 1
    return list(dict.fromkeys(pins)), unpinned


def package_json_dependency_count(text: str) -> int:
    data = json.loads(text)
    if not isinstance(data, dict):
        return 0
    return sum(len(data.get(k) or {}) for k in ("dependencies", "devDependencies", "optionalDependencies")
               if isinstance(data.get(k), dict))


def _notice(path: str, rule: str, description: str) -> Finding:
    return Finding(
        scanner_name="osv-scanner", category=VulnerabilityCategory.DEPENDENCY, severity=Severity.INFO,
        file_path=path, rule_id=rule, description=description, confirmed=False,
        remediation="Commit a lockfile (or pin exact versions) so installed versions can be checked "
                    "against vulnerability databases.",
    )


class OsvScanner(Scanner):
    name = "osv-scanner"
    category = VulnerabilityCategory.DEPENDENCY
    install_hint = (
        "Install OSV-Scanner (https://google.github.io/osv-scanner/installation/), e.g. "
        f"`winget install Google.OSVScanner` or `brew install osv-scanner`, or set {ENV_BINARY}."
    )

    def __init__(self, binary: str | None = None) -> None:
        self._binary = binary

    def check_available(self) -> None:
        if resolve_binary("osv-scanner", ENV_BINARY, self._binary) is None:
            raise ScannerUnavailableError(f"osv-scanner binary not found. {self.install_hint}")

    def scan(self, ctx: ScanContext) -> list[Finding]:
        binary = resolve_binary("osv-scanner", ENV_BINARY, self._binary)
        if binary is None:
            self.check_available()
        assert binary is not None
        root = ctx.root.resolve()
        findings: list[Finding] = []
        lock_args: list[str] = []
        path_map: dict[str, str] = {}
        dirs_with_npm_lock = {
            str(PurePosixPath(f).parent) for f in ctx.files if PurePosixPath(f).name.lower() in _NPM_LOCKS
        }

        with tempfile.TemporaryDirectory(prefix="reposhield-osv-") as tmp:
            synth_n = 0
            for rel in ctx.files:
                base = PurePosixPath(rel).name
                low = base.lower()
                full = root / rel
                try:
                    if low in _LOCKFILES:
                        lock_args += ["-L", str(full)]
                        path_map[os.path.normcase(str(full.resolve()))] = rel
                    elif _REQ_NAME.match(base):
                        lock_args += ["-L", f"requirements.txt:{full}"]
                        path_map[os.path.normcase(str(full.resolve()))] = rel
                    elif low == "pyproject.toml":
                        pins, unpinned = extract_pyproject_pins(full.read_text(encoding="utf-8", errors="replace"))
                        if pins:
                            synth_n += 1
                            synth = Path(tmp) / f"pyproject-{synth_n}" / "requirements.txt"
                            synth.parent.mkdir()
                            synth.write_text("\n".join(f"{n}=={v}" for n, v in pins) + "\n", encoding="utf-8")
                            lock_args += ["-L", f"requirements.txt:{synth}"]
                            path_map[os.path.normcase(str(synth.resolve()))] = rel
                        if unpinned:
                            findings.append(_notice(
                                rel, "unpinned-dependencies",
                                f"{unpinned} dependency declaration(s) in {base} are not pinned to an exact "
                                f"version, so their vulnerability status cannot be determined here.",
                            ))
                    elif low == "package.json" and str(PurePosixPath(rel).parent) not in dirs_with_npm_lock:
                        if package_json_dependency_count(full.read_text(encoding="utf-8", errors="replace")):
                            findings.append(_notice(
                                rel, "missing-lockfile",
                                "package.json declares dependencies but no lockfile (package-lock.json, "
                                "pnpm-lock.yaml, yarn.lock) is present; vulnerabilities cannot be checked.",
                            ))
                except (OSError, ValueError, tomllib.TOMLDecodeError):
                    findings.append(_notice(rel, "unparseable-manifest", f"{base} could not be parsed; it was not checked."))

            if not lock_args:
                return findings
            # An explicit (empty) config stops OSV-Scanner from loading an osv-scanner.toml found beside a
            # manifest, which would let the scanned repository silence its own vulnerabilities.
            osv_config = Path(tmp) / "osv-scanner.toml"
            osv_config.write_text("", encoding="utf-8")
            args = [binary, "scan", "source", "--format", "json", "--config", str(osv_config), *lock_args]
            try:
                proc = run_command(args, timeout=ctx.timeout)
            except CommandError as err:
                raise RuntimeError(str(err)) from err
        if proc.returncode not in (0, 1):
            detail = redact_text(proc.stderr.decode("utf-8", "replace").strip())[-500:]
            raise RuntimeError(f"osv-scanner failed (exit {proc.returncode}): {detail}")
        findings.extend(parse_osv_report(proc.stdout.decode("utf-8", "replace"), path_map))
        return findings
