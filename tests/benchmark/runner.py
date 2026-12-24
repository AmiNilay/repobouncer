"""Benchmark runner: detection rate, false-positive rate and timing against the labeled corpus.

Usage:  python -m tests.benchmark.runner [--write docs/BENCHMARKS.md]

Metrics are relative to THIS corpus. They are not a claim about real-world detection rates.
"""
from __future__ import annotations

import argparse
import json
import platform
import tempfile
import time
from datetime import date
from pathlib import Path

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.orchestrator import run_scan
from repobouncer.core.models import Finding, SecurityReport
from repobouncer.core.scanners.agent_scan import AgentScanner
from repobouncer.core.scanners.gitleaks import GitleaksScanner
from repobouncer.core.scanners.osv import OsvScanner
from repobouncer.core.scanners.semgrep import SemgrepScanner
from tests.benchmark.corpus import ALL_CASES, Case

MODULE_NAMES = {"secrets": "Secrets (Gitleaks)", "dependencies": "Dependencies (OSV-Scanner)",
                "code": "Static analysis (Semgrep)", "configuration": "Configuration (native)",
                "agents": "AI tool settings (native)"}


def _write(root: Path, cases: list[Case]) -> None:
    for c in cases:
        for rel, content in c.files.items():
            dest = root / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8", newline="\n")


def _case_hit(case: Case, findings: list[Finding]) -> bool:
    prefixes = tuple(rel.rsplit("/", 1)[0] + "/" for rel in case.files)
    relevant = [f for f in findings if f.file_path.startswith(prefixes)]
    if case.package:
        relevant = [f for f in relevant if str(f.metadata.get("package", "")).lower() == case.package.lower()]
    elif case.module == "dependencies":
        relevant = [f for f in relevant if f.metadata.get("package")]  # ignore INFO notices
    return bool(relevant)


def _scanner(module: str, binaries: dict[str, str | None]):
    if module == "secrets":
        return GitleaksScanner(binaries["gitleaks"])
    if module == "dependencies":
        return OsvScanner(binaries["osv"])
    if module == "code":
        return SemgrepScanner(binaries["semgrep"])
    if module == "agents":
        return AgentScanner()
    from repobouncer.core.scanners.config_scan import ConfigScanner

    return ConfigScanner()


def run_benchmark(binaries: dict[str, str | None]) -> dict:
    """Run every module against its cases. Returns a metrics dictionary."""
    results: dict = {"modules": {}, "date": date.today().isoformat(), "platform": platform.platform()}
    for module in MODULE_NAMES:
        cases = [c for c in ALL_CASES if c.module == module]
        scanner = _scanner(module, binaries)
        try:
            scanner.check_available()
        except Exception as err:  # noqa: BLE001
            results["modules"][module] = {"skipped": str(err)}
            continue
        with tempfile.TemporaryDirectory(prefix="repobouncer-bench-") as tmp:
            root = Path(tmp)
            _write(root, cases)
            cfg = RepoBouncerConfig()
            cfg.exclusions.paths = [p for p in cfg.exclusions.paths if "test" not in p]
            start = time.monotonic()
            rep: SecurityReport = run_scan(root, cfg, [module], scanners=[scanner])
            elapsed = time.monotonic() - start
        if rep.summary.scanners_failed:
            results["modules"][module] = {"skipped": "; ".join(rep.summary.scanners_failed.values())[:200]}
            continue
        pos = [c for c in cases if c.vulnerable]
        neg = [c for c in cases if not c.vulnerable]
        detected = [c for c in pos if _case_hit(c, rep.findings)]
        false_pos = [c for c in neg if _case_hit(c, rep.findings)]
        results["modules"][module] = {
            "positives": len(pos), "detected": len(detected),
            "detection_rate": round(len(detected) / len(pos), 3) if pos else None,
            "negatives": len(neg), "false_positives": len(false_pos),
            "false_positive_rate": round(len(false_pos) / len(neg), 3) if neg else None,
            "missed": [c.id for c in pos if c not in detected],
            "false_positive_cases": [c.id for c in false_pos],
            "files_scanned": rep.summary.files_scanned, "scan_seconds": round(elapsed, 2),
        }
    return results


def to_markdown(results: dict) -> str:
    lines = [
        "# RepoBouncer benchmark", "",
        f"Generated {results['date']} on {results['platform']}.", "",
        "These numbers describe detection **on this labeled corpus only** (`tests/benchmark/corpus.py`). They are not a",
        "claim about real-world detection rates; no scanner finds every vulnerability. Dependency results depend on the",
        "advisory database at the time of the run. Run time includes rule/advisory network lookups.", "",
        "Caveats: the secrets, configuration and AI tool cases were written alongside their rules, so those scores are",
        "optimistic; the Semgrep and OSV cases test third-party engines and are the more independent measurement.",
        "Regenerate with `python -m tests.benchmark.runner --write docs/BENCHMARKS.md`.", "",
        "| Module | Detected | Detection rate | False positives | FP rate | Scan time |", "|---|---|---|---|---|---|",
    ]
    for module, name in MODULE_NAMES.items():
        m = results["modules"].get(module, {})
        if "skipped" in m or not m:
            lines.append(f"| {name} | skipped: {m.get('skipped', 'n/a')} | | | | |")
            continue
        lines.append(f"| {name} | {m['detected']}/{m['positives']} | {m['detection_rate']:.0%} | "
                     f"{m['false_positives']}/{m['negatives']} | {m['false_positive_rate']:.0%} | {m['scan_seconds']}s |")
    lines += ["", "## Misses and false positives", ""]
    for module, name in MODULE_NAMES.items():
        m = results["modules"].get(module, {})
        if "skipped" in m or not m:
            continue
        lines.append(f"* **{name}** missed: {', '.join(m['missed']) or 'none'}; "
                     f"false positives: {', '.join(m['false_positive_cases']) or 'none'}")
    return "\n".join(lines) + "\n"


def main() -> None:
    from tests.conftest import _find_gitleaks, _find_osv, _find_semgrep

    ap = argparse.ArgumentParser()
    ap.add_argument("--write", type=Path, help="write a markdown report here")
    args = ap.parse_args()
    res = run_benchmark({"gitleaks": _find_gitleaks(), "osv": _find_osv(), "semgrep": _find_semgrep()})
    print(json.dumps(res, indent=2))
    if args.write:
        args.write.write_text(to_markdown(res), encoding="utf-8")


if __name__ == "__main__":
    main()
