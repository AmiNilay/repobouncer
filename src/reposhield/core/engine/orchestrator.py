"""Scan orchestration: runs scanners in parallel and assembles the report."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from reposhield.core.config.schema import RepoShieldConfig
from reposhield.core.engine.policy import apply_exceptions, evaluate_policy, filter_findings
from reposhield.core.engine.targets import collect_files
from reposhield.core.git import repo as gitrepo
from reposhield.core.models import Finding, ScanSummary, SecurityReport
from reposhield.core.scanners.base import ScanContext, Scanner, ScannerUnavailableError
from reposhield.core.scanners.registry import get_scanners


def _run_one(scanner: Scanner, ctx: ScanContext) -> list[Finding]:
    scanner.check_available()
    return scanner.scan(ctx)


def _execute(
    scanners: list[Scanner], root: Path, files: list[str], config: RepoShieldConfig
) -> tuple[list[Finding], list[str], dict[str, str]]:
    ctx = ScanContext(
        root=root, files=files, config=config,
        timeout=float(config.scanners.scanner_timeout_seconds),
    )
    findings: list[Finding] = []
    ran: list[str] = []
    failed: dict[str, str] = {}
    if not scanners:
        return findings, ran, failed
    with ThreadPoolExecutor(max_workers=len(scanners)) as pool:
        futures = {s.name: pool.submit(_run_one, s, ctx) for s in scanners}
        for name, fut in futures.items():
            try:
                findings.extend(fut.result())
                ran.append(name)
            except ScannerUnavailableError as err:
                failed[name] = str(err)
            except Exception as err:  # noqa: BLE001 - one scanner must never crash the scan
                failed[name] = f"{type(err).__name__}: {err}"
    return findings, ran, failed


def run_scan(
    root: Path,
    config: RepoShieldConfig,
    modules: list[str],
    *,
    staged: bool = False,
    scanners: list[Scanner] | None = None,
) -> SecurityReport:
    """Run the selected modules against ``root`` (or its staged content) and evaluate policy."""
    start = time.monotonic()
    selected = scanners if scanners is not None else get_scanners(modules)
    commit, branch = gitrepo.head_info(root)

    if staged:
        files = [f for f in gitrepo.staged_files(root) if not config.is_path_excluded(f)]
        with gitrepo.materialize_staged(root, files) as tmp_root:
            raw, ran, failed = _execute(selected, tmp_root, files, config)
    else:
        files = collect_files(root, config)
        raw, ran, failed = _execute(selected, root, files, config)

    findings, audit, exception_warnings = apply_exceptions(filter_findings(raw, config), config)
    findings.sort(key=lambda f: (-f.severity.level, f.file_path, f.line_number or 0))
    passed, reasons = evaluate_policy(findings, config)
    return SecurityReport(
        target_path=str(root),
        commit_hash=commit,
        branch=branch,
        staged_only=staged,
        findings=findings,
        summary=ScanSummary.from_findings(
            findings,
            files_scanned=len(files),
            scanners_run=ran,
            scanners_failed=failed,
            duration_seconds=round(time.monotonic() - start, 3),
        ),
        policy_passed=passed,
        policy_failure_reasons=reasons,
        exceptions_applied=audit,
        exception_warnings=exception_warnings,
    )
