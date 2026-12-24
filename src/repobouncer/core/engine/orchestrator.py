"""Scan orchestration: runs scanners in parallel and assembles the report."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.policy import apply_exceptions, evaluate_policy, filter_findings
from repobouncer.core.engine.targets import collect_files
from repobouncer.core.git import repo as gitrepo
from repobouncer.core.models import Finding, ScanSummary, SecurityReport
from repobouncer.core.scanners.base import ScanContext, Scanner, ScannerUnavailableError
from repobouncer.core.scanners.gitleaks import GitleaksHistoryScanner
from repobouncer.core.scanners.registry import get_scanners


def _run_one(scanner: Scanner, ctx: ScanContext) -> list[Finding]:
    scanner.check_available()
    return scanner.scan(ctx)


def _execute(
    scanners: list[Scanner], root: Path, files: list[str], config: RepoBouncerConfig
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
    config: RepoBouncerConfig,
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

    return _build_report(
        root, config, raw, ran, failed, start,
        commit_hash=commit, branch=branch, staged_only=staged, files_scanned=len(files),
    )


def run_history_scan(
    path: Path, config: RepoBouncerConfig, *, scanners: list[Scanner] | None = None
) -> SecurityReport:
    """Look for secrets in every past commit of the repository containing ``path``."""
    start = time.monotonic()
    root = gitrepo.find_repo_root(path)
    commit, branch = gitrepo.head_info(root)
    commits = gitrepo.commit_count(root)
    selected: list[Scanner] = scanners if scanners is not None else [GitleaksHistoryScanner()]
    raw, ran, failed = _execute(selected, root, [], config)
    report = _build_report(root, config, raw, ran, failed, start, commit_hash=commit, branch=branch, history=True)
    report.summary.commits_scanned = commits if ran else 0
    return report


def _build_report(
    root: Path,
    config: RepoBouncerConfig,
    raw: list[Finding],
    ran: list[str],
    failed: dict[str, str],
    start: float,
    *,
    commit_hash: str | None,
    branch: str | None,
    staged_only: bool = False,
    history: bool = False,
    files_scanned: int = 0,
) -> SecurityReport:
    """Apply exclusions, exceptions and policy to raw findings."""
    findings, audit, exception_warnings = apply_exceptions(filter_findings(raw, config), config)
    findings.sort(key=lambda f: (-f.severity.level, f.file_path, f.line_number or 0))
    passed, reasons = evaluate_policy(findings, config)
    return SecurityReport(
        target_path=str(root),
        commit_hash=commit_hash,
        branch=branch,
        staged_only=staged_only,
        history=history,
        findings=findings,
        summary=ScanSummary.from_findings(
            findings,
            files_scanned=files_scanned,
            scanners_run=ran,
            scanners_failed=failed,
            duration_seconds=round(time.monotonic() - start, 3),
        ),
        policy_passed=passed,
        policy_failure_reasons=reasons,
        exceptions_applied=audit,
        exception_warnings=exception_warnings,
    )
