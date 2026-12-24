"""Webhook-triggered scan job: fetch snapshot -> scan in an isolated temp dir -> store -> report on the commit.

Trust model:
* The PR's own ``.repobouncer.yaml`` is NOT trusted (a malicious PR could add exceptions that hide its findings).
  Policy is read from the PR *base* commit, or from the pushed commit itself for default-branch pushes.
* The snapshot is extracted with limits and never executed; temp files are always removed.
* Check-run output contains rule, severity and location only: no code excerpts, since it may be seen by more
  people than the repository itself.
"""
from __future__ import annotations

import logging
import tempfile
from collections.abc import Callable
from concurrent.futures import Executor, ThreadPoolExecutor
from pathlib import Path
from typing import Protocol

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from repobouncer.core.config.loader import load_config_from_text
from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.orchestrator import run_scan
from repobouncer.core.models import SecurityReport
from repobouncer.core.scanners.base import Scanner
from repobouncer.core.scanners.registry import get_scanners
from repobouncer.server.github.api import GitHubClient, GitHubError
from repobouncer.server.github.archive import ArchiveError, safe_extract_tar
from repobouncer.server.github.webhook import ScanRequest
from repobouncer.server.ingest import TooManyFindingsError, ingest_report
from repobouncer.server.models import Repository, Scan, WebhookDelivery
from repobouncer.server.settings import Settings

logger = logging.getLogger("repobouncer.server.github")
CHECK_NAME = "RepoBouncer"
MAX_JOB_TIMEOUT_SECONDS = 300


class JobRunner(Protocol):
    def submit(self, fn: Callable[..., object], *args: object) -> object: ...


class ThreadJobRunner:
    """In-process background execution. Swap for a Celery-backed runner if you need durable queues."""

    def __init__(self, workers: int) -> None:
        self._pool: Executor = ThreadPoolExecutor(max_workers=max(1, workers), thread_name_prefix="repobouncer-job")

    def submit(self, fn: Callable[..., object], *args: object) -> object:
        return self._pool.submit(fn, *args)

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)


class SyncJobRunner:
    """Runs jobs inline (used by tests)."""

    def submit(self, fn: Callable[..., object], *args: object) -> object:
        return fn(*args)


def find_repository(db: Session, full_name: str, installation_id: int) -> Repository | None:
    """The registered repository linked to this installation (explicit opt-in; unknown repos are ignored)."""
    needle = f"/{full_name}".lower()
    candidates = db.scalars(select(Repository).where(
        Repository.provider == "github", Repository.github_installation_id == installation_id,
        func.lower(Repository.url).like(f"%{needle}")))
    return next((r for r in candidates if (r.url or "").lower().rstrip("/").endswith(needle)), None)


def _policy(client: GitHubClient, token: str, req: ScanRequest) -> tuple[RepoBouncerConfig, str]:
    ref = req.base_sha or req.head_sha
    note = ""
    try:
        for name in (".repobouncer.yaml", ".reposhield.yaml"):  # the second is from before the rename
            text = client.get_file(token, req.full_name, name, ref)
            if text is not None:
                cfg = load_config_from_text(text)
                cfg.scanners.scanner_timeout_seconds = min(
                    cfg.scanners.scanner_timeout_seconds, MAX_JOB_TIMEOUT_SECONDS)
                return cfg, note
    except ValueError:
        note = "The repository's .repobouncer.yaml is invalid; default policy was used."
    except GitHubError:
        note = "Could not read .repobouncer.yaml; default policy was used."
    return RepoBouncerConfig(), note


def _enabled_modules(cfg: RepoBouncerConfig) -> list[str]:
    s = cfg.scanners
    return [m for m, on in (("secrets", s.enable_secrets), ("dependencies", s.enable_dependencies),
                            ("code", s.enable_sast), ("configuration", s.enable_configuration), ("agents", s.enable_agents)) if on]


def build_summary(report: SecurityReport, scan: Scan, settings: Settings, note: str) -> tuple[str, str, str]:
    """Return (conclusion, title, markdown summary). No evidence/code excerpts are included."""
    s = report.summary
    incomplete = bool(s.scanners_failed)
    if not report.policy_passed:
        conclusion, title = "failure", f"{len(report.policy_failure_reasons)} policy violation(s)"
    elif incomplete:
        # GitHub lets a "neutral" check satisfy a required status check, so an unfinished scan must fail.
        conclusion, title = "failure", "Scan incomplete: some scanners did not run"
    else:
        conclusion, title = "success", "No blocking findings"
    lines = [
        f"**Findings:** {s.total_findings} (critical {s.critical_count}, high {s.high_count}, "
        f"medium {s.medium_count}, low {s.low_count}, info {s.info_count})",
        f"**Scanners run:** {', '.join(s.scanners_run) or 'none'}",
    ]
    for name, reason in s.scanners_failed.items():
        lines.append(f"- :warning: `{name}` did not run: {reason[:200]}. Results do not cover it.")
    if note:
        lines.append(f"- :warning: {note}")
    for reason in report.policy_failure_reasons:
        lines.append(f"- :x: {reason}")
    top = [f for f in report.findings if f.confirmed][:15]
    if top:
        lines += ["", "| Severity | Rule | Location |", "|---|---|---|"]
        for f in top:
            loc = f"{f.file_path}:{f.line_number}" if f.line_number else f.file_path
            lines.append(f"| {f.severity.value} | `{f.rule_id[:80]}` | `{loc[:120]}` |")
    if settings.public_base_url:
        lines += ["", f"[Open the full report]({settings.public_base_url}/scans/{scan.id})"]
    lines += ["", "_A clean result is not proof of security; static analysis cannot find every vulnerability._"]
    return conclusion, title, "\n".join(lines)


def run_github_scan(
    session_factory: sessionmaker[Session],
    settings: Settings,
    client: GitHubClient,
    scanner_factory: Callable[[list[str]], list[Scanner]],
    req: ScanRequest,
    repo_id: int,
) -> bool:
    """Execute one scan job. Never raises: failures are reported on the commit and logged.

    Returns True only if every scanner ran and the result was stored and reported.
    """
    token = ""
    check_id: int | None = None
    try:
        token = client.installation_token(req.installation_id)
        if req.kind != "monitor":  # no pull request / commit to annotate for scheduled scans
            check_id = client.create_check_run(token, req.full_name, req.head_sha, CHECK_NAME)
        cfg, note = _policy(client, token, req)
        with tempfile.TemporaryDirectory(prefix="repobouncer-gh-") as tmp:
            archive = client.download_tarball(token, req.full_name, req.head_sha, settings.max_archive_bytes)
            try:
                src = Path(tmp) / "src"
                safe_extract_tar(archive, src, max_bytes=settings.max_archive_bytes, max_files=settings.max_archive_files)
            finally:
                archive.unlink(missing_ok=True)
            modules = _enabled_modules(cfg)
            report = run_scan(src, cfg, modules, scanners=scanner_factory(modules))
        report.target_path = req.full_name  # never expose server paths
        report.commit_hash = req.head_sha
        report.branch = req.branch
        trigger = {"pull_request": "github_pr", "push": "github_push"}.get(req.kind, "monitor")
        with session_factory() as db:
            repo = db.get(Repository, repo_id)
            if repo is None:
                raise RuntimeError("repository was removed while the scan was running")
            scan = ingest_report(db, repo, report, max_findings=settings.max_findings_per_scan,
                                 trigger=trigger, pr_number=req.pr_number)
        if check_id is not None:
            conclusion, title, summary = build_summary(report, scan, settings, note)
            client.complete_check_run(token, req.full_name, check_id, conclusion=conclusion, title=title, summary=summary)
        return not report.summary.scanners_failed
    except (GitHubError, ArchiveError, TooManyFindingsError) as err:
        logger.warning("scan job failed for %s@%s: %s", req.full_name, req.head_sha[:8], err)
        _fail_check(client, token, req, check_id, f"RepoBouncer could not complete the scan: {err}")
    except Exception:
        logger.exception("unexpected scan job error for %s@%s", req.full_name, req.head_sha[:8])
        _fail_check(client, token, req, check_id, "RepoBouncer could not complete the scan because of an internal error.")
    return False


def run_webhook_scan(
    session_factory: sessionmaker[Session],
    settings: Settings,
    client: GitHubClient,
    scanner_factory: Callable[[list[str]], list[Scanner]],
    req: ScanRequest,
    repo_id: int,
    delivery_id: str,
    in_flight: set[str],
) -> None:
    """Run a webhook's scan and remember its delivery id only if the scan completed.

    A failed scan, or one lost in a restart, can therefore be retried with GitHub's "Redeliver" button.
    """
    try:
        if run_github_scan(session_factory, settings, client, scanner_factory, req, repo_id):
            with session_factory() as db:
                remember_delivery(db, delivery_id, req.kind)
    except Exception:
        logger.exception("could not record webhook delivery for %s", req.full_name)
    finally:
        in_flight.discard(delivery_id)


def remember_delivery(db: Session, delivery_id: str, event: str) -> None:
    """Store a finished delivery id so that a replay is ignored."""
    db.add(WebhookDelivery(delivery_id=delivery_id, event=event))
    try:
        db.commit()
    except IntegrityError:  # another worker finished the same delivery first
        db.rollback()


def _fail_check(client: GitHubClient, token: str, req: ScanRequest, check_id: int | None, message: str) -> None:
    """Fail closed: an incomplete security check must not look like a pass."""
    if not token or check_id is None:
        return
    try:
        client.complete_check_run(token, req.full_name, check_id, conclusion="failure",
                                  title="RepoBouncer scan failed", summary=message)
    except GitHubError:
        logger.warning("could not report failure on check run for %s", req.full_name)


def default_scanner_factory(modules: list[str]) -> list[Scanner]:
    return get_scanners(modules)
