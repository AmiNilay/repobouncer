"""Continuous monitoring and housekeeping.

* Monitoring: periodically re-scan the default branch of every GitHub-linked repository. A repository can get a
  new finding without any code change when a new advisory is published for a dependency; this surfaces it as a
  "new" finding in the history. Monitor scans create no check runs (there is no pull request to annotate).
* Retention: bound database growth by keeping the newest N scans per repository and expiring old webhook deliveries.
"""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta, timezone
from typing import cast

from sqlalchemy import CursorResult, delete, func, select
from sqlalchemy.orm import Session, sessionmaker

from repobouncer.server.github.api import GitHubClient, GitHubError, split_full_name
from repobouncer.server.github.jobs import JobRunner, run_github_scan
from repobouncer.server.github.webhook import ScanRequest
from repobouncer.server.models import FindingRow, Repository, Scan, WebhookDelivery
from repobouncer.server.settings import Settings

logger = logging.getLogger("repobouncer.server.monitor")
DELIVERY_RETENTION_DAYS = 7


def prune(db: Session, keep_scans_per_repo: int, now: datetime | None = None) -> dict[str, int]:
    """Delete scans beyond the newest ``keep_scans_per_repo`` per repository (0 = keep everything)."""
    now = now or datetime.now(timezone.utc)
    removed_scans = 0
    if keep_scans_per_repo > 0:
        counts = db.execute(select(Scan.repo_id, func.count(Scan.id)).group_by(Scan.repo_id)).all()
        for repo_id, total in counts:
            if total <= keep_scans_per_repo:
                continue
            old_ids = list(db.scalars(
                select(Scan.id).where(Scan.repo_id == repo_id).order_by(Scan.id.desc()).offset(keep_scans_per_repo)))
            db.execute(delete(FindingRow).where(FindingRow.scan_id.in_(old_ids)))
            db.execute(delete(Scan).where(Scan.id.in_(old_ids)))
            removed_scans += len(old_ids)
    cutoff = now - timedelta(days=DELIVERY_RETENTION_DAYS)
    expired = db.execute(delete(WebhookDelivery).where(WebhookDelivery.received_at < cutoff.replace(tzinfo=None)))
    removed_deliveries = cast(CursorResult, expired).rowcount
    db.commit()
    return {"scans": removed_scans, "deliveries": removed_deliveries or 0}


def monitor_repository(
    session_factory: sessionmaker[Session], settings: Settings, client: GitHubClient, scanner_factory, repo_id: int
) -> None:
    """Scan the current head of the repository's default branch. Never raises."""
    try:
        with session_factory() as db:
            repo = db.get(Repository, repo_id)
            if repo is None or repo.github_installation_id is None or not repo.url:
                return
            installation_id = repo.github_installation_id
            full_name = repo.url.rstrip("/").split("github.com/", 1)[-1]
        split_full_name(full_name)  # validates owner/name
        token = client.installation_token(installation_id)
        branch, sha = client.get_default_head(token, full_name)
        req = ScanRequest("monitor", installation_id, full_name, sha, None, None, branch)
        run_github_scan(session_factory, settings, client, scanner_factory, req, repo_id)
    except GitHubError as err:
        logger.warning("monitor scan skipped for repo %s: %s", repo_id, err)
    except Exception:
        logger.exception("unexpected monitor error for repo %s", repo_id)


class Monitor:
    """Runs a monitoring sweep every ``interval_hours`` on a daemon thread."""

    def __init__(self, session_factory: sessionmaker[Session], settings: Settings, client: GitHubClient,
                 scanner_factory, runner: JobRunner) -> None:
        self._sf, self._settings, self._client = session_factory, settings, client
        self._scanner_factory, self._runner = scanner_factory, runner
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def run_once(self) -> int:
        """One sweep: queue a scan for each linked repository, then prune old data. Returns repos queued."""
        with self._sf() as db:
            repo_ids = list(db.scalars(select(Repository.id).where(
                Repository.provider == "github", Repository.github_installation_id.is_not(None))))
            prune(db, self._settings.retain_scans_per_repo)
        for repo_id in repo_ids:
            self._runner.submit(monitor_repository, self._sf, self._settings, self._client, self._scanner_factory, repo_id)
        return len(repo_ids)

    def start(self) -> None:
        hours = self._settings.monitor_interval_hours
        if hours <= 0 or self._thread is not None:
            return

        def loop() -> None:
            while not self._stop.wait(hours * 3600):
                try:
                    queued = self.run_once()
                    logger.info("monitor sweep queued %d repositories", queued)
                except Exception:
                    logger.exception("monitor sweep failed")

        self._thread = threading.Thread(target=loop, name="repobouncer-monitor", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
