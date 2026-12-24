from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import func, select

from repobouncer.core.models import Severity
from repobouncer.server.models import FindingRow, Scan, WebhookDelivery
from repobouncer.server.monitor import prune
from tests.helpers import FakeScanner, make_finding
from tests.server.conftest import finding, make_client, new_repo, register_login, report
from tests.server.test_github_flow import SHA, FakeGitHub, make_env


class MonitorGitHub(FakeGitHub):
    """FakeGitHub that also serves the default-branch lookups used by the monitor."""

    def __init__(self, *a, broken: set[str] | None = None, **kw):
        super().__init__(*a, **kw)
        self.broken = broken or set()

    def __call__(self, req: httpx.Request) -> httpx.Response:
        path = req.url.path
        if "/commits/" in path or (path.startswith("/repos/") and path.count("/") == 3):
            self.calls.append(req)
            repo = path.split("/")[3] if path.startswith("/repos/") else ""
            if repo in self.broken:
                return httpx.Response(404)
            if "/commits/" in path:
                assert req.headers["accept"] == "application/vnd.github.sha"
                return httpx.Response(200, text=SHA)
            return httpx.Response(200, json={"default_branch": "main"})
        return super().__call__(req)


def test_sweep_scans_linked_repos_without_check_runs():
    gh = MonitorGitHub()
    client, headers, repo = make_env(gh)
    assert client.app.state.monitor.run_once() == 1
    assert gh.check_runs == {}  # nothing to annotate on a scheduled scan
    db = client.app.state.session_factory()
    scan = db.scalar(select(Scan))
    assert scan.trigger == "monitor" and scan.commit_hash == SHA and scan.branch == "main"
    assert client.get(f"/api/v1/repos/{repo['id']}", headers=headers).json()["status"] == "failing"


def test_rescan_of_unchanged_code_surfaces_newly_published_findings():
    """A new advisory appears for the same commit: the second sweep must show it as a NEW finding."""
    state = {"findings": [make_finding(rule="CVE-OLD", path="requirements.txt")]}
    gh = MonitorGitHub()
    client, headers, repo = make_env(gh, scanners=lambda m: [FakeScanner(findings=list(state["findings"]))])
    client.app.state.monitor.run_once()
    state["findings"].append(make_finding(Severity.CRITICAL, rule="CVE-NEW", path="requirements.txt", line=2))
    client.app.state.monitor.run_once()
    hist = client.get(f"/api/v1/repos/{repo['id']}/scans", headers=headers).json()
    assert [(h["new_findings"], h["resolved_findings"]) for h in hist] == [(1, 0), (1, 0)]
    assert hist[0]["total_findings"] == 2 and hist[0]["commit_hash"] == hist[1]["commit_hash"] == SHA


def test_one_failing_repository_does_not_stop_the_sweep():
    gh = MonitorGitHub(broken={"broken"})
    client, headers, repo = make_env(gh)
    second = client.post("/api/v1/repos", headers=headers,
                         json={"name": "acme/broken", "url": "https://github.com/acme/broken", "provider": "github"}).json()
    assert client.put(f"/api/v1/repos/{second['id']}/github", json={"installation_id": 4242}, headers=headers).status_code == 204
    assert client.app.state.monitor.run_once() == 2
    db = client.app.state.session_factory()
    assert [s.repo_id for s in db.scalars(select(Scan))] == [repo["id"]]  # the healthy repo was still scanned


def test_unlinked_and_local_repositories_are_never_monitored():
    gh = MonitorGitHub()
    client, headers, repo = make_env(gh)
    client.delete(f"/api/v1/repos/{repo['id']}/github", headers=headers)
    new_repo(client, headers, "local/only")
    assert client.app.state.monitor.run_once() == 0
    assert gh.calls == []


def test_monitor_is_off_by_default():
    client = make_client()
    mon = client.app.state.monitor
    mon.start()
    assert mon._thread is None


# ---- retention --------------------------------------------------------------------------------------
def test_prune_keeps_newest_scans_and_removes_their_findings():
    client = make_client(allow_registration=True, uploads_per_minute=1000)
    h = register_login(client, "p@example.com")
    r1, r2 = new_repo(client, h, "o/a"), new_repo(client, h, "o/b")
    for i in range(5):
        client.post(f"/api/v1/repos/{r1['id']}/scans", headers=h, json=report([finding(path=f"{i}.py")]))
    client.post(f"/api/v1/repos/{r2['id']}/scans", headers=h, json=report([finding()]))
    db = client.app.state.session_factory()
    assert prune(db, 0)["scans"] == 0  # 0 = keep everything
    result = prune(db, 2)
    assert result["scans"] == 3
    kept = list(db.scalars(select(Scan).where(Scan.repo_id == r1["id"]).order_by(Scan.id)))
    assert len(kept) == 2 and [s.id for s in kept] == sorted(s.id for s in kept)
    assert db.scalar(select(func.count()).select_from(Scan).where(Scan.repo_id == r2["id"])) == 1
    orphans = db.scalar(select(func.count()).select_from(FindingRow).where(~FindingRow.scan_id.in_(select(Scan.id))))
    assert orphans == 0
    history = client.get(f"/api/v1/repos/{r1['id']}/scans", headers=h).json()
    assert len(history) == 2 and history[0]["new_findings"] == 1


def test_prune_expires_old_webhook_deliveries():
    client = make_client()
    db = client.app.state.session_factory()
    old = datetime.now(timezone.utc) - timedelta(days=30)
    db.add_all([WebhookDelivery(delivery_id="old-delivery-1", event="push", received_at=old),
                WebhookDelivery(delivery_id="new-delivery-1", event="push")])
    db.commit()
    assert prune(db, 0)["deliveries"] == 1
    assert [d.delivery_id for d in db.scalars(select(WebhookDelivery))] == ["new-delivery-1"]


# ---- readiness --------------------------------------------------------------------------------------
def test_readyz_reports_ready_and_hides_failures():
    from fastapi.testclient import TestClient

    from repobouncer.server.app import create_app
    from repobouncer.server.settings import Settings

    assert make_client().get("/readyz").json() == {"status": "ready"}
    broken = TestClient(create_app(Settings(database_url="sqlite:////no/such/dir/for/repobouncer/x.db"), create_tables=False),
                        raise_server_exceptions=False)
    r = broken.get("/readyz")
    assert r.status_code == 503 and r.json() == {"status": "unavailable"}
    assert "sqlite" not in r.text and "no/such" not in r.text  # no internals leaked
    assert broken.get("/healthz").status_code == 200  # liveness is independent of the database
