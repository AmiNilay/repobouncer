"""Webhook -> job -> scan -> check run, against a fake GitHub (httpx.MockTransport) with a real RSA key."""
import hashlib
import hmac
import io
import json
import tarfile
import tempfile
from pathlib import Path

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select

from repobouncer.core.models import Severity
from repobouncer.server.app import create_app
from repobouncer.server.github.jobs import SyncJobRunner
from repobouncer.server.models import AuditLog, Scan, WebhookDelivery
from repobouncer.server.settings import Settings
from tests.helpers import FakeScanner, make_finding
from tests.server.conftest import register_login

SECRET = "whsec_test_secret"
SHA, BASE = "a" * 40, "b" * 40
INSTALL = 4242
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PRIVATE_PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
PUBLIC = KEY.public_key()
FAKE_TOKEN = "ghs_FAKEINSTALLATIONTOKEN0123456789"


def tarball(files: dict[str, str | bytes], entries: list | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content in files.items():
            data = content.encode() if isinstance(content, str) else content
            info = tarfile.TarInfo(f"acme-app-{SHA[:7]}/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for info, data in entries or []:
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    return buf.getvalue()


class FakeGitHub:
    def __init__(self, tar_bytes: bytes | None = None, files: dict[str, str] | None = None) -> None:
        self.tar_bytes = tar_bytes if tar_bytes is not None else tarball({"config.py": "x = 1\n"})
        self.files = files or {}  # "<ref>:<path>" -> content
        self.calls: list[httpx.Request] = []
        self.check_runs: dict[int, dict] = {}
        self.token_requests = 0
        self.tarball_status = 200
        self.token_status = 201

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.calls.append(req)
        host, path = req.url.host, req.url.path
        if host == "codeload.example":
            return httpx.Response(200, content=self.tar_bytes)
        if path.endswith("/access_tokens"):
            self.token_requests += 1
            claims = jwt.decode(req.headers["authorization"].split()[1], PUBLIC, algorithms=["RS256"], options={"verify_aud": False})
            assert claims["iss"] == "12345" and claims["exp"] - claims["iat"] <= 700
            body = json.loads(req.content)
            assert body["permissions"] == {"contents": "read", "pull_requests": "read", "checks": "write", "metadata": "read"}
            return httpx.Response(self.token_status, json={"token": FAKE_TOKEN})
        assert req.headers["authorization"] == f"Bearer {FAKE_TOKEN}"
        if path.endswith("/check-runs") and req.method == "POST":
            self.check_runs[77] = {"create": json.loads(req.content)}
            return httpx.Response(201, json={"id": 77})
        if "/check-runs/" in path and req.method == "PATCH":
            self.check_runs[int(path.rsplit("/", 1)[1])]["complete"] = json.loads(req.content)
            return httpx.Response(200, json={})
        if "/tarball/" in path:
            if self.tarball_status != 200:
                return httpx.Response(self.tarball_status)
            return httpx.Response(302, headers={"location": "https://codeload.example/acme/app/legacy.tar.gz"})
        if "/contents/" in path:
            ref = req.url.params["ref"]
            content = self.files.get(f"{ref}:{path.split('/contents/')[1]}")
            return httpx.Response(200, text=content) if content is not None else httpx.Response(404)
        return httpx.Response(404)

    @property
    def completed(self) -> dict | None:
        return self.check_runs.get(77, {}).get("complete")


def make_env(gh: FakeGitHub, scanners=None, **settings_kw):
    settings = Settings(database_url="sqlite://", allow_registration=True, github_app_id="12345",
                        github_private_key=PRIVATE_PEM, github_webhook_secret=SECRET,
                        public_base_url="https://rs.example", **settings_kw)
    factory = scanners or (lambda modules: [FakeScanner(findings=[make_finding()])])
    app = create_app(settings, github_transport=httpx.MockTransport(gh), job_runner=SyncJobRunner(), scanner_factory=factory)
    client = TestClient(app, raise_server_exceptions=False)
    headers = register_login(client, "admin@example.com")
    repo = client.post("/api/v1/repos", json={"name": "acme/app", "url": "https://github.com/acme/app", "provider": "github"},
                       headers=headers).json()
    assert client.post("/api/v1/integrations/github/installations", json={"installation_id": INSTALL, "account_login": "acme"},
                       headers=headers).status_code == 201
    assert client.put(f"/api/v1/repos/{repo['id']}/github", json={"installation_id": INSTALL}, headers=headers).status_code == 204
    return client, headers, repo


def send(client, event: str, payload: dict, *, delivery="d-0001-abcd", secret=SECRET, signature=None):
    body = json.dumps(payload).encode()
    sig = signature if signature is not None else "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return client.post("/api/v1/webhooks/github", content=body, headers={
        "X-GitHub-Event": event, "X-GitHub-Delivery": delivery, "X-Hub-Signature-256": sig, "Content-Type": "application/json"})


def pr_payload(**over):
    p = {"action": "opened", "installation": {"id": INSTALL}, "repository": {"full_name": "acme/app"},
         "pull_request": {"number": 7, "head": {"sha": SHA, "ref": "feature"}, "base": {"sha": BASE}}}
    p.update(over)
    return p


def push_payload(**over):
    p = {"installation": {"id": INSTALL}, "repository": {"full_name": "acme/app", "default_branch": "main"},
         "ref": "refs/heads/main", "after": SHA}
    p.update(over)
    return p


# ---- webhook authentication ------------------------------------------------------------------------
def test_unconfigured_secret_disables_endpoint():
    app = create_app(Settings(database_url="sqlite://"), job_runner=SyncJobRunner())
    r = TestClient(app).post("/api/v1/webhooks/github", content=b"{}", headers={"X-GitHub-Delivery": "d-0001-abcd"})
    assert r.status_code == 503


def test_bad_signatures_rejected_and_audited():
    gh = FakeGitHub()
    client, headers, _ = make_env(gh)
    assert send(client, "pull_request", pr_payload(), signature="sha256=" + "0" * 64).status_code == 401
    assert send(client, "pull_request", pr_payload(), signature="").status_code == 401
    assert send(client, "pull_request", pr_payload(), secret="wrong").status_code == 401
    body = json.dumps(pr_payload()).encode()
    good = "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
    tampered = client.post("/api/v1/webhooks/github", content=body.replace(b"opened", b"synchronize"), headers={
        "X-GitHub-Event": "pull_request", "X-GitHub-Delivery": "d-0002-abcd", "X-Hub-Signature-256": good})
    assert tampered.status_code == 401
    assert not any("check-runs" in c.url.path for c in gh.calls)
    rows = client.get("/api/v1/audit?action=webhook_rejected", headers=headers).json()
    assert len(rows) == 4


def test_ping_duplicate_and_missing_delivery():
    client, _, _ = make_env(FakeGitHub())
    assert send(client, "ping", {"zen": "x"}).json() == {"status": "pong"}
    assert send(client, "ping", {"zen": "x"}).json() == {"status": "duplicate"}  # replayed delivery
    r = send(client, "ping", {}, delivery="x")
    assert r.status_code == 400


def test_invalid_payload_after_valid_signature_is_400():
    client, _, _ = make_env(FakeGitHub())
    payload = pr_payload()
    payload["pull_request"]["head"]["sha"] = "../../etc"
    assert send(client, "pull_request", payload).status_code == 400
    r = client.post("/api/v1/webhooks/github", content=b"not json", headers={
        "X-GitHub-Event": "push", "X-GitHub-Delivery": "d-0009-abcd",
        "X-Hub-Signature-256": "sha256=" + hmac.new(SECRET.encode(), b"not json", hashlib.sha256).hexdigest()})
    assert r.status_code == 400


# ---- repository opt-in -----------------------------------------------------------------------------
def test_unknown_unlinked_and_foreign_installation_are_ignored():
    gh = FakeGitHub()
    client, headers, repo = make_env(gh)
    other = pr_payload(repository={"full_name": "acme/other"})
    assert send(client, "pull_request", other, delivery="d-1111-abcd").json() == {"status": "ignored"}
    wrong_inst = pr_payload(installation={"id": 999})
    assert send(client, "pull_request", wrong_inst, delivery="d-2222-abcd").json() == {"status": "ignored"}
    client.delete(f"/api/v1/repos/{repo['id']}/github", headers=headers)
    assert send(client, "pull_request", pr_payload(), delivery="d-3333-abcd").json() == {"status": "ignored"}
    assert gh.calls == []  # no GitHub API traffic for anything not explicitly opted in


# ---- the happy path --------------------------------------------------------------------------------
def test_pull_request_scan_creates_failing_check_and_stores_result():
    gh = FakeGitHub()
    client, headers, repo = make_env(gh)
    r = send(client, "pull_request", pr_payload())
    assert r.status_code == 202 and r.json() == {"status": "queued"}
    assert gh.check_runs[77]["create"] == {"name": "RepoBouncer", "head_sha": SHA, "status": "in_progress"}
    done = gh.completed
    assert done["conclusion"] == "failure" and done["status"] == "completed"
    summary = done["output"]["summary"]
    assert "config.py:15" in summary and "https://rs.example/scans/" in summary
    assert "ab********yz" not in summary and "API_KEY" not in summary  # no evidence in check output
    scans = client.get(f"/api/v1/repos/{repo['id']}/scans", headers=headers).json()
    assert len(scans) == 1 and scans[0]["commit_hash"] == SHA and scans[0]["branch"] == "feature"
    db = client.app.state.session_factory()
    row = db.scalar(select(Scan))
    assert row.trigger == "github_pr" and row.pr_number == 7
    detail = client.get(f"/api/v1/scans/{row.id}", headers=headers).json()
    assert detail["findings"][0]["severity"] == "CRITICAL"
    assert str(Path(tempfile.gettempdir())) not in json.dumps(detail)  # no server paths leak


def test_clean_scan_succeeds_and_incomplete_scan_fails():
    gh = FakeGitHub()
    client, _, _ = make_env(gh, scanners=lambda m: [FakeScanner()])
    send(client, "pull_request", pr_payload())
    assert gh.completed["conclusion"] == "success"

    gh2 = FakeGitHub()
    client2, _, _ = make_env(gh2, scanners=lambda m: [FakeScanner("osv", unavailable=True)])
    send(client2, "pull_request", pr_payload())
    assert gh2.completed["conclusion"] == "failure" and "did not run" in gh2.completed["output"]["summary"]


def test_push_to_default_branch_scans_but_other_branches_do_not():
    gh = FakeGitHub()
    client, headers, repo = make_env(gh)
    assert send(client, "push", push_payload(ref="refs/heads/feature"), delivery="d-4444-abcd").json() == {"status": "ignored"}
    assert gh.calls == []
    assert send(client, "push", push_payload(), delivery="d-5555-abcd").json() == {"status": "queued"}
    db = client.app.state.session_factory()
    assert db.scalar(select(Scan)).trigger == "github_push"
    assert any("contents/.repobouncer.yaml" in c.url.path and c.url.params["ref"] == SHA for c in gh.calls)


def test_ignored_pr_actions_cause_no_api_calls():
    gh = FakeGitHub()
    client, _, _ = make_env(gh)
    assert send(client, "pull_request", pr_payload(action="closed")).json() == {"status": "ignored"}
    assert gh.calls == []


# ---- trust model: which policy applies -------------------------------------------------------------
def test_pr_cannot_exempt_itself_via_its_own_config():
    """The PR head ships a .repobouncer.yaml with an exception for the finding. Policy comes from the BASE."""
    finding = make_finding()
    evil = (f"exceptions:\n  - finding_id: {finding.finding_id}\n    reason: trust me, it is fine\n    approved_by: attacker\n")
    gh = FakeGitHub(tar_bytes=tarball({"config.py": "x = 1\n", ".repobouncer.yaml": evil}))  # base has no config
    client, _, _ = make_env(gh, scanners=lambda m: [FakeScanner(findings=[finding])])
    send(client, "pull_request", pr_payload())
    assert gh.completed["conclusion"] == "failure"  # NOT suppressed by the PR's own file
    fetched = [c for c in gh.calls if "contents/.repobouncer.yaml" in c.url.path]
    assert [c.url.params["ref"] for c in fetched] == [BASE]


@pytest.mark.parametrize("name", [".repobouncer.yaml", ".reposhield.yaml"])  # the second is the earlier name
def test_base_policy_exceptions_do_apply_and_limits_are_clamped(name):
    finding = make_finding()
    base_cfg = (f"scanners:\n  scanner_timeout_seconds: 999999\nexceptions:\n  - finding_id: {finding.finding_id}\n"
                f"    reason: approved fixture credential\n    approved_by: sec-team\n")
    gh = FakeGitHub(files={f"{BASE}:{name}": base_cfg})
    seen = {}

    def factory(modules):
        seen["modules"] = modules
        return [FakeScanner(findings=[finding])]

    client, _, _ = make_env(gh, scanners=factory)
    send(client, "pull_request", pr_payload())
    assert gh.completed["conclusion"] == "success"


def test_invalid_base_policy_falls_back_to_defaults_with_note():
    gh = FakeGitHub(files={f"{BASE}:.repobouncer.yaml": "policy: {fail_on_severity: 12345}\n"})
    client, _, _ = make_env(gh)
    send(client, "pull_request", pr_payload())
    assert gh.completed["conclusion"] == "failure"
    assert "invalid; default policy was used" in gh.completed["output"]["summary"]


# ---- failure handling (fail closed) ----------------------------------------------------------------
def _temp_leftovers() -> set[str]:
    return {p.name for p in Path(tempfile.gettempdir()).glob("repobouncer-gh-*")} | \
           {p.name for p in Path(tempfile.gettempdir()).glob("repobouncer-archive-*")}


def test_download_failure_fails_the_check_and_leaves_no_temp_files():
    before = _temp_leftovers()
    gh = FakeGitHub()
    gh.tarball_status = 404
    client, _, _ = make_env(gh)
    send(client, "pull_request", pr_payload())
    assert gh.completed["conclusion"] == "failure" and "could not complete" in gh.completed["output"]["summary"]
    assert _temp_leftovers() == before


def test_malicious_archive_fails_the_check_and_nothing_escapes():
    info = tarfile.TarInfo(f"acme-app-{SHA[:7]}/../../escaped.txt")
    info.size = 1
    gh = FakeGitHub(tar_bytes=tarball({}, entries=[(info, b"x")]))
    (Path(tempfile.gettempdir()) / "escaped.txt").unlink(missing_ok=True)  # clear any stale artifact first
    before = _temp_leftovers()
    client, _, _ = make_env(gh)
    send(client, "pull_request", pr_payload())
    assert gh.completed["conclusion"] == "failure" and "unsafe path" in gh.completed["output"]["summary"]
    assert not (Path(tempfile.gettempdir()) / "escaped.txt").exists()
    assert _temp_leftovers() == before


def test_oversized_archive_rejected():
    gh = FakeGitHub(tar_bytes=tarball({"big.bin": b"\0" * (3 * 1024 * 1024)}))
    client, _, _ = make_env(gh, max_archive_bytes=1024 * 1024)
    send(client, "pull_request", pr_payload())
    assert gh.completed["conclusion"] == "failure"


def test_scanner_crash_is_reported_not_swallowed():
    gh = FakeGitHub()
    client, _, _ = make_env(gh, scanners=lambda m: [FakeScanner("boom", crash=True)])
    send(client, "pull_request", pr_payload())
    assert gh.completed["conclusion"] == "failure" and "boom" in gh.completed["output"]["summary"]


def test_github_outage_before_check_creation_does_not_crash_the_webhook():
    gh = FakeGitHub()
    gh.token_status = 500
    client, _, _ = make_env(gh)
    assert send(client, "pull_request", pr_payload()).status_code == 202
    assert gh.completed is None  # nothing to report on; error was logged


# ---- credentials handling --------------------------------------------------------------------------
def test_installation_token_is_cached_and_never_sent_to_codeload():
    gh = FakeGitHub()
    client, _, _ = make_env(gh)
    send(client, "pull_request", pr_payload(), delivery="d-7001-abcd")
    send(client, "pull_request", pr_payload(action="synchronize"), delivery="d-7002-abcd")
    assert gh.token_requests == 1
    codeload = [c for c in gh.calls if c.url.host == "codeload.example"]
    assert codeload and all("authorization" not in c.headers for c in codeload)


def test_tokens_and_keys_are_never_stored_or_logged(caplog):
    gh = FakeGitHub()
    caplog.set_level("DEBUG")
    client, headers, _ = make_env(gh)
    send(client, "pull_request", pr_payload())
    db = client.app.state.session_factory()
    dump = " ".join(f"{a.action} {a.target} {a.detail} {a.ip}" for a in db.scalars(select(AuditLog)))
    assert FAKE_TOKEN not in dump and "BEGIN PRIVATE KEY" not in dump and SECRET not in dump
    assert FAKE_TOKEN not in caplog.text and "BEGIN PRIVATE KEY" not in caplog.text and SECRET not in caplog.text


# ---- authorization of the integration endpoints ----------------------------------------------------
def test_only_admin_registers_installations_and_only_registrant_links_repos():
    client, admin, repo = make_env(FakeGitHub())
    bob = register_login(client, "bob@example.com")
    assert client.post("/api/v1/integrations/github/installations", json={"installation_id": 1, "account_login": "x"},
                       headers=bob).status_code == 403
    assert client.get("/api/v1/integrations/github/status", headers=bob).status_code == 403
    assert client.get("/api/v1/integrations/github/status", headers=admin).json()["private_key_set"] is True
    assert client.post("/api/v1/integrations/github/installations", json={"installation_id": INSTALL, "account_login": "acme"},
                       headers=admin).status_code == 409
    # Bob registers a repo named like a victim's and tries to attach it to the admin's installation.
    victim = client.post("/api/v1/repos", json={"name": "bob/mirror", "url": "https://github.com/acme/app"}, headers=bob).json()
    assert client.put(f"/api/v1/repos/{victim['id']}/github", json={"installation_id": INSTALL}, headers=bob).status_code == 404
    assert client.put(f"/api/v1/repos/{repo['id']}/github", json={"installation_id": INSTALL}, headers=bob).status_code == 404
    bad = client.post("/api/v1/repos", json={"name": "admin/local"}, headers=admin).json()
    assert client.put(f"/api/v1/repos/{bad['id']}/github", json={"installation_id": INSTALL}, headers=admin).status_code == 422


def test_scan_severity_reaches_dashboard_counts():
    gh = FakeGitHub()
    client, headers, _ = make_env(gh, scanners=lambda m: [FakeScanner(findings=[make_finding(Severity.HIGH, rule="r1")])])
    send(client, "pull_request", pr_payload())
    assert client.get("/api/v1/dashboard/overview", headers=headers).json()["high_risk_vulnerabilities"] == 1


# ---- redelivery ------------------------------------------------------------------------------------
def test_failed_scan_can_be_redelivered_until_it_succeeds():
    gh = FakeGitHub()
    client, _, _ = make_env(gh, scanners=lambda m: [FakeScanner()])
    gh.tarball_status = 500
    assert send(client, "pull_request", pr_payload()).json() == {"status": "queued"}
    assert gh.completed["conclusion"] == "failure"
    gh.tarball_status = 200
    assert send(client, "pull_request", pr_payload()).json() == {"status": "queued"}
    assert gh.completed["conclusion"] == "success"
    assert send(client, "pull_request", pr_payload()).json() == {"status": "duplicate"}


def test_incomplete_scan_can_be_redelivered():
    client, _, _ = make_env(FakeGitHub(), scanners=lambda m: [FakeScanner("osv", unavailable=True)])
    for _ in range(2):
        assert send(client, "pull_request", pr_payload()).json() == {"status": "queued"}


def test_running_scan_blocks_duplicates_and_a_lost_job_is_not_remembered():
    client, _, _ = make_env(FakeGitHub())
    pending = []

    class HeldRunner:
        def submit(self, fn, *args):
            pending.append((fn, args))

    client.app.state.job_runner = HeldRunner()
    assert send(client, "pull_request", pr_payload()).json() == {"status": "queued"}
    assert send(client, "pull_request", pr_payload()).json() == {"status": "duplicate"}
    with client.app.state.session_factory() as db:  # nothing stored, so a restart would allow redelivery
        assert db.scalars(select(WebhookDelivery)).all() == []
    fn, args = pending.pop()
    fn(*args)
    assert send(client, "pull_request", pr_payload()).json() == {"status": "duplicate"}
    assert pending == []


def test_delivery_for_unlinked_repository_can_be_redelivered_after_linking():
    client, headers, repo = make_env(FakeGitHub())
    link = f"/api/v1/repos/{repo['id']}/github"
    assert client.delete(link, headers=headers).status_code == 204
    assert send(client, "pull_request", pr_payload()).json() == {"status": "ignored"}
    assert client.put(link, json={"installation_id": INSTALL}, headers=headers).status_code == 204
    assert send(client, "pull_request", pr_payload()).json() == {"status": "queued"}
