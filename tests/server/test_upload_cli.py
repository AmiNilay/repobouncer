"""`repobouncer upload` against a real uvicorn server on a local socket."""
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest
import uvicorn
from typer.testing import CliRunner

from repobouncer.core.models import SecurityReport
from repobouncer.core.reporting.json_report import write_json_report
from repobouncer.main import app as cli
from repobouncer.server.app import create_app
from repobouncer.server.settings import Settings
from tests.server.conftest import PASSWORD, finding, report


@pytest.fixture
def live_server():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    config = uvicorn.Config(create_app(Settings(database_url="sqlite://")), host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(f"{base}/healthz", timeout=0.5).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.05)
    yield base
    server.should_exit = True
    thread.join(timeout=5)


def test_upload_roundtrip(live_server, tmp_path, monkeypatch):
    base = live_server
    httpx.post(f"{base}/api/v1/auth/register", json={"email": "u@example.com", "password": PASSWORD})
    session = httpx.post(f"{base}/api/v1/auth/login", json={"email": "u@example.com", "password": PASSWORD}).json()
    h = {"Authorization": f"Bearer {session['access_token']}"}
    repo = httpx.post(f"{base}/api/v1/repos", json={"name": "acme/app"}, headers=h).json()
    token = httpx.post(f"{base}/api/v1/tokens", json={"name": "cli"}, headers=h).json()["token"]

    rep = SecurityReport.model_validate(report([finding()]))
    path = write_json_report(rep, tmp_path / "scan.json")
    monkeypatch.setenv("REPOBOUNCER_TOKEN", token)
    r = CliRunner().invoke(cli, ["upload", "--repo-id", str(repo["id"]), "--server", base, "-i", str(path)])
    assert r.exit_code == 0 and "1 findings" in r.stdout and "1 new" in r.stdout
    assert token not in r.stdout
    scans = httpx.get(f"{base}/api/v1/repos/{repo['id']}/scans", headers=h).json()
    assert len(scans) == 1

    monkeypatch.setenv("REPOBOUNCER_TOKEN", "rs_wrong")
    bad = CliRunner().invoke(cli, ["upload", "--repo-id", str(repo["id"]), "--server", base, "-i", str(path)])
    assert bad.exit_code == 2 and "HTTP 401" in bad.output


def test_upload_refuses_unsafe_configurations(tmp_path, monkeypatch):
    path = write_json_report(SecurityReport(target_path="."), tmp_path / "s.json")
    monkeypatch.delenv("REPOBOUNCER_TOKEN", raising=False)
    r = CliRunner().invoke(cli, ["upload", "--repo-id", "1", "-i", str(path)])
    assert r.exit_code == 2 and "REPOBOUNCER_TOKEN" in r.output
    monkeypatch.setenv("REPOBOUNCER_TOKEN", "rs_x")
    r = CliRunner().invoke(cli, ["upload", "--repo-id", "1", "--server", "http://example.com", "-i", str(path)])
    assert r.exit_code == 2 and "refusing to send a token" in r.output
    r = CliRunner().invoke(cli, ["upload", "--repo-id", "1", "-i", str(tmp_path / "missing.json")])
    assert r.exit_code == 2
    r = CliRunner().invoke(cli, ["upload", "--repo-id", "1", "--server", "http://127.0.0.1:1", "-i", str(path)])
    assert r.exit_code == 2 and "could not reach" in r.output


@pytest.mark.parametrize("server", [
    "http://localhost.example.invalid", "http://127.0.0.1.example.invalid", "http://127.0.0.1@example.invalid",
    "http://localhost:80@example.invalid", "https://user:pw@example.invalid", "https://", "ftp://localhost", "http://[::1",
])
def test_upload_never_contacts_lookalike_or_malformed_servers(tmp_path, monkeypatch, server):
    path = write_json_report(SecurityReport(target_path="."), tmp_path / "s.json")
    monkeypatch.setenv("REPOBOUNCER_TOKEN", "rs_x")
    r = CliRunner().invoke(cli, ["upload", "--repo-id", "1", "--server", server, "-i", str(path)])
    assert r.exit_code == 2 and "refusing to send a token" in r.output


def test_upload_does_not_forward_the_token_through_a_redirect(tmp_path, monkeypatch):
    seen: list[tuple[str, str | None]] = []

    class Handler(BaseHTTPRequestHandler):
        def _handle(self):
            seen.append((self.path, self.headers.get("Authorization")))
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(302)
            self.send_header("Location", "/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = _handle

        def log_message(self, *args):
            pass

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        path = write_json_report(SecurityReport(target_path="."), tmp_path / "s.json")
        monkeypatch.setenv("REPOBOUNCER_TOKEN", "rs_x")
        server = f"http://127.0.0.1:{httpd.server_port}"
        r = CliRunner().invoke(cli, ["upload", "--repo-id", "1", "--server", server, "-i", str(path)])
    finally:
        httpd.shutdown()
        httpd.server_close()
    assert r.exit_code == 2 and "HTTP 302" in r.output
    assert [p for p, _ in seen] == ["/api/v1/repos/1/scans"]


def test_history_reports_are_not_uploaded(live_server, tmp_path, monkeypatch):
    # They would be compared with normal scans and make current findings look resolved.
    path = write_json_report(SecurityReport(target_path=".", history=True), tmp_path / "h.json")
    monkeypatch.setenv("REPOBOUNCER_TOKEN", "rs_x")
    r = CliRunner().invoke(cli, ["upload", "--repo-id", "1", "--server", live_server, "-i", str(path)])
    assert r.exit_code == 2 and "history" in r.output
