from fastapi.testclient import TestClient

from repobouncer.server.app import create_app
from repobouncer.server.settings import Settings


def _client(tmp_path):
    dist = tmp_path / "dist"
    (dist / "assets").mkdir(parents=True)
    (dist / "index.html").write_text("<!doctype html><title>RepoBouncer</title><div id=root></div>")
    (dist / "assets" / "app-abc123.js").write_text("console.log('ok')")
    (tmp_path / "secret.txt").write_text("TOP SECRET")
    return TestClient(create_app(Settings(database_url="sqlite://", dashboard_dir=str(dist))), raise_server_exceptions=False)


def test_spa_routes_get_index_with_dashboard_csp(tmp_path):
    c = _client(tmp_path)
    for path in ("/", "/repositories", "/scans/5", "/some/deep/route"):
        r = c.get(path)
        assert r.status_code == 200 and "<div id=root>" in r.text, path
        assert "script-src 'self'" in r.headers["content-security-policy"]
        assert r.headers["x-frame-options"] == "DENY" and r.headers["cache-control"] == "no-store"


def test_assets_are_served_with_long_cache(tmp_path):
    r = _client(tmp_path).get("/assets/app-abc123.js")
    assert r.status_code == 200 and "immutable" in r.headers["cache-control"]


def test_api_keeps_strict_csp_and_unknown_api_paths_404(tmp_path):
    c = _client(tmp_path)
    r = c.get("/api/v1/me")
    assert r.status_code == 401 and r.headers["content-security-policy"].startswith("default-src 'none'")
    assert c.get("/api/v1/nope").status_code == 404
    assert c.get("/healthz").json()["status"] == "ok"


def test_path_traversal_cannot_read_files_outside_dist(tmp_path):
    c = _client(tmp_path)
    for path in ("/../secret.txt", "/%2e%2e/secret.txt", "/assets/../../secret.txt", "/assets/%2e%2e/%2e%2e/secret.txt"):
        r = c.get(path)
        assert "TOP SECRET" not in r.text, path


def test_api_only_mode_has_no_spa():
    c = TestClient(create_app(Settings(database_url="sqlite://")), raise_server_exceptions=False)
    assert c.get("/").status_code == 404
