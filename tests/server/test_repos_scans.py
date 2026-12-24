import pytest

from repobouncer.core.models import Severity, VulnerabilityCategory
from tests.server.conftest import finding, make_client, new_repo, register_login, report

FAKE_TOKEN = "ghp_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"[:36]


def test_repo_crud_and_validation(client, alice):
    repo = new_repo(client, alice)
    assert repo["status"] == "unscanned" and repo["total_findings"] == 0
    assert client.post("/api/v1/repos", json={"name": "acme/app"}, headers=alice).status_code == 409
    for bad in ({"name": "../etc"}, {"name": "a..b"}, {"name": ""}, {"name": "ok", "url": "http://x.example/r"},
                {"name": "ok", "url": "https://user:pw@x.example/r"}, {"name": "ok", "provider": "svn"},
                {"name": "ok", "url": "https://x.example/ has space"}):
        assert client.post("/api/v1/repos", json=bad, headers=alice).status_code == 422, bad
    ok = client.post("/api/v1/repos", json={"name": "ok", "url": "https://github.com/a/b", "provider": "github"}, headers=alice)
    assert ok.status_code == 201
    assert len(client.get("/api/v1/repos", headers=alice).json()) == 2
    assert client.delete(f"/api/v1/repos/{repo['id']}", headers=alice).status_code == 204
    assert client.get(f"/api/v1/repos/{repo['id']}", headers=alice).status_code == 404


def test_tenant_isolation_idor(client, alice, bob):
    repo = new_repo(client, alice)
    scan = client.post(f"/api/v1/repos/{repo['id']}/scans", json=report([finding()]), headers=alice).json()
    rid, sid = repo["id"], scan["id"]
    # Bob cannot read, modify, upload to, or even confirm the existence of Alice's data.
    assert client.get(f"/api/v1/repos/{rid}", headers=bob).status_code == 404
    assert client.delete(f"/api/v1/repos/{rid}", headers=bob).status_code == 404
    assert client.get(f"/api/v1/repos/{rid}/scans", headers=bob).status_code == 404
    assert client.post(f"/api/v1/repos/{rid}/scans", json=report([]), headers=bob).status_code == 404
    assert client.get(f"/api/v1/scans/{sid}", headers=bob).status_code == 404
    assert client.get(f"/api/v1/scans/{sid}/diff", headers=bob).status_code == 404
    assert client.get("/api/v1/repos", headers=bob).json() == []
    assert client.get("/api/v1/dashboard/overview", headers=bob).json()["total_repositories"] == 0
    # same repo name is allowed for another tenant
    assert client.post("/api/v1/repos", json={"name": "acme/app"}, headers=bob).status_code == 201


def test_upload_recomputes_counts_and_redacts(client, alice):
    repo = new_repo(client, alice)
    findings = [finding(Severity.CRITICAL, VulnerabilityCategory.SECRET, evidence=f'TOKEN = "{FAKE_TOKEN}"', rule="github-pat"),
                finding(Severity.LOW, path="b.py")]
    body = report(findings)
    body["summary"]["critical_count"] = 0  # a lying client
    body["summary"]["total_findings"] = 99
    scan = client.post(f"/api/v1/repos/{repo['id']}/scans", json=body, headers=alice).json()
    assert scan["total_findings"] == 2 and scan["critical_count"] == 1 and scan["low_count"] == 1
    detail = client.get(f"/api/v1/scans/{scan['id']}", headers=alice)
    assert FAKE_TOKEN not in detail.text  # re-redacted server-side
    f0 = detail.json()["findings"][0]
    assert f0["severity"] == "CRITICAL" and f0["reference_links"] == ["https://example.com/x"]
    assert client.get(f"/api/v1/repos/{repo['id']}", headers=alice).json()["status"] == "failing"


def test_history_diff_new_resolved_and_status_change(client, alice):
    repo = new_repo(client, alice)
    rid = repo["id"]
    a, b, c = finding(path="a.py", rule="r1"), finding(path="b.py", rule="r2"), finding(path="c.py", rule="r3")
    s1 = client.post(f"/api/v1/repos/{rid}/scans", json=report([a, b]), headers=alice).json()
    b_med = finding(Severity.MEDIUM, path="b.py", rule="r2")  # same fingerprint as b, lower severity
    c_med = finding(Severity.MEDIUM, path="c.py", rule="r3")
    s2 = client.post(f"/api/v1/repos/{rid}/scans", json=report([b_med, c_med], passed=True), headers=alice).json()
    s3 = client.post(f"/api/v1/repos/{rid}/scans", json=report([], passed=True), headers=alice).json()
    assert (s1["new_findings"], s1["resolved_findings"]) == (2, 0)
    assert (s2["new_findings"], s2["resolved_findings"]) == (1, 1)
    assert (s3["new_findings"], s3["resolved_findings"]) == (0, 2)
    hist = client.get(f"/api/v1/repos/{rid}/scans", headers=alice).json()
    assert [h["id"] for h in hist] == [s3["id"], s2["id"], s1["id"]]
    assert (hist[0]["new_findings"], hist[0]["resolved_findings"]) == (0, 2)
    d1 = client.get(f"/api/v1/scans/{s1['id']}/diff", headers=alice).json()
    assert d1["status_change"] == "first_scan" and len(d1["new"]) == 2 and d1["previous_scan_id"] is None
    d2 = client.get(f"/api/v1/scans/{s2['id']}/diff", headers=alice).json()
    assert [f["file_path"] for f in d2["new"]] == ["c.py"] and [f["file_path"] for f in d2["resolved"]] == ["a.py"]
    assert d2["unchanged_count"] == 1 and d2["status_change"] == "improved"
    assert client.get(f"/api/v1/repos/{rid}", headers=alice).json()["status"] == "passing"


def test_scan_detail_filters_and_sorting(client, alice):
    repo = new_repo(client, alice)
    fs = [finding(Severity.LOW, path="z.py"), finding(Severity.CRITICAL, VulnerabilityCategory.SECRET, path="y.py"),
          finding(Severity.HIGH, VulnerabilityCategory.DEPENDENCY, path="req.txt", confirmed=False)]
    sid = client.post(f"/api/v1/repos/{repo['id']}/scans", json=report(fs), headers=alice).json()["id"]
    d = client.get(f"/api/v1/scans/{sid}", headers=alice).json()
    assert [f["severity"] for f in d["findings"]] == ["CRITICAL", "HIGH", "LOW"] and d["findings_total"] == 3
    assert client.get(f"/api/v1/scans/{sid}?severity=HIGH", headers=alice).json()["findings_total"] == 1
    assert client.get(f"/api/v1/scans/{sid}?category=SECRET", headers=alice).json()["findings_total"] == 1
    assert client.get(f"/api/v1/scans/{sid}?confirmed=false", headers=alice).json()["findings_total"] == 1
    assert client.get(f"/api/v1/scans/{sid}?severity=BOGUS", headers=alice).status_code == 422
    assert client.get(f"/api/v1/scans/{sid}?limit=1&offset=1", headers=alice).json()["findings"][0]["severity"] == "HIGH"


def test_dashboard_overview(client, alice):
    r1, r2 = new_repo(client, alice, "a/one"), new_repo(client, alice, "a/two")
    client.post(f"/api/v1/repos/{r1['id']}/scans", json=report([finding(Severity.CRITICAL), finding(Severity.HIGH, path="b")]), headers=alice)
    client.post(f"/api/v1/repos/{r2['id']}/scans", json=report([finding(Severity.MEDIUM)], passed=True), headers=alice)
    o = client.get("/api/v1/dashboard/overview", headers=alice).json()
    assert o["total_repositories"] == 2 and o["total_scans"] == 2
    assert o["critical_vulnerabilities"] == 1 and o["high_risk_vulnerabilities"] == 1 and o["failing_repositories"] == 1
    assert len(o["recent_issues"]) == 3 and {i["repo"] for i in o["recent_issues"]} == {"a/one", "a/two"}
    assert o["trends"] and o["trends"][-1]["critical"] == 1 and o["trends"][-1]["total"] == 3


def test_upload_limits_and_malformed_reports(client, alice):
    repo = new_repo(client, alice)
    url = f"/api/v1/repos/{repo['id']}/scans"
    assert client.post(url, json={"findings": "nope"}, headers=alice).status_code == 422
    assert client.post(url, content=b"not json", headers={**alice, "Content-Type": "application/json"}).status_code == 422
    small = make_client(allow_registration=True, max_findings_per_scan=1)
    h = register_login(small, "z@example.com")
    r = new_repo(small, h)
    assert small.post(f"/api/v1/repos/{r['id']}/scans", json=report([finding(), finding(path="b")]), headers=h).status_code == 413


def test_upload_rate_limited():
    c = make_client(allow_registration=True, uploads_per_minute=2)
    h = register_login(c, "u@example.com")
    r = new_repo(c, h)
    codes = [c.post(f"/api/v1/repos/{r['id']}/scans", json=report([]), headers=h).status_code for _ in range(4)]
    assert codes[:2] == [201, 201] and codes[2] == 429


@pytest.mark.parametrize("n", [1])
def test_body_size_limit_returns_413(n):
    c = make_client(allow_registration=True, max_body_bytes=2000)
    h = register_login(c, "s@example.com")
    r = new_repo(c, h)
    big = report([finding(path=f"f{i}.py") for i in range(60)])
    assert c.post(f"/api/v1/repos/{r['id']}/scans", json=big, headers=h).status_code == 413
    assert c.post("/api/v1/auth/login", content=b"x" * 5000, headers={"Content-Type": "application/json"}).status_code == 413


def test_security_headers_and_error_handling(client, alice):
    r = client.get("/healthz")
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    assert "default-src 'none'" in r.headers["content-security-policy"] and r.headers["x-request-id"]
    assert r.headers["cache-control"] == "no-store"

    @client.app.get("/boom")
    def boom():
        raise RuntimeError("secret internal detail /etc/passwd")

    r = client.get("/boom")
    assert r.status_code == 500 and r.json()["error"] == "internal_error"
    assert "secret internal detail" not in r.text and "Traceback" not in r.text
    assert client.get("/nope").status_code == 404


def test_cors_disabled_by_default_and_restricted_when_set(client):
    r = client.get("/healthz", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in r.headers
    c = make_client(cors_origins=("https://dash.example",))
    ok = c.options("/api/v1/me", headers={"Origin": "https://dash.example", "Access-Control-Request-Method": "GET"})
    bad = c.options("/api/v1/me", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
    assert ok.headers.get("access-control-allow-origin") == "https://dash.example"
    assert "access-control-allow-origin" not in bad.headers


def test_history_report_is_rejected(client, alice):
    repo = new_repo(client, alice)
    r = client.post(f"/api/v1/repos/{repo['id']}/scans", json=report([]) | {"history": True}, headers=alice)
    assert r.status_code == 422 and "history" in r.json()["error"]
