"""Query-count guards: the number of SQL statements must not grow with the number of repositories/scans (no N+1)."""
import pytest
from sqlalchemy import event

from tests.server.conftest import finding, make_client, new_repo, register_login, report


class Counter:
    def __init__(self, engine):
        self.n = 0
        event.listen(engine, "before_cursor_execute", self._hit)

    def _hit(self, *args, **kwargs):
        self.n += 1

    def measure(self, fn):
        self.n = 0
        fn()
        return self.n


def seed(client, headers, repos: int, scans_per_repo: int = 3):
    ids = []
    for i in range(repos):
        repo = new_repo(client, headers, f"org/repo{i}")
        ids.append(repo["id"])
        for j in range(scans_per_repo):
            client.post(f"/api/v1/repos/{repo['id']}/scans", headers=headers,
                        json=report([finding(path=f"f{k}.py", rule=f"r{j}") for k in range(3)], passed=j % 2 == 0))
    return ids


@pytest.fixture
def env():
    client = make_client(allow_registration=True, uploads_per_minute=10_000, requests_per_minute=100_000)
    headers = register_login(client, "q@example.com")
    counter = Counter(client.app.state.session_factory.kw["bind"])
    return client, headers, counter


@pytest.mark.parametrize("path", ["/api/v1/repos", "/api/v1/dashboard/overview"])
def test_list_endpoints_have_constant_query_count(env, path):
    client, headers, counter = env
    seed(client, headers, 3)
    few = counter.measure(lambda: client.get(path, headers=headers))
    seed_more(client, headers, 20)
    many = counter.measure(lambda: client.get(path, headers=headers))
    assert many == few, f"{path}: {few} queries for 3 repos but {many} for 23 repos (N+1)"


def seed_more(client, headers, n):
    for i in range(n):
        repo = new_repo(client, headers, f"org/more{i}")
        client.post(f"/api/v1/repos/{repo['id']}/scans", headers=headers, json=report([finding()]))


def test_scan_history_has_constant_query_count(env):
    client, headers, counter = env
    rid = seed(client, headers, 1, scans_per_repo=3)[0]
    few = counter.measure(lambda: client.get(f"/api/v1/repos/{rid}/scans", headers=headers))
    for j in range(15):
        client.post(f"/api/v1/repos/{rid}/scans", headers=headers, json=report([finding(rule=f"x{j}")]))
    many = counter.measure(lambda: client.get(f"/api/v1/repos/{rid}/scans", headers=headers))
    assert many == few, f"history: {few} queries for 3 scans but {many} for 18 (N+1)"


def test_results_are_unchanged_by_the_optimization(env):
    """Correctness guard: same answers as before, not just fewer queries."""
    client, headers, _ = env
    a = new_repo(client, headers, "o/a")
    b = new_repo(client, headers, "o/b")
    client.post(f"/api/v1/repos/{a['id']}/scans", headers=headers, json=report([finding(path="1.py")]))
    client.post(f"/api/v1/repos/{a['id']}/scans", headers=headers, json=report([], passed=True))
    client.post(f"/api/v1/repos/{b['id']}/scans", headers=headers, json=report([finding(path="2.py"), finding(path="3.py")]))
    repos = {r["name"]: r for r in client.get("/api/v1/repos", headers=headers).json()}
    assert repos["o/a"]["status"] == "passing" and repos["o/a"]["total_findings"] == 0
    assert repos["o/b"]["status"] == "failing" and repos["o/b"]["total_findings"] == 2
    hist = client.get(f"/api/v1/repos/{a['id']}/scans", headers=headers).json()
    assert [(h["new_findings"], h["resolved_findings"]) for h in hist] == [(0, 1), (1, 0)]
    ov = client.get("/api/v1/dashboard/overview", headers=headers).json()
    assert ov["total_scans"] == 3 and ov["high_risk_vulnerabilities"] == 2 and ov["failing_repositories"] == 1
