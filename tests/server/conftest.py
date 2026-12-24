from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from repobouncer.core.models import (
    Finding,
    ScanSummary,
    SecurityReport,
    Severity,
    VulnerabilityCategory,
)
from repobouncer.server.app import create_app
from repobouncer.server.settings import Settings

PASSWORD = "correct-horse-battery-9"


def make_client(**overrides) -> TestClient:
    settings = Settings(database_url="sqlite://", **overrides)
    return TestClient(create_app(settings), raise_server_exceptions=False)


@pytest.fixture
def client() -> TestClient:
    return make_client(allow_registration=True)


def register_login(client: TestClient, email: str, password: str = PASSWORD) -> dict[str, str]:
    r = client.post("/api/v1/auth/register", json={"email": email, "password": password})
    assert r.status_code == 201, r.text
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture
def alice(client) -> dict[str, str]:  # first user => admin
    return register_login(client, "alice@example.com")


@pytest.fixture
def bob(client, alice) -> dict[str, str]:
    return register_login(client, "bob@example.com")


def finding(sev=Severity.HIGH, cat=VulnerabilityCategory.SAST, path="a.py", line=1, rule="r", evidence="", confirmed=True):
    return Finding(scanner_name="semgrep", category=cat, severity=sev, file_path=path, line_number=line,
                   rule_id=rule, description=f"problem in {path}", evidence=evidence, confirmed=confirmed,
                   reference_links=["https://example.com/x", "http://insecure.example"])


def report(findings, *, passed=False, **kw) -> dict:
    rep = SecurityReport(target_path="/repo", findings=findings, policy_passed=passed,
                         summary=ScanSummary.from_findings(findings, files_scanned=3, scanners_run=["semgrep"]), **kw)
    return rep.to_dict()


def new_repo(client, headers, name="acme/app") -> dict:
    r = client.post("/api/v1/repos", json={"name": name}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()
