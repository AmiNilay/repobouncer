import pytest

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.models import Severity, VulnerabilityCategory
from repobouncer.core.scanners.base import ScanContext
from repobouncer.core.scanners.config_scan import ConfigScanner, checkers_for
from tests.conftest import write_tree

DOCKERFILE_BAD = """FROM ubuntu:latest
ENV DB_PASSWORD=Sup3rS3cretValue99
ARG API_TOKEN=abcd1234efgh5678
ADD https://example.com/x.sh /x.sh
RUN curl -sSL https://example.com/install.sh | bash
RUN chmod 777 /app
CMD ["app"]
"""
DOCKERFILE_GOOD = """FROM python:3.12-slim@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
ENV APP_ENV=production
ENV DB_PASSWORD=${DB_PASSWORD}
COPY . /app
RUN useradd -m app
USER app
CMD ["python", "-m", "app"]
"""
COMPOSE_BAD = """services:
  web:
    image: nginx:1.25
    privileged: true
    network_mode: host
    pid: host
    cap_add:
      - SYS_ADMIN
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      - POSTGRES_PASSWORD=hunter2hunter2
"""
COMPOSE_GOOD = """services:
  web:
    image: nginx:1.25
    ports: ["8080:80"]
    environment:
      - POSTGRES_PASSWORD=${POSTGRES_PASSWORD}
      - LOG_LEVEL=info
"""
WORKFLOW_BAD = """name: ci
on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: some/action@a1b2c3d
      - run: echo "Title is ${{ github.event.pull_request.title }}"
      - run: |
          echo hi
          curl -s https://x.example/i.sh | sh
"""
WORKFLOW_GOOD = """name: ci
on: [pull_request]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@8ade135a41bc03ea155e62e844d188df1ea18608
      - uses: ./local-action
      - env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
"""


def _scan(tmp_path, files):
    write_tree(tmp_path, files)
    return ConfigScanner().scan(ScanContext(tmp_path, list(files), RepoBouncerConfig(), 30))


def _ids(findings):
    return {f.rule_id for f in findings}


def test_dockerfile_findings(tmp_path):
    f = _scan(tmp_path, {"Dockerfile": DOCKERFILE_BAD})
    assert _ids(f) >= {"docker-unpinned-base-image", "hardcoded-secret-in-config", "docker-add-instead-of-copy",
                       "docker-pipe-to-shell", "docker-world-writable", "docker-runs-as-root"}
    assert all(x.category is VulnerabilityCategory.CONFIGURATION and x.line_number for x in f)
    blob = " ".join(x.evidence + x.description for x in f)
    assert "Sup3rS3cretValue99" not in blob and "abcd1234efgh5678" not in blob
    pipe = next(x for x in f if x.rule_id == "docker-pipe-to-shell")
    assert pipe.confirmed and pipe.severity is Severity.HIGH and pipe.line_number == 5


def test_dockerfile_clean(tmp_path):
    assert _scan(tmp_path, {"Dockerfile": DOCKERFILE_GOOD}) == []


def test_compose_findings_and_clean(tmp_path):
    f = _scan(tmp_path, {"docker-compose.yml": COMPOSE_BAD})
    assert _ids(f) >= {"compose-privileged", "compose-host-network", "compose-host-pid",
                       "compose-dangerous-capability", "compose-docker-socket", "hardcoded-secret-in-config"}
    assert "hunter2hunter2" not in " ".join(x.evidence for x in f)
    assert _scan(tmp_path / "ok", {"compose.yaml": COMPOSE_GOOD}) == []


def test_env_files(tmp_path):
    f = _scan(tmp_path, {".env": "DB_PASSWORD=realpassword123\nDEBUG=1\nAPI_KEY=\nTOKEN=${TOKEN}\nSECRET=changeme\n"})
    assert [x.line_number for x in f] == [1]
    assert "realpassword123" not in f[0].evidence
    assert _scan(tmp_path / "t", {".env.example": "DB_PASSWORD=realpassword123\n"}) == []


def test_github_workflow_findings_and_clean(tmp_path):
    f = _scan(tmp_path, {".github/workflows/ci.yml": WORKFLOW_BAD})
    assert _ids(f) >= {"gha-pwn-request", "gha-write-all-permissions", "gha-script-injection",
                       "gha-pipe-to-shell", "gha-unpinned-action"}
    inj = next(x for x in f if x.rule_id == "gha-script-injection")
    assert inj.confirmed and inj.line_number == 13
    unpinned = [x for x in f if x.rule_id == "gha-unpinned-action"]
    assert unpinned and all(not x.confirmed and x.severity is Severity.LOW for x in unpinned)
    assert _scan(tmp_path / "ok", {".github/workflows/ci.yml": WORKFLOW_GOOD}) == []


def test_npmrc_and_tls(tmp_path):
    f = _scan(tmp_path, {".npmrc": "//registry.npmjs.org/:_authToken=npm_realLookingToken1234\nstrict-ssl=false\n",
                         "app.yaml": "client:\n  verify_ssl: false\n"})
    assert _ids(f) >= {"npmrc-literal-auth-token", "npmrc-strict-ssl-disabled", "config-tls-verification-disabled"}
    assert "realLookingToken" not in " ".join(x.evidence for x in f)
    assert _scan(tmp_path / "ok", {".npmrc": "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n"}) == []


def test_unrelated_files_ignored_and_big_or_missing_files_safe(tmp_path):
    assert checkers_for("src/app.py") == []
    big = "FROM ubuntu:latest\n" + "# x\n" * 300_000
    f = _scan(tmp_path, {"Dockerfile": big})
    assert f == []  # over the size cap: skipped, not crashed
    ctx = ScanContext(tmp_path, ["Dockerfile.missing"], RepoBouncerConfig(), 5)
    assert ConfigScanner().scan(ctx) == []


@pytest.mark.parametrize("path", ["Dockerfile", "svc/Dockerfile.prod", "x.dockerfile"])
def test_dockerfile_name_variants(path):
    assert checkers_for(path)
