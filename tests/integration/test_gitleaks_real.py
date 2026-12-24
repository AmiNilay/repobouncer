"""Integration tests against the real Gitleaks binary (skipped when not installed)."""
import json

import pytest
from typer.testing import CliRunner

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.orchestrator import run_scan
from repobouncer.core.models import Severity
from repobouncer.core.scanners.gitleaks import GitleaksScanner
from repobouncer.main import app
from tests.conftest import write_tree
from tests.fakes import fake_aws_access_key, fake_github_pat, safe_files, vulnerable_files
from tests.helpers import git, init_repo


def _scan(root, binary, config=None, **kw):
    return run_scan(root, config or RepoBouncerConfig(), ["secrets"],
                    scanners=[GitleaksScanner(binary)], **kw)


def test_detects_planted_secrets_with_location_and_redaction(tmp_path, gitleaks_binary):
    write_tree(tmp_path, vulnerable_files())
    rep = _scan(tmp_path, gitleaks_binary)
    by_file = {f.file_path: f for f in rep.findings}
    assert {"src/settings.py", "deploy/aws.env", "keys/id_rsa"} <= set(by_file)
    assert by_file["src/settings.py"].line_number == 2
    assert all(f.severity is Severity.CRITICAL and f.confirmed for f in by_file.values())
    assert not rep.policy_passed
    blob = json.dumps(rep.to_dict())
    for secret in (fake_github_pat(), fake_aws_access_key()):
        assert secret not in blob
    assert "MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun" not in blob


def test_no_false_positives_on_safe_files(tmp_path, gitleaks_binary):
    write_tree(tmp_path, safe_files())
    rep = _scan(tmp_path, gitleaks_binary)
    assert rep.findings == [] and rep.policy_passed
    assert rep.summary.scanners_run == ["gitleaks"] and not rep.summary.scanners_failed


def test_exclusions_are_honored(tmp_path, gitleaks_binary):
    write_tree(tmp_path, {"node_modules/pkg/x.js": f'const t = "{fake_github_pat()}";\n',
                          "tests/fixtures/leak.py": f'T = "{fake_github_pat()}"\n'})
    assert _scan(tmp_path, gitleaks_binary).findings == []
    cfg = RepoBouncerConfig()
    cfg.exclusions.paths = []
    # With RepoBouncer exclusions removed the fixture secret is reported. Gitleaks' own default
    # rules still skip node_modules/vendor/images, so that file stays unreported (documented).
    assert [f.file_path for f in _scan(tmp_path, gitleaks_binary, cfg).findings] == ["tests/fixtures/leak.py"]


def test_repo_cannot_disable_detection_via_its_own_config_or_allow_comment(tmp_path, gitleaks_binary):
    write_tree(tmp_path, {
        ".gitleaks.toml": '[allowlist]\npaths = [\'\'\'.*\'\'\']\n',
        "a.py": f'T = "{fake_github_pat()}"\n',
        "b.py": f'T = "{fake_aws_access_key()}"  # gitleaks:allow\n',
    })
    files = {f.file_path for f in _scan(tmp_path, gitleaks_binary).findings}
    assert files == {"a.py", "b.py"}


def test_finding_ids_are_stable_and_suppressible(tmp_path, gitleaks_binary):
    write_tree(tmp_path, vulnerable_files())
    first = _scan(tmp_path, gitleaks_binary)
    second = _scan(tmp_path, gitleaks_binary)
    assert [f.finding_id for f in first.findings] == [f.finding_id for f in second.findings]
    cfg = RepoBouncerConfig()
    cfg.exclusions.ignore_fingerprints = [f.finding_id for f in first.findings]
    assert _scan(tmp_path, gitleaks_binary, cfg).findings == []


def test_path_with_spaces_and_unicode(tmp_path, gitleaks_binary):
    write_tree(tmp_path, {"my dir/héllo file.py": f'T = "{fake_github_pat()}"\n'})
    rep = _scan(tmp_path, gitleaks_binary)
    assert [f.file_path for f in rep.findings] == ["my dir/héllo file.py"]


def test_staged_scan_blocks_secret_only_when_staged(tmp_path, gitleaks_binary):
    init_repo(tmp_path)
    write_tree(tmp_path, {"clean.py": "x = 1\n"})
    git(tmp_path, "add", "clean.py")
    write_tree(tmp_path, {"leak.py": f'T = "{fake_github_pat()}"\n'})  # untracked: not staged
    assert _scan(tmp_path, gitleaks_binary, staged=True).findings == []
    git(tmp_path, "add", "leak.py")
    rep = _scan(tmp_path, gitleaks_binary, staged=True)
    assert [f.file_path for f in rep.findings] == ["leak.py"] and not rep.policy_passed


def test_scanner_error_is_reported_not_crash(tmp_path, gitleaks_binary):
    bad = tmp_path / "bad.toml"
    bad.write_text("x")
    rep = run_scan(tmp_path, RepoBouncerConfig(), ["secrets"], scanners=[GitleaksScanner(str(bad))])
    assert "gitleaks" in rep.summary.scanners_failed and rep.findings == []


def test_cli_secrets_flag_end_to_end(tmp_path, gitleaks_binary, monkeypatch):
    monkeypatch.setenv("REPOBOUNCER_GITLEAKS_PATH", gitleaks_binary)
    write_tree(tmp_path, vulnerable_files())
    r = CliRunner().invoke(app, ["scan", str(tmp_path), "--secrets", "--no-save"])
    assert r.exit_code == 1
    assert "REPOBOUNCER SECURITY ALERT" in r.stdout and "settings.py:2" in r.stdout.replace("\n", "")
    assert fake_github_pat() not in r.stdout
    write_tree(tmp_path / "clean", safe_files())
    r = CliRunner().invoke(app, ["scan", str(tmp_path / "clean"), "--secrets", "--no-save"])
    assert r.exit_code == 0 and "PASSED" in r.stdout


def _ignore_line(path):
    return f"{path.resolve().as_posix()}:github-pat:1\n"


@pytest.mark.parametrize("name", [".gitleaksignore", ".GitleaksIgnore"])
def test_scanned_repo_gitleaksignore_cannot_hide_secrets(tmp_path, gitleaks_binary, name):
    write_tree(tmp_path, {"svc/app.py": f'T = "{fake_github_pat()}"\n'})
    (tmp_path / name).write_text(_ignore_line(tmp_path / "svc/app.py"), encoding="utf-8")
    rep = _scan(tmp_path, gitleaks_binary)
    assert [(f.file_path, f.line_number) for f in rep.findings] == [("svc/app.py", 1)]
    assert "github_pat" not in rep.findings[0].evidence and rep.findings[0].evidence
    assert not rep.policy_passed


def test_gitleaksignore_in_working_directory_cannot_hide_secrets(tmp_path, gitleaks_binary, monkeypatch):
    repo, elsewhere = tmp_path / "repo", tmp_path / "cwd"
    write_tree(repo, {"app.py": f'T = "{fake_github_pat()}"\n'})
    write_tree(elsewhere, {".gitleaksignore": _ignore_line(repo / "app.py")})
    monkeypatch.chdir(elsewhere)
    assert [f.file_path for f in _scan(repo, gitleaks_binary).findings] == ["app.py"]


def test_secret_inside_gitleaksignore_is_still_reported(tmp_path, gitleaks_binary):
    write_tree(tmp_path, {".gitleaksignore": f"# {fake_github_pat()}\n"})
    assert [f.file_path for f in _scan(tmp_path, gitleaks_binary).findings] == [".gitleaksignore"]
