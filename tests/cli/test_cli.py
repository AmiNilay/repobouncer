import json

import pytest
from typer.testing import CliRunner

from repobouncer import __version__
from repobouncer.commands import scan_cmd
from repobouncer.main import app
from tests.helpers import FakeScanner, git, init_repo, make_finding

runner = CliRunner()


@pytest.fixture
def fake_registry(monkeypatch):
    def install(*scanners):
        monkeypatch.setattr("repobouncer.core.engine.orchestrator.get_scanners", lambda modules: list(scanners))
    return install


def test_version():
    r = runner.invoke(app, ["--version"])
    assert r.exit_code == 0 and __version__ in r.stdout


def test_help_lists_commands():
    r = runner.invoke(app, ["--help"])
    for cmd in ("init", "scan", "report", "install-hooks"):
        assert cmd in r.stdout


def test_init_creates_and_refuses_overwrite(tmp_path):
    assert runner.invoke(app, ["init", str(tmp_path)]).exit_code == 0
    assert (tmp_path / ".repobouncer.yaml").is_file()
    assert runner.invoke(app, ["init", str(tmp_path)]).exit_code == 2
    assert runner.invoke(app, ["init", str(tmp_path), "--force"]).exit_code == 0


def test_scan_clean_exits_zero(tmp_path, fake_registry):
    (tmp_path / "a.py").write_text("print(1)")
    fake_registry(FakeScanner())
    r = runner.invoke(app, ["scan", str(tmp_path)])
    assert r.exit_code == 0 and "PASSED" in r.stdout
    assert (tmp_path / ".repobouncer" / "last-scan.json").is_file()


def test_scan_blocking_finding_exits_one_with_alert(tmp_path, fake_registry):
    (tmp_path / "config.py").write_text("x")
    fake_registry(FakeScanner(findings=[make_finding()]))
    r = runner.invoke(app, ["scan", str(tmp_path)])
    assert r.exit_code == 1
    assert "REPOBOUNCER SECURITY ALERT" in r.stdout and "config.py:15" in r.stdout and "CRITICAL" in r.stdout


def test_scan_unavailable_scanner_is_incomplete_not_clean(tmp_path, monkeypatch):
    monkeypatch.delenv("REPOBOUNCER_SEMGREP_PATH", raising=False)
    monkeypatch.setattr("repobouncer.core.scanners.binaries.find_program", lambda _: None)
    r = runner.invoke(app, ["scan", str(tmp_path), "--code", "--no-save"])  # semgrep still pending
    assert r.exit_code == 2
    assert "SKIPPED" in r.stdout and "incomplete" in r.stdout


def test_scan_json_output_is_valid_and_redacted(tmp_path, fake_registry):
    fake_registry(FakeScanner(findings=[make_finding(confirmed=False)]))
    r = runner.invoke(app, ["scan", str(tmp_path), "--format", "json", "--no-save"])
    data = json.loads(r.stdout)
    assert r.exit_code == 0
    assert data["findings"][0]["confirmed"] is False
    assert not (tmp_path / ".repobouncer").exists()


def test_scan_module_flags_select_modules(tmp_path, monkeypatch):
    seen = {}

    def spy(modules):
        seen["m"] = modules
        return []

    monkeypatch.setattr("repobouncer.core.engine.orchestrator.get_scanners", spy)
    runner.invoke(app, ["scan", str(tmp_path), "--secrets", "--code", "--no-save"])
    assert seen["m"] == ["secrets", "code"]
    runner.invoke(app, ["scan", str(tmp_path), "--no-save"])
    assert seen["m"] == ["secrets", "dependencies", "code", "configuration", "agents"]


def test_scan_bad_inputs(tmp_path, monkeypatch):
    assert runner.invoke(app, ["scan", str(tmp_path / "missing")]).exit_code == 2
    bad = tmp_path / "bad.yaml"
    bad.write_text("policy: {fail_on_severity: 12345}\n")
    assert runner.invoke(app, ["scan", str(tmp_path), "--config", str(bad)]).exit_code == 2
    assert runner.invoke(app, ["scan", str(tmp_path), "--config", str(tmp_path / "no.yaml")]).exit_code == 2
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    r = runner.invoke(app, ["scan", str(tmp_path), "--staged"])  # not a git repo
    assert r.exit_code == 2 and "git:" in r.output


def test_scan_staged_blocks_commit_message(tmp_path, fake_registry):
    init_repo(tmp_path)
    (tmp_path / "config.py").write_text("x")
    git(tmp_path, "add", "config.py")
    fake_registry(FakeScanner(findings=[make_finding()]))
    r = runner.invoke(app, ["scan", str(tmp_path), "--staged"])
    assert r.exit_code == 1 and "Commit blocked" in r.stdout
    assert not (tmp_path / ".repobouncer").exists()


def test_report_roundtrip_and_errors(tmp_path, fake_registry):
    fake_registry(FakeScanner(findings=[make_finding()]))
    runner.invoke(app, ["scan", str(tmp_path)])
    saved = tmp_path / ".repobouncer" / "last-scan.json"
    r = runner.invoke(app, ["report", "--input", str(saved)])
    assert r.exit_code == 0 and "config.py:15" in r.stdout
    r = runner.invoke(app, ["report", "--input", str(saved), "--format", "json"])
    assert json.loads(r.stdout)["findings"]
    assert "<!doctype html>" in runner.invoke(app, ["report", "--input", str(saved), "--format", "html"]).stdout
    assert runner.invoke(app, ["report", "--input", str(tmp_path / "nope.json")]).exit_code == 2


def test_install_hooks_command(tmp_path):
    init_repo(tmp_path)
    r = runner.invoke(app, ["install-hooks", str(tmp_path)])
    assert r.exit_code == 0 and "bypassed" in r.stdout
    assert (tmp_path / ".git" / "hooks" / "pre-commit").is_file()


def test_exit_code_for_helper():
    from repobouncer.core.models import SecurityReport

    assert scan_cmd.exit_code_for(SecurityReport(target_path=".")) == 0


def _repo_whose_change_hides_findings(path):
    """Base commit has a normal policy; the next commit excludes every file."""
    init_repo(path)
    (path / "config.py").write_text("x")
    (path / ".repobouncer.yaml").write_text("version: '1'\n")
    git(path, "add", ".")
    git(path, "commit", "-qm", "base")
    base = git(path, "rev-parse", "HEAD").strip()
    (path / ".repobouncer.yaml").write_text("exclusions:\n  paths: ['**']\n")
    git(path, "commit", "-qam", "hide everything")
    return base


def test_config_ref_ignores_policy_in_the_scanned_change(tmp_path, fake_registry):
    fake_registry(FakeScanner(findings=[make_finding()]))
    base = _repo_whose_change_hides_findings(tmp_path)
    assert runner.invoke(app, ["scan", str(tmp_path), "--no-save"]).exit_code == 0  # policy from the change
    assert runner.invoke(app, ["scan", str(tmp_path), "--no-save", "--config-ref", base]).exit_code == 1


def test_config_ref_without_config_file_uses_defaults(tmp_path, fake_registry):
    fake_registry(FakeScanner(findings=[make_finding()]))
    init_repo(tmp_path)
    git(tmp_path, "commit", "-qm", "empty", "--allow-empty")
    base = git(tmp_path, "rev-parse", "HEAD").strip()
    (tmp_path / ".repobouncer.yaml").write_text("exclusions:\n  paths: ['**']\n")
    assert runner.invoke(app, ["scan", str(tmp_path), "--no-save", "--config-ref", base]).exit_code == 1


@pytest.mark.parametrize("ref", ["no-such-ref", "--output=x", ""])
def test_config_ref_errors_never_fall_back(tmp_path, fake_registry, ref):
    fake_registry(FakeScanner())
    _repo_whose_change_hides_findings(tmp_path)
    r = runner.invoke(app, ["scan", str(tmp_path), "--no-save", f"--config-ref={ref}"])
    assert r.exit_code == 2 and "cannot read policy" in r.output


def test_config_ref_rejects_invalid_policy_and_config_combination(tmp_path, fake_registry):
    fake_registry(FakeScanner())
    base = _repo_whose_change_hides_findings(tmp_path)
    cfg = tmp_path / ".repobouncer.yaml"
    args = ["scan", str(tmp_path), "--no-save", "--config-ref"]
    r = runner.invoke(app, [*args, base, "--config", str(cfg)])
    assert r.exit_code == 2 and "not both" in r.output
    cfg.write_text("policy: {fail_on_severity: NOPE}\n")
    git(tmp_path, "commit", "-qam", "broken")
    r = runner.invoke(app, [*args, "HEAD"])
    assert r.exit_code == 2 and "Invalid RepoBouncer configuration" in r.output
