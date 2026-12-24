import sys

import pytest
from typer.testing import CliRunner

from reposhield.core.scanners import toolbox
from reposhield.main import app
from tests.helpers import init_repo

runner = CliRunner()
TOOLS = ["gitleaks", "osv-scanner", "semgrep"]


@pytest.fixture
def tools(monkeypatch):
    """Tools on this pretend computer: name -> works?"""
    present: dict[str, bool] = {}
    for var in ("GITLEAKS", "OSV", "SEMGREP"):
        monkeypatch.delenv(f"REPOSHIELD_{var}_PATH", raising=False)
    monkeypatch.setattr("reposhield.core.scanners.binaries.find_program", lambda n: n if n in present else None)

    def version(name, program):
        if not present.get(name):
            raise toolbox.ToolError("does not start")
        return "1.2.3"
    monkeypatch.setattr(toolbox, "tool_version", version)
    return present


@pytest.fixture
def installs(monkeypatch):
    done: list[str] = []
    monkeypatch.setattr(toolbox, "install_tool", done.append)
    return done


def test_setup_installs_only_missing_or_broken_tools(tools, installs):
    tools.update({"gitleaks": True, "osv-scanner": False})
    assert runner.invoke(app, ["setup"]).exit_code == 0
    assert installs == ["osv-scanner", "semgrep"]


def test_setup_force_installs_everything(tools, installs):
    tools.update(dict.fromkeys(TOOLS, True))
    assert runner.invoke(app, ["setup", "--force"]).exit_code == 0
    assert installs == TOOLS


def test_setup_continues_after_a_failure_and_reports_it(tools, monkeypatch):
    tried = []

    def install(name):
        tried.append(name)
        if name == "gitleaks":
            raise toolbox.ToolError("download failed: [offline]")
    monkeypatch.setattr(toolbox, "install_tool", install)
    r = runner.invoke(app, ["setup"])
    assert r.exit_code == 2 and tried == TOOLS
    assert "download failed: [offline]" in r.stdout


def test_bad_override_is_reported_not_hidden(tools, installs, monkeypatch):
    tools.update(dict.fromkeys(TOOLS, True))
    monkeypatch.setenv("REPOSHIELD_OSV_PATH", "/nowhere/osv-scanner")
    r = runner.invoke(app, ["setup"])
    assert r.exit_code == 2 and "REPOSHIELD_OSV_PATH" in r.stdout and installs == []


def test_doctor_reports_missing_tool_then_all_good(tools, tmp_path):
    r = runner.invoke(app, ["doctor", str(tmp_path)])
    assert r.exit_code == 2 and "3 problems" in r.stdout and "reposhield setup" in r.stdout
    tools.update(dict.fromkeys(TOOLS, True))
    r = runner.invoke(app, ["doctor", str(tmp_path)])
    assert r.exit_code == 0 and "Everything needed is working" in r.stdout


def test_doctor_checks_settings_and_hook(tools, tmp_path, monkeypatch):
    tools.update(dict.fromkeys(TOOLS, True))
    init_repo(tmp_path)
    assert "not checked automatically" in runner.invoke(app, ["doctor", str(tmp_path)]).stdout
    runner.invoke(app, ["install-hooks", str(tmp_path)])
    monkeypatch.setattr("reposhield.commands.setup_cmd.find_program", lambda n: n)
    r = runner.invoke(app, ["doctor", str(tmp_path)])
    assert r.exit_code == 0 and "commits are checked automatically" in r.stdout
    monkeypatch.setattr("reposhield.commands.setup_cmd.find_program", lambda n: None)
    assert runner.invoke(app, ["doctor", str(tmp_path)]).exit_code == 2
    (tmp_path / ".reposhield.yaml").write_text("policy: [oops")
    assert "2 problems" in runner.invoke(app, ["doctor", str(tmp_path)]).stdout


def test_server_install_advice_names_our_repository(monkeypatch):
    """`reposhield` on PyPI is an unrelated project: never suggest installing it by bare name."""
    monkeypatch.setitem(sys.modules, "uvicorn", None)
    r = runner.invoke(app, ["serve"])
    message = " ".join(r.output.split())
    assert r.exit_code == 2
    assert '"reposhield[server] @ git+https://github.com/AmiNilay/reposhield.git"' in message
