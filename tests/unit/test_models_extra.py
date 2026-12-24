import pytest
from typer.testing import CliRunner

from repobouncer.core.models import Severity, VulnerabilityCategory
from repobouncer.main import app
from tests.helpers import init_repo


def test_severity_string_comparisons_and_unknown():
    assert Severity.HIGH == "high" and Severity.HIGH != "low" and Severity.HIGH != 5
    assert Severity.HIGH > "medium" and Severity.LOW < "high" and Severity.LOW <= "low" and Severity.HIGH >= "HIGH"
    with pytest.raises(TypeError):
        _ = Severity.HIGH < 3
    assert sorted([Severity.LOW, Severity.CRITICAL, Severity.INFO])[-1] is Severity.CRITICAL
    assert Severity.from_string("sev1") is Severity.CRITICAL and Severity.from_string("bogus") is Severity.INFO
    assert {s.color for s in Severity} and {s.badge_color for s in Severity}


@pytest.mark.parametrize("raw,expected", [
    (None, VulnerabilityCategory.SAST), ("secret", VulnerabilityCategory.SECRET),
    ("api-credential", VulnerabilityCategory.SECRET), ("sca-package", VulnerabilityCategory.DEPENDENCY),
    ("dockerfile", VulnerabilityCategory.CONFIGURATION), ("whatever", VulnerabilityCategory.SAST),
    ("CONFIGURATION", VulnerabilityCategory.CONFIGURATION),
])
def test_category_from_string(raw, expected):
    assert VulnerabilityCategory.from_string(raw) is expected


def test_uninstall_hooks_command(tmp_path):
    init_repo(tmp_path)
    runner = CliRunner()
    assert "No pre-commit hook" in runner.invoke(app, ["uninstall-hooks", str(tmp_path)]).stdout
    runner.invoke(app, ["install-hooks", str(tmp_path)])
    r = runner.invoke(app, ["uninstall-hooks", str(tmp_path)])
    assert r.exit_code == 0 and "Removed" in r.stdout
    (tmp_path / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\necho mine\n")
    assert runner.invoke(app, ["uninstall-hooks", str(tmp_path)]).exit_code == 2
