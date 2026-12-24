import json

from typer.testing import CliRunner

from repobouncer.core.models import ScanSummary, SecurityReport, Severity, VulnerabilityCategory
from repobouncer.core.reporting.sarif_report import render_sarif
from repobouncer.main import app
from tests.helpers import FakeScanner, make_finding


def _run(findings, **summary):
    report = SecurityReport(target_path="/srv/private/path", findings=findings,
                            summary=ScanSummary.from_findings(findings, **summary))
    text = render_sarif(report)
    assert "/srv/private/path" not in text
    doc = json.loads(text)
    assert doc["version"] == "2.1.0" and len(doc["runs"]) == 1
    return doc["runs"][0]


def test_findings_become_results_with_rules_and_locations():
    run = _run([
        make_finding(Severity.CRITICAL, path="src/my file #1.py", line=7, rule="github-pat"),
        make_finding(Severity.MEDIUM, VulnerabilityCategory.DEPENDENCY, path="requirements.txt", line=None, rule="CVE-1"),
        make_finding(Severity.LOW, path="Dockerfile", line=1, rule="docker", confirmed=False),
    ])
    assert [r["level"] for r in run["results"]] == ["error", "warning", "note"]
    loc = run["results"][0]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "src/my%20file%20%231.py" and loc["region"]["startLine"] == 7
    # GitHub needs a line, so findings about a whole file point at its first line.
    assert run["results"][1]["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert run["results"][2]["message"]["text"].startswith("Potential")
    rules = run["tool"]["driver"]["rules"]
    for result in run["results"]:
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["partialFingerprints"]


def test_repeated_rule_is_listed_once_with_its_highest_severity():
    run = _run([make_finding(Severity.MEDIUM, line=1), make_finding(Severity.CRITICAL, line=2)])
    (rule,) = run["tool"]["driver"]["rules"]
    assert float(rule["properties"]["security-severity"]) >= 9.0 and len(run["results"]) == 2


def test_code_excerpts_are_left_out():
    assert "API_KEY" not in json.dumps(_run([make_finding()]))


def test_incomplete_scan_is_marked():
    assert _run([])["invocations"][0]["executionSuccessful"] is True
    run = _run([], scanners_failed={"semgrep": "not installed"})
    assert run["invocations"][0]["executionSuccessful"] is False
    assert "semgrep" in json.dumps(run["invocations"][0]["toolExecutionNotifications"])


def test_cli_writes_sarif_and_still_prints_the_result(tmp_path, monkeypatch):
    monkeypatch.setattr("repobouncer.core.engine.orchestrator.get_scanners",
                        lambda modules: [FakeScanner(findings=[make_finding()])])
    (tmp_path / "config.py").write_text("x")
    out = tmp_path / "out" / "r.sarif"
    args = ["scan", str(tmp_path), "--format", "sarif"]
    r = CliRunner().invoke(app, [*args, "-o", str(out)])
    assert r.exit_code == 1 and "Policy: FAILED" in r.stdout
    assert len(json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]) == 1
    assert json.loads(CliRunner().invoke(app, [*args, "--no-save"]).stdout)["version"] == "2.1.0"
    last = tmp_path / ".repobouncer" / "last-scan.json"
    assert json.loads(CliRunner().invoke(app, ["report", "-i", str(last), "--format", "sarif"]).stdout)["runs"]
