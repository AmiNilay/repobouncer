import re

from typer.testing import CliRunner

from repobouncer.core.models import (
    Finding,
    ScanSummary,
    SecurityReport,
    Severity,
    VulnerabilityCategory,
)
from repobouncer.core.reporting.html_report import render_html
from repobouncer.main import app
from tests.helpers import FakeScanner, make_finding

XSS = "<script>alert(1)</script>"


def _report(**kw):
    findings = [
        make_finding(),
        Finding(scanner_name="semgrep", category=VulnerabilityCategory.SAST, severity=Severity.MEDIUM,
                file_path=f"a/{XSS}.py", line_number=3, rule_id="r", description=f"desc {XSS}",
                evidence=f"x = '{XSS}'", confirmed=False,
                reference_links=["https://example.com/ok", "javascript:alert(1)", "http://plain.example"]),
    ]
    return SecurityReport(target_path="/repo", findings=findings,
                          summary=ScanSummary.from_findings(findings, files_scanned=2, scanners_run=["gitleaks"],
                                                            scanners_failed={"osv-scanner": f"offline {XSS}"}),
                          policy_passed=False, policy_failure_reasons=[f"blocked {XSS}"],
                          exceptions_applied=[{"finding_id": "RS-1", "rule_id": "r", "file": "f", "severity": "HIGH",
                                               "reason": f"why {XSS}", "approved_by": "me", "expires": "never"}],
                          exception_warnings=[f"warn {XSS}"], **kw)


def test_html_escapes_all_untrusted_values():
    html = render_html(_report())
    assert XSS not in html and "&lt;script&gt;" in html
    assert "<script" not in html.lower()


def test_only_https_links_are_clickable():
    html = render_html(_report())
    assert 'href="https://example.com/ok"' in html and 'rel="noopener noreferrer nofollow"' in html
    assert 'href="javascript:' not in html and 'href="http://' not in html


def test_confirmed_and_potential_are_separated():
    html = render_html(_report())
    i_conf, i_pot = html.index("Confirmed findings (1)"), html.index("Potential findings (1)")
    assert i_conf < html.index("config.py:15") < i_pot < html.index("desc &lt;script")


def test_shows_policy_failures_skipped_scanners_exceptions():
    html = render_html(_report())
    assert "FAILED" in html and "osv-scanner did not run" in html and "Suppressed by approved exceptions" in html
    assert "Results do not cover this scanner" in html


def test_evidence_can_be_omitted():
    r = _report()
    assert "ab********yz" in render_html(r)
    assert "ab********yz" not in render_html(r, include_evidence=False)


def test_self_contained_and_csp():
    html = render_html(_report())
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    assert not re.search(r'(src|href)="https?://(?!example\.com)', html)
    assert "prefers-color-scheme:dark" in html


def test_empty_report_renders():
    html = render_html(SecurityReport(target_path="."))
    assert "PASSED" in html and html.count("None.") == 2


def test_cli_scan_html_to_file_and_report_html(tmp_path, monkeypatch):
    monkeypatch.setattr("repobouncer.core.engine.orchestrator.get_scanners",
                        lambda m: [FakeScanner(findings=[make_finding()])])
    out = tmp_path / "out" / "r.html"
    r = CliRunner().invoke(app, ["scan", str(tmp_path), "--format", "html", "-o", str(out)])
    assert r.exit_code == 1 and out.read_text(encoding="utf-8").startswith("<!doctype html>")
    r2 = CliRunner().invoke(app, ["report", "-i", str(tmp_path / ".repobouncer" / "last-scan.json"),
                                  "--format", "html", "--no-evidence"])
    assert r2.exit_code == 0 and "<html" in r2.stdout and "ab********yz" not in r2.stdout
