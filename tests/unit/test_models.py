from repobouncer.core.models import (
    Finding,
    ScanSummary,
    SecurityReport,
    Severity,
    VulnerabilityCategory,
)


def test_severity_ordering_and_hash():
    assert Severity.CRITICAL > Severity.HIGH >= Severity.HIGH > Severity.LOW
    assert Severity.INFO < "low"
    assert {Severity.HIGH: 1}[Severity.HIGH] == 1
    assert Severity.HIGH.color and Severity.HIGH.badge_color.startswith("#")


def test_severity_aliases():
    assert Severity.from_string("error") is Severity.HIGH
    assert Severity.from_string(None) is Severity.INFO


def test_finding_id_is_deterministic():
    kw = dict(scanner_name="gitleaks", category=VulnerabilityCategory.SECRET,
              severity=Severity.CRITICAL, file_path="a.py", line_number=3, description="x")
    assert Finding(**kw).finding_id == Finding(**kw).finding_id
    assert Finding(**kw).finding_id.startswith("RS-")


def test_summary_and_filter():
    fs = [Finding(scanner_name="s", category=VulnerabilityCategory.SECRET, severity=sev,
                  file_path="f", description="d") for sev in (Severity.CRITICAL, Severity.LOW)]
    summ = ScanSummary.from_findings(fs)
    assert summ.critical_count == 1 and summ.low_count == 1 and summ.secrets_count == 2
    rep = SecurityReport(target_path=".", findings=fs)
    assert len(rep.filter_by_severity(Severity.HIGH)) == 1
