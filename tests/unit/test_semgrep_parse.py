"""Semgrep adapter unit tests (recorded-shape output; no binary or network)."""
import json

import pytest

from repobouncer.core.models import Severity
from repobouncer.core.scanners.base import ScannerUnavailableError
from repobouncer.core.scanners.semgrep import (
    SemgrepScanner,
    analyzed_file_count,
    coverage_notice,
    map_severity,
    parse_semgrep_report,
    validate_rulesets,
)


def _result(path="app/cmd.py", line=5, severity="ERROR", **meta):
    base = {"category": "security", "confidence": "MEDIUM", "impact": "LOW",
            "cwe": ["CWE-78: OS Command Injection"], "references": ["https://example.com/a", "http://x.test"],
            "source": "https://semgrep.dev/r/x", "owasp": ["A03:2021 - Injection"]}
    base.update(meta)
    return {"check_id": "python.lang.security.audit.subprocess-shell-true", "path": path,
            "start": {"line": line, "col": 5}, "end": {"line": line, "col": 20},
            "extra": {"message": "Found shell=True", "severity": severity, "metadata": base}}


def test_parse_basic_and_confidence_gating(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "cmd.py").write_text("import subprocess\n\n\ndef run(c):\n    subprocess.call(c, shell=True)\n")
    f = parse_semgrep_report(json.dumps({"results": [_result()], "errors": []}), tmp_path)[0]
    assert f.severity is Severity.HIGH and not f.confirmed  # MEDIUM confidence => potential
    assert f.file_path == "app/cmd.py" and f.line_number == 5
    assert "shell=True" in f.evidence
    assert f.reference_links == ["https://example.com/a", "https://semgrep.dev/r/x"]
    assert f.metadata["cwe"] and f.metadata["owasp"]
    hi = parse_semgrep_report(json.dumps({"results": [_result(confidence="HIGH", impact="HIGH")]}), tmp_path)[0]
    assert hi.severity is Severity.CRITICAL and hi.confirmed


def test_non_security_rules_and_unsafe_paths_dropped(tmp_path):
    data = {"results": [_result(category="best-practice"), _result(path="../evil.py"),
                        _result(path="/abs/x.py"), _result(path="ok.py", category="security")]}
    out = parse_semgrep_report(json.dumps(data), tmp_path)
    assert [f.file_path for f in out] == ["ok.py"]


@pytest.mark.parametrize("sev,expected", [("ERROR", Severity.HIGH), ("WARNING", Severity.MEDIUM), ("INFO", Severity.LOW)])
def test_severity_mapping(sev, expected):
    assert map_severity(sev, {}) is expected


def test_errors_without_results_raise_but_partial_errors_do_not(tmp_path):
    with pytest.raises(RuntimeError):
        parse_semgrep_report(json.dumps({"results": [], "errors": [{"level": "error", "message": "rule fetch failed"}]}), tmp_path)
    ok = parse_semgrep_report(json.dumps({"results": [_result()], "errors": [{"level": "warn", "message": "parse"}]}), tmp_path)
    assert len(ok) == 1
    assert parse_semgrep_report(json.dumps({"results": [], "errors": [{"level": "warn"}]}), tmp_path) == []


def test_invalid_json(tmp_path):
    with pytest.raises(ValueError):
        parse_semgrep_report("nope", tmp_path)


@pytest.mark.parametrize("bad", ["https://evil.example/rules.yaml", "/etc/rules.yml", "../rules", "p/", "auto;rm", ""])
def test_rulesets_restricted_to_registry_packs(bad):
    with pytest.raises(ValueError):
        validate_rulesets([bad])


def test_valid_rulesets_and_empty():
    assert validate_rulesets(["p/python", "r/python.lang.security"]) == ["p/python", "r/python.lang.security"]
    with pytest.raises(ValueError):
        validate_rulesets([])


def test_missing_binary(monkeypatch):
    monkeypatch.delenv("REPOBOUNCER_SEMGREP_PATH", raising=False)
    monkeypatch.setattr("repobouncer.core.scanners.binaries.find_program", lambda _: None)
    with pytest.raises(ScannerUnavailableError):
        SemgrepScanner().check_available()


def test_analyzed_file_count_and_coverage_notice():
    assert analyzed_file_count(json.dumps({"paths": {"scanned": ["a.py", "b.py"]}})) == 2
    assert analyzed_file_count("not json") is None
    assert analyzed_file_count(json.dumps({"results": []})) is None
    low = coverage_notice(1, 109)
    assert low.rule_id == "semgrep-partial-coverage" and low.severity is Severity.MEDIUM and not low.confirmed
    assert "1 of 109" in low.description
    assert coverage_notice(80, 100).severity is Severity.INFO
