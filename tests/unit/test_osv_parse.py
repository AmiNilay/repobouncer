"""OSV adapter unit tests: no binary or network needed."""
import json
import os
from pathlib import Path

import pytest

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.policy import filter_findings
from repobouncer.core.models import Severity
from repobouncer.core.scanners.base import ScannerUnavailableError
from repobouncer.core.scanners.osv import (
    OsvScanner,
    cvss_to_severity,
    extract_pyproject_pins,
    package_json_dependency_count,
    parse_osv_report,
    severity_for,
)


def _report(src, *, max_sev="7.5", db_sev=None, with_fixed=True, name="requests", version="2.19.0"):
    events = [{"introduced": "0"}] + ([{"fixed": "2.20.0"}] if with_fixed else [])
    ghsa = {
        "id": "GHSA-x84v-xcm2-53pg", "aliases": ["CVE-2018-18074"], "summary": "Credential leak on redirect",
        "references": [{"type": "WEB", "url": "https://example.com/adv"}, {"url": "http://insecure.example"}],
        "affected": [{"package": {"name": name, "ecosystem": "PyPI"}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}],
    }
    if db_sev:
        ghsa["database_specific"] = {"severity": db_sev}
    pysec = {"id": "PYSEC-2018-28", "aliases": ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg"]}
    group = {"ids": ["PYSEC-2018-28", "GHSA-x84v-xcm2-53pg"],
             "aliases": ["CVE-2018-18074", "GHSA-x84v-xcm2-53pg", "PYSEC-2018-28"]}
    if max_sev is not None:
        group["max_severity"] = max_sev
    return json.dumps({"results": [{"source": {"path": str(src), "type": "lockfile"}, "packages": [
        {"package": {"name": name, "version": version, "ecosystem": "PyPI"},
         "vulnerabilities": [pysec, ghsa], "groups": [group]}]}]})


def _map(path, display="requirements.txt"):
    return {os.path.normcase(str(Path(path).resolve())): display}


def test_group_collapses_aliases_into_one_finding(tmp_path):
    src = tmp_path / "requirements.txt"
    findings = parse_osv_report(_report(src), _map(src))
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == "CVE-2018-18074" and f.severity is Severity.HIGH and f.confirmed
    assert f.file_path == "requirements.txt" and f.evidence == "requests==2.19.0 (PyPI)"
    assert f.metadata["fixed_versions"] == ["2.20.0"] and f.metadata["affected_ranges"] == ["<2.20.0"]
    assert set(f.metadata["identifiers"]) >= {"CVE-2018-18074", "GHSA-x84v-xcm2-53pg", "PYSEC-2018-28"}
    assert "2.20.0" in f.remediation
    assert "https://osv.dev/GHSA-x84v-xcm2-53pg" in f.reference_links
    assert not any(link.startswith("http://") for link in f.reference_links)


def test_unknown_severity_is_info_and_says_so(tmp_path):
    src = tmp_path / "requirements.txt"
    f = parse_osv_report(_report(src, max_sev=None), _map(src))[0]
    assert f.severity is Severity.INFO and f.metadata["severity_source"] == "unknown"
    assert "not provided" in f.description


def test_advisory_label_used_when_no_score(tmp_path):
    src = tmp_path / "requirements.txt"
    f = parse_osv_report(_report(src, max_sev="", db_sev="MODERATE"), _map(src))[0]
    assert f.severity is Severity.MEDIUM and f.metadata["severity_source"] == "advisory"


def test_no_fix_available_is_not_invented(tmp_path):
    src = tmp_path / "requirements.txt"
    f = parse_osv_report(_report(src, with_fixed=False), _map(src))[0]
    assert f.metadata["fixed_versions"] == [] and "No fixed version" in f.remediation
    assert f.metadata["affected_ranges"] == ["all versions"]


@pytest.mark.parametrize("score,expected", [
    (10.0, Severity.CRITICAL), (9.0, Severity.CRITICAL), (8.9, Severity.HIGH), (7.0, Severity.HIGH),
    (6.9, Severity.MEDIUM), (4.0, Severity.MEDIUM), (3.9, Severity.LOW), (0.1, Severity.LOW), (0.0, None),
])
def test_cvss_bands(score, expected):
    assert cvss_to_severity(score) == expected


def test_severity_for_garbage_score():
    assert severity_for({"max_severity": "n/a"}, {})[0] is Severity.INFO


def test_unmapped_source_paths_are_dropped(tmp_path):
    assert parse_osv_report(_report(tmp_path / "other.txt"), {}) == []
    assert parse_osv_report("", {}) == []
    with pytest.raises(ValueError):
        parse_osv_report("nope", {})


def test_suppression_by_any_alias(tmp_path):
    src = tmp_path / "requirements.txt"
    findings = parse_osv_report(_report(src), _map(src))
    for alias in ("CVE-2018-18074", "GHSA-x84v-xcm2-53pg", "PYSEC-2018-28"):
        cfg = RepoBouncerConfig()
        cfg.exclusions.rules = [alias]
        assert filter_findings(findings, cfg) == []


def test_pyproject_pins_pep621_and_poetry():
    doc = """
[project]
dependencies = ["requests==2.19.0", "flask>=2", "Django[argon2]===3.0.0 ; python_version>'3'", "x==1.*"]
[project.optional-dependencies]
dev = ["pytest==7.0.0"]
[tool.poetry.dependencies]
python = "^3.10"
lodash-py = "1.2.3"
other = "^1.0"
"""
    pins, unpinned = extract_pyproject_pins(doc)
    assert ("requests", "2.19.0") in pins and ("Django", "3.0.0") in pins
    assert ("pytest", "7.0.0") in pins and ("lodash-py", "1.2.3") in pins
    assert unpinned == 3  # flask>=2, x==1.*, other ^1.0


def test_package_json_dependency_count():
    assert package_json_dependency_count('{"dependencies":{"a":"1"},"devDependencies":{"b":"2"}}') == 2
    assert package_json_dependency_count("[]") == 0


def test_missing_binary(monkeypatch):
    monkeypatch.delenv("REPOBOUNCER_OSV_PATH", raising=False)
    monkeypatch.setattr("repobouncer.core.scanners.binaries.find_program", lambda _: None)
    with pytest.raises(ScannerUnavailableError) as exc:
        OsvScanner().check_available()
    assert "repobouncer setup" in str(exc.value)
