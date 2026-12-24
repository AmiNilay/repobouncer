"""Unit tests for the Gitleaks adapter that need no binary (recorded-shape output)."""
import json

import pytest

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.models import Severity
from repobouncer.core.scanners.base import ScannerUnavailableError
from repobouncer.core.scanners.gitleaks import (
    GitleaksScanner,
    build_gitleaks_config,
    classify,
    parse_report,
)
from tests.fakes import fake_github_pat


def _entry(path, rule="github-pat", line=2, start=17, end=56):
    return {
        "RuleID": rule, "Description": "Uncovered a GitHub Personal Access Token.",
        "StartLine": line, "EndLine": line, "StartColumn": start, "EndColumn": end,
        "Match": "REDACTED", "Secret": "REDACTED", "File": path.as_posix(),
        "Entropy": 4.8, "Tags": [], "Fingerprint": "x",
    }


def test_parse_report_redacts_evidence_and_normalizes(tmp_path):
    secret = fake_github_pat()
    f = tmp_path / "sub" / "conf.py"
    f.parent.mkdir()
    f.write_text(f'import os\nGITHUB_TOKEN = "{secret}"  # fake\n')
    findings = parse_report(json.dumps([_entry(f)]), tmp_path)
    assert len(findings) == 1
    fd = findings[0]
    assert fd.file_path == "sub/conf.py" and fd.line_number == 2
    assert fd.severity is Severity.CRITICAL and fd.confirmed
    assert secret not in fd.evidence and secret[:12] not in fd.evidence
    assert "[REDACTED]" in fd.evidence
    assert secret not in json.dumps(fd.to_summary_dict(), default=str)


@pytest.mark.parametrize("shift", [-1, 0, 1, 2])
def test_masking_tolerates_off_by_one_columns(tmp_path, shift):
    secret = fake_github_pat()
    f = tmp_path / "a.py"
    f.write_text(f'x\nTOKEN = "{secret}"\n')
    start = 10 + shift  # true start col is 10 (1-based); gitleaks may be off by one
    fd = parse_report(json.dumps([_entry(f, start=start, end=start + len(secret) - 1)]), tmp_path)[0]
    assert secret[4:] not in fd.evidence


def test_parse_ignores_paths_outside_root_and_empty(tmp_path):
    outside = tmp_path.parent / "elsewhere.py"
    assert parse_report(json.dumps([_entry(outside)]), tmp_path) == []
    assert parse_report("", tmp_path) == []
    assert parse_report("[]", tmp_path) == []


def test_parse_rejects_garbage(tmp_path):
    with pytest.raises(ValueError):
        parse_report("not json", tmp_path)
    with pytest.raises(ValueError):
        parse_report('{"a": 1}', tmp_path)


def test_classification():
    assert classify("private-key") == (Severity.CRITICAL, True)
    assert classify("aws-access-token") == (Severity.CRITICAL, True)
    assert classify("generic-api-key") == (Severity.HIGH, False)
    assert classify("jwt") == (Severity.MEDIUM, False)
    assert classify("some-unknown-rule") == (Severity.HIGH, True)


def test_generated_config_uses_defaults_and_anchored_exclusions(tmp_path):
    toml = build_gitleaks_config(RepoBouncerConfig(), tmp_path)
    assert "useDefault = true" in toml and "[allowlist]" in toml
    assert "node_modules" in toml and "min" in toml
    assert toml.count("^") >= 5  # every exclusion is anchored at the scan root


def test_missing_binary_is_unavailable(monkeypatch):
    monkeypatch.delenv("REPOBOUNCER_GITLEAKS_PATH", raising=False)
    monkeypatch.setattr("repobouncer.core.scanners.binaries.find_program", lambda _: None)
    with pytest.raises(ScannerUnavailableError) as exc:
        GitleaksScanner().check_available()
    assert "repobouncer setup" in str(exc.value)
    with pytest.raises(ScannerUnavailableError):
        GitleaksScanner(binary="C:/nope/gitleaks.exe").check_available()
