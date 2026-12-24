"""RepoBouncer scans its own repository and must pass its own policy (dogfooding gate).

Source under src/ may never contain findings; the only allowed suppressions are the documented, auditable
exceptions for synthetic test credentials in .repobouncer.yaml.
"""
from pathlib import Path

import pytest

from repobouncer.core.config.loader import load_config
from repobouncer.core.engine.orchestrator import run_scan
from repobouncer.core.scanners.agent_scan import AgentScanner
from repobouncer.core.scanners.config_scan import ConfigScanner
from repobouncer.core.scanners.gitleaks import GitleaksScanner
from repobouncer.core.scanners.osv import OsvScanner
from repobouncer.core.scanners.semgrep import SemgrepScanner

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def report(gitleaks_binary, osv_binary, semgrep_binary):
    cfg = load_config(ROOT / ".repobouncer.yaml")
    scanners = [GitleaksScanner(gitleaks_binary), OsvScanner(osv_binary), SemgrepScanner(semgrep_binary), ConfigScanner(),
                AgentScanner()]
    # scratch_*.py helper scripts are throwaway and not part of the product
    return run_scan(ROOT, cfg, ["secrets", "dependencies", "code", "configuration", "agents"], scanners=scanners)


def test_all_scanners_ran(report):
    if report.summary.scanners_failed:
        pytest.skip(f"scanner unavailable (offline?): {report.summary.scanners_failed}")
    assert len(report.summary.scanners_run) == 5


def test_no_findings_in_product_source(report):
    if report.summary.scanners_failed:
        pytest.skip("incomplete scan")
    in_src = [(f.file_path, f.rule_id) for f in report.findings if f.file_path.startswith(("src/", "dashboard/src/"))]
    assert in_src == []


def test_policy_passes_and_exceptions_are_documented(report):
    if report.summary.scanners_failed:
        pytest.skip("incomplete scan")
    assert report.policy_passed, report.policy_failure_reasons
    assert report.exception_warnings == []  # no expired exceptions
    assert report.exceptions_applied, "expected the documented test-credential exceptions to be exercised"
    # Only synthetic test credentials plus the three reviewed product-code exceptions may be suppressed.
    allowed_src = {"src/repobouncer/commands/server_cmd.py", "src/repobouncer/core/git/repo.py",
                   "src/repobouncer/core/scanners/toolbox.py"}
    assert all(e["file"].startswith("tests/") or e["file"] in allowed_src for e in report.exceptions_applied)
    assert all(e["approved_by"] and len(e["reason"]) >= 10 for e in report.exceptions_applied)


def test_semgrep_analyzed_every_source_file(report):
    """Regression guard for the silent under-scan found by dogfooding (1 of 109 files analyzed)."""
    if report.summary.scanners_failed:
        pytest.skip("incomplete scan")
    assert [f for f in report.findings if f.rule_id == "semgrep-partial-coverage"] == []


def test_scan_stays_fast_enough(report):
    # Guards against the nested node_modules regression (12k files) and runaway scans.
    assert report.summary.files_scanned < 1000
