import pytest

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.orchestrator import run_scan
from repobouncer.core.engine.policy import evaluate_policy, filter_findings
from repobouncer.core.engine.targets import collect_files
from repobouncer.core.models import Severity, VulnerabilityCategory
from repobouncer.core.scanners.registry import get_scanners
from tests.helpers import FakeScanner, make_finding


def test_collect_files_honors_exclusions_and_symlinks(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("x")
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "i.js").write_text("x")
    (tmp_path / "web.min.js").write_text("x")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("x")
    (tmp_path / ".repobouncer").mkdir()
    (tmp_path / ".repobouncer" / "last-scan.json").write_text("{}")
    try:
        (tmp_path / "link.py").symlink_to(tmp_path / "src" / "a.py")
    except OSError:
        pass  # symlinks may need privileges on Windows
    assert collect_files(tmp_path, RepoBouncerConfig()) == ["src/a.py"]


def test_policy_blocks_confirmed_secret():
    cfg = RepoBouncerConfig()
    passed, reasons = evaluate_policy([make_finding()], cfg)
    assert not passed and reasons


def test_policy_ignores_potential_findings():
    passed, _ = evaluate_policy([make_finding(confirmed=False)], RepoBouncerConfig())
    assert passed


def test_policy_threshold_and_allowance():
    cfg = RepoBouncerConfig()
    cfg.policy.block_on_secrets = False
    low = make_finding(Severity.LOW, VulnerabilityCategory.SAST)
    high = make_finding(Severity.HIGH, VulnerabilityCategory.SAST)
    assert evaluate_policy([low], cfg)[0]
    assert not evaluate_policy([high], cfg)[0]
    cfg.policy.max_allowed_findings = 1
    assert evaluate_policy([high], cfg)[0]


def test_policy_critical_sast_flag():
    cfg = RepoBouncerConfig()
    cfg.policy.fail_on_severity = Severity.CRITICAL
    cfg.policy.max_allowed_findings = 5
    crit = make_finding(Severity.CRITICAL, VulnerabilityCategory.SAST)
    passed, reasons = evaluate_policy([crit], cfg)
    assert not passed and any("SAST" in r for r in reasons)


def test_filter_suppressions_fingerprints_and_dedupe():
    cfg = RepoBouncerConfig()
    a = make_finding(rule="r1", path="a.py")
    b = make_finding(rule="r2", path="b.py")
    cfg.exclusions.rules = ["r1"]
    assert filter_findings([a, b, b], cfg) == [b]
    cfg.exclusions.ignore_fingerprints = [b.finding_id]
    assert filter_findings([b], cfg) == []
    assert filter_findings([make_finding(path="tests/fixtures/x.py")], RepoBouncerConfig()) == []


def test_run_scan_collects_findings_and_sorts(tmp_path):
    (tmp_path / "config.py").write_text("x")
    fake = FakeScanner(findings=[make_finding(Severity.LOW), make_finding(Severity.CRITICAL, line=2)])
    rep = run_scan(tmp_path, RepoBouncerConfig(), ["secrets"], scanners=[fake])
    assert [f.severity for f in rep.findings] == [Severity.CRITICAL, Severity.LOW]
    assert rep.summary.scanners_run == ["fake"] and rep.summary.files_scanned == 1
    assert not rep.policy_passed


def test_run_scan_isolates_scanner_failures(tmp_path):
    ok = FakeScanner("ok")
    missing = FakeScanner("missing", unavailable=True)
    crash = FakeScanner("crash", crash=True)
    rep = run_scan(tmp_path, RepoBouncerConfig(), ["secrets"], scanners=[ok, missing, crash])
    assert rep.summary.scanners_run == ["ok"]
    assert "not installed" in rep.summary.scanners_failed["missing"]
    assert "boom" in rep.summary.scanners_failed["crash"]


def test_pending_scanners_never_look_clean(tmp_path):
    from repobouncer.core.scanners.base import PendingScanner

    pending = [PendingScanner("later", VulnerabilityCategory.SAST, 9)]
    rep = run_scan(tmp_path, RepoBouncerConfig(), ["code"], scanners=pending)
    assert rep.summary.scanners_run == []
    assert "not implemented" in rep.summary.scanners_failed["later"]


def test_unknown_module_rejected():
    with pytest.raises(ValueError):
        get_scanners(["nope"])
