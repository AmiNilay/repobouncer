from datetime import date, timedelta

import pytest
from pydantic import ValidationError

from repobouncer.core.config.schema import ExceptionEntry, RepoBouncerConfig
from repobouncer.core.engine.orchestrator import run_scan
from repobouncer.core.engine.policy import apply_exceptions
from tests.helpers import FakeScanner, make_finding


def test_exceptions_audited_expired_and_scoped():
    a = make_finding(rule="r1", path="legacy/a.py")
    b = make_finding(rule="r1", path="new/b.py")
    cfg = RepoBouncerConfig()
    cfg.exceptions = [
        ExceptionEntry(rule_id="r1", path="legacy/*", reason="legacy code scheduled for removal", approved_by="sec"),
        ExceptionEntry(finding_id=b.finding_id, reason="expired approval", approved_by="sec", expires=date(2020, 1, 1)),
    ]
    remaining, audit, warnings = apply_exceptions([a, b], cfg, today=date(2026, 1, 1))
    assert remaining == [b]  # the path-scoped exception did not cover b; the expired one did not apply
    assert audit[0]["reason"].startswith("legacy") and audit[0]["approved_by"] == "sec"
    assert audit[0]["expires"] == "never" and len(warnings) == 1 and "expired" in warnings[0]


@pytest.mark.parametrize("bad", [
    {"rule_id": "x", "reason": "short", "approved_by": "me"},
    {"rule_id": "x", "reason": "long enough reason", "approved_by": ""},
    {"reason": "long enough reason", "approved_by": "me"},
])
def test_exception_requires_reason_approver_and_target(bad):
    with pytest.raises(ValidationError):
        ExceptionEntry(**bad)


def test_exception_unblocks_scan_and_is_recorded(tmp_path):
    (tmp_path / "config.py").write_text("x")
    finding = make_finding()
    cfg = RepoBouncerConfig()
    cfg.exceptions = [ExceptionEntry(finding_id=finding.finding_id, reason="fake key in mock server fixture",
                                     approved_by="sec", expires=date.today() + timedelta(days=30))]
    rep = run_scan(tmp_path, cfg, ["secrets"], scanners=[FakeScanner(findings=[finding])])
    assert rep.policy_passed and rep.findings == []
    assert rep.exceptions_applied[0]["finding_id"] == finding.finding_id


def test_exceptions_loaded_from_yaml(tmp_path):
    from repobouncer.core.config.loader import load_config

    cfg_file = tmp_path / ".repobouncer.yaml"
    cfg_file.write_text(
        "exceptions:\n  - rule_id: CVE-2023-0001\n    reason: not reachable in our build\n"
        "    approved_by: jane\n    expires: 2030-01-01\n"
    )
    cfg = load_config(cfg_file)
    assert cfg.exceptions[0].expires == date(2030, 1, 1)
    cfg_file.write_text("exceptions:\n  - rule_id: x\n")
    with pytest.raises(ValueError):
        load_config(cfg_file)
