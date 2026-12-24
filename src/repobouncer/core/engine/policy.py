"""Policy evaluation: decides whether a scan passes."""
from __future__ import annotations

import fnmatch
from datetime import date

from repobouncer.core.config.schema import ExceptionEntry, RepoBouncerConfig
from repobouncer.core.models import Finding, Severity, VulnerabilityCategory


def filter_findings(findings: list[Finding], config: RepoBouncerConfig) -> list[Finding]:
    """Drop findings in excluded paths, suppressed rules or approved fingerprints; dedupe by ID."""
    seen: set[str] = set()
    kept: list[Finding] = []
    approved = set(config.exclusions.ignore_fingerprints)
    for f in findings:
        ids = [f.rule_id, *map(str, f.metadata.get("aliases", []))]
        if config.is_path_excluded(f.file_path) or any(config.is_rule_suppressed(i) for i in ids):
            continue
        if f.finding_id in approved or f.finding_id in seen:
            continue
        seen.add(f.finding_id)
        kept.append(f)
    return kept


def evaluate_policy(findings: list[Finding], config: RepoBouncerConfig) -> tuple[bool, list[str]]:
    """Return (passed, reasons). Only *confirmed* findings can block; potential ones are reported."""
    policy = config.policy
    reasons: list[str] = []

    blocking = [f for f in findings if f.confirmed and f.severity >= policy.fail_on_severity]
    if len(blocking) > policy.max_allowed_findings:
        reasons.append(
            f"{len(blocking)} confirmed finding(s) at or above {policy.fail_on_severity.value} "
            f"(allowed: {policy.max_allowed_findings})"
        )
    if policy.block_on_secrets:
        n = sum(1 for f in findings if f.confirmed and f.category == VulnerabilityCategory.SECRET)
        if n:
            reasons.append(f"{n} confirmed secret(s) detected (block_on_secrets)")
    if policy.block_on_critical_sast:
        n = sum(
            1 for f in findings
            if f.confirmed and f.category == VulnerabilityCategory.SAST and f.severity == Severity.CRITICAL
        )
        if n:
            reasons.append(f"{n} confirmed critical SAST finding(s) (block_on_critical_sast)")
    return (not reasons), reasons


def _matches(entry: ExceptionEntry, f: Finding) -> bool:
    if entry.finding_id:
        return entry.finding_id == f.finding_id
    ids = {f.rule_id, *map(str, f.metadata.get("aliases", []))}
    if entry.rule_id not in ids:
        return False
    return not entry.path or fnmatch.fnmatch(f.file_path, entry.path)


def apply_exceptions(
    findings: list[Finding], config: RepoBouncerConfig, today: date | None = None
) -> tuple[list[Finding], list[dict[str, str]], list[str]]:
    """Apply auditable exceptions. Returns (remaining findings, audit records, warnings).

    Expired exceptions never apply; they are reported so they get renewed or removed.
    """
    today = today or date.today()
    warnings: list[str] = []
    active: list[ExceptionEntry] = []
    for e in config.exceptions:
        label = e.finding_id or e.rule_id
        if e.expires and e.expires < today:
            warnings.append(f"Exception for {label} expired on {e.expires.isoformat()} (approved by {e.approved_by}).")
        else:
            active.append(e)
    remaining: list[Finding] = []
    audit: list[dict[str, str]] = []
    for f in findings:
        entry = next((e for e in active if _matches(e, f)), None)
        if entry is None:
            remaining.append(f)
            continue
        audit.append({
            "finding_id": f.finding_id, "rule_id": f.rule_id, "file": f.file_path,
            "severity": f.severity.value, "reason": entry.reason, "approved_by": entry.approved_by,
            "expires": entry.expires.isoformat() if entry.expires else "never",
        })
    return remaining, audit, warnings
