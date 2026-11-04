"""Policy evaluation: decides whether a scan passes."""
from __future__ import annotations

from reposhield.core.config.schema import RepoShieldConfig
from reposhield.core.models import Finding, Severity, VulnerabilityCategory


def filter_findings(findings: list[Finding], config: RepoShieldConfig) -> list[Finding]:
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


def evaluate_policy(findings: list[Finding], config: RepoShieldConfig) -> tuple[bool, list[str]]:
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
