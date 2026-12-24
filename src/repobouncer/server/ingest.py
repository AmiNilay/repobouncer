"""Turn a SecurityReport into database rows. Shared by API uploads and webhook-triggered scans."""
from __future__ import annotations

from sqlalchemy.orm import Session

from repobouncer.core.models import SecurityReport
from repobouncer.core.security.redaction import redact_text
from repobouncer.server.models import FindingRow, Repository, Scan

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


class TooManyFindingsError(ValueError):
    pass


def ingest_report(
    db: Session,
    repo: Repository,
    report: SecurityReport,
    *,
    max_findings: int,
    trigger: str = "upload",
    pr_number: int | None = None,
) -> Scan:
    """Persist a report. Aggregates are recomputed from the findings and all text is re-redacted,
    so neither a lying client nor an unredacted report can corrupt statistics or leak secrets."""
    if len(report.findings) > max_findings:
        raise TooManyFindingsError(f"Too many findings (max {max_findings})")
    counts = dict.fromkeys(SEVERITIES, 0)
    rows: list[FindingRow] = []
    for f in report.findings:
        counts[f.severity.value] += 1
        rows.append(FindingRow(
            fingerprint=f.finding_id[:40], scanner=f.scanner_name[:50], category=f.category.value,
            severity=f.severity.value, file_path=f.file_path[:1000], line_number=f.line_number,
            rule_id=f.rule_id[:300], description=redact_text(f.description)[:2000],
            evidence=redact_text(f.evidence)[:500], remediation=f.remediation[:2000],
            reference_links=[u for u in f.reference_links if u.startswith("https://")][:10],
            confirmed=f.confirmed,
        ))
    s = report.summary
    scan = Scan(
        repo_id=repo.id, client_scan_id=report.scan_id[:64], commit_hash=(report.commit_hash or "")[:64] or None,
        branch=(report.branch or "")[:200] or None, staged_only=report.staged_only,
        policy_passed=report.policy_passed, scanners_run=list(s.scanners_run)[:20],
        scanners_failed={k[:50]: redact_text(v)[:300] for k, v in list(s.scanners_failed.items())[:20]},
        duration_seconds=s.duration_seconds, files_scanned=s.files_scanned, total_findings=len(rows),
        critical_count=counts["CRITICAL"], high_count=counts["HIGH"], medium_count=counts["MEDIUM"],
        low_count=counts["LOW"], info_count=counts["INFO"], findings=rows,
        trigger=trigger, pr_number=pr_number,
    )
    db.add(scan)
    db.commit()
    return scan
