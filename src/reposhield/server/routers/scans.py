"""Scan ingestion, history and diffs."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from reposhield.core.models import SecurityReport
from reposhield.core.security.redaction import redact_text
from reposhield.server.audit import write_audit
from reposhield.server.deps import current_user, get_db, get_settings, owned_repo
from reposhield.server.models import FindingRow, Repository, Scan, User
from reposhield.server.schemas import FindingOut, ScanDetailOut, ScanDiffOut, ScanSummaryOut
from reposhield.server.settings import Settings

router = APIRouter(prefix="/api/v1", tags=["scans"])

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def _clip(text: str, n: int) -> str:
    return text[:n]


def owned_scan(scan_id: int, user: User, db: Session) -> Scan:
    scan = db.scalar(
        select(Scan).join(Repository, Repository.id == Scan.repo_id)
        .where(Scan.id == scan_id, Repository.owner_id == user.id)
    )
    if scan is None:
        raise HTTPException(404, "Scan not found")
    return scan


def _previous(db: Session, scan: Scan) -> Scan | None:
    return db.scalar(
        select(Scan).where(Scan.repo_id == scan.repo_id, (Scan.created_at < scan.created_at)
                           | ((Scan.created_at == scan.created_at) & (Scan.id < scan.id)))
        .order_by(Scan.created_at.desc(), Scan.id.desc())
    )


def _fingerprints(db: Session, scan_id: int) -> set[str]:
    return set(db.scalars(select(FindingRow.fingerprint).where(FindingRow.scan_id == scan_id)))


@router.post("/repos/{repo_id}/scans", response_model=ScanSummaryOut, status_code=201)
def upload_scan(repo_id: int, report: SecurityReport, request: Request, user: User = Depends(current_user),
                db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> ScanSummaryOut:
    """Ingest a report produced by `reposhield scan --format json`."""
    allowed, retry = request.app.state.upload_limiter.check(f"user:{user.id}")
    if not allowed:
        raise HTTPException(429, "Too many uploads", headers={"Retry-After": str(retry)})
    repo = owned_repo(repo_id, user, db)
    if len(report.findings) > settings.max_findings_per_scan:
        raise HTTPException(413, f"Too many findings (max {settings.max_findings_per_scan})")

    # Never trust client-supplied aggregates; recompute from the findings. Re-redact as defense in depth.
    counts = dict.fromkeys(_SEVERITIES, 0)
    rows: list[FindingRow] = []
    for f in report.findings:
        counts[f.severity.value] += 1
        rows.append(FindingRow(
            fingerprint=_clip(f.finding_id, 40), scanner=_clip(f.scanner_name, 50), category=f.category.value,
            severity=f.severity.value, file_path=_clip(f.file_path, 1000), line_number=f.line_number,
            rule_id=_clip(f.rule_id, 300), description=_clip(redact_text(f.description), 2000),
            evidence=_clip(redact_text(f.evidence), 500), remediation=_clip(f.remediation, 2000),
            reference_links=[u for u in f.reference_links if u.startswith("https://")][:10],
            confirmed=f.confirmed,
        ))
    s = report.summary
    scan = Scan(
        repo_id=repo.id, client_scan_id=_clip(report.scan_id, 64), commit_hash=_clip(report.commit_hash or "", 64) or None,
        branch=_clip(report.branch or "", 200) or None, staged_only=report.staged_only,
        policy_passed=report.policy_passed, scanners_run=list(s.scanners_run)[:20],
        scanners_failed={k[:50]: redact_text(v)[:300] for k, v in list(s.scanners_failed.items())[:20]},
        duration_seconds=s.duration_seconds, files_scanned=s.files_scanned, total_findings=len(rows),
        critical_count=counts["CRITICAL"], high_count=counts["HIGH"], medium_count=counts["MEDIUM"],
        low_count=counts["LOW"], info_count=counts["INFO"], findings=rows,
    )
    db.add(scan)
    db.commit()
    write_audit(db, request, user.id, "scan_uploaded", f"scan:{scan.id}", f"repo:{repo.id} findings={len(rows)}")
    return _summary(db, scan)


_LOOKUP = object()


def _summary(db: Session, scan: Scan, previous: object = _LOOKUP) -> ScanSummaryOut:
    out = ScanSummaryOut.model_validate(scan)
    prev = _previous(db, scan) if previous is _LOOKUP else previous
    cur = _fingerprints(db, scan.id)
    old = _fingerprints(db, prev.id) if prev else set()
    out.new_findings = len(cur - old)
    out.resolved_findings = len(old - cur) if prev else 0
    return out


@router.get("/repos/{repo_id}/scans", response_model=list[ScanSummaryOut])
def list_scans(repo_id: int, limit: int = Query(30, ge=1, le=100), user: User = Depends(current_user),
               db: Session = Depends(get_db)) -> list[ScanSummaryOut]:
    repo = owned_repo(repo_id, user, db)
    scans = list(db.scalars(select(Scan).where(Scan.repo_id == repo.id)
                            .order_by(Scan.created_at.desc(), Scan.id.desc()).limit(limit + 1)))
    out = []
    for i, scan in enumerate(scans[:limit]):
        prev = scans[i + 1] if i + 1 < len(scans) else None  # we fetched limit+1 rows
        out.append(_summary(db, scan, prev))
    return out


@router.get("/scans/{scan_id}", response_model=ScanDetailOut)
def scan_detail(
    scan_id: int,
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] | None = None,
    category: Literal["SECRET", "SAST", "DEPENDENCY", "CONFIGURATION"] | None = None,
    confirmed: bool | None = None,
    limit: int = Query(200, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> ScanDetailOut:
    scan = owned_scan(scan_id, user, db)
    q = select(FindingRow).where(FindingRow.scan_id == scan.id)
    if severity:
        q = q.where(FindingRow.severity == severity)
    if category:
        q = q.where(FindingRow.category == category)
    if confirmed is not None:
        q = q.where(FindingRow.confirmed == confirmed)
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    order = {s: i for i, s in enumerate(_SEVERITIES)}
    rows = sorted(db.scalars(q), key=lambda r: (order.get(r.severity, 9), r.file_path, r.line_number or 0))
    base = _summary(db, scan).model_dump()
    return ScanDetailOut(**base, findings=[FindingOut.model_validate(r) for r in rows[offset:offset + limit]],
                         findings_total=total)


@router.get("/scans/{scan_id}/diff", response_model=ScanDiffOut)
def scan_diff(scan_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)) -> ScanDiffOut:
    scan = owned_scan(scan_id, user, db)
    prev = _previous(db, scan)
    cur_rows = {r.fingerprint: r for r in db.scalars(select(FindingRow).where(FindingRow.scan_id == scan.id))}
    old_rows = {r.fingerprint: r for r in db.scalars(select(FindingRow).where(FindingRow.scan_id == prev.id))} if prev else {}
    new = [FindingOut.model_validate(r) for k, r in cur_rows.items() if k not in old_rows]
    resolved = [FindingOut.model_validate(r) for k, r in old_rows.items() if k not in cur_rows]
    if prev is None:
        change = "first_scan"
    else:
        was_ok = prev.policy_passed and not prev.critical_count and not prev.high_count
        now_ok = scan.policy_passed and not scan.critical_count and not scan.high_count
        change = "improved" if (now_ok and not was_ok) else "degraded" if (was_ok and not now_ok) else "none"
    return ScanDiffOut(scan_id=scan.id, previous_scan_id=prev.id if prev else None, new=new, resolved=resolved,
                       unchanged_count=len(set(cur_rows) & set(old_rows)), status_change=change)
