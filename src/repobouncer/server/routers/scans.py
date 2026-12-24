"""Scan ingestion, history and diffs."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from repobouncer.core.models import SecurityReport
from repobouncer.server.audit import write_audit
from repobouncer.server.deps import current_user, get_db, get_settings, owned_repo
from repobouncer.server.ingest import TooManyFindingsError, ingest_report
from repobouncer.server.models import FindingRow, Repository, Scan, User
from repobouncer.server.schemas import FindingOut, ScanDetailOut, ScanDiffOut, ScanSummaryOut
from repobouncer.server.settings import Settings

router = APIRouter(prefix="/api/v1", tags=["scans"])

_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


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


def _fingerprints_for(db: Session, scan_ids: list[int]) -> dict[int, set[str]]:
    """Fingerprints of many scans in ONE query."""
    result: dict[int, set[str]] = {sid: set() for sid in scan_ids}
    if scan_ids:
        for sid, fp in db.execute(select(FindingRow.scan_id, FindingRow.fingerprint).where(FindingRow.scan_id.in_(scan_ids))):
            result[sid].add(fp)
    return result


@router.post("/repos/{repo_id}/scans", response_model=ScanSummaryOut, status_code=201)
def upload_scan(repo_id: int, report: SecurityReport, request: Request, user: User = Depends(current_user),
                db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> ScanSummaryOut:
    """Ingest a report produced by `repobouncer scan --format json`."""
    allowed, retry = request.app.state.upload_limiter.check(f"user:{user.id}")
    if not allowed:
        raise HTTPException(429, "Too many uploads", headers={"Retry-After": str(retry)})
    repo = owned_repo(repo_id, user, db)
    if report.history:
        raise HTTPException(422, "Git history reports cannot be stored; upload a scan of the current files")
    try:
        scan = ingest_report(db, repo, report, max_findings=settings.max_findings_per_scan)
    except TooManyFindingsError as err:
        raise HTTPException(413, str(err)) from err
    write_audit(db, request, user.id, "scan_uploaded", f"scan:{scan.id}", f"repo:{repo.id} findings={scan.total_findings}")
    return _summary(db, scan)


def _summary(db: Session, scan: Scan) -> ScanSummaryOut:
    out = ScanSummaryOut.model_validate(scan)
    prev = _previous(db, scan)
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
    fps = _fingerprints_for(db, [sc.id for sc in scans])
    out = []
    for i, scan in enumerate(scans[:limit]):
        prev = scans[i + 1] if i + 1 < len(scans) else None  # we fetched limit+1 rows
        item = ScanSummaryOut.model_validate(scan)
        cur, old = fps.get(scan.id, set()), fps.get(prev.id, set()) if prev else set()
        item.new_findings = len(cur - old)
        item.resolved_findings = len(old - cur) if prev else 0
        out.append(item)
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
    change: Literal["none", "improved", "degraded", "first_scan"]
    if prev is None:
        change = "first_scan"
    else:
        was_ok = prev.policy_passed and not prev.critical_count and not prev.high_count
        now_ok = scan.policy_passed and not scan.critical_count and not scan.high_count
        change = "improved" if (now_ok and not was_ok) else "degraded" if (was_ok and not now_ok) else "none"
    return ScanDiffOut(scan_id=scan.id, previous_scan_id=prev.id if prev else None, new=new, resolved=resolved,
                       unchanged_count=len(set(cur_rows) & set(old_rows)), status_change=change)
