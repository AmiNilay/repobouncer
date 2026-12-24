"""Dashboard overview and admin audit endpoints."""
from __future__ import annotations

from datetime import date, datetime, time, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from repobouncer.server.deps import admin_user, current_user, get_db
from repobouncer.server.models import AuditLog, FindingRow, Repository, Scan, User
from repobouncer.server.routers.repos import latest_scans
from repobouncer.server.schemas import AuditOut, FindingOut

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


@router.get("/dashboard/overview")
def overview(user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    repos = list(db.scalars(select(Repository).where(Repository.owner_id == user.id)))
    repo_ids = [r.id for r in repos]
    total_scans = db.scalar(select(func.count()).select_from(Scan).where(Scan.repo_id.in_(repo_ids))) if repo_ids else 0
    open_scans = list(latest_scans(db, repo_ids).values())
    recent: list[dict] = []
    if open_scans:
        q = (select(FindingRow, Scan.repo_id).join(Scan, Scan.id == FindingRow.scan_id)
             .where(FindingRow.scan_id.in_([s.id for s in open_scans]),
                    FindingRow.severity.in_(["CRITICAL", "HIGH", "MEDIUM"]))
             .order_by(FindingRow.detected_at.desc(), FindingRow.id.desc()).limit(10))
        names = {r.id: r.name for r in repos}
        recent = [{**FindingOut.model_validate(row).model_dump(mode="json"), "repo": names.get(repo_id)}
                  for row, repo_id in db.execute(q)]
    return {
        "total_repositories": len(repos),
        "total_scans": total_scans or 0,
        "critical_vulnerabilities": sum(s.critical_count for s in open_scans),
        "high_risk_vulnerabilities": sum(s.high_count for s in open_scans),
        "failing_repositories": sum(1 for s in open_scans if not s.policy_passed or s.critical_count or s.high_count),
        "recent_issues": recent,
        "trends": _trends(db, repo_ids),
    }


def _trends(db: Session, repo_ids: list[int], days: int = 30) -> list[dict]:
    """Daily snapshot: for each day, the latest scan of every repo (carried forward) summed up.

    Loads only scans inside the window plus one baseline scan per repo from before it, not the whole history.
    """
    if not repo_ids:
        return []
    start = date.today() - timedelta(days=days - 1)
    start_dt = datetime.combine(start, time.min)
    baseline_ids = (select(func.max(Scan.id)).where(Scan.repo_id.in_(repo_ids), Scan.created_at < start_dt)
                    .group_by(Scan.repo_id))
    baseline = list(db.scalars(select(Scan).where(Scan.id.in_(baseline_ids))))
    window = list(db.scalars(select(Scan).where(Scan.repo_id.in_(repo_ids), Scan.created_at >= start_dt)
                             .order_by(Scan.created_at, Scan.id)))
    state: dict[int, Scan] = {s.repo_id: s for s in baseline}
    current = dict(state)
    by_day: dict[date, dict[int, Scan]] = {}
    for s in window:
        state[s.repo_id] = s
        by_day[s.created_at.date()] = dict(state)
    out: list[dict] = []
    day = start
    while day <= date.today():
        if day in by_day:
            current = by_day[day]
        if current:
            vals = list(current.values())
            out.append({"date": day.isoformat(), "critical": sum(s.critical_count for s in vals),
                        "high": sum(s.high_count for s in vals), "medium": sum(s.medium_count for s in vals),
                        "low": sum(s.low_count for s in vals), "total": sum(s.total_findings for s in vals)})
        day += timedelta(days=1)
    return out


@router.get("/audit", response_model=list[AuditOut])
def audit_log(limit: int = Query(100, ge=1, le=500), action: str | None = Query(None, max_length=60),
              _admin: User = Depends(admin_user), db: Session = Depends(get_db)) -> list[AuditLog]:
    q = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    if action:
        q = q.where(AuditLog.action == action)
    return list(db.scalars(q))
