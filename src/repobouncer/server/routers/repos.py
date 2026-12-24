"""Repository management. Every query is scoped to the authenticated owner."""
from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from repobouncer.server.audit import write_audit
from repobouncer.server.deps import current_user, get_db, owned_repo
from repobouncer.server.models import Repository, Scan, User
from repobouncer.server.schemas import RepoCreate, RepoOut

router = APIRouter(prefix="/api/v1/repos", tags=["repositories"])


def latest_scan(db: Session, repo_id: int) -> Scan | None:
    return db.scalar(select(Scan).where(Scan.repo_id == repo_id).order_by(Scan.created_at.desc(), Scan.id.desc()))


def latest_scans(db: Session, repo_ids: list[int]) -> dict[int, Scan]:
    """Latest scan per repository in ONE query (the newest scan has the highest id)."""
    if not repo_ids:
        return {}
    newest = select(func.max(Scan.id)).where(Scan.repo_id.in_(repo_ids)).group_by(Scan.repo_id)
    return {s.repo_id: s for s in db.scalars(select(Scan).where(Scan.id.in_(newest)))}


def to_repo_out(repo: Repository, scan: Scan | None) -> RepoOut:
    status: Literal["unscanned", "passing", "failing"]
    if scan is None:
        status, total, crit, high, last = "unscanned", 0, 0, 0, None
    else:
        status = "passing" if scan.policy_passed and not scan.critical_count and not scan.high_count else "failing"
        total, crit, high, last = scan.total_findings, scan.critical_count, scan.high_count, scan.created_at
    return RepoOut(id=repo.id, name=repo.name, url=repo.url, provider=repo.provider,
                   default_branch=repo.default_branch, created_at=repo.created_at, last_scanned_at=last,
                   status=status, total_findings=total, critical_count=crit, high_count=high)


@router.post("", response_model=RepoOut, status_code=201)
def create_repo(body: RepoCreate, request: Request, user: User = Depends(current_user),
                db: Session = Depends(get_db)) -> RepoOut:
    repo = Repository(owner_id=user.id, name=body.name, url=body.url, provider=body.provider,
                      default_branch=body.default_branch)
    db.add(repo)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "A repository with this name already exists") from None
    write_audit(db, request, user.id, "repo_created", f"repo:{repo.id}", body.name)
    return to_repo_out(repo, None)


@router.get("", response_model=list[RepoOut])
def list_repos(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[RepoOut]:
    repos = list(db.scalars(select(Repository).where(Repository.owner_id == user.id).order_by(Repository.name)))
    latest = latest_scans(db, [r.id for r in repos])
    return [to_repo_out(r, latest.get(r.id)) for r in repos]


@router.get("/{repo_id}", response_model=RepoOut)
def get_repo(repo_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)) -> RepoOut:
    repo = owned_repo(repo_id, user, db)
    return to_repo_out(repo, latest_scan(db, repo.id))


@router.delete("/{repo_id}", status_code=204)
def delete_repo(repo_id: int, request: Request, user: User = Depends(current_user),
                db: Session = Depends(get_db)) -> None:
    repo = owned_repo(repo_id, user, db)
    name = repo.name
    db.delete(repo)
    db.commit()
    write_audit(db, request, user.id, "repo_deleted", f"repo:{repo_id}", name)
