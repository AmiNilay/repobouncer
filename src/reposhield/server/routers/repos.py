"""Repository management. Every query is scoped to the authenticated owner."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from reposhield.server.audit import write_audit
from reposhield.server.deps import current_user, get_db, owned_repo
from reposhield.server.models import Repository, Scan, User
from reposhield.server.schemas import RepoCreate, RepoOut

router = APIRouter(prefix="/api/v1/repos", tags=["repositories"])


def latest_scan(db: Session, repo_id: int) -> Scan | None:
    return db.scalar(select(Scan).where(Scan.repo_id == repo_id).order_by(Scan.created_at.desc(), Scan.id.desc()))


def to_repo_out(db: Session, repo: Repository) -> RepoOut:
    scan = latest_scan(db, repo.id)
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
    return to_repo_out(db, repo)


@router.get("", response_model=list[RepoOut])
def list_repos(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[RepoOut]:
    repos = db.scalars(select(Repository).where(Repository.owner_id == user.id).order_by(Repository.name))
    return [to_repo_out(db, r) for r in repos]


@router.get("/{repo_id}", response_model=RepoOut)
def get_repo(repo_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)) -> RepoOut:
    return to_repo_out(db, owned_repo(repo_id, user, db))


@router.delete("/{repo_id}", status_code=204)
def delete_repo(repo_id: int, request: Request, user: User = Depends(current_user),
                db: Session = Depends(get_db)) -> None:
    repo = owned_repo(repo_id, user, db)
    name = repo.name
    db.delete(repo)
    db.commit()
    write_audit(db, request, user.id, "repo_deleted", f"repo:{repo_id}", name)
