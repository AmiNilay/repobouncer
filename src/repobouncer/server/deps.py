"""Shared FastAPI dependencies: DB session, client IP, authentication, authorization."""
from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from repobouncer.server.audit import write_audit
from repobouncer.server.db import session_scope
from repobouncer.server.models import ApiToken, Repository, User
from repobouncer.server.security import hash_token
from repobouncer.server.settings import Settings


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_db(request: Request) -> Iterator[Session]:
    yield from session_scope(request.app.state.session_factory)


def client_ip(request: Request) -> str:
    settings: Settings = request.app.state.settings
    if settings.trust_proxy:
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            return fwd.split(",")[-1].strip()[:64]  # last hop = the one our trusted proxy appended
    return (request.client.host if request.client else "unknown")[:64]


def _as_aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
    row = db.scalar(select(ApiToken).where(ApiToken.token_hash == hash_token(token.strip())))
    now = datetime.now(timezone.utc)
    if row is None or row.revoked or (row.expires_at and _as_aware(row.expires_at) < now):
        raise HTTPException(401, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"})
    user = db.get(User, row.user_id)
    if user is None:
        raise HTTPException(401, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"})
    row.last_used_at = now
    db.commit()
    request.state.token_id = row.id
    request.state.user_id = user.id
    return user


def admin_user(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> User:
    if not user.is_admin:
        write_audit(db, request, user.id, "authz_denied", request.url.path)
        raise HTTPException(403, "Administrator access required")
    return user


def owned_repo(repo_id: int, user: User, db: Session) -> Repository:
    """Fetch a repository the user owns. Foreign or missing repos both yield 404 (no existence leak)."""
    repo = db.scalar(select(Repository).where(Repository.id == repo_id, Repository.owner_id == user.id))
    if repo is None:
        raise HTTPException(404, "Repository not found")
    return repo
