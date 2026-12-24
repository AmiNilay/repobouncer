"""Registration, login, sessions and API tokens."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from repobouncer.server.audit import write_audit
from repobouncer.server.deps import client_ip, current_user, get_db, get_settings
from repobouncer.server.models import ApiToken, User
from repobouncer.server.schemas import (
    Credentials,
    TokenCreate,
    TokenCreated,
    TokenInfo,
    TokenOut,
    UserOut,
)
from repobouncer.server.security import (
    DUMMY_HASH,
    MIN_PASSWORD_LENGTH,
    hash_password,
    hash_token,
    needs_rehash,
    new_token,
    verify_password,
)
from repobouncer.server.settings import Settings

router = APIRouter(prefix="/api/v1", tags=["auth"])


def _issue(db: Session, user: User, name: str, kind: str, expires: datetime | None) -> tuple[ApiToken, str]:
    plain = new_token("rs" if kind == "api" else "rss")
    row = ApiToken(user_id=user.id, name=name, kind=kind, token_hash=hash_token(plain), expires_at=expires)
    db.add(row)
    db.commit()
    return row, plain


@router.post("/auth/register", response_model=UserOut, status_code=201)
def register(body: Credentials, request: Request, db: Session = Depends(get_db),
             settings: Settings = Depends(get_settings)) -> User:
    first_user = (db.scalar(select(func.count()).select_from(User)) or 0) == 0
    if not first_user and not settings.allow_registration:
        write_audit(db, request, None, "register_denied", body.email)
        raise HTTPException(403, "Registration is disabled")
    if len(body.password) < MIN_PASSWORD_LENGTH:
        raise HTTPException(422, f"Password must be at least {MIN_PASSWORD_LENGTH} characters")
    if db.scalar(select(User).where(User.email == body.email)):
        raise HTTPException(409, "Account already exists")
    user = User(email=body.email, password_hash=hash_password(body.password), is_admin=first_user)
    db.add(user)
    db.commit()
    write_audit(db, request, user.id, "register", body.email, "admin" if first_user else "user")
    return user


@router.post("/auth/login", response_model=TokenOut)
def login(body: Credentials, request: Request, db: Session = Depends(get_db),
          settings: Settings = Depends(get_settings)) -> TokenOut:
    ip = client_ip(request)
    pair_limiter = request.app.state.login_limiter       # per (ip, email): stops password guessing
    ip_limiter = request.app.state.login_ip_limiter      # per ip: stops credential stuffing across emails
    for limiter, key in ((pair_limiter, f"{ip}:{body.email}"), (ip_limiter, ip)):
        allowed, retry = limiter.check(key)
        if not allowed:
            write_audit(db, request, None, "login_rate_limited", body.email)
            raise HTTPException(429, "Too many login attempts", headers={"Retry-After": str(retry)})
    user = db.scalar(select(User).where(User.email == body.email))
    ok = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if not user or not ok:
        write_audit(db, request, user.id if user else None, "login_failed", body.email)
        raise HTTPException(401, "Invalid email or password")
    pair_limiter.reset(f"{ip}:{body.email}")
    if needs_rehash(user.password_hash):  # the plain password is only known now; saved by _issue below
        user.password_hash = hash_password(body.password)
    expires = datetime.now(timezone.utc) + timedelta(hours=settings.session_hours)
    _, plain = _issue(db, user, "session", "session", expires)
    write_audit(db, request, user.id, "login", body.email)
    return TokenOut(access_token=plain, expires_at=expires)


@router.post("/auth/logout", status_code=204)
def logout(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> None:
    row = db.get(ApiToken, request.state.token_id)
    if row:
        row.revoked = True
        db.commit()
    write_audit(db, request, user.id, "logout")


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(current_user)) -> User:
    return user


@router.post("/tokens", response_model=TokenCreated, status_code=201)
def create_token(body: TokenCreate, request: Request, user: User = Depends(current_user),
                 db: Session = Depends(get_db)) -> TokenCreated:
    expires = datetime.now(timezone.utc) + timedelta(days=body.expires_in_days) if body.expires_in_days else None
    row, plain = _issue(db, user, body.name, "api", expires)
    write_audit(db, request, user.id, "token_created", f"token:{row.id}", body.name)
    return TokenCreated(**TokenInfo.model_validate(row).model_dump(), token=plain)


@router.get("/tokens", response_model=list[TokenInfo])
def list_tokens(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[ApiToken]:
    return list(db.scalars(select(ApiToken).where(ApiToken.user_id == user.id, ApiToken.kind == "api")
                           .order_by(ApiToken.id.desc())))


@router.delete("/tokens/{token_id}", status_code=204)
def revoke_token(token_id: int, request: Request, user: User = Depends(current_user),
                 db: Session = Depends(get_db)) -> None:
    row = db.scalar(select(ApiToken).where(ApiToken.id == token_id, ApiToken.user_id == user.id,
                                           ApiToken.kind == "api"))
    if row is None:
        raise HTTPException(404, "Token not found")
    row.revoked = True
    db.commit()
    write_audit(db, request, user.id, "token_revoked", f"token:{row.id}")
