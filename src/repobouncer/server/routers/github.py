"""GitHub integration: signed webhook receiver, installation registry, repository linking."""
from __future__ import annotations

import json
import re

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from repobouncer.server.audit import write_audit
from repobouncer.server.deps import admin_user, current_user, get_db, get_settings, owned_repo
from repobouncer.server.github.jobs import find_repository, remember_delivery, run_webhook_scan
from repobouncer.server.github.webhook import parse_event, verify_signature
from repobouncer.server.models import GithubInstallation, User, WebhookDelivery
from repobouncer.server.settings import Settings

router = APIRouter(prefix="/api/v1", tags=["github"])
_DELIVERY = re.compile(r"^[A-Za-z0-9-]{8,80}$")
_GITHUB_URL = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?$")


class InstallationIn(BaseModel):
    installation_id: int = Field(gt=0)
    account_login: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_.-]+$")


class InstallationOut(BaseModel):
    installation_id: int
    account_login: str


class LinkIn(BaseModel):
    installation_id: int = Field(gt=0)


@router.post("/webhooks/github", status_code=202)
async def github_webhook(request: Request, db: Session = Depends(get_db),
                         settings: Settings = Depends(get_settings)) -> dict[str, str]:
    """Authenticated by HMAC signature only. The body is not parsed until the signature is verified."""
    if not settings.github_webhook_secret:
        raise HTTPException(503, "GitHub integration is not configured")
    body = await request.body()
    if not verify_signature(settings.github_webhook_secret, body, request.headers.get("x-hub-signature-256")):
        write_audit(db, request, None, "webhook_rejected", "github", "bad signature")
        raise HTTPException(401, "Invalid signature")
    event = request.headers.get("x-github-event", "")[:40]
    delivery = request.headers.get("x-github-delivery", "")
    if not _DELIVERY.match(delivery):
        raise HTTPException(400, "Missing or invalid delivery id")
    state = request.app.state
    # Check running jobs before the table: a job stores its id first and only then stops being "running".
    if delivery in state.deliveries_in_flight or db.scalar(
            select(WebhookDelivery.id).where(WebhookDelivery.delivery_id == delivery)) is not None:
        return {"status": "duplicate"}
    if event == "ping":
        remember_delivery(db, delivery, event)
        return {"status": "pong"}
    try:
        payload = json.loads(body)
        scan_request = parse_event(event, payload if isinstance(payload, dict) else {})
    except ValueError:
        remember_delivery(db, delivery, event)
        write_audit(db, request, None, "webhook_invalid", f"github:{event}")
        raise HTTPException(400, "Invalid payload") from None
    if scan_request is None:
        remember_delivery(db, delivery, event)
        return {"status": "ignored"}
    repo = find_repository(db, scan_request.full_name, scan_request.installation_id)
    if repo is None:
        # Repositories must be registered and linked first. Not remembered, so it can be redelivered after that.
        return {"status": "ignored"}
    write_audit(db, request, repo.owner_id, "webhook_scan_queued", f"repo:{repo.id}",
                f"{scan_request.kind} {scan_request.head_sha[:8]}")
    state.deliveries_in_flight.add(delivery)
    try:
        state.job_runner.submit(run_webhook_scan, state.session_factory, settings, state.github_client,
                                state.scanner_factory, scan_request, repo.id, delivery, state.deliveries_in_flight)
    except Exception:
        state.deliveries_in_flight.discard(delivery)
        raise
    return {"status": "queued"}


@router.get("/integrations/github/status")
def github_status(_admin: User = Depends(admin_user), settings: Settings = Depends(get_settings)) -> dict[str, bool]:
    return {"app_id_set": bool(settings.github_app_id), "private_key_set": bool(settings.github_private_key),
            "webhook_secret_set": bool(settings.github_webhook_secret)}


@router.post("/integrations/github/installations", response_model=InstallationOut, status_code=201)
def register_installation(body: InstallationIn, request: Request, admin: User = Depends(admin_user),
                          db: Session = Depends(get_db)) -> GithubInstallation:
    """Administrators vet which GitHub App installations this server will act on."""
    row = GithubInstallation(installation_id=body.installation_id, account_login=body.account_login, owner_id=admin.id)
    db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Installation already registered") from None
    write_audit(db, request, admin.id, "github_installation_registered", f"installation:{body.installation_id}",
                body.account_login)
    return row


@router.get("/integrations/github/installations", response_model=list[InstallationOut])
def list_installations(admin: User = Depends(admin_user), db: Session = Depends(get_db)) -> list[GithubInstallation]:
    return list(db.scalars(select(GithubInstallation).where(GithubInstallation.owner_id == admin.id)))


@router.put("/repos/{repo_id}/github", status_code=204)
def link_repo(repo_id: int, body: LinkIn, request: Request, user: User = Depends(current_user),
              db: Session = Depends(get_db)) -> None:
    """Link a registered repository to an installation. Only the installation's registrant may do so, which
    prevents one user from receiving another account's scan results by naming their repository."""
    repo = owned_repo(repo_id, user, db)
    inst = db.scalar(select(GithubInstallation).where(GithubInstallation.installation_id == body.installation_id,
                                                      GithubInstallation.owner_id == user.id))
    if inst is None:
        write_audit(db, request, user.id, "authz_denied", f"github-link:{body.installation_id}")
        raise HTTPException(404, "Installation not found")
    if not repo.url or not _GITHUB_URL.match(repo.url):
        raise HTTPException(422, "Repository URL must be https://github.com/<owner>/<name>")
    repo.provider = "github"
    repo.github_installation_id = inst.installation_id
    db.commit()
    write_audit(db, request, user.id, "github_repo_linked", f"repo:{repo.id}", f"installation:{inst.installation_id}")


@router.delete("/repos/{repo_id}/github", status_code=204)
def unlink_repo(repo_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> None:
    repo = owned_repo(repo_id, user, db)
    repo.github_installation_id = None
    db.commit()
    write_audit(db, request, user.id, "github_repo_unlinked", f"repo:{repo.id}")
