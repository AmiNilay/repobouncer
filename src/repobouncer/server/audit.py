"""Audit logging. Never records secrets: free text is redacted and truncated."""
from __future__ import annotations

import logging

from fastapi import Request
from sqlalchemy.orm import Session

from repobouncer.core.security.redaction import redact_text
from repobouncer.server.models import AuditLog

logger = logging.getLogger("repobouncer.server.audit")


class RedactingFilter(logging.Filter):
    """Scrub well-known secret shapes from every log record on the server loggers."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact_text(str(record.getMessage()))
        record.args = ()
        return True


def _ip(request: Request) -> str:
    from repobouncer.server.deps import client_ip

    return client_ip(request)


def write_audit(
    db: Session, request: Request, user_id: int | None, action: str, target: str = "", detail: str = ""
) -> None:
    """Persist an audit event immediately (so failures are recorded even if the request aborts)."""
    entry = AuditLog(
        user_id=user_id, action=action[:60], target=redact_text(target)[:200],
        ip=_ip(request), detail=redact_text(detail)[:600],
    )
    db.add(entry)
    db.commit()
    logger.info("audit action=%s user=%s target=%s ip=%s", action, user_id, target[:80], entry.ip)
