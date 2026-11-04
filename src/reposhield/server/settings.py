"""Server settings, read from environment variables (REPOSHIELD_*)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    return default if raw is None else raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    database_url: str = "sqlite:///./reposhield.db"
    allow_registration: bool = False  # the very first user can always register (becomes admin)
    cors_origins: tuple[str, ...] = ()
    session_hours: int = 12
    max_body_bytes: int = 10 * 1024 * 1024
    max_findings_per_scan: int = 5000
    trust_proxy: bool = False  # honor X-Forwarded-For only behind a proxy you control
    login_attempts_per_minute: int = 5
    requests_per_minute: int = 300
    uploads_per_minute: int = 30
    dashboard_dir: str = ""  # path to the built dashboard (dashboard/dist); empty = API only
    token_encryption_key: str = field(default="", repr=False)  # used by Phase 11 (provider tokens)

    @classmethod
    def from_env(cls) -> Settings:
        origins = tuple(o.strip() for o in os.environ.get("REPOSHIELD_CORS_ORIGINS", "").split(",") if o.strip())
        return cls(
            database_url=os.environ.get("REPOSHIELD_DATABASE_URL", cls.database_url),
            allow_registration=_bool("REPOSHIELD_ALLOW_REGISTRATION", False),
            cors_origins=origins,
            session_hours=_int("REPOSHIELD_SESSION_HOURS", 12),
            max_body_bytes=_int("REPOSHIELD_MAX_BODY_BYTES", 10 * 1024 * 1024),
            trust_proxy=_bool("REPOSHIELD_TRUST_PROXY", False),
            login_attempts_per_minute=_int("REPOSHIELD_LOGIN_ATTEMPTS_PER_MINUTE", 5),
            requests_per_minute=_int("REPOSHIELD_REQUESTS_PER_MINUTE", 300),
            uploads_per_minute=_int("REPOSHIELD_UPLOADS_PER_MINUTE", 30),
            dashboard_dir=os.environ.get("REPOSHIELD_DASHBOARD_DIR", ""),
            token_encryption_key=os.environ.get("REPOSHIELD_TOKEN_ENCRYPTION_KEY", ""),
        )
