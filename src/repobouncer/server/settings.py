"""Server settings, read from environment variables (REPOBOUNCER_*)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    return default if raw is None else raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _read_secret(value_var: str, path_var: str) -> str:
    """A secret from an env var, or from a file whose path is in another env var (e.g. a mounted secret)."""
    if os.environ.get(value_var):
        return os.environ[value_var].replace("\\n", "\n")
    path = os.environ.get(path_var)
    if path:
        try:
            return Path(path).read_text(encoding="utf-8")
        except OSError:
            return ""
    return ""


@dataclass(frozen=True)
class Settings:
    database_url: str = "sqlite:///./repobouncer.db"
    allow_registration: bool = False  # the very first user can always register (becomes admin)
    cors_origins: tuple[str, ...] = ()
    session_hours: int = 12
    max_body_bytes: int = 10 * 1024 * 1024
    max_findings_per_scan: int = 5000
    trust_proxy: bool = False  # honor X-Forwarded-For only behind a proxy you control
    login_attempts_per_minute: int = 5
    requests_per_minute: int = 300
    uploads_per_minute: int = 30
    github_app_id: str = ""
    github_private_key: str = field(default="", repr=False)  # PEM; keep in a secret store, never in the DB
    github_webhook_secret: str = field(default="", repr=False)
    github_api_url: str = "https://api.github.com"
    public_base_url: str = ""  # used for links in check runs, e.g. https://repobouncer.example.com
    max_archive_bytes: int = 200 * 1024 * 1024
    max_archive_files: int = 20000
    job_workers: int = 2
    monitor_interval_hours: int = 0  # 0 = continuous monitoring off
    retain_scans_per_repo: int = 200  # 0 = keep everything
    dashboard_dir: str = ""  # path to the built dashboard (dashboard/dist); empty = API only
    token_encryption_key: str = field(default="", repr=False)  # used by Phase 11 (provider tokens)

    @classmethod
    def from_env(cls) -> Settings:
        origins = tuple(o.strip() for o in os.environ.get("REPOBOUNCER_CORS_ORIGINS", "").split(",") if o.strip())
        return cls(
            database_url=os.environ.get("REPOBOUNCER_DATABASE_URL", cls.database_url),
            allow_registration=_bool("REPOBOUNCER_ALLOW_REGISTRATION", False),
            cors_origins=origins,
            session_hours=_int("REPOBOUNCER_SESSION_HOURS", 12),
            max_body_bytes=_int("REPOBOUNCER_MAX_BODY_BYTES", 10 * 1024 * 1024),
            trust_proxy=_bool("REPOBOUNCER_TRUST_PROXY", False),
            login_attempts_per_minute=_int("REPOBOUNCER_LOGIN_ATTEMPTS_PER_MINUTE", 5),
            requests_per_minute=_int("REPOBOUNCER_REQUESTS_PER_MINUTE", 300),
            uploads_per_minute=_int("REPOBOUNCER_UPLOADS_PER_MINUTE", 30),
            github_app_id=os.environ.get("REPOBOUNCER_GITHUB_APP_ID", ""),
            github_private_key=_read_secret("REPOBOUNCER_GITHUB_PRIVATE_KEY", "REPOBOUNCER_GITHUB_PRIVATE_KEY_PATH"),
            github_webhook_secret=os.environ.get("REPOBOUNCER_GITHUB_WEBHOOK_SECRET", ""),
            github_api_url=os.environ.get("REPOBOUNCER_GITHUB_API_URL", "https://api.github.com").rstrip("/"),
            public_base_url=os.environ.get("REPOBOUNCER_PUBLIC_BASE_URL", "").rstrip("/"),
            max_archive_bytes=_int("REPOBOUNCER_MAX_ARCHIVE_BYTES", 200 * 1024 * 1024),
            max_archive_files=_int("REPOBOUNCER_MAX_ARCHIVE_FILES", 20000),
            job_workers=_int("REPOBOUNCER_JOB_WORKERS", 2),
            monitor_interval_hours=_int("REPOBOUNCER_MONITOR_INTERVAL_HOURS", 0),
            retain_scans_per_repo=_int("REPOBOUNCER_RETAIN_SCANS_PER_REPO", 200),
            dashboard_dir=os.environ.get("REPOBOUNCER_DASHBOARD_DIR", ""),
            token_encryption_key=os.environ.get("REPOBOUNCER_TOKEN_ENCRYPTION_KEY", ""),
        )
