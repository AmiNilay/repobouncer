"""Request/response models with strict validation."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Literal
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, field_validator

_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
_REPO_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,198}$")


class Credentials(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(min_length=1, max_length=256)

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        v = v.strip().lower()
        if not _EMAIL.match(v):
            raise ValueError("invalid email address")
        return v


class TokenOut(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_at: datetime | None


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: str
    is_admin: bool


class TokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    expires_in_days: int | None = Field(default=90, ge=1, le=365)


class TokenInfo(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    name: str
    kind: str
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked: bool


class TokenCreated(TokenInfo):
    token: str  # shown exactly once


class RepoCreate(BaseModel):
    name: str = Field(max_length=200)
    url: str | None = Field(default=None, max_length=500)
    provider: Literal["local", "github", "gitlab", "bitbucket"] = "local"
    default_branch: str | None = Field(default=None, max_length=200)

    @field_validator("name")
    @classmethod
    def _name(cls, v: str) -> str:
        if not _REPO_NAME.match(v) or ".." in v:
            raise ValueError("name must be letters, digits, '.', '_', '-', '/' and must not contain '..'")
        return v

    @field_validator("url")
    @classmethod
    def _url(cls, v: str | None) -> str | None:
        if v is None or v == "":
            return None
        parsed = urlparse(v)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password                 or any(c.isspace() for c in v):
            raise ValueError("url must be an https:// URL without embedded credentials")
        return v


class RepoOut(BaseModel):
    id: int
    name: str
    url: str | None
    provider: str
    default_branch: str | None
    created_at: datetime
    last_scanned_at: datetime | None
    status: Literal["unscanned", "passing", "failing"]
    total_findings: int
    critical_count: int
    high_count: int


class ScanSummaryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    repo_id: int
    created_at: datetime
    commit_hash: str | None
    branch: str | None
    staged_only: bool
    policy_passed: bool
    scanners_run: list[str]
    scanners_failed: dict[str, str]
    duration_seconds: float
    files_scanned: int
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    info_count: int
    new_findings: int | None = None
    resolved_findings: int | None = None


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    fingerprint: str
    scanner: str
    category: str
    severity: str
    file_path: str
    line_number: int | None
    rule_id: str
    description: str
    evidence: str
    remediation: str
    reference_links: list[str]
    confirmed: bool
    detected_at: datetime


class ScanDetailOut(ScanSummaryOut):
    findings: list[FindingOut]
    findings_total: int


class ScanDiffOut(BaseModel):
    scan_id: int
    previous_scan_id: int | None
    new: list[FindingOut]
    resolved: list[FindingOut]
    unchanged_count: int
    status_change: Literal["none", "improved", "degraded", "first_scan"]


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    ts: datetime
    user_id: int | None
    action: str
    target: str
    ip: str
    detail: str
