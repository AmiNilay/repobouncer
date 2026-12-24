from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import AliasChoices, BaseModel, Field

from repobouncer import __version__
from repobouncer.core.models.category import VulnerabilityCategory
from repobouncer.core.models.finding import Finding
from repobouncer.core.models.severity import Severity


class ScanSummary(BaseModel):
    """Aggregate statistics for a scan execution."""
    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0

    secrets_count: int = 0
    sast_count: int = 0
    dependencies_count: int = 0
    configuration_count: int = 0

    files_scanned: int = 0
    commits_scanned: int | None = None  # set only by history scans
    scanners_run: list[str] = Field(default_factory=list)
    scanners_failed: dict[str, str] = Field(default_factory=dict)
    duration_seconds: float = 0.0

    @classmethod
    def from_findings(
        cls,
        findings: list[Finding],
        files_scanned: int = 0,
        scanners_run: list[str] | None = None,
        scanners_failed: dict[str, str] | None = None,
        duration_seconds: float = 0.0,
    ) -> ScanSummary:
        summary = cls(
            total_findings=len(findings),
            files_scanned=files_scanned,
            scanners_run=scanners_run or [],
            scanners_failed=scanners_failed or {},
            duration_seconds=duration_seconds,
        )

        for finding in findings:
            if finding.severity == Severity.CRITICAL:
                summary.critical_count += 1
            elif finding.severity == Severity.HIGH:
                summary.high_count += 1
            elif finding.severity == Severity.MEDIUM:
                summary.medium_count += 1
            elif finding.severity == Severity.LOW:
                summary.low_count += 1
            elif finding.severity == Severity.INFO:
                summary.info_count += 1

            if finding.category == VulnerabilityCategory.SECRET:
                summary.secrets_count += 1
            elif finding.category == VulnerabilityCategory.SAST:
                summary.sast_count += 1
            elif finding.category == VulnerabilityCategory.DEPENDENCY:
                summary.dependencies_count += 1
            elif finding.category == VulnerabilityCategory.CONFIGURATION:
                summary.configuration_count += 1

        return summary


class SecurityReport(BaseModel):
    """Full comprehensive security report for a repository scan."""
    scan_id: str = Field(
        default_factory=lambda: str(uuid.uuid4())[:8],
        description="Unique scan session identifier."
    )
    target_path: str = Field(
        description="Scanned target path or repository name."
    )
    commit_hash: str | None = None
    branch: str | None = None
    staged_only: bool = False
    history: bool = Field(default=False, description="True if past commits were scanned instead of current files.")
    findings: list[Finding] = Field(default_factory=list)
    summary: ScanSummary = Field(default_factory=ScanSummary)
    policy_passed: bool = True
    policy_failure_reasons: list[str] = Field(default_factory=list)
    exceptions_applied: list[dict[str, Any]] = Field(
        default_factory=list, description="Audit trail of findings suppressed by approved exceptions."
    )
    exception_warnings: list[str] = Field(default_factory=list)
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    repobouncer_version: str = Field(
        default=__version__,
        validation_alias=AliasChoices("repobouncer_version", "reposhield_version"),  # reports from v0.1.0
    )

    def filter_by_severity(self, min_severity: Severity) -> list[Finding]:
        """Filter findings that are at or above min_severity."""
        return [f for f in self.findings if f.severity >= min_severity]

    def to_dict(self) -> dict[str, Any]:
        """Full serializable dictionary."""
        return self.model_dump(mode="json")
