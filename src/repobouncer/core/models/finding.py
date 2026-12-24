from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

from repobouncer.core.models.category import VulnerabilityCategory
from repobouncer.core.models.severity import Severity


class Finding(BaseModel):
    """Normalized security finding produced by any RepoBouncer scanning module."""

    finding_id: str = Field(
        default="",
        description="Unique deterministic identifier derived from finding attributes."
    )
    scanner_name: str = Field(
        description="Name of the scanner engine that generated this finding (e.g. gitleaks, semgrep, osv-scanner)."
    )
    category: VulnerabilityCategory = Field(
        description="Category: SECRET, SAST, DEPENDENCY, or CONFIGURATION."
    )
    severity: Severity = Field(
        description="Standardized severity: CRITICAL, HIGH, MEDIUM, LOW, or INFO."
    )
    file_path: str = Field(
        description="Path of the affected file relative to the repository root."
    )
    line_number: int | None = Field(
        default=None,
        description="1-based line number where the finding was identified."
    )
    column_number: int | None = Field(
        default=None,
        description="1-based column number if available."
    )
    rule_id: str = Field(
        default="GENERIC",
        description="Identifier of the specific rule or vulnerability (e.g., CVE-2023-1234, generic-api-key)."
    )
    description: str = Field(
        description="Clear explanation of the detected security risk."
    )
    evidence: str = Field(
        default="",
        description="Code snippet or context with sensitive secrets strictly redacted."
    )
    remediation: str = Field(
        default="",
        description="Actionable advice for fixing or mitigating the vulnerability."
    )
    reference_links: list[str] = Field(
        default_factory=list,
        description="Relevant advisory URLs, documentation, or CVE links."
    )
    confirmed: bool = Field(
        default=True,
        description="Whether this finding is verified high-confidence (True) vs heuristic/potential (False)."
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
        description="UTC timestamp when the finding was detected."
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Scanner-specific extra properties (e.g. package name, fixed versions, commit hash)."
    )

    def model_post_init(self, __context: Any) -> None:
        if not self.finding_id:
            # Deterministic fingerprint based on rule, file, line, and description
            fingerprint_input = (
                f"{self.scanner_name}:{self.rule_id}:{self.file_path}:"
                f"{self.line_number or 0}:{self.description.strip()}"
            )
            self.finding_id = f"RS-{hashlib.sha256(fingerprint_input.encode('utf-8')).hexdigest()[:12].upper()}"

    def to_summary_dict(self) -> dict[str, Any]:
        """Convert finding into lightweight dictionary for reporting."""
        return {
            "id": self.finding_id,
            "scanner": self.scanner_name,
            "category": self.category.value,
            "severity": self.severity.value,
            "file": self.file_path,
            "line": self.line_number,
            "rule": self.rule_id,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "confirmed": self.confirmed,
            "references": self.reference_links,
            "timestamp": self.timestamp.isoformat(),
        }
