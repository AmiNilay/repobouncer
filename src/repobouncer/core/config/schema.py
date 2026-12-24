from __future__ import annotations

from datetime import date

from pydantic import BaseModel, Field, model_validator

from repobouncer.core.models.severity import Severity


class PolicyConfig(BaseModel):
    """Rules determining whether a scan passes or blocks commits."""
    fail_on_severity: Severity = Field(
        default=Severity.HIGH,
        description="Minimum severity level that causes a non-zero exit code or commit rejection."
    )
    block_on_secrets: bool = Field(
        default=True,
        description="Always block if any confirmed secret is detected, regardless of severity."
    )
    block_on_critical_sast: bool = Field(
        default=True,
        description="Always block if critical code injection / vulnerabilities are detected."
    )
    max_allowed_findings: int = Field(
        default=0,
        description="Maximum number of findings allowed before failing. 0 means zero-tolerance for blocking findings."
    )


class ExclusionsConfig(BaseModel):
    """Configured paths, rules, and false-positive exemptions."""
    paths: list[str] = Field(
        default_factory=lambda: [
            ".git/**",
            "node_modules/**",
            ".venv/**",
            "venv/**",
            "__pycache__/**",
            "dist/**",
            "build/**",
            ".tox/**",
            ".mypy_cache/**",
            ".pytest_cache/**",
            ".ruff_cache/**",
            "site-packages/**",
            "*.min.js",
            "*.min.css",
            "test_fixtures/**",
            "tests/fixtures/**",
        ],
        description="Glob patterns of files and directories to ignore during scanning."
    )
    rules: list[str] = Field(
        default_factory=list,
        description="Rule IDs or CVE numbers to suppress (e.g. CVE-2023-9999, generic-api-key)."
    )
    ignore_fingerprints: list[str] = Field(
        default_factory=list,
        description="Specific finding fingerprints/IDs approved as exceptions by security audit."
    )


class ExceptionEntry(BaseModel):
    """An auditable exception. Requires a reason and approver; may expire."""
    finding_id: str | None = Field(default=None, description="Exact finding fingerprint (RS-XXXXXXXXXXXX).")
    rule_id: str | None = Field(default=None, description="Rule id, CVE/GHSA id or alias.")
    path: str | None = Field(default=None, description="Optional glob limiting where a rule exception applies.")
    reason: str = Field(min_length=10, description="Why this is acceptable (mandatory).")
    approved_by: str = Field(min_length=2, description="Who approved the exception (mandatory).")
    expires: date | None = Field(default=None, description="Date after which the exception stops applying.")

    @model_validator(mode="after")
    def _needs_target(self) -> ExceptionEntry:
        if not self.finding_id and not self.rule_id:
            raise ValueError("an exception needs 'finding_id' or 'rule_id'")
        return self


class ScannerConfig(BaseModel):
    """Toggles and options for individual scanner engines."""
    enable_secrets: bool = Field(
        default=True,
        description="Enable secret detection (Gitleaks + native entropy engine)."
    )
    enable_dependencies: bool = Field(
        default=True,
        description="Enable dependency vulnerability scanning (OSV-Scanner)."
    )
    enable_sast: bool = Field(
        default=True,
        description="Enable static application security testing (Semgrep + AST)."
    )
    enable_configuration: bool = Field(
        default=True,
        description="Enable configuration file scanning (Docker, CI workflows)."
    )
    enable_agents: bool = Field(
        default=True,
        description="Enable checks of AI coding tool and editor settings that run commands by themselves."
    )
    semgrep_rulesets: list[str] = Field(
        default_factory=lambda: ["p/python", "p/javascript", "p/typescript", "p/java", "p/security-audit"],
        description="Semgrep registry rule packs (p/<name> or r/<name> only).",
    )
    scanner_timeout_seconds: int = Field(
        default=120,
        description="Maximum seconds to allow any individual scanner to execute before timeout."
    )


class RepoBouncerConfig(BaseModel):
    """Root configuration for RepoBouncer."""
    version: str = "1"
    project_name: str = "RepoBouncer Project"
    policy: PolicyConfig = Field(default_factory=PolicyConfig)
    exclusions: ExclusionsConfig = Field(default_factory=ExclusionsConfig)
    scanners: ScannerConfig = Field(default_factory=ScannerConfig)
    exceptions: list[ExceptionEntry] = Field(default_factory=list)

    def is_path_excluded(self, file_path: str, is_dir: bool = False) -> bool:
        """Return True if a repo-relative path matches an exclusion pattern (gitignore-like semantics).

        * ``name/**`` with a bare directory name excludes that directory at ANY depth
          (``node_modules/**`` also excludes ``web/node_modules/x.js``);
        * ``a/b/**`` (contains a slash) is anchored at the repository root;
        * bare globs such as ``*.min.js`` match the file name at any depth;
        * other patterns are matched as path globs.
        """
        import fnmatch
        import posixpath

        path = file_path.replace("\\", "/")
        while path.startswith("./"):
            path = path[2:]
        parts = [p for p in path.split("/") if p]
        dir_parts = parts if is_dir else parts[:-1]
        basename = posixpath.basename(path)
        for raw in self.exclusions.paths:
            pat = raw.replace("\\", "/")
            if pat.endswith("/**"):
                prefix = pat[:-3]
                if "/" not in prefix:
                    if any(fnmatch.fnmatch(part, prefix) for part in dir_parts):
                        return True
                elif path == prefix or path.startswith(prefix + "/"):
                    return True
            if fnmatch.fnmatch(path, pat):
                return True
            if "/" not in pat and fnmatch.fnmatch(basename, pat):
                return True
        return False

    def is_rule_suppressed(self, rule_id: str) -> bool:
        """Check if a specific rule is in the suppression list."""
        return rule_id in self.exclusions.rules
