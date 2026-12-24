from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from repobouncer.core.config.schema import RepoBouncerConfig

CONFIG_FILENAMES = [
    ".repobouncer.yaml",
    ".repobouncer.yml",
    "repobouncer.yaml",
    "repobouncer.yml",
    # Names from before the project was renamed. Ignoring them would silently drop someone's policy.
    ".reposhield.yaml",
    ".reposhield.yml",
    "reposhield.yaml",
    "reposhield.yml",
]


def find_config_file(start_path: Path | None = None) -> Path | None:
    """Traverse up the directory hierarchy looking for a RepoBouncer configuration file."""
    current = (start_path or Path.cwd()).resolve()

    for _ in range(25):  # Prevent infinite loop on edge cases
        for filename in CONFIG_FILENAMES:
            candidate = current / filename
            if candidate.is_file():
                return candidate
        if current.parent == current:
            break
        current = current.parent

    return None


def load_config(config_path: Path | None = None) -> RepoBouncerConfig:
    """Load configuration from file or return standard safe defaults."""
    target_path = config_path or find_config_file()

    if not target_path or not target_path.exists():
        return RepoBouncerConfig()

    try:
        with open(target_path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
            if not isinstance(data, dict):
                return RepoBouncerConfig()
            return RepoBouncerConfig.model_validate(data)
    except (yaml.YAMLError, ValidationError, OSError) as err:
        # In production security tooling, a malformed config should not silently pass
        raise ValueError(f"Failed to parse RepoBouncer configuration at '{target_path}': {err}") from err


def load_config_from_text(text: str) -> RepoBouncerConfig:
    """Parse configuration from a YAML string (used for policy fetched from a trusted Git ref)."""
    try:
        data = yaml.safe_load(text)
        if not isinstance(data, dict):
            return RepoBouncerConfig()
        return RepoBouncerConfig.model_validate(data)
    except (yaml.YAMLError, ValidationError) as err:
        raise ValueError(f"Invalid RepoBouncer configuration: {err}") from err


def generate_default_config_yaml() -> str:
    """Return an annotated, production-ready .repobouncer.yaml template."""
    return """# ====================================================================
# RepoBouncer Configuration (.repobouncer.yaml)
# Developer Security & Vulnerability Prevention Platform
# ====================================================================

version: "1"
project_name: "My Repository"

# Security Policy Configuration
policy:
  # Minimum severity that causes a non-zero exit code or blocks git commit
  # Options: CRITICAL, HIGH, MEDIUM, LOW, INFO
  fail_on_severity: HIGH

  # Always block commits if hardcoded secrets or credentials are discovered
  block_on_secrets: true

  # Block commits if critical code injection / vulnerabilities are detected
  block_on_critical_sast: true

  # Maximum findings tolerated before failing (0 = zero-tolerance)
  max_allowed_findings: 0

# Exclusion Rules & Exemption Policies
exclusions:
  # Paths to ignore during scanning
  paths:
    - ".git/**"
    - "node_modules/**"
    - ".venv/**"
    - "venv/**"
    - "__pycache__/**"
    - "dist/**"
    - "build/**"
    - ".tox/**"
    - ".mypy_cache/**"
    - ".pytest_cache/**"
    - ".ruff_cache/**"
    - "site-packages/**"
    - "*.min.js"
    - "*.min.css"
    - "test_fixtures/**"
    - "tests/fixtures/**"

  # Specific rule IDs to suppress (audited false positives)
  rules: []
    # - generic-api-key
    # - CVE-2023-XXXX

  # Specific finding fingerprints approved by security exceptions
  ignore_fingerprints: []

# Auditable exceptions: every entry needs a reason and an approver; expired ones stop applying.
# Match a single finding by its fingerprint, or a rule (CVE/GHSA/rule id) optionally limited to a path glob.
exceptions: []
  # - finding_id: RS-1A2B3C4D5E6F
  #   reason: "Test credential for the local mock server, rotated monthly"
  #   approved_by: "security-team"
  #   expires: 2027-03-31
  # - rule_id: CVE-2023-0001
  #   path: "legacy/requirements.txt"
  #   reason: "Not reachable: package used only in build tooling"
  #   approved_by: "jane.doe"

# Scanner Modules
scanners:
  enable_secrets: true         # Gitleaks & high-entropy secret detection
  enable_dependencies: true    # OSV-Scanner dependency vulnerability checks
  enable_sast: true            # Semgrep & static application security checks
  enable_configuration: true   # Dockerfile and CI workflow inspection
  enable_agents: true          # AI coding tool and editor settings that run commands by themselves
  # Semgrep registry packs (only p/<name> or r/<name> are accepted)
  semgrep_rulesets: ["p/python", "p/javascript", "p/typescript", "p/java", "p/security-audit"]
  scanner_timeout_seconds: 120  # Maximum seconds per scanner
"""


def save_default_config(target_dir: Path) -> Path:
    """Write default configuration file to target directory."""
    destination = target_dir / ".repobouncer.yaml"
    content = generate_default_config_yaml()
    destination.write_text(content, encoding="utf-8")
    return destination
