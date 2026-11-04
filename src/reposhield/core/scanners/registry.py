"""Maps scan modules to scanner adapters."""
from __future__ import annotations

from reposhield.core.models import VulnerabilityCategory
from reposhield.core.scanners.base import PendingScanner, Scanner
from reposhield.core.scanners.gitleaks import GitleaksScanner

MODULES = ("secrets", "dependencies", "code", "configuration")


def get_scanners(modules: list[str]) -> list[Scanner]:
    """Return scanner adapters for the requested modules."""
    available: dict[str, Scanner] = {
        "secrets": GitleaksScanner(),
        "dependencies": PendingScanner("osv-scanner", VulnerabilityCategory.DEPENDENCY, 4),
        "code": PendingScanner("semgrep", VulnerabilityCategory.SAST, 5),
        "configuration": PendingScanner("config-scanner", VulnerabilityCategory.CONFIGURATION, 5),
    }
    unknown = [m for m in modules if m not in available]
    if unknown:
        raise ValueError(f"Unknown scan module(s): {', '.join(unknown)}")
    return [available[m] for m in modules]
