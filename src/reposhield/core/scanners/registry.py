"""Maps scan modules to scanner adapters."""
from __future__ import annotations

from reposhield.core.scanners.base import Scanner
from reposhield.core.scanners.config_scan import ConfigScanner
from reposhield.core.scanners.gitleaks import GitleaksScanner
from reposhield.core.scanners.osv import OsvScanner
from reposhield.core.scanners.semgrep import SemgrepScanner

MODULES = ("secrets", "dependencies", "code", "configuration")


def get_scanners(modules: list[str]) -> list[Scanner]:
    """Return scanner adapters for the requested modules."""
    available: dict[str, Scanner] = {
        "secrets": GitleaksScanner(),
        "dependencies": OsvScanner(),
        "code": SemgrepScanner(),
        "configuration": ConfigScanner(),
    }
    unknown = [m for m in modules if m not in available]
    if unknown:
        raise ValueError(f"Unknown scan module(s): {', '.join(unknown)}")
    return [available[m] for m in modules]
