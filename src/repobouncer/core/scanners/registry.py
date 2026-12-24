"""Maps scan modules to scanner adapters."""
from __future__ import annotations

from repobouncer.core.scanners.agent_scan import AgentScanner
from repobouncer.core.scanners.base import Scanner
from repobouncer.core.scanners.config_scan import ConfigScanner
from repobouncer.core.scanners.gitleaks import GitleaksScanner
from repobouncer.core.scanners.osv import OsvScanner
from repobouncer.core.scanners.semgrep import SemgrepScanner

MODULES = ("secrets", "dependencies", "code", "configuration", "agents")


def get_scanners(modules: list[str]) -> list[Scanner]:
    """Return scanner adapters for the requested modules."""
    available: dict[str, Scanner] = {
        "secrets": GitleaksScanner(),
        "dependencies": OsvScanner(),
        "code": SemgrepScanner(),
        "configuration": ConfigScanner(),
        "agents": AgentScanner(),
    }
    unknown = [m for m in modules if m not in available]
    if unknown:
        raise ValueError(f"Unknown scan module(s): {', '.join(unknown)}")
    return [available[m] for m in modules]
