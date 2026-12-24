"""Shared test helpers: fake scanners and a throwaway git repo."""
from __future__ import annotations

import subprocess
from pathlib import Path

from repobouncer.core.models import Finding, Severity, VulnerabilityCategory
from repobouncer.core.scanners.base import ScanContext, Scanner, ScannerUnavailableError


class FakeScanner(Scanner):
    """Emits a fixed list of findings; optionally unavailable or crashing."""

    def __init__(self, name="fake", findings=None, *, unavailable=False, crash=False,
                 category=VulnerabilityCategory.SECRET):
        self.name = name
        self.category = category
        self._findings = findings or []
        self._unavailable = unavailable
        self._crash = crash
        self.seen_files: list[str] = []
        self.seen_content: dict[str, str] = {}

    def check_available(self) -> None:
        if self._unavailable:
            raise ScannerUnavailableError(f"{self.name} not installed")

    def scan(self, ctx: ScanContext) -> list[Finding]:
        if self._crash:
            raise RuntimeError("boom")
        self.seen_files = list(ctx.files)
        for rel in ctx.files:
            self.seen_content[rel] = (ctx.root / rel).read_text(encoding="utf-8", errors="replace")
        return list(self._findings)


def make_finding(severity=Severity.CRITICAL, category=VulnerabilityCategory.SECRET, *,
                 confirmed=True, path="config.py", line=15, rule="fake-key") -> Finding:
    return Finding(scanner_name="fake", category=category, severity=severity, file_path=path,
                   line_number=line, rule_id=rule, description="Potential hardcoded API credential.",
                   evidence="API_KEY = 'ab********yz'", confirmed=confirmed)


def git(cwd: Path, *args: str) -> str:
    out = subprocess.run(
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],
        cwd=cwd, capture_output=True, text=True, check=True,
    )
    return out.stdout


def init_repo(path: Path) -> Path:
    git(path, "init", "-q")
    return path
