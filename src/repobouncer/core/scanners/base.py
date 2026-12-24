"""Scanner adapter interface."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.models import Finding, VulnerabilityCategory


class ScannerUnavailableError(RuntimeError):
    """The scanner cannot run (binary missing, not implemented yet, ...)."""


@dataclass(frozen=True)
class ScanContext:
    """Everything a scanner needs. ``root`` is a directory it may read, never execute from."""

    root: Path
    files: list[str]  # repo-relative POSIX paths, already filtered by exclusions
    config: RepoBouncerConfig
    timeout: float


class Scanner(ABC):
    """Adapter turning one external or native engine into normalized findings."""

    name: str
    category: VulnerabilityCategory
    install_hint: str = ""

    @abstractmethod
    def check_available(self) -> None:
        """Raise ScannerUnavailableError (with a helpful message) if it cannot run."""

    @abstractmethod
    def scan(self, ctx: ScanContext) -> list[Finding]:
        """Scan and return normalized findings with sensitive values already redacted."""


class PendingScanner(Scanner):
    """Placeholder for a scanner scheduled for a later phase.

    It never produces findings: it always reports itself unavailable, so a scan using it
    can never be mistaken for a clean result.
    """

    def __init__(self, name: str, category: VulnerabilityCategory, phase: int) -> None:
        self.name = name
        self.category = category
        self._phase = phase

    def check_available(self) -> None:
        raise ScannerUnavailableError(f"{self.name} is not implemented yet (planned: Phase {self._phase})")

    def scan(self, ctx: ScanContext) -> list[Finding]:
        self.check_available()
        return []
