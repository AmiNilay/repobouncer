from __future__ import annotations

from enum import Enum
from functools import total_ordering


@total_ordering
class Severity(str, Enum):
    """Normalized vulnerability severity levels.
    
    Supports ordering: CRITICAL > HIGH > MEDIUM > LOW > INFO.
    """
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def level(self) -> int:
        levels = {
            Severity.CRITICAL: 50,
            Severity.HIGH: 40,
            Severity.MEDIUM: 30,
            Severity.LOW: 20,
            Severity.INFO: 10,
        }
        return levels[self]

    def __lt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.level < other.level
        if isinstance(other, str):
            try:
                return self.level < Severity.from_string(other).level
            except ValueError:
                return NotImplemented
        return NotImplemented

    def __hash__(self) -> int:
        return hash(self.value)

    def __le__(self, other: object) -> bool:
        if isinstance(other, (Severity, str)):
            return self == other or self < other
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        if isinstance(other, (Severity, str)):
            return not self <= other
        return NotImplemented

    def __ge__(self, other: object) -> bool:
        if isinstance(other, (Severity, str)):
            return not self < other
        return NotImplemented

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.level == other.level
        if isinstance(other, str):
            try:
                return self.level == Severity.from_string(other).level
            except ValueError:
                return False
        return False

    @classmethod
    def from_string(cls, val: str | None) -> Severity:
        """Parse severity case-insensitively, defaulting to INFO if unknown."""
        if not val:
            return cls.INFO
        normalized = val.strip().upper()
        for member in cls:
            if member.value == normalized:
                return member
        # Common aliases from third-party tools
        aliases: dict[str, Severity] = {
            "ERROR": cls.HIGH,
            "WARNING": cls.MEDIUM,
            "WARN": cls.MEDIUM,
            "NOTE": cls.INFO,
            "NOTICE": cls.INFO,
            "MODERATE": cls.MEDIUM,
            "SEV1": cls.CRITICAL,
            "SEV2": cls.HIGH,
            "SEV3": cls.MEDIUM,
            "SEV4": cls.LOW,
            "SEV5": cls.INFO,
        }
        return aliases.get(normalized, cls.INFO)

    @property
    def color(self) -> str:
        """Rich terminal color tag."""
        colors = {
            Severity.CRITICAL: "bold red",
            Severity.HIGH: "red",
            Severity.MEDIUM: "yellow",
            Severity.LOW: "cyan",
            Severity.INFO: "blue",
        }
        return colors[self]

    @property
    def badge_color(self) -> str:
        """Hex color for HTML/dashboard badges."""
        badge_colors = {
            Severity.CRITICAL: "#dc2626",
            Severity.HIGH: "#ea580c",
            Severity.MEDIUM: "#ca8a04",
            Severity.LOW: "#2563eb",
            Severity.INFO: "#64748b",
        }
        return badge_colors[self]
