from __future__ import annotations

from enum import Enum


class VulnerabilityCategory(str, Enum):
    """Categorization of findings detected across all engines."""
    SECRET = "SECRET"
    SAST = "SAST"
    DEPENDENCY = "DEPENDENCY"
    CONFIGURATION = "CONFIGURATION"

    @classmethod
    def from_string(cls, val: str | None) -> VulnerabilityCategory:
        if not val:
            return cls.SAST
        normalized = val.strip().upper()
        for member in cls:
            if member.value == normalized:
                return member
        # Fallbacks for external scanner names
        if "SECRET" in normalized or "CREDENTIAL" in normalized or "KEY" in normalized:
            return cls.SECRET
        if "DEP" in normalized or "PACKAGE" in normalized or "SCA" in normalized:
            return cls.DEPENDENCY
        if "CONFIG" in normalized or "DOCKER" in normalized or "WORKFLOW" in normalized:
            return cls.CONFIGURATION
        return cls.SAST
