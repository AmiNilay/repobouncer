"""Safe path handling: reject traversal and symlink escapes."""
from __future__ import annotations

from pathlib import Path, PurePosixPath


class UnsafePathError(ValueError):
    """Raised when a path would escape its root directory."""


def safe_relative_path(rel: str) -> PurePosixPath:
    """Validate a repo-relative POSIX path (no absolute, drive, or '..' parts)."""
    p = PurePosixPath(rel.replace("\\", "/"))
    if not p.parts or p.is_absolute() or ":" in p.parts[0] or any(part == ".." for part in p.parts):
        raise UnsafePathError(f"Unsafe path rejected: {rel!r}")
    return p


def resolve_inside(root: Path, rel: str) -> Path:
    """Join root and rel, ensuring the resolved result stays inside root."""
    candidate = (root / safe_relative_path(rel)).resolve()
    root_resolved = root.resolve()
    if root_resolved != candidate and root_resolved not in candidate.parents:
        raise UnsafePathError(f"Path escapes root: {rel!r}")
    return candidate
