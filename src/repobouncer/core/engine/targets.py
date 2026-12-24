"""Discover files to scan, honoring exclusions and never following symlinks."""
from __future__ import annotations

import os
from pathlib import Path

from repobouncer.core.config.schema import RepoBouncerConfig

ALWAYS_SKIP_DIRS = {".git", ".repobouncer"}


def collect_files(root: Path, config: RepoBouncerConfig) -> list[str]:
    """Return repo-relative POSIX paths of regular, non-excluded files under ``root``."""
    found: list[str] = []
    root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in ALWAYS_SKIP_DIRS
            and not os.path.islink(os.path.join(dirpath, d))
            and not config.is_path_excluded(f"{rel_dir}/{d}" if rel_dir else d, is_dir=True)
        )
        for name in sorted(filenames):
            if os.path.islink(os.path.join(dirpath, name)):
                continue
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if not config.is_path_excluded(rel):
                found.append(rel)
    return found
