"""Locate external scanner binaries."""
from __future__ import annotations

import os
import shutil
from pathlib import Path


def resolve_binary(name: str, env_var: str, explicit: str | None = None) -> str | None:
    """Return a path to ``name``: explicit arg, then env var override, then PATH."""
    candidate = explicit or os.environ.get(env_var)
    if candidate:
        return candidate if Path(candidate).is_file() else None
    return shutil.which(name)
