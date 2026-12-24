"""Locate external scanner binaries."""
from __future__ import annotations

import os
from pathlib import Path

from reposhield.core.security.process import find_program


def resolve_binary(name: str, env_var: str, explicit: str | None = None) -> str | None:
    """Return an absolute path to ``name``: explicit arg, then env var override, then PATH."""
    candidate = explicit or os.environ.get(env_var)
    if candidate:
        return str(Path(candidate).absolute()) if Path(candidate).is_file() else None
    return find_program(name)
