"""Locate external scanner binaries."""
from __future__ import annotations

import os
from pathlib import Path

from repobouncer.core.scanners.toolbox import installed_copy
from repobouncer.core.security.process import find_program


def resolve_binary(name: str, env_var: str, explicit: str | None = None) -> str | None:
    """Return an absolute path to ``name``.

    Order: explicit arg, env var override, the copy installed by `repobouncer setup`, then PATH.
    """
    candidate = explicit or os.environ.get(env_var)
    if candidate:
        return str(Path(candidate).absolute()) if Path(candidate).is_file() else None
    return installed_copy(name) or find_program(name)
