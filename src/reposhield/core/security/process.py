"""Safe subprocess execution: argument lists only, never a shell."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path


class CommandError(RuntimeError):
    """A subprocess failed to start or timed out."""


def run_command(
    args: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = 60.0,
    input_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run a command without a shell. Output is returned as bytes; callers decode."""
    try:
        return subprocess.run(
            args,
            cwd=str(cwd) if cwd else None,
            input=input_bytes,
            capture_output=True,
            timeout=timeout,
            shell=False,
            env={**os.environ, **env} if env else None,
            check=False,
        )
    except subprocess.TimeoutExpired as err:
        raise CommandError(f"{args[0]} timed out after {timeout:.0f}s") from err
    except OSError as err:
        raise CommandError(f"could not run {args[0]}: {err}") from err
