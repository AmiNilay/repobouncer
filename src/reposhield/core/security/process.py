"""Safe subprocess execution: argument lists only, never a shell."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


class CommandError(RuntimeError):
    """A subprocess failed to start or timed out."""


def find_program(name: str) -> str | None:
    """Absolute path of ``name`` on PATH, or None. The current directory is never searched.

    On Windows, both ``shutil.which`` and process creation look in the current directory first, so a
    scanned repository containing a ``git.exe`` or ``gitleaks.exe`` could get its own code executed.
    """
    suffixes = [""]
    if sys.platform == "win32":
        suffixes = [s for s in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if s]
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if not os.path.isabs(folder):  # "", "." and other entries relative to the current directory
            continue
        for suffix in suffixes:
            candidate = os.path.join(folder, name + suffix)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
    return None


def run_command(
    args: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = 60.0,
    input_bytes: bytes | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run a command without a shell. Output is returned as bytes; callers decode."""
    program = args[0] if os.path.isabs(args[0]) else find_program(args[0])
    if program is None:
        raise CommandError(f"could not run {args[0]}: not found on PATH")
    try:
        return subprocess.run(
            [program, *args[1:]],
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
