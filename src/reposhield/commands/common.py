"""Shared helpers for CLI commands."""
from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console

from reposhield.core.config.loader import find_config_file, load_config
from reposhield.core.config.schema import RepoShieldConfig

EXIT_OK = 0
EXIT_POLICY_FAILED = 1
EXIT_ERROR = 2

err_console = Console(stderr=True)
console = Console()


def fail(message: str) -> typer.Exit:
    """Print an error to stderr and return an Exit(2) for the caller to raise."""
    err_console.print(f"[bold red]error:[/] {message}", markup=True, highlight=False)
    return typer.Exit(EXIT_ERROR)


def load_config_or_exit(root: Path, explicit: Path | None) -> RepoShieldConfig:
    """Load config from an explicit path or by searching upward from ``root``."""
    try:
        if explicit is not None:
            if not explicit.is_file():
                raise fail(f"config file not found: {explicit}")
            return load_config(explicit)
        return load_config(find_config_file(root))
    except ValueError as err:
        raise fail(str(err)) from err
