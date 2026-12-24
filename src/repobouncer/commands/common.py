"""Shared helpers for CLI commands."""
from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console

from repobouncer.core.config.loader import (
    CONFIG_FILENAMES,
    find_config_file,
    load_config,
    load_config_from_text,
)
from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.git.repo import GitError, find_repo_root, read_first_file_at

EXIT_OK = 0
EXIT_POLICY_FAILED = 1
EXIT_ERROR = 2

err_console = Console(stderr=True)
console = Console()


def fail(message: str) -> typer.Exit:
    """Print an error to stderr and return an Exit(2) for the caller to raise."""
    err_console.print(f"[bold red]error:[/] {message}", markup=True, highlight=False)
    return typer.Exit(EXIT_ERROR)


def load_config_or_exit(root: Path, explicit: Path | None) -> RepoBouncerConfig:
    """Load config from an explicit path or by searching upward from ``root``."""
    try:
        if explicit is not None:
            if not explicit.is_file():
                raise fail(f"config file not found: {explicit}")
            return load_config(explicit)
        return load_config(find_config_file(root))
    except ValueError as err:
        raise fail(str(err)) from err


def load_config_at_ref_or_exit(root: Path, ref: str) -> RepoBouncerConfig:
    """Load policy from a trusted Git commit, so the code being scanned cannot relax its own checks.

    Never falls back to the working tree. Safe defaults apply if that commit has no config file.
    """
    try:
        text = read_first_file_at(find_repo_root(root), ref, CONFIG_FILENAMES)
        return RepoBouncerConfig() if text is None else load_config_from_text(text)
    except (GitError, ValueError) as err:
        raise fail(f"cannot read policy from --config-ref: {err}") from err
