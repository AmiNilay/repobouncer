"""`repobouncer install-hooks`"""
from __future__ import annotations

from pathlib import Path

import typer

from repobouncer.commands.common import console, fail
from repobouncer.core.git.repo import (
    GitError,
    find_repo_root,
    install_pre_commit_hook,
    uninstall_pre_commit_hook,
)


def install_hooks(
    path: Path = typer.Argument(Path("."), help="Any directory inside the Git repository."),
    force: bool = typer.Option(False, "--force", help="Replace an existing pre-commit hook."),
) -> None:
    """Install a Git pre-commit hook that scans staged files."""
    try:
        root = find_repo_root(path.resolve())
        hook = install_pre_commit_hook(root, force=force)
    except GitError as err:
        raise fail(str(err)) from err
    console.print(f"[green]Installed[/] pre-commit hook at {hook}")
    console.print(
        "[yellow]Note:[/] hooks can be bypassed (`git commit --no-verify`). "
        "Add a server-side CI check for stronger enforcement."
    )


def uninstall_hooks(
    path: Path = typer.Argument(Path("."), help="Any directory inside the Git repository."),
) -> None:
    """Remove the RepoBouncer pre-commit hook (only if RepoBouncer installed it)."""
    try:
        removed = uninstall_pre_commit_hook(find_repo_root(path.resolve()))
    except GitError as err:
        raise fail(str(err)) from err
    if removed:
        console.print("[green]Removed[/] the RepoBouncer pre-commit hook.")
    else:
        console.print("No pre-commit hook installed.")
