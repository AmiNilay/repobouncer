"""`reposhield init`"""
from __future__ import annotations

from pathlib import Path

import typer

from reposhield.commands.common import console, fail
from reposhield.core.config.loader import CONFIG_FILENAMES, save_default_config


def init(
    path: Path = typer.Argument(Path("."), help="Project directory to initialize."),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing configuration file."),
) -> None:
    """Create a default .reposhield.yaml in the project."""
    target = path.resolve()
    if not target.is_dir():
        raise fail(f"not a directory: {target}")
    existing = [n for n in CONFIG_FILENAMES if (target / n).exists()]
    if existing and not force:
        raise fail(f"{existing[0]} already exists (use --force to overwrite)")
    dest = save_default_config(target)
    console.print(f"[green]Created[/] {dest}")
    console.print("Next: run [bold]reposhield scan[/] and [bold]reposhield install-hooks[/].")
