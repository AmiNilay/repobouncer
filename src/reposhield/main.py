"""RepoShield command-line entry point."""
from __future__ import annotations

import typer

from reposhield import __version__
from reposhield.commands.hooks_cmd import install_hooks, uninstall_hooks
from reposhield.commands.init_cmd import init
from reposhield.commands.report_cmd import report
from reposhield.commands.scan_cmd import scan
from reposhield.commands.server_cmd import serve, upload
from reposhield.commands.setup_cmd import doctor, setup

app = typer.Typer(
    name="reposhield",
    help="RepoShield: developer security & vulnerability prevention.",
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"reposhield {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True,
        help="Show the installed version and exit.",
    ),
) -> None:
    """RepoShield CLI."""


app.command("setup")(setup)
app.command("doctor")(doctor)
app.command("init")(init)
app.command("scan")(scan)
app.command("report")(report)
app.command("install-hooks")(install_hooks)
app.command("uninstall-hooks")(uninstall_hooks)
app.command("serve")(serve)
app.command("upload")(upload)
