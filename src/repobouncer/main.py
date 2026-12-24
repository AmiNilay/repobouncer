"""RepoBouncer command-line entry point."""
from __future__ import annotations

import typer

from repobouncer import __version__
from repobouncer.commands.check_cmd import check
from repobouncer.commands.hooks_cmd import install_hooks, uninstall_hooks
from repobouncer.commands.init_cmd import init
from repobouncer.commands.report_cmd import report
from repobouncer.commands.scan_cmd import scan
from repobouncer.commands.server_cmd import serve, upload
from repobouncer.commands.setup_cmd import doctor, setup

app = typer.Typer(
    name="repobouncer",
    help="RepoBouncer: developer security & vulnerability prevention.",
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"repobouncer {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True,
        help="Show the installed version and exit.",
    ),
) -> None:
    """RepoBouncer CLI."""


app.command("setup")(setup)
app.command("doctor")(doctor)
app.command("init")(init)
app.command("scan")(scan)
app.command("check")(check)
app.command("report")(report)
app.command("install-hooks")(install_hooks)
app.command("uninstall-hooks")(uninstall_hooks)
app.command("serve")(serve)
app.command("upload")(upload)
