"""`repobouncer setup` and `repobouncer doctor`."""
from __future__ import annotations

import os
from pathlib import Path

import typer
from rich.markup import escape

from repobouncer.commands.common import EXIT_ERROR, console
from repobouncer.core.config.loader import find_config_file, load_config
from repobouncer.core.git.repo import GitError, find_repo_root, has_repobouncer_hook
from repobouncer.core.scanners import gitleaks, osv, semgrep, toolbox
from repobouncer.core.scanners.binaries import resolve_binary
from repobouncer.core.security.process import CommandError, find_program, run_command

_SCANNERS = {
    "gitleaks": ("finds secrets", gitleaks.ENV_BINARY),
    "osv-scanner": ("finds vulnerable packages", osv.ENV_BINARY),
    "semgrep": ("finds risky code", semgrep.ENV_BINARY),
}


def _line(label: str, color: str, text: str, fix: str = "") -> None:
    console.print(f"[{color}]{label:<8}[/]{escape(text)}", highlight=False, soft_wrap=True)
    if fix:
        console.print(f"        Fix: {escape(fix)}", highlight=False, soft_wrap=True)


def _check_scanner(name: str) -> tuple[str | None, str]:
    """Return (path if it works, description)."""
    env_var = _SCANNERS[name][1]
    program = resolve_binary(name, env_var)
    if program is None:
        override = os.environ.get(env_var)
        return None, f"{env_var} points to a file that does not exist: {override}" if override else "not installed"
    try:
        return program, f"{toolbox.tool_version(name, program)}  {program}"
    except toolbox.ToolError as err:
        return None, f"{program}: {err}"


def _scanner_fix(name: str) -> str:
    env_var = _SCANNERS[name][1]
    if os.environ.get(env_var):
        return f"correct or remove the {env_var} environment variable, then run `repobouncer setup`"
    return "run `repobouncer setup`"


def setup(
    force: bool = typer.Option(
        False, "--force", help="Install RepoBouncer's own copies even if working scanners are already installed."),
) -> None:
    """Download and install the scanners RepoBouncer needs. Working ones you already have are kept."""
    console.print(f"Scanners are installed in {escape(str(toolbox.tools_dir()))}", highlight=False, soft_wrap=True)
    failed = False
    for name, (purpose, env_var) in _SCANNERS.items():
        if os.environ.get(env_var):  # an override always wins, so installing a copy would change nothing
            program, detail = _check_scanner(name)
            _line("OK" if program else "FAILED", "green" if program else "red", f"{name} {detail}",
                  "" if program else _scanner_fix(name))
            failed |= program is None
            continue
        if not force:
            program, detail = _check_scanner(name)
            if program:
                _line("OK", "green", f"{name} {detail}")
                continue
        try:
            with console.status(f"Installing {name} {toolbox.VERSIONS[name]} ({purpose})..."):
                toolbox.install_tool(name)
        except toolbox.ToolError as err:
            _line("FAILED", "red", f"{name}: {err}")
            failed = True
        else:
            _line("ADDED", "green", f"{name} {toolbox.VERSIONS[name]}")
    if failed:
        console.print("\nSome scanners are missing, so scans will be incomplete. Fix the problem and run "
                      "[bold]repobouncer setup[/] again.")
        raise typer.Exit(EXIT_ERROR)
    console.print("\nReady. Next: open your project folder and run [bold]repobouncer scan[/].")


def doctor(
    path: Path = typer.Argument(Path("."), help="Project to check."),
) -> None:
    """Check that everything RepoBouncer needs is installed and working. Changes nothing."""
    problems = 0
    try:
        version = run_command(["git", "--version"], timeout=30).stdout.decode("utf-8", "replace").strip()
        _line("OK", "green", version)
    except CommandError:
        _line("MISSING", "red", "Git is not installed", "install it from https://git-scm.com/downloads")
        problems += 1
    for name, (purpose, _) in _SCANNERS.items():
        program, detail = _check_scanner(name)
        if program:
            _line("OK", "green", f"{name} {detail}")
        else:
            _line("MISSING", "red", f"{name} ({purpose}): {detail}", _scanner_fix(name))
            problems += 1

    target = path.resolve()
    try:
        config = find_config_file(target)
        load_config(config)
        _line("OK" if config else "NOTE", "green" if config else "yellow",
              f"settings: {config}" if config else "no settings file, so safe defaults apply (`repobouncer init` adds one)")
    except ValueError as err:
        _line("PROBLEM", "red", f"settings: {err}", "correct the file")
        problems += 1
    try:
        hooked = has_repobouncer_hook(find_repo_root(target))
    except (GitError, OSError):
        _line("NOTE", "yellow", f"{target} is not a Git repository, so commits cannot be checked")
    else:
        if not hooked:
            _line("NOTE", "yellow", "commits are not checked automatically (`repobouncer install-hooks` turns this on)")
        elif find_program("repobouncer") is None:
            _line("PROBLEM", "red", "the commit check is on, but it cannot find repobouncer, so commits will be refused",
                  "run `pipx ensurepath`, then open a new terminal")
            problems += 1
        else:
            _line("OK", "green", "commits are checked automatically")
    if problems:
        console.print(f"\n[red]{problems} problem{'s' if problems > 1 else ''} to fix.[/]", highlight=False)
        raise typer.Exit(EXIT_ERROR)
    console.print("\n[green]Everything needed is working.[/]")
