"""`repobouncer check`: is this project safe to open in an AI coding tool or editor?"""
from __future__ import annotations

from pathlib import Path

import typer
from rich.markup import escape

from repobouncer.commands.common import EXIT_OK, EXIT_POLICY_FAILED, console, fail
from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.orchestrator import run_scan
from repobouncer.core.models import Finding, Severity


def _printable(text: str) -> str:
    """File names come from the project and could contain terminal control codes."""
    return "".join(c if c.isprintable() else "?" for c in text)


def _show(f: Finding) -> None:
    where = f"{f.file_path}:{f.line_number}" if f.line_number else f.file_path
    label = "DANGER" if f.confirmed and f.severity >= Severity.HIGH else "REVIEW" if f.severity >= Severity.MEDIUM else "NOTE"
    color = {"DANGER": "red", "REVIEW": "yellow", "NOTE": "cyan"}[label]
    console.print(f"[bold {color}]{label:<7}[/]{escape(_printable(where))}", highlight=False, soft_wrap=True)
    console.print(f"       {escape(f.description)}", highlight=False, soft_wrap=True)
    if f.evidence:
        console.print(f"       [dim]>[/] {escape(f.evidence)}", highlight=False, soft_wrap=True)
    console.print(f"       {escape(f.remediation)}\n", style="dim", highlight=False, soft_wrap=True)


def check(
    path: Path = typer.Argument(Path("."), help="Project folder to check."),
) -> None:
    """Find out what a project would run on its own, before you open it in an AI tool or editor.

    Works offline and runs nothing from the project. Exit codes: 0 nothing to review, 1 review it first, 2 error.
    """
    root = path.resolve()
    if not root.is_dir():
        raise fail(f"not a directory: {root}")
    # The project's own settings are ignored on purpose: a hostile project would use them to excuse itself.
    cfg = RepoBouncerConfig()
    cfg.exclusions.paths = ["node_modules/**"]
    report = run_scan(root, cfg, ["agents"])
    if report.summary.scanners_failed:
        raise fail(f"the check did not finish: {'; '.join(report.summary.scanners_failed.values())}")
    for f in report.findings:
        _show(f)
    if any(f.confirmed and f.severity >= Severity.HIGH for f in report.findings):
        console.print("[bold red]Don't open this project yet.[/] It contains settings that are clearly dangerous.")
        raise typer.Exit(EXIT_POLICY_FAILED)
    if any(f.severity >= Severity.MEDIUM for f in report.findings):
        console.print("[bold yellow]Review this project first.[/] It can run commands or change settings by itself. "
                      "That is often legitimate, so check that you recognise everything above.")
        raise typer.Exit(EXIT_POLICY_FAILED)
    console.print("[green]No commands that run by themselves were found[/] in this project's AI tool and editor settings. "
                  "This doesn't prove the rest of its code is safe.")
    raise typer.Exit(EXIT_OK)
