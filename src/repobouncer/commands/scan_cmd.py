"""`repobouncer scan`"""
from __future__ import annotations

from enum import Enum
from pathlib import Path

import typer

from repobouncer.commands.common import (
    EXIT_OK,
    EXIT_POLICY_FAILED,
    console,
    err_console,
    fail,
    load_config_at_ref_or_exit,
    load_config_or_exit,
)
from repobouncer.core.engine.orchestrator import run_history_scan, run_scan
from repobouncer.core.git.repo import GitError, find_repo_root
from repobouncer.core.models import SecurityReport
from repobouncer.core.reporting.html_report import render_html
from repobouncer.core.reporting.json_report import report_to_json, write_json_report
from repobouncer.core.reporting.sarif_report import render_sarif
from repobouncer.ui.terminal import render_report

LAST_SCAN = Path(".repobouncer") / "last-scan.json"


class OutputFormat(str, Enum):
    terminal = "terminal"
    json = "json"
    html = "html"
    sarif = "sarif"


def _select_modules(secrets: bool, dependencies: bool, code: bool, configuration: bool, agents: bool, cfg) -> list[str]:
    explicit = [
        m for m, on in
        (("secrets", secrets), ("dependencies", dependencies), ("code", code), ("configuration", configuration),
         ("agents", agents))
        if on
    ]
    if explicit:
        return explicit
    s = cfg.scanners
    return [
        m for m, on in (
            ("secrets", s.enable_secrets), ("dependencies", s.enable_dependencies),
            ("code", s.enable_sast), ("configuration", s.enable_configuration),
            ("agents", s.enable_agents),
        ) if on
    ]


def exit_code_for(report: SecurityReport) -> int:
    """0 = clean, 1 = policy failed, 2 = scan incomplete (a scanner could not run)."""
    if not report.policy_passed:
        return EXIT_POLICY_FAILED
    if report.summary.scanners_failed:
        return 2
    return EXIT_OK


def scan(
    path: Path = typer.Argument(Path("."), help="Directory to scan."),
    staged: bool = typer.Option(False, "--staged", help="Scan the staged (index) content of Git files."),
    history: bool = typer.Option(False, "--history", help="Look for secrets in all past commits instead of the current files."),
    secrets: bool = typer.Option(False, "--secrets", help="Run secret detection."),
    dependencies: bool = typer.Option(False, "--dependencies", help="Run dependency scanning."),
    code: bool = typer.Option(False, "--code", help="Run static code analysis."),
    configuration: bool = typer.Option(False, "--configuration", help="Run configuration scanning."),
    agents: bool = typer.Option(False, "--agents", help="Check AI coding tool and editor settings that run commands by themselves."),
    config: Path | None = typer.Option(None, "--config", help="Path to a RepoBouncer config file."),
    config_ref: str | None = typer.Option(None, "--config-ref", help="Read .repobouncer.yaml from this Git commit or branch instead of the scanned files. Use the base commit in CI."),
    fmt: OutputFormat = typer.Option(OutputFormat.terminal, "--format", help="Output format."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Also write the report to this file (HTML or SARIF if chosen with --format, otherwise JSON)."),
    no_evidence: bool = typer.Option(False, "--no-evidence", help="Omit code excerpts from HTML output."),
    no_save: bool = typer.Option(False, "--no-save", help="Do not save .repobouncer/last-scan.json."),
) -> None:
    """Scan a repository. Exit codes: 0 clean, 1 policy failed, 2 error or incomplete scan."""
    root = path.resolve()
    if not root.is_dir():
        raise fail(f"not a directory: {root}")
    if config is not None and config_ref is not None:
        raise fail("use --config or --config-ref, not both")
    if history and (staged or dependencies or code or configuration or agents):
        raise fail("--history only looks for secrets; do not combine it with --staged or another check")
    try:
        if staged or history:
            root = find_repo_root(root)
        cfg = load_config_or_exit(root, config) if config_ref is None else load_config_at_ref_or_exit(root, config_ref)
        if history:
            report = run_history_scan(root, cfg)
        else:
            modules = _select_modules(secrets, dependencies, code, configuration, agents, cfg)
            if not modules:
                raise fail("all scanner modules are disabled; nothing to scan")
            report = run_scan(root, cfg, modules, staged=staged)
    except GitError as err:
        raise fail(f"git: {err}") from err

    if fmt is OutputFormat.json:
        typer.echo(report_to_json(report))
    elif fmt is OutputFormat.html:
        if output is None:
            typer.echo(render_html(report, include_evidence=not no_evidence))
    elif fmt is OutputFormat.sarif and output is None:
        typer.echo(render_sarif(report))
    else:
        render_report(console, report)

    to_write = [p for p in (output, None if (no_save or staged or history) else root / LAST_SCAN) if p]
    for target in to_write:
        try:
            if fmt is OutputFormat.html and target == output:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(render_html(report, include_evidence=not no_evidence), encoding="utf-8")
            elif fmt is OutputFormat.sarif and target == output:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(render_sarif(report), encoding="utf-8")
            else:
                write_json_report(report, target)
        except OSError as err:
            err_console.print(f"[yellow]warning:[/] could not write {target}: {err}")

    raise typer.Exit(exit_code_for(report))
