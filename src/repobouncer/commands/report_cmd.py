"""`repobouncer report`"""
from __future__ import annotations

from enum import Enum
from pathlib import Path

import typer

from repobouncer.commands.common import console, fail
from repobouncer.commands.scan_cmd import LAST_SCAN
from repobouncer.core.reporting.html_report import render_html
from repobouncer.core.reporting.json_report import (
    ReportFormatError,
    read_json_report,
    report_to_json,
)
from repobouncer.core.reporting.sarif_report import render_sarif
from repobouncer.ui.terminal import render_report


class ReportFormat(str, Enum):
    terminal = "terminal"
    json = "json"
    html = "html"
    sarif = "sarif"


def report(
    input_path: Path = typer.Option(LAST_SCAN, "--input", "-i", help="JSON report produced by `scan`."),
    fmt: ReportFormat = typer.Option(ReportFormat.terminal, "--format", help="Output format."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write to a file instead of stdout."),
    no_evidence: bool = typer.Option(False, "--no-evidence", help="Omit code excerpts (HTML only)."),
) -> None:
    """Render the most recent (or a given) scan result."""
    try:
        data = read_json_report(input_path)
    except ReportFormatError as err:
        raise fail(f"{err}. Run `repobouncer scan` first.") from err

    if fmt is ReportFormat.html:
        text = render_html(data, include_evidence=not no_evidence)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(text, encoding="utf-8")
            console.print(f"Wrote {output}")
        else:
            typer.echo(text)
    elif fmt in (ReportFormat.json, ReportFormat.sarif):
        text = report_to_json(data) if fmt is ReportFormat.json else render_sarif(data)
        if output:
            output.write_text(text + "\n", encoding="utf-8")
            console.print(f"Wrote {output}")
        else:
            typer.echo(text)
    else:
        if output:
            raise fail("--output is only supported with --format json, html or sarif")
        render_report(console, data)
