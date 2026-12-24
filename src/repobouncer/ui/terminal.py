"""Rich terminal rendering of scan reports."""
from __future__ import annotations

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from repobouncer.core.models import Finding, SecurityReport


def _render_finding(console: Console, f: Finding) -> None:
    kind = "confirmed" if f.confirmed else "potential"
    loc = f.file_path + (f":{f.line_number}" if f.line_number else "")
    lines = [
        f"[bold]Severity:[/] [{f.severity.color}]{f.severity.value}[/]  ({kind})   [bold]ID:[/] {f.finding_id}",
        f"[bold]File:[/] {escape(loc)}",
        f"[bold]Scanner:[/] {escape(f.scanner_name)}   [bold]Rule:[/] {escape(f.rule_id)}",
        f"[bold]Finding:[/] {escape(f.description)}",
    ]
    if f.evidence:
        lines.append(f"[bold]Evidence:[/] {escape(f.evidence)}")
    if f.remediation:
        lines.append(f"[bold]Action:[/] {escape(f.remediation)}")
    for link in f.reference_links:
        lines.append(f"[dim]{escape(link)}[/]")
    console.print(Panel("\n".join(lines), border_style=f.severity.color, expand=False))


def render_report(console: Console, report: SecurityReport) -> None:
    """Print findings, scanner status, summary and the policy decision."""
    s = report.summary
    secret_block = any(f.confirmed and f.category.value == "SECRET" for f in report.findings)
    if not report.policy_passed and secret_block:
        console.print("[bold red]REPOBOUNCER SECURITY ALERT[/]")

    for f in report.findings:
        _render_finding(console, f)

    table = Table(title="Scan summary", show_header=False)
    table.add_row("Target", escape(report.target_path) + (" (staged files)" if report.staged_only else " (Git history)" if report.history else ""))
    if report.history:
        table.add_row("Commits scanned", str(s.commits_scanned or 0))
    else:
        table.add_row("Files scanned", str(s.files_scanned))
    table.add_row(
        "Findings",
        f"{s.total_findings}  (critical {s.critical_count}, high {s.high_count}, "
        f"medium {s.medium_count}, low {s.low_count}, info {s.info_count})",
    )
    table.add_row("Scanners run", ", ".join(s.scanners_run) or "none")
    table.add_row("Duration", f"{s.duration_seconds:.2f}s")
    console.print(table)

    if report.exceptions_applied:
        console.print(f"[cyan]{len(report.exceptions_applied)} finding(s) suppressed by approved exceptions:[/]")
        for e in report.exceptions_applied:
            console.print(
                f"  - {escape(e['finding_id'])} {escape(e['rule_id'])} in {escape(e['file'])}: "
                f"{escape(e['reason'])} (approved by {escape(e['approved_by'])}, expires {escape(e['expires'])})"
            )
    for warning in report.exception_warnings:
        console.print(f"[yellow]WARNING[/] {escape(warning)}")

    for name, reason in s.scanners_failed.items():
        console.print(f"[yellow]SKIPPED[/] {escape(name)}: {escape(reason)}")
    if s.scanners_failed:
        console.print("[yellow]The scan is incomplete: results do not cover the skipped scanners.[/]")

    if report.policy_passed:
        note = " (no findings blocked, but the scan was incomplete)" if s.scanners_failed else ""
        console.print(f"[green]Policy: PASSED[/]{note}")
    else:
        console.print("[bold red]Policy: FAILED[/]")
        for reason in report.policy_failure_reasons:
            console.print(f"  - {escape(reason)}")
        if report.staged_only:
            console.print("[bold red]Commit blocked according to security policy.[/]")
