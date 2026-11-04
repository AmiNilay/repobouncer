"""`reposhield serve` and `reposhield upload`."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path

import typer

from reposhield.commands.common import console, fail
from reposhield.commands.scan_cmd import LAST_SCAN
from reposhield.core.reporting.json_report import ReportFormatError, read_json_report


def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (default: localhost only)."),
    port: int = typer.Option(8000, "--port", min=1, max=65535),
    docs: bool = typer.Option(False, "--docs", help="Expose interactive API docs (development only)."),
) -> None:
    """Run the RepoShield API server (requires `pip install reposhield[server]`)."""
    try:
        import uvicorn

        from reposhield.server.app import create_app
    except ImportError as err:
        raise fail("the server extra is not installed: pip install 'reposhield[server]'") from err
    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print("[yellow]Warning:[/] binding to a non-local address; put the API behind TLS and a reverse proxy.")
    uvicorn.run(create_app(enable_docs=docs), host=host, port=port, log_level="info")


def upload(
    repo_id: int = typer.Option(..., "--repo-id", help="Repository id on the server."),
    server: str = typer.Option("http://127.0.0.1:8000", "--server", help="Server base URL."),
    input_path: Path = typer.Option(LAST_SCAN, "--input", "-i", help="JSON report produced by `scan`."),
) -> None:
    """Upload a scan report. The API token is read from REPOSHIELD_TOKEN (never from the command line)."""
    token = os.environ.get("REPOSHIELD_TOKEN", "")
    if not token:
        raise fail("set REPOSHIELD_TOKEN to an API token created on the server")
    if not server.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        raise fail("refusing to send a token over plain http to a non-local server; use https://")
    try:
        data = read_json_report(input_path).to_dict()
    except ReportFormatError as err:
        raise fail(f"{err}. Run `reposhield scan` first.") from err
    req = urllib.request.Request(
        f"{server.rstrip('/')}/api/v1/repos/{repo_id}/scans",
        data=json.dumps(data).encode(), method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read())
    except urllib.error.HTTPError as err:
        raise fail(f"server rejected the upload: HTTP {err.code}") from err
    except (urllib.error.URLError, OSError, ValueError) as err:
        raise fail(f"could not reach the server: {err}") from err
    console.print(
        f"[green]Uploaded[/] scan {result['id']}: {result['total_findings']} findings "
        f"({result['new_findings']} new, {result['resolved_findings']} resolved)"
    )
