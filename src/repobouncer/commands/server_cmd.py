"""`repobouncer serve` and `repobouncer upload`."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

import typer
from rich.markup import escape

from repobouncer.commands.common import console, fail
from repobouncer.commands.scan_cmd import LAST_SCAN
from repobouncer.core.reporting.json_report import ReportFormatError, read_json_report

# Install from the repository: this project is not on PyPI, so anyone could take the name there.
SERVER_INSTALL = 'pipx install --force "repobouncer[server] @ git+https://github.com/AmiNilay/repobouncer.git"'


def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind address (default: localhost only)."),
    port: int = typer.Option(8000, "--port", min=1, max=65535),
    docs: bool = typer.Option(False, "--docs", help="Expose interactive API docs (development only)."),
) -> None:
    """Run the RepoBouncer API server (needs the optional server packages)."""
    try:
        import uvicorn

        from repobouncer.server.app import create_app
    except ImportError as err:
        raise fail(f"the server packages are not installed. Run: {escape(SERVER_INSTALL)}") from err
    if host not in ("127.0.0.1", "localhost", "::1"):
        console.print("[yellow]Warning:[/] binding to a non-local address; put the API behind TLS and a reverse proxy.")
    uvicorn.run(create_app(enable_docs=docs), host=host, port=port, log_level="info")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """urllib would repeat the Authorization header to whatever host a redirect names."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def _may_receive_token(server: str) -> bool:
    """True for https:// URLs, or plain http to this computer. Compares the exact host name."""
    try:
        url = urlsplit(server)
        host = url.hostname
    except ValueError:
        return False
    if not host or "@" in url.netloc:
        return False
    return url.scheme == "https" or (url.scheme == "http" and host in {"localhost", "127.0.0.1", "::1"})


def upload(
    repo_id: int = typer.Option(..., "--repo-id", help="Repository id on the server."),
    server: str = typer.Option("http://127.0.0.1:8000", "--server", help="Server base URL."),
    input_path: Path = typer.Option(LAST_SCAN, "--input", "-i", help="JSON report produced by `scan`."),
) -> None:
    """Upload a scan report. The API token is read from REPOBOUNCER_TOKEN (never from the command line)."""
    token = os.environ.get("REPOBOUNCER_TOKEN", "")
    if not token:
        raise fail("set REPOBOUNCER_TOKEN to an API token created on the server")
    if not _may_receive_token(server):
        raise fail("refusing to send a token to this address: use https:// without a username "
                   "(plain http is only allowed for localhost)")
    try:
        report = read_json_report(input_path)
    except ReportFormatError as err:
        raise fail(f"{err}. Run `repobouncer scan` first.") from err
    if report.history:
        raise fail("Git history reports cannot be uploaded; the server only tracks scans of current files")
    data = report.to_dict()
    req = urllib.request.Request(
        f"{server.rstrip('/')}/api/v1/repos/{repo_id}/scans",
        data=json.dumps(data).encode(), method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.build_opener(_NoRedirect).open(req, timeout=30) as resp:
            result = json.loads(resp.read())
    except urllib.error.HTTPError as err:
        raise fail(f"server rejected the upload: HTTP {err.code}") from err
    except (urllib.error.URLError, OSError, ValueError) as err:
        raise fail(f"could not reach the server: {err}") from err
    console.print(
        f"[green]Uploaded[/] scan {result['id']}: {result['total_findings']} findings "
        f"({result['new_findings']} new, {result['resolved_findings']} resolved)"
    )
