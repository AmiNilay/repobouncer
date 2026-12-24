"""RepoBouncer's own copies of the external scanners, installed by `repobouncer setup`.

Each copy is a pinned version in the user's home folder. Gitleaks and OSV-Scanner are checked against the
SHA-256 values below before anything is written or run. Semgrep comes from PyPI into its own virtual
environment, because its pinned dependencies can conflict with RepoBouncer's.
"""
from __future__ import annotations

import hashlib
import io
import platform
import shutil
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

from repobouncer.core.security.process import CommandError, run_command

# Keep in step with action/install.sh (a test compares them).
VERSIONS = {"gitleaks": "8.30.1", "osv-scanner": "2.7.0", "semgrep": "1.183.0"}
_BASE_URLS = {
    "gitleaks": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_",
    "osv-scanner": "https://github.com/google/osv-scanner/releases/download/v2.7.0/osv-scanner_",
}
# (tool, system, processor) -> (rest of the file name, SHA-256)
_DOWNLOADS = {
    ("gitleaks", "windows", "x64"): ("windows_x64.zip", "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e"),
    ("gitleaks", "windows", "arm64"): ("windows_arm64.zip", "b95f5e4f5c425cedca7ee203d9afd29597e692c4924a12ed42f970537c72cc0f"),
    ("gitleaks", "darwin", "x64"): ("darwin_x64.tar.gz", "dfe101a4db2255fc85120ac7f3d25e4342c3c20cf749f2c20a18081af1952709"),
    ("gitleaks", "darwin", "arm64"): ("darwin_arm64.tar.gz", "b40ab0ae55c505963e365f271a8d3846efbc170aa17f2607f13df610a9aeb6a5"),
    ("gitleaks", "linux", "x64"): ("linux_x64.tar.gz", "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"),
    ("gitleaks", "linux", "arm64"): ("linux_arm64.tar.gz", "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080"),
    ("osv-scanner", "windows", "x64"): ("windows_amd64.exe", "9964ed64ec9a387391eb4cc006ad5c531154821aef29b793e02c448de4686438"),
    ("osv-scanner", "windows", "arm64"): ("windows_arm64.exe", "3e630381c1f1fd3c9c4d447e6ff2ef6c737083371722773db8337eead0f97962"),
    ("osv-scanner", "darwin", "x64"): ("darwin_amd64", "e82c5df7ab0a42dff29a1cd0660711447b56b4c0483ff66ad8634df10fd81a45"),
    ("osv-scanner", "darwin", "arm64"): ("darwin_arm64", "d4926ef8da134332543be276dff157e4c170f99ad91fc48e89448a8816bdf70b"),
    ("osv-scanner", "linux", "x64"): ("linux_amd64", "160c6253e2922e9e0a6a9771c5c4c40a4b3c6090b34a3cdd5e80c96cc2e4218b"),
    ("osv-scanner", "linux", "arm64"): ("linux_arm64", "4061ef4c021ed3c47f203b818f337e351336cc5cd67c0274fc36bd1dfc728dd7"),
}
_PROCESSORS = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}
_READY = "ready"  # written last, so an interrupted install is never used
_MAX_DOWNLOAD = 200_000_000


class ToolError(RuntimeError):
    """A scanner could not be installed or does not run."""


def tools_dir() -> Path:
    return Path.home() / ".repobouncer" / "tools"


def _folder(name: str) -> Path:
    return tools_dir() / f"{name}-{VERSIONS[name]}"


def _program(name: str) -> Path:
    windows = sys.platform == "win32"
    file_name = f"{name}.exe" if windows else name
    if name == "semgrep":
        return _folder(name) / ("Scripts" if windows else "bin") / file_name
    return _folder(name) / file_name


def installed_copy(name: str) -> str | None:
    """Path of RepoBouncer's own copy of ``name`` in the pinned version, or None."""
    try:
        program = _program(name)
    except (KeyError, RuntimeError):  # not one of our tools, or no home folder
        return None
    return str(program) if (_folder(name) / _READY).is_file() and program.is_file() else None


def tool_version(name: str, program: str) -> str:
    """Run ``program`` to prove it works, and return the version it reports."""
    env = {"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0", "PYTHONUTF8": "1"}
    try:
        proc = run_command([program, "version" if name == "gitleaks" else "--version"], timeout=120, env=env)
    except CommandError as err:
        raise ToolError(str(err)) from err
    lines = proc.stdout.decode("utf-8", "replace").strip().splitlines()
    if proc.returncode != 0 or not lines:
        raise ToolError(f"{name} does not start (exit code {proc.returncode})")
    return lines[0].split()[-1]


def _download(url: str) -> bytes:
    try:
        with urllib.request.urlopen(url, timeout=60) as response:
            data: bytes = response.read(_MAX_DOWNLOAD + 1)
    except OSError as err:  # includes URLError and timeouts
        raise ToolError(f"download failed: {err}") from err
    return data


def _extract(name: str, asset: str, data: bytes) -> bytes:
    """Read the one program we want; nothing else in the archive is unpacked."""
    if asset.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return archive.read(f"{name}.exe")
    if asset.endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            member = tar.extractfile(name)
            if member is None:
                raise ToolError(f"{name} is missing from the download")
            return member.read()
    return data


def _install_binary(name: str) -> None:
    system, processor = platform.system().lower(), platform.machine().lower()
    entry = _DOWNLOADS.get((name, system, _PROCESSORS.get(processor, processor)))
    if entry is None:
        raise ToolError(f"there is no ready-made {name} for this computer ({system} {processor})")
    asset, sha256 = entry
    data = _download(_BASE_URLS[name] + asset)
    if hashlib.sha256(data).hexdigest() != sha256:
        raise ToolError("the download does not match its known checksum, so it was not installed")
    program = _program(name)
    program.write_bytes(_extract(name, asset, data))
    program.chmod(0o700)


def _install_semgrep() -> None:
    folder = _folder("semgrep")
    python = _program("semgrep").with_name("python.exe" if sys.platform == "win32" else "python")
    # -I and cwd: never import modules from the current directory, which may be an untrusted repository.
    steps = [
        [sys.executable, "-I", "-m", "venv", str(folder)],
        [str(python), "-I", "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
         "--only-binary", "semgrep", f"semgrep=={VERSIONS['semgrep']}"],
    ]
    for step in steps:
        try:
            proc = run_command(step, cwd=folder, timeout=900)
        except CommandError as err:
            raise ToolError(str(err)) from err
        if proc.returncode != 0:
            output = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()
            raise ToolError(f"could not install semgrep: {output[-600:]}")


def install_tool(name: str) -> str:
    """Install RepoBouncer's own copy of ``name``, replacing any earlier one. Return its path."""
    folder = _folder(name)
    try:
        if folder.exists():
            shutil.rmtree(folder)
        folder.mkdir(parents=True)
        if name == "semgrep":
            _install_semgrep()
        else:
            _install_binary(name)
        program = str(_program(name))
        tool_version(name, program)
        (folder / _READY).touch()
    except OSError as err:
        raise ToolError(f"could not install {name}: {err}") from err
    return program
