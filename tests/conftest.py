from __future__ import annotations

import glob
import os
import shutil
from pathlib import Path

import pytest


def _find_gitleaks() -> str | None:
    env = os.environ.get("REPOBOUNCER_GITLEAKS_PATH")
    if env and Path(env).is_file():
        return env
    found = shutil.which("gitleaks")
    if found:
        return found
    local = os.environ.get("LOCALAPPDATA")
    if local:  # winget installs may not be on PATH in already-open shells
        hits = glob.glob(os.path.join(local, "Microsoft", "WinGet", "Packages", "Gitleaks*", "gitleaks.exe"))
        if hits:
            return hits[0]
    return None


def _find_osv() -> str | None:
    env = os.environ.get("REPOBOUNCER_OSV_PATH")
    if env and Path(env).is_file():
        return env
    found = shutil.which("osv-scanner")
    if found:
        return found
    local = os.environ.get("LOCALAPPDATA")
    if local:
        link = Path(local) / "Microsoft" / "WinGet" / "Links" / "osv-scanner.exe"
        if link.is_file():
            return str(link)
    return None


def _find_semgrep() -> str | None:
    env = os.environ.get("REPOBOUNCER_SEMGREP_PATH")
    if env and Path(env).is_file():
        return env
    found = shutil.which("semgrep")
    if found:
        return found
    base = Path(__file__).resolve().parent.parent
    for cand in (base / ".venv-tools" / "Scripts" / "semgrep.exe", base / ".venv-tools" / "bin" / "semgrep"):
        if cand.is_file():
            return str(cand)
    return None


@pytest.fixture(autouse=True)
def _no_installed_tools(monkeypatch, tmp_path_factory):
    """Tests never see, or change, scanners the developer installed with `repobouncer setup`."""
    folder = tmp_path_factory.mktemp("tools")
    monkeypatch.setattr("repobouncer.core.scanners.toolbox.tools_dir", lambda: folder)


@pytest.fixture(scope="session")
def semgrep_binary() -> str:
    path = _find_semgrep()
    if path is None:
        pytest.skip("semgrep binary not installed")
    return path


@pytest.fixture(scope="session")
def osv_binary() -> str:
    path = _find_osv()
    if path is None:
        pytest.skip("osv-scanner binary not installed")
    return path


@pytest.fixture(scope="session")
def gitleaks_binary() -> str:
    path = _find_gitleaks()
    if path is None:
        pytest.skip("gitleaks binary not installed")
    return path


def write_tree(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8", newline="\n")
