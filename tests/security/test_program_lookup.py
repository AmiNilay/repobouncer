"""Programs planted in a scanned repository must never be executed."""
import os
import shutil
import sys

import pytest

from repobouncer.core.scanners.binaries import resolve_binary
from repobouncer.core.security.process import CommandError, find_program, run_command

EXE = ".exe" if sys.platform == "win32" else ""


def plant(folder, name):
    folder.mkdir(exist_ok=True)
    target = folder / f"{name}{EXE}"
    if sys.platform == "win32":  # a real, harmless program under another name
        shutil.copyfile(os.path.join(os.environ["SystemRoot"], "System32", "whoami.exe"), target)
    else:
        target.write_text("#!/bin/sh\necho planted\n")
        target.chmod(0o700)
    return target


@pytest.fixture
def hostile_repo(tmp_path, monkeypatch):
    # Some shells set this Windows safety switch; most users do not have it.
    monkeypatch.delenv("NoDefaultCurrentDirectoryInExePath", raising=False)
    monkeypatch.delenv("REPOBOUNCER_GITLEAKS_PATH", raising=False)
    repo = tmp_path / "repo"
    plant(repo, "git")
    plant(repo, "gitleaks")
    monkeypatch.chdir(repo)
    return repo


@pytest.mark.parametrize("path", ["", ".", os.pathsep, "bin"])
def test_current_directory_is_never_searched(hostile_repo, monkeypatch, path):
    plant(hostile_repo / "bin", "gitleaks")
    monkeypatch.setenv("PATH", path)
    assert find_program("gitleaks") is None
    assert resolve_binary("gitleaks", "REPOBOUNCER_GITLEAKS_PATH") is None
    with pytest.raises(CommandError):
        run_command(["git", "--version"])


def test_real_git_runs_instead_of_planted_one(hostile_repo):
    assert run_command(["git", "--version"]).stdout.startswith(b"git version")


def test_programs_on_path_are_found(hostile_repo, tmp_path, monkeypatch):
    real = plant(tmp_path / "tools", "gitleaks")
    monkeypatch.setenv("PATH", str(real.parent))
    assert os.path.samefile(find_program("gitleaks"), real)
