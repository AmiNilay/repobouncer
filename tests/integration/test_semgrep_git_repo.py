"""Regression: Semgrep used to silently skip nested files when the scanned directory was a real Git repository
(found by RepoBouncer scanning its own repository: 1 of 109 files was analyzed)."""
import pytest

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.orchestrator import run_scan
from repobouncer.core.scanners.semgrep import SemgrepScanner
from tests.conftest import write_tree
from tests.fakes import insecure_code_files
from tests.helpers import git, init_repo


def _scan(root, binary, **kw):
    return run_scan(root, RepoBouncerConfig(), ["code"], scanners=[SemgrepScanner(binary)], **kw)


def _skip_if_incomplete(rep):
    err = rep.summary.scanners_failed.get("semgrep", "")
    if err:
        pytest.skip(f"semgrep failed (offline?): {err[:120]}")


def test_nested_files_are_scanned_in_a_git_repo_tracked_and_untracked(tmp_path, semgrep_binary):
    init_repo(tmp_path)
    write_tree(tmp_path, {"app/cmd.py": insecure_code_files()["app/cmd.py"], "src/Query.java": insecure_code_files()["src/Query.java"]})
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-qm", "tracked")
    write_tree(tmp_path, {"app/crypto.py": insecure_code_files()["app/crypto.py"]})  # untracked, nested
    rep = _scan(tmp_path, semgrep_binary)
    _skip_if_incomplete(rep)
    assert {"app/cmd.py", "src/Query.java", "app/crypto.py"} <= {f.file_path for f in rep.findings}


def test_staged_scan_in_git_repo_finds_nested_files(tmp_path, semgrep_binary):
    init_repo(tmp_path)
    write_tree(tmp_path, {"deep/er/cmd.py": insecure_code_files()["app/cmd.py"]})
    git(tmp_path, "add", "-A")
    rep = _scan(tmp_path, semgrep_binary, staged=True)
    _skip_if_incomplete(rep)
    assert [f.file_path for f in rep.findings] == ["deep/er/cmd.py"]


def test_repo_gitignore_and_semgrepignore_still_cannot_hide_code(tmp_path, semgrep_binary):
    init_repo(tmp_path)
    write_tree(tmp_path, {"app/cmd.py": insecure_code_files()["app/cmd.py"], ".gitignore": "app/\n", ".semgrepignore": "*\n"})
    git(tmp_path, "add", "-A", "-f")
    rep = _scan(tmp_path, semgrep_binary)
    _skip_if_incomplete(rep)
    assert "app/cmd.py" in {f.file_path for f in rep.findings}


def test_evidence_comes_from_the_real_tree_and_temp_snapshots_are_removed(tmp_path, semgrep_binary):
    import tempfile
    from pathlib import Path

    before = {p.name for p in Path(tempfile.gettempdir()).glob("repobouncer-sg-*")}
    write_tree(tmp_path, {"a/cmd.py": insecure_code_files()["app/cmd.py"]})
    rep = _scan(tmp_path, semgrep_binary)
    _skip_if_incomplete(rep)
    assert rep.findings and "shell=True" in rep.findings[0].evidence
    assert {p.name for p in Path(tempfile.gettempdir()).glob("repobouncer-sg-*")} == before
