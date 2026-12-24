import os
import stat

import pytest

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.orchestrator import run_scan
from repobouncer.core.git import repo as gitrepo
from tests.helpers import FakeScanner, git, init_repo


def test_staged_scan_uses_index_not_working_tree(tmp_path):
    init_repo(tmp_path)
    f = tmp_path / "app.py"
    f.write_text("STAGED_VERSION\n")
    git(tmp_path, "add", "app.py")
    f.write_text("WORKING_TREE_ONLY\n")  # unstaged edit must not be scanned
    (tmp_path / "untracked.py").write_text("x")

    fake = FakeScanner()
    rep = run_scan(tmp_path, RepoBouncerConfig(), ["secrets"], staged=True, scanners=[fake])
    assert fake.seen_files == ["app.py"]
    assert fake.seen_content["app.py"] == "STAGED_VERSION\n"
    assert rep.staged_only and rep.summary.files_scanned == 1


def test_staged_scan_respects_exclusions_and_subdirs(tmp_path):
    init_repo(tmp_path)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("a")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "b.js").write_text("b")
    git(tmp_path, "add", "-f", ".")
    fake = FakeScanner()
    run_scan(tmp_path, RepoBouncerConfig(), ["secrets"], staged=True, scanners=[fake])
    assert fake.seen_files == ["src/a.py"]


def test_staged_temp_dir_cleaned_up(tmp_path):
    init_repo(tmp_path)
    (tmp_path / "a.py").write_text("a")
    git(tmp_path, "add", "a.py")
    with gitrepo.materialize_staged(tmp_path, ["a.py"]) as d:
        assert (d / "a.py").exists()
    assert not d.exists()


def test_not_a_repo_raises(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    with pytest.raises(gitrepo.GitError):
        gitrepo.find_repo_root(tmp_path)


def test_install_hook_and_foreign_hook_protection(tmp_path):
    init_repo(tmp_path)
    hook = gitrepo.install_pre_commit_hook(tmp_path)
    text = hook.read_text()
    assert gitrepo.HOOK_MARKER in text and "repobouncer scan --staged" in text
    assert "\r" not in text
    if os.name != "nt":
        assert hook.stat().st_mode & stat.S_IXUSR
    gitrepo.install_pre_commit_hook(tmp_path)  # reinstall own hook is fine

    hook.write_text("#!/bin/sh\necho custom\n")
    with pytest.raises(gitrepo.GitError):
        gitrepo.install_pre_commit_hook(tmp_path)
    gitrepo.install_pre_commit_hook(tmp_path, force=True)
    assert gitrepo.HOOK_MARKER in hook.read_text()


def test_staged_scan_includes_file_type_changes(tmp_path):
    init_repo(tmp_path)
    (tmp_path / "target.txt").write_text("target")
    link = git(tmp_path, "hash-object", "-w", "target.txt").strip()
    git(tmp_path, "update-index", "--add", "--cacheinfo", f"120000,{link},cfg.py")
    git(tmp_path, "commit", "-qm", "symlink")
    (tmp_path / "real.txt").write_text("NOW_A_REGULAR_FILE")
    blob = git(tmp_path, "hash-object", "-w", "real.txt").strip()
    git(tmp_path, "update-index", "--cacheinfo", f"100644,{blob},cfg.py")
    fake = FakeScanner()
    run_scan(tmp_path, RepoBouncerConfig(), ["secrets"], staged=True, scanners=[fake])
    assert fake.seen_content == {"cfg.py": "NOW_A_REGULAR_FILE"}


def test_staged_submodule_does_not_break_the_scan(tmp_path):
    init_repo(tmp_path)
    (tmp_path / "a.py").write_text("a")
    git(tmp_path, "add", "a.py")
    # A submodule entry points at a commit that lives in another repository.
    git(tmp_path, "update-index", "--add", "--cacheinfo", f"160000,{'1' * 40},vendor/lib")
    fake = FakeScanner()
    run_scan(tmp_path, RepoBouncerConfig(), ["secrets"], staged=True, scanners=[fake])
    assert fake.seen_files == ["a.py"]


def test_staged_files_handles_renames_deletions_and_odd_names(tmp_path):
    init_repo(tmp_path)
    for name in ("old.py", "gone.py"):
        (tmp_path / name).write_text(f"content of {name}\n" * 5)
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-qm", "a")
    git(tmp_path, "mv", "old.py", "new name é.py")
    git(tmp_path, "rm", "-q", "gone.py")
    assert gitrepo.staged_files(tmp_path) == ["new name é.py"]
