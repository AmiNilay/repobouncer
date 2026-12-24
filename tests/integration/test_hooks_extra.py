import pytest

from repobouncer.core.git import repo as gitrepo
from tests.helpers import git, init_repo


def test_uninstall_hook_only_removes_own(tmp_path):
    init_repo(tmp_path)
    assert gitrepo.uninstall_pre_commit_hook(tmp_path) is False
    hook = gitrepo.install_pre_commit_hook(tmp_path)
    assert gitrepo.uninstall_pre_commit_hook(tmp_path) is True and not hook.exists()
    hook.write_text("#!/bin/sh\necho custom\n")
    with pytest.raises(gitrepo.GitError):
        gitrepo.uninstall_pre_commit_hook(tmp_path)
    assert hook.exists()


def test_hook_respects_core_hookspath(tmp_path):
    init_repo(tmp_path)
    git(tmp_path, "config", "core.hooksPath", "custom-hooks")
    hook = gitrepo.install_pre_commit_hook(tmp_path)
    assert hook.parent.name == "custom-hooks" and hook.exists()
