"""`repobouncer scan --history` against real Git and Gitleaks (skipped when Gitleaks is not installed)."""
import json
import shutil

import pytest
from typer.testing import CliRunner

from repobouncer.core.config.schema import ExceptionEntry, RepoBouncerConfig
from repobouncer.core.engine.orchestrator import run_history_scan
from repobouncer.core.scanners.gitleaks import GitleaksHistoryScanner
from repobouncer.main import app
from tests.conftest import write_tree
from tests.fakes import fake_github_pat
from tests.helpers import git, init_repo

SECRET_LINE = f'T = "{fake_github_pat()}"\n'


def _commit(repo, files, message="change"):
    write_tree(repo, files)
    git(repo, "add", "-A", "-f")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD").strip()


def _leak_then_delete(repo, path="app.py"):
    """A repository whose current files are clean but whose history contains a token."""
    init_repo(repo)
    commit = _commit(repo, {path: SECRET_LINE})
    _commit(repo, {path: "T = None\n"})
    return commit


def _scan(repo, binary, config=None):
    return run_history_scan(repo, config or RepoBouncerConfig(), scanners=[GitleaksHistoryScanner(binary)])


def test_finds_a_deleted_secret_and_names_the_commit(tmp_path, gitleaks_binary):
    commit = _leak_then_delete(tmp_path)
    rep = _scan(tmp_path, gitleaks_binary)
    assert [(f.file_path, f.line_number, f.metadata["commit"]) for f in rep.findings] == [("app.py", 1, commit)]
    f = rep.findings[0]
    assert commit[:12] in f.description and f.confirmed and "revoke" in f.remediation.lower()
    assert rep.history and rep.summary.commits_scanned == 2 and not rep.policy_passed
    blob = json.dumps(rep.to_dict())
    assert fake_github_pat() not in blob and "t@example.com" not in blob


def test_covers_other_branches_subfolders_and_worktrees(tmp_path, gitleaks_binary):
    repo = tmp_path / "repo"
    repo.mkdir()
    init_repo(repo)
    _commit(repo, {"src/ok.py": "x = 1\n"})
    main = git(repo, "rev-parse", "--abbrev-ref", "HEAD").strip()
    git(repo, "switch", "-qc", "side")
    _commit(repo, {"é name.py": SECRET_LINE})
    git(repo, "switch", "-q", main)
    git(repo, "worktree", "add", "-q", str(tmp_path / "wt"), "-b", "other")
    for start in (repo, repo / "src", tmp_path / "wt"):
        assert [f.file_path for f in _scan(start, gitleaks_binary).findings] == ["é name.py"], start


@pytest.mark.parametrize("extra", [
    {".gitattributes": "* -diff\n"},
    {".gitattributes": "* binary\n"},
    {".gitleaks.toml": "[allowlist]\npaths = ['''.*''']\n"},
])
def test_repository_files_cannot_hide_history(tmp_path, gitleaks_binary, extra):
    init_repo(tmp_path)
    _commit(tmp_path, {"app.py": SECRET_LINE.rstrip() + "  # gitleaks:allow\n", **extra})
    assert [f.file_path for f in _scan(tmp_path, gitleaks_binary).findings] == ["app.py"]


def test_gitleaksignore_cannot_hide_history(tmp_path, gitleaks_binary, monkeypatch):
    commit = _leak_then_delete(tmp_path)
    _commit(tmp_path, {".gitleaksignore": f"{commit}:app.py:github-pat:1\n"})
    monkeypatch.chdir(tmp_path)
    assert len(_scan(tmp_path, gitleaks_binary).findings) == 1


@pytest.mark.parametrize("option", ["diff.noprefix", "diff.mnemonicPrefix"])
def test_personal_git_settings_do_not_change_the_result(tmp_path, gitleaks_binary, option):
    init_repo(tmp_path)
    git(tmp_path, "config", option, "true")
    _commit(tmp_path, {"src/app.py": SECRET_LINE})
    assert [f.file_path for f in _scan(tmp_path, gitleaks_binary).findings] == ["src/app.py"]


def test_exclusions_and_exceptions_apply(tmp_path, gitleaks_binary):
    init_repo(tmp_path)
    _commit(tmp_path, {"tests/fixtures/a.py": SECRET_LINE, "web/dist/b.py": SECRET_LINE, "legacy/c.py": SECRET_LINE})
    cfg = RepoBouncerConfig()
    cfg.exceptions = [ExceptionEntry(rule_id="github-pat", path="legacy/**", reason="revoked last year", approved_by="sec")]
    rep = _scan(tmp_path, gitleaks_binary, cfg)
    assert rep.findings == [] and rep.policy_passed and len(rep.exceptions_applied) == 1


def test_shallow_clone_is_incomplete_not_clean(tmp_path, gitleaks_binary):
    (tmp_path / "full").mkdir()
    _leak_then_delete(tmp_path / "full")
    git(tmp_path, "clone", "-q", "--depth", "1", (tmp_path / "full").as_uri(), "shallow")
    rep = _scan(tmp_path / "shallow", gitleaks_binary)
    assert "shallow" in rep.summary.scanners_failed["gitleaks-history"]


def test_unreadable_history_is_incomplete_not_clean(tmp_path, gitleaks_binary):
    commit = _leak_then_delete(tmp_path)
    blob = git(tmp_path, "rev-parse", f"{commit}:app.py").strip()
    shutil.move(tmp_path / ".git" / "objects" / blob[:2] / blob[2:], tmp_path / "moved")
    assert "gitleaks-history" in _scan(tmp_path, gitleaks_binary).summary.scanners_failed


def test_repository_without_commits(tmp_path, gitleaks_binary):
    init_repo(tmp_path)
    rep = _scan(tmp_path, gitleaks_binary)
    assert rep.findings == [] and rep.summary.commits_scanned == 0 and not rep.summary.scanners_failed


def test_cli(tmp_path, gitleaks_binary, monkeypatch):
    monkeypatch.setenv("REPOBOUNCER_GITLEAKS_PATH", gitleaks_binary)
    _leak_then_delete(tmp_path)
    run = CliRunner().invoke
    assert run(app, ["scan", str(tmp_path), "--secrets", "--no-save"]).exit_code == 0  # current files are clean
    r = run(app, ["scan", str(tmp_path), "--history"])
    assert r.exit_code == 1 and "Commits scanned" in r.stdout
    assert not (tmp_path / ".repobouncer").exists()  # must not replace the last full scan
    html = run(app, ["scan", str(tmp_path), "--history", "--format", "html"]).stdout
    assert "commits scanned" in html
    for other in ("--staged", "--dependencies", "--code", "--configuration"):
        bad = run(app, ["scan", str(tmp_path), "--history", other])
        assert bad.exit_code == 2 and "--history" in bad.output


def test_cli_outside_a_repository(tmp_path, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert CliRunner().invoke(app, ["scan", str(tmp_path), "--history"]).exit_code == 2
