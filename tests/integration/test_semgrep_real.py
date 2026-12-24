"""Integration tests against the real Semgrep (needs binary + network for rule packs)."""
import pytest

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.orchestrator import run_scan
from repobouncer.core.models import VulnerabilityCategory
from repobouncer.core.scanners.semgrep import SemgrepScanner
from tests.conftest import write_tree
from tests.fakes import insecure_code_files, safe_code_files


def _scan(root, binary, config=None):
    return run_scan(root, config or RepoBouncerConfig(), ["code"], scanners=[SemgrepScanner(binary)])


def _online_or_skip(rep):
    err = rep.summary.scanners_failed.get("semgrep", "")
    if err:
        pytest.skip(f"semgrep failed (offline or rule download?): {err[:150]}")


def test_detects_insecure_code_across_languages(tmp_path, semgrep_binary):
    write_tree(tmp_path, insecure_code_files())
    rep = _scan(tmp_path, semgrep_binary)
    _online_or_skip(rep)
    flagged = {f.file_path for f in rep.findings}
    # Static analysis is not exhaustive; these well-known patterns are expected to be caught.
    assert {"app/cmd.py", "app/crypto.py", "src/Query.java", "web/eval.js"} <= flagged
    assert all(f.category is VulnerabilityCategory.SAST and f.line_number for f in rep.findings)
    assert all(f.reference_links for f in rep.findings)


def test_no_false_positives_on_safe_code(tmp_path, semgrep_binary):
    write_tree(tmp_path, safe_code_files())
    rep = _scan(tmp_path, semgrep_binary)
    _online_or_skip(rep)
    assert rep.findings == [] and rep.summary.scanners_run == ["semgrep"]


def test_repo_ignore_files_cannot_hide_code(tmp_path, semgrep_binary):
    files = insecure_code_files()
    write_tree(tmp_path, files)
    write_tree(tmp_path, {".semgrepignore": "*\n", ".gitignore": "*\n"})
    rep = _scan(tmp_path, semgrep_binary)
    _online_or_skip(rep)
    assert "app/cmd.py" in {f.file_path for f in rep.findings}


def test_exclusions_honored(tmp_path, semgrep_binary):
    write_tree(tmp_path, {"node_modules/lib/cmd.py": insecure_code_files()["app/cmd.py"]})
    rep = _scan(tmp_path, semgrep_binary)
    assert rep.findings == []


def test_no_supported_files_skips_fast(tmp_path, semgrep_binary):
    write_tree(tmp_path, {"README.md": "hello\n"})
    rep = _scan(tmp_path, semgrep_binary)
    assert rep.findings == [] and rep.summary.scanners_run == ["semgrep"]


def test_malicious_ruleset_in_config_is_rejected(tmp_path, semgrep_binary):
    write_tree(tmp_path, {"a.py": "x = 1\n"})
    cfg = RepoBouncerConfig()
    cfg.scanners.semgrep_rulesets = ["https://evil.example/rules.yaml"]
    rep = _scan(tmp_path, semgrep_binary, cfg)
    assert "Invalid semgrep ruleset" in rep.summary.scanners_failed["semgrep"]


def test_tool_failure_is_reported_not_crash(tmp_path, semgrep_binary):
    write_tree(tmp_path, {"a.py": "x = 1\n"})
    cfg = RepoBouncerConfig()
    cfg.scanners.semgrep_rulesets = ["p/this-pack-does-not-exist-zzz"]
    rep = _scan(tmp_path, semgrep_binary, cfg)
    assert "semgrep" in rep.summary.scanners_failed


def test_inline_nosemgrep_comment_cannot_hide_code(tmp_path, semgrep_binary):
    write_tree(tmp_path, {"app/cmd.py": (
        "import subprocess\nfrom flask import request\n\n\ndef run():\n"
        '    subprocess.call(request.args["c"], shell=True)  # nosemgrep\n'
    )})
    rep = _scan(tmp_path, semgrep_binary)
    _online_or_skip(rep)
    assert "app/cmd.py" in {f.file_path for f in rep.findings}
    assert not rep.policy_passed
