"""Regression tests for a defect found by scanning RepoBouncer with itself: nested node_modules was scanned."""
import re

import pytest

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.targets import collect_files
from repobouncer.core.scanners.gitleaks import exclusion_regexes


@pytest.mark.parametrize("path,expected", [
    ("node_modules/x.js", True),
    ("dashboard/node_modules/react/index.js", True),
    ("a/b/c/node_modules/pkg/package.json", True),
    ("packages/web/dist/app.js", True),
    ("services/api/.venv/lib/x.py", True),
    ("a/.pytest_cache/v/cache", True),
    ("lib/site-packages/foo/bar.py", True),
    ("src/node_modules_like/x.js", False),       # similar name, not the directory
    ("src/mynode_modules/x.js", False),
    ("node_modules.txt", False),
    ("src/build_tools/x.py", False),
    ("tests/fixtures/a.py", True),               # anchored pattern: root only
    ("src/tests/fixtures/a.py", False),
    ("app/static/app.min.js", True),
])
def test_nested_directory_exclusions(path, expected):
    assert RepoBouncerConfig().is_path_excluded(path) is expected


def test_directory_pruning_flag():
    cfg = RepoBouncerConfig()
    assert cfg.is_path_excluded("web/node_modules", is_dir=True)
    assert not cfg.is_path_excluded("web/node_modules", is_dir=False)  # a *file* called node_modules is not a directory
    assert not cfg.is_path_excluded("web/src", is_dir=True)


def test_collect_files_skips_nested_node_modules(tmp_path):
    for rel in ("app/src/a.py", "app/node_modules/pkg/i.js", "app/node_modules/pkg/package.json",
                "svc/web/node_modules/x/y.js", "svc/api/main.py"):
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("x")
    assert collect_files(tmp_path, RepoBouncerConfig()) == ["app/src/a.py", "svc/api/main.py"]


def test_gitleaks_exclusion_regexes_match_nested_dirs(tmp_path):
    regexes = [re.compile(r) for r in exclusion_regexes(RepoBouncerConfig(), tmp_path)]
    base = tmp_path.resolve().as_posix()

    def excluded(rel: str) -> bool:
        return any(r.match(f"{base}/{rel}") for r in regexes)

    assert excluded("node_modules/x.js") and excluded("web/node_modules/pkg/x.js")
    assert excluded("tests/fixtures/a.py") and not excluded("src/tests/fixtures/a.py")
    assert not excluded("src/node_modules_like/x.js") and not excluded("src/app.py")
