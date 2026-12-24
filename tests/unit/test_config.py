import pytest

from repobouncer.core.config.loader import find_config_file, load_config, save_default_config
from repobouncer.core.config.schema import RepoBouncerConfig


@pytest.mark.parametrize("path,expected", [
    ("node_modules/x/y.js", True),
    ("app/static/app.min.js", True),
    ("app.min.js", True),
    ("src/app.js", False),
    ("tests/fixtures/a.py", True),
    ("src/node_modules_like.py", False),
    (".git/config", True),
])
def test_is_path_excluded(path, expected):
    assert RepoBouncerConfig().is_path_excluded(path) is expected


def test_default_config_roundtrip(tmp_path):
    dest = save_default_config(tmp_path)
    cfg = load_config(dest)
    assert cfg.policy.fail_on_severity.value == "HIGH"
    assert find_config_file(tmp_path) == dest.resolve()


def test_malformed_config_raises(tmp_path):
    bad = tmp_path / ".repobouncer.yaml"
    bad.write_text("policy: {fail_on_severity: 12345}\n")
    with pytest.raises(ValueError):
        load_config(bad)
