"""RepoBouncer's custom Gitleaks rules: DB connection-string passwords and hardcoded passwords."""
import pytest

tomli = pytest.importorskip("tomli")

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.orchestrator import run_scan
from repobouncer.core.models import Severity
from repobouncer.core.scanners.gitleaks import GitleaksScanner, build_gitleaks_config, classify
from tests.conftest import write_tree


def _scan(root, binary):
    return run_scan(root, RepoBouncerConfig(), ["secrets"], scanners=[GitleaksScanner(binary)])


def test_generated_config_is_valid_toml(tmp_path):
    doc = tomli.loads(build_gitleaks_config(RepoBouncerConfig(), tmp_path))
    assert doc["extend"]["useDefault"] is True
    assert {r["id"] for r in doc["rules"]} == {"db-connection-string-password", "hardcoded-password-assignment"}


def test_classification_of_custom_rules():
    assert classify("db-connection-string-password") == (Severity.HIGH, True)
    assert classify("hardcoded-password-assignment") == (Severity.HIGH, False)


def test_detects_db_url_and_password_assignment_with_redaction(tmp_path, gitleaks_binary):
    write_tree(tmp_path, {
        "db.py": 'URL = "postgres://admin:Tr0ub4dor&3xK9@db.internal:5432/app"\n',
        "conf.yaml": 'db_password: "Xk29#vLm!q8Rz4Wb"\n',
    })
    rep = _scan(tmp_path, gitleaks_binary)
    by_rule = {f.rule_id: f for f in rep.findings}
    assert by_rule["db-connection-string-password"].confirmed
    assert not by_rule["hardcoded-password-assignment"].confirmed  # heuristic: potential only
    blob = " ".join(f.evidence + f.description for f in rep.findings)
    assert "Tr0ub4dor" not in blob and "Xk29#vLm" not in blob
    assert not rep.policy_passed  # the confirmed DB credential blocks


@pytest.mark.parametrize("content", [
    'password = "changeme"\n',
    'PASSWORD = "password"\n',
    'URL = "postgres://user:${DB_PASS}@host/db"\n',
    'URL = "postgres://user:password@localhost/db"\n',
    'password = ""\n',
    'password: "${DB_PASSWORD}"\n',
    'password = os.environ["DB_PASSWORD"]\n',
    'def reset_password(user):\n    return user.password_hint\n',
])
def test_placeholders_and_references_are_not_flagged(tmp_path, gitleaks_binary, content):
    write_tree(tmp_path, {"a.py": content})
    assert _scan(tmp_path, gitleaks_binary).findings == []
