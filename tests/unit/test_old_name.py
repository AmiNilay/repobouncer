"""Files made under the project's earlier name, RepoShield, must keep working."""
import json

import pytest

from repobouncer.core.config.loader import find_config_file, load_config
from repobouncer.core.git import repo as gitrepo
from repobouncer.core.models import SecurityReport
from repobouncer.core.reporting.json_report import read_json_report
from tests.helpers import init_repo

OLD_HOOK = "#!/bin/sh\n# REPOSHIELD-HOOK (managed by `reposhield install-hooks`)\nexec reposhield scan --staged\n"


@pytest.mark.parametrize("name", [".reposhield.yaml", ".reposhield.yml", "reposhield.yaml", "reposhield.yml"])
def test_old_settings_still_apply(tmp_path, name):
    (tmp_path / name).write_text("policy:\n  fail_on_severity: LOW\n")
    assert load_config(find_config_file(tmp_path)).policy.fail_on_severity.name == "LOW"
    (tmp_path / ".repobouncer.yaml").write_text("policy:\n  fail_on_severity: CRITICAL\n")
    assert load_config(find_config_file(tmp_path)).policy.fail_on_severity.name == "CRITICAL"


def test_old_report_can_be_read(tmp_path):
    data = SecurityReport(target_path=".").to_dict()
    del data["repobouncer_version"]
    data["reposhield_version"] = "0.1.0"
    path = tmp_path / "last-scan.json"
    path.write_text(json.dumps(data))
    assert read_json_report(path).repobouncer_version == "0.1.0"


def test_old_hook_is_replaced_and_removed_without_force(tmp_path):
    init_repo(tmp_path)
    hook = gitrepo.install_pre_commit_hook(tmp_path)
    hook.write_text(OLD_HOOK)
    assert not gitrepo.has_repobouncer_hook(tmp_path)  # it calls a command that no longer exists
    gitrepo.install_pre_commit_hook(tmp_path)
    assert "repobouncer scan --staged" in hook.read_text()
    hook.write_text(OLD_HOOK)
    assert gitrepo.uninstall_pre_commit_hook(tmp_path)
