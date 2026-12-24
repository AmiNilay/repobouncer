"""Integration tests against the real OSV-Scanner (requires binary and network; skipped otherwise)."""
import pytest

from repobouncer.core.config.schema import RepoBouncerConfig
from repobouncer.core.engine.orchestrator import run_scan
from repobouncer.core.models import Severity
from repobouncer.core.scanners.osv import OsvScanner
from tests.conftest import write_tree

NPM_LOCK = (
    '{"name":"x","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"x",'
    '"version":"1.0.0","dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"version":"4.17.15",'
    '"resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}}}'
)
PKG_JSON = '{"name":"x","version":"1.0.0","dependencies":{"lodash":"4.17.15"}}'


def _scan(root, binary, config=None):
    return run_scan(root, config or RepoBouncerConfig(), ["dependencies"], scanners=[OsvScanner(binary)])


def _online_or_skip(rep):
    failed = rep.summary.scanners_failed.get("osv-scanner", "")
    if failed:
        pytest.skip(f"osv-scanner failed (offline?): {failed[:120]}")


def test_requirements_txt_vulnerable_package(tmp_path, osv_binary):
    write_tree(tmp_path, {"requirements.txt": "requests==2.19.0\n"})
    rep = _scan(tmp_path, osv_binary)
    _online_or_skip(rep)
    req = [f for f in rep.findings if f.metadata.get("package") == "requests"]
    assert req, "known-vulnerable requests==2.19.0 must be reported"
    f = req[0]
    assert f.file_path == "requirements.txt" and f.confirmed and f.metadata["version"] == "2.19.0"
    assert f.rule_id.startswith(("CVE-", "GHSA-", "PYSEC-"))
    assert f.metadata["fixed_versions"] and f.severity >= Severity.MEDIUM
    assert not rep.policy_passed


def test_npm_lockfile_and_package_json(tmp_path, osv_binary):
    write_tree(tmp_path, {"package.json": PKG_JSON, "package-lock.json": NPM_LOCK})
    rep = _scan(tmp_path, osv_binary)
    _online_or_skip(rep)
    assert any(f.metadata.get("package") == "lodash" and f.file_path == "package-lock.json" for f in rep.findings)
    assert not any(f.rule_id == "missing-lockfile" for f in rep.findings)


def test_package_json_without_lockfile_is_flagged_not_silent(tmp_path, osv_binary):
    write_tree(tmp_path, {"package.json": PKG_JSON})
    rep = _scan(tmp_path, osv_binary)
    notice = [f for f in rep.findings if f.rule_id == "missing-lockfile"]
    assert notice and notice[0].severity is Severity.INFO and not notice[0].confirmed
    assert rep.policy_passed


def test_pyproject_pins_are_checked(tmp_path, osv_binary):
    write_tree(tmp_path, {"pyproject.toml": '[project]\nname="x"\nversion="1"\ndependencies=["requests==2.19.0","flask>=2"]\n'})
    rep = _scan(tmp_path, osv_binary)
    _online_or_skip(rep)
    assert any(f.metadata.get("package") == "requests" and f.file_path == "pyproject.toml" for f in rep.findings)
    assert any(f.rule_id == "unpinned-dependencies" for f in rep.findings)


def test_yarn_and_pnpm_lockfiles(tmp_path, osv_binary):
    write_tree(tmp_path, {
        "web/yarn.lock": 'lodash@^4.17.15:\n  version "4.17.15"\n  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.15.tgz#x"\n',
        "api/pnpm-lock.yaml": "lockfileVersion: 5.4\npackages:\n  /lodash/4.17.15:\n    resolution: {integrity: sha512-x}\n    dev: false\n",
    })
    rep = _scan(tmp_path, osv_binary)
    _online_or_skip(rep)
    files = {f.file_path for f in rep.findings if f.metadata.get("package") == "lodash"}
    assert files == {"web/yarn.lock", "api/pnpm-lock.yaml"}


def test_requirements_dev_naming_and_subdirs(tmp_path, osv_binary):
    write_tree(tmp_path, {"svc/requirements-dev.txt": "requests==2.19.0\n"})
    rep = _scan(tmp_path, osv_binary)
    _online_or_skip(rep)
    assert any(f.file_path == "svc/requirements-dev.txt" for f in rep.findings)


def test_clean_repo_and_no_manifests(tmp_path, osv_binary):
    write_tree(tmp_path, {"src/app.py": "print(1)\n"})
    rep = _scan(tmp_path, osv_binary)
    assert rep.findings == [] and rep.summary.scanners_run == ["osv-scanner"]


def test_excluded_manifests_not_scanned(tmp_path, osv_binary):
    write_tree(tmp_path, {"node_modules/x/package-lock.json": NPM_LOCK, "tests/fixtures/requirements.txt": "requests==2.19.0\n"})
    rep = _scan(tmp_path, osv_binary)
    assert rep.findings == []


def test_broken_lockfile_reported_as_scanner_failure(tmp_path, osv_binary):
    write_tree(tmp_path, {"package-lock.json": "{{{"})
    rep = _scan(tmp_path, osv_binary)
    assert "osv-scanner" in rep.summary.scanners_failed


@pytest.mark.parametrize("manifest_dir", ["", "svc/"])
def test_scanned_repo_osv_config_cannot_hide_vulnerabilities(tmp_path, osv_binary, manifest_dir):
    write_tree(tmp_path, {
        f"{manifest_dir}requirements.txt": "requests==2.19.0\n",
        f"{manifest_dir}osv-scanner.toml": "[[PackageOverrides]]\nignore = true\n",
    })
    rep = _scan(tmp_path, osv_binary)
    _online_or_skip(rep)
    assert any(f.metadata.get("package") == "requests" for f in rep.findings)
    assert not rep.policy_passed
