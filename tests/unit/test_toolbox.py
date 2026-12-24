"""`repobouncer setup`: nothing unverified or half-installed is ever used."""
import hashlib
import io
import re
import tarfile
import zipfile
from pathlib import Path

import pytest

from repobouncer.core.scanners import toolbox
from repobouncer.core.scanners.binaries import resolve_binary

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def linux(monkeypatch):
    monkeypatch.setattr(toolbox.sys, "platform", "linux")
    monkeypatch.setattr(toolbox.platform, "system", lambda: "Linux")
    monkeypatch.setattr(toolbox.platform, "machine", lambda: "x86_64")
    monkeypatch.setattr(toolbox, "tool_version", lambda name, program: "1")


def serve(monkeypatch, name, asset, data):
    monkeypatch.setitem(toolbox._DOWNLOADS, (name, "linux", "x64"), (asset, hashlib.sha256(data).hexdigest()))
    monkeypatch.setattr(toolbox, "_download", lambda url: data)


def test_wrong_checksum_installs_nothing(linux, monkeypatch):
    monkeypatch.setattr(toolbox, "_download", lambda url: b"tampered")
    with pytest.raises(toolbox.ToolError, match="checksum"):
        toolbox.install_tool("osv-scanner")
    assert toolbox.installed_copy("osv-scanner") is None
    assert not [p for p in toolbox.tools_dir().rglob("*") if p.is_file()]


def test_installed_copy_is_used_before_path(linux, monkeypatch):
    serve(monkeypatch, "osv-scanner", "linux_amd64", b"program")
    monkeypatch.setattr("repobouncer.core.scanners.binaries.find_program", lambda name: "/usr/bin/other")
    monkeypatch.delenv("REPOBOUNCER_OSV_PATH", raising=False)
    assert resolve_binary("osv-scanner", "REPOBOUNCER_OSV_PATH") == "/usr/bin/other"
    program = toolbox.install_tool("osv-scanner")
    assert Path(program).read_bytes() == b"program"
    assert resolve_binary("osv-scanner", "REPOBOUNCER_OSV_PATH") == program


def test_program_that_does_not_start_is_not_used(linux, monkeypatch):
    serve(monkeypatch, "osv-scanner", "linux_amd64", b"program")

    def broken(name, program):
        raise toolbox.ToolError("does not start")
    monkeypatch.setattr(toolbox, "tool_version", broken)
    with pytest.raises(toolbox.ToolError):
        toolbox.install_tool("osv-scanner")
    assert toolbox.installed_copy("osv-scanner") is None


def test_only_the_program_is_taken_from_an_archive():
    tar_bytes, zip_bytes = io.BytesIO(), io.BytesIO()
    with tarfile.open(fileobj=tar_bytes, mode="w:gz") as tar:
        for name in ("../evil", "gitleaks"):
            info = tarfile.TarInfo(name)
            info.size = 4
            tar.addfile(info, io.BytesIO(b"tool"))
    with zipfile.ZipFile(zip_bytes, "w") as archive:
        archive.writestr("../evil", "evil")
        archive.writestr("gitleaks.exe", "tool")
    assert toolbox._extract("gitleaks", "linux_x64.tar.gz", tar_bytes.getvalue()) == b"tool"
    assert toolbox._extract("gitleaks", "windows_x64.zip", zip_bytes.getvalue()) == b"tool"


def test_unsupported_computer_gets_a_clear_message(linux, monkeypatch):
    monkeypatch.setattr(toolbox.platform, "machine", lambda: "riscv64")
    with pytest.raises(toolbox.ToolError, match="no ready-made gitleaks.*riscv64"):
        toolbox.install_tool("gitleaks")


def test_versions_and_checksums_match_the_github_action():
    script = (ROOT / "action" / "install.sh").read_text(encoding="utf-8")
    assert dict(re.findall(r"^(\w+)_VERSION=(\S+)$", script, re.MULTILINE)) == {
        "GITLEAKS": toolbox.VERSIONS["gitleaks"], "OSV": toolbox.VERSIONS["osv-scanner"],
        "SEMGREP": toolbox.VERSIONS["semgrep"]}
    linux_sums = {sha for (_, system, _), (_, sha) in toolbox._DOWNLOADS.items() if system == "linux"}
    assert set(re.findall(r"_sha=(\w{64})", script)) == linux_sums
    for name, url in toolbox._BASE_URLS.items():
        assert f"/v{toolbox.VERSIONS[name]}/" in url
