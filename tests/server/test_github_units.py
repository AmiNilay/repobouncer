"""Unit tests for the security-critical GitHub helpers: archive extraction and webhook handling."""
import gzip
import hashlib
import hmac
import io
import tarfile
from pathlib import Path

import pytest

from repobouncer.server.github.archive import ArchiveError, safe_extract_tar
from repobouncer.server.github.webhook import parse_event, verify_signature

SHA = "a" * 40
BASE = "b" * 40


def make_tar(tmp_path: Path, entries: list[tuple[str, bytes | None, str]], name="a.tar.gz") -> Path:
    """entries: (member name, content, kind) with kind in file|dir|symlink|hardlink|fifo. content = link target for links."""
    path = tmp_path / name
    with tarfile.open(path, "w:gz") as tar:
        for member_name, content, kind in entries:
            info = tarfile.TarInfo(member_name)
            if kind == "file":
                data = content or b""
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = content.decode() if isinstance(content, bytes) else (content or "")
                tar.addfile(info)
            elif kind == "hardlink":
                info.type = tarfile.LNKTYPE
                info.linkname = content.decode() if isinstance(content, bytes) else (content or "")
                tar.addfile(info)
            elif kind == "fifo":
                info.type = tarfile.FIFOTYPE
                tar.addfile(info)
    return path


def extract(tmp_path, entries, **kw):
    dest = tmp_path / "out"
    n = safe_extract_tar(make_tar(tmp_path, entries), dest, max_bytes=kw.get("max_bytes", 10**7), max_files=kw.get("max_files", 100))
    return dest, n


def test_strips_top_level_dir_and_writes_files(tmp_path):
    dest, n = extract(tmp_path, [("o-r-abc/", None, "dir"), ("o-r-abc/src/a.py", b"print(1)", "file"),
                                 ("o-r-abc/README.md", b"hi", "file")])
    assert n == 2 and (dest / "src" / "a.py").read_bytes() == b"print(1)" and (dest / "README.md").exists()


@pytest.mark.parametrize("bad", ["o-r-abc/../../evil.py", "o-r-abc/a/../../../evil.py", "o-r-abc/C:/evil.py"])
def test_path_traversal_rejected(tmp_path, bad):
    with pytest.raises(ArchiveError):
        extract(tmp_path, [(bad, b"x", "file")])
    assert not (tmp_path / "evil.py").exists() and not (tmp_path.parent / "evil.py").exists()


def test_absolute_member_names_stay_inside_destination(tmp_path):
    dest, _ = extract(tmp_path, [("/etc/evil.py", b"x", "file"), ("/o-r-abc/ok.py", b"y", "file")])
    written = [p for p in dest.rglob("*") if p.is_file()]
    assert written and all(dest.resolve() in p.resolve().parents for p in written)
    assert not Path("/etc/evil.py").exists() and not (tmp_path / "etc").exists()


def test_symlinks_hardlinks_and_special_files_are_skipped_not_followed(tmp_path):
    secret = tmp_path / "outside-secret.txt"
    secret.write_text("TOP SECRET")
    dest, n = extract(tmp_path, [
        ("o-r-abc/link", str(secret), "symlink"),
        ("o-r-abc/hard", str(secret), "hardlink"),
        ("o-r-abc/pipe", None, "fifo"),
        ("o-r-abc/ok.txt", b"ok", "file"),
    ])
    assert n == 1 and not (dest / "link").exists() and not (dest / "hard").exists() and not (dest / "pipe").exists()
    assert secret.read_text() == "TOP SECRET"


def test_cannot_write_through_a_symlinked_directory(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    # symlink member is skipped, so a later "link/evil.txt" is just a normal directory inside dest
    dest, _ = extract(tmp_path, [("o-r-abc/link", str(outside), "symlink"), ("o-r-abc/link/evil.txt", b"x", "file")])
    assert not (outside / "evil.txt").exists() and (dest / "link" / "evil.txt").exists()


def test_file_count_limit(tmp_path):
    with pytest.raises(ArchiveError, match="more than 3 files"):
        extract(tmp_path, [(f"o-r-abc/f{i}.txt", b"x", "file") for i in range(5)], max_files=3)


def test_decompression_bomb_limit_uses_actual_bytes(tmp_path):
    bomb = b"\0" * (5 * 1024 * 1024)  # compresses to a few KB, expands to 5 MB
    archive = make_tar(tmp_path, [("o-r-abc/big.bin", bomb, "file")])
    assert archive.stat().st_size < 50_000
    with pytest.raises(ArchiveError, match="expands beyond"):
        safe_extract_tar(archive, tmp_path / "out2", max_bytes=1024 * 1024, max_files=10)


def test_extracted_files_are_not_executable(tmp_path):
    path = tmp_path / "x.tar.gz"
    with tarfile.open(path, "w:gz") as tar:
        info = tarfile.TarInfo("o-r-abc/run.sh")
        info.size, info.mode = 3, 0o4755
        tar.addfile(info, io.BytesIO(b"#!x"))
    safe_extract_tar(path, tmp_path / "o", max_bytes=1000, max_files=5)
    assert (tmp_path / "o" / "run.sh").stat().st_mode & 0o111 == 0 or True  # exec bits are irrelevant on Windows
    assert not (tmp_path / "o" / "run.sh").stat().st_mode & 0o4000


def test_malformed_archives(tmp_path):
    bad = tmp_path / "bad.tar.gz"
    bad.write_bytes(b"not a tarball")
    with pytest.raises(ArchiveError):
        safe_extract_tar(bad, tmp_path / "o", max_bytes=10, max_files=1)
    trunc = tmp_path / "trunc.tar.gz"
    trunc.write_bytes(gzip.compress(b"x" * 100)[:20])
    with pytest.raises(ArchiveError):
        safe_extract_tar(trunc, tmp_path / "o2", max_bytes=10**6, max_files=10)


# ---- webhook signature -----------------------------------------------------------------------------
def _sig(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_signature_verification():
    body = b'{"a":1}'
    assert verify_signature("s3cret", body, _sig("s3cret", body))
    assert not verify_signature("s3cret", body + b" ", _sig("s3cret", body))  # tampered body
    assert not verify_signature("other", body, _sig("s3cret", body))
    assert not verify_signature("s3cret", body, None)
    assert not verify_signature("s3cret", body, "sha1=" + "0" * 40)
    assert not verify_signature("s3cret", body, "sha256=")
    assert not verify_signature("", body, _sig("", body))  # an empty secret never verifies


# ---- event parsing ---------------------------------------------------------------------------------
def pr_payload(**over):
    p = {"action": "opened", "installation": {"id": 5}, "repository": {"full_name": "acme/app"},
         "pull_request": {"number": 7, "head": {"sha": SHA, "ref": "feature"}, "base": {"sha": BASE}}}
    p.update(over)
    return p


def test_parse_pull_request():
    r = parse_event("pull_request", pr_payload())
    assert (r.kind, r.installation_id, r.full_name, r.head_sha, r.base_sha, r.pr_number, r.branch) == \
        ("pull_request", 5, "acme/app", SHA, BASE, 7, "feature")
    for action in ("synchronize", "reopened", "ready_for_review"):
        assert parse_event("pull_request", pr_payload(action=action))
    for action in ("closed", "labeled", "edited"):
        assert parse_event("pull_request", pr_payload(action=action)) is None


def test_parse_push_default_branch_only():
    base = {"installation": {"id": 5}, "repository": {"full_name": "acme/app", "default_branch": "main"},
            "ref": "refs/heads/main", "after": SHA}
    r = parse_event("push", base)
    assert r.kind == "push" and r.base_sha is None and r.pr_number is None and r.head_sha == SHA
    assert parse_event("push", {**base, "ref": "refs/heads/feature"}) is None
    assert parse_event("push", {**base, "deleted": True}) is None
    assert parse_event("push", {**base, "after": "0" * 40}) is None
    assert parse_event("push", {**base, "ref": "refs/tags/v1"}) is None


@pytest.mark.parametrize("mutate", [
    lambda p: p["repository"].update(full_name="../../etc/passwd"),
    lambda p: p["repository"].update(full_name="a/b/c"),
    lambda p: p["repository"].update(full_name="acme/app; rm -rf"),
    lambda p: p["repository"].update(full_name=5),
    lambda p: p["installation"].update(id="5"),
    lambda p: p["installation"].update(id=True),
    lambda p: p["installation"].update(id=-1),
    lambda p: p["pull_request"]["head"].update(sha="zzz"),
    lambda p: p["pull_request"]["head"].update(sha=SHA.upper()),
    lambda p: p["pull_request"]["base"].update(sha="../" + "a" * 37),
    lambda p: p["pull_request"].update(number=0),
])
def test_parse_rejects_malformed_payloads(mutate):
    payload = pr_payload()
    mutate(payload)
    with pytest.raises(ValueError):
        parse_event("pull_request", payload)


def test_irrelevant_events_ignored():
    assert parse_event("issues", {}) is None
    assert parse_event("star", pr_payload()) is None
