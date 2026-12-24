"""Safe extraction of untrusted repository archives (GitHub tarballs).

Defends against: path traversal / zip-slip ("../" and absolute names), symlink and hardlink tricks,
device files, decompression bombs (total size and file-count caps measured on bytes actually written),
and permission tricks (extracted files never get executable bits). Nothing is ever executed.
"""
from __future__ import annotations

import tarfile
from pathlib import Path

from repobouncer.core.security.paths import UnsafePathError, resolve_inside, safe_relative_path

_CHUNK = 64 * 1024
MAX_SINGLE_FILE_BYTES = 25 * 1024 * 1024


class ArchiveError(Exception):
    """The archive is malformed or exceeds a safety limit."""


def safe_extract_tar(archive: Path, dest: Path, *, max_bytes: int, max_files: int) -> int:
    """Extract a gzip tarball into ``dest`` (created if needed), stripping the top-level directory.

    Returns the number of files written. Symlinks, hardlinks and special files are skipped, not
    followed. Raises ArchiveError on limit violations or malformed archives.
    """
    dest.mkdir(parents=True, exist_ok=True)
    written_files = 0
    written_bytes = 0
    try:
        with tarfile.open(archive, mode="r:gz") as tar:
            for member in tar:
                if not (member.isfile() or member.isdir()):
                    continue  # symlink, hardlink, device, fifo: never materialized
                parts = member.name.replace("\\", "/").split("/")
                parts = [p for p in parts if p not in ("", ".")]
                if len(parts) < 2 and member.isfile():
                    continue  # file at archive root outside the top-level directory
                rel = "/".join(parts[1:])  # strip "<owner>-<repo>-<sha>/"
                if not rel:
                    continue
                try:
                    safe_relative_path(rel)
                    target = resolve_inside(dest, rel)
                except UnsafePathError as err:
                    raise ArchiveError(f"unsafe path in archive: {member.name!r}") from err
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if member.size > MAX_SINGLE_FILE_BYTES:
                    continue  # oversized single file: skipped (scanners cap file sizes anyway)
                written_files += 1
                if written_files > max_files:
                    raise ArchiveError(f"archive has more than {max_files} files")
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.is_symlink():
                    raise ArchiveError("archive tries to write through a symlink")
                src = tar.extractfile(member)
                if src is None:
                    continue
                with src, open(target, "wb") as out:
                    while chunk := src.read(_CHUNK):
                        written_bytes += len(chunk)
                        if written_bytes > max_bytes:
                            raise ArchiveError(f"archive expands beyond {max_bytes} bytes")
                        out.write(chunk)
    except (tarfile.TarError, EOFError, OSError) as err:
        if isinstance(err, ArchiveError):
            raise
        raise ArchiveError(f"malformed archive: {err}") from err
    return written_files
