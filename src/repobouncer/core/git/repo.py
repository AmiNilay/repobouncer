"""Git helpers. Git is only ever invoked with argument lists."""
from __future__ import annotations

import os
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from repobouncer.core.security.paths import UnsafePathError, resolve_inside, safe_relative_path
from repobouncer.core.security.process import CommandError, run_command

_SUBMODULE_MODE = "160000"


class GitError(RuntimeError):
    """A git operation failed."""


def _git(root: Path, *args: str) -> bytes:
    try:
        proc = run_command(["git", *args], cwd=root, timeout=30)
    except CommandError as err:
        raise GitError(str(err)) from err
    if proc.returncode != 0:
        raise GitError(proc.stderr.decode("utf-8", "replace").strip() or f"git {args[0]} failed")
    return proc.stdout


def find_repo_root(start: Path) -> Path:
    """Return the top-level directory of the repository containing ``start``."""
    out = _git(start, "rev-parse", "--show-toplevel").decode("utf-8", "replace").strip()
    return Path(out)


def staged_files(root: Path) -> list[str]:
    """Repo-relative paths of staged files that have content to scan.

    Includes type changes (e.g. a symlink replaced by a regular file). A rename is listed under its new
    name. Submodules are skipped: they only record a commit id whose content is in another repository.
    """
    out = _git(root, "diff", "--cached", "--raw", "--no-renames", "--diff-filter=ACMT", "-z")
    fields = out.decode("utf-8", "replace").split("\0")
    # Each entry is two fields: ":<old mode> <new mode> <old id> <new id> <status>" and the path.
    return [path for meta, path in zip(fields[::2], fields[1::2]) if meta.split()[1] != _SUBMODULE_MODE]


def read_first_file_at(root: Path, ref: str, names: list[str]) -> str | None:
    """Text of the first of ``names`` that exists at commit ``ref``, or None if there is none.

    ``root`` must be the repository's top-level directory. An unknown ref raises GitError.
    """
    if not ref or ref.startswith("-"):  # never let a ref be parsed as a git option
        raise GitError(f"invalid ref {ref!r}")
    try:
        commit = _git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").decode().strip()
    except GitError as err:
        raise GitError(f"unknown ref {ref!r}; fetch it first (CI checkouts are often shallow)") from err
    present = _git(root, "ls-tree", "--name-only", "-z", commit, "--", *names).decode("utf-8", "replace").split("\0")
    name = next((n for n in names if n in present), None)
    return None if name is None else _git(root, "show", f"{commit}:{name}").decode("utf-8", "replace")


def common_git_dir(root: Path) -> Path:
    """Absolute path of the repository's Git directory (shared by all linked worktrees)."""
    out = _git(root, "rev-parse", "--git-common-dir").decode("utf-8", "replace").strip()
    return (root / out).resolve()


def commit_count(root: Path) -> int:
    """Number of commits reachable from any branch, tag or other ref."""
    return int(_git(root, "rev-list", "--all", "--count"))


def is_shallow(root: Path) -> bool:
    return _git(root, "rev-parse", "--is-shallow-repository").strip() == b"true"


def head_info(root: Path) -> tuple[str | None, str | None]:
    """Return (commit hash, branch); either may be None (not a repo, no commits yet)."""
    try:
        commit: str | None = _git(root, "rev-parse", "HEAD").decode().strip()
    except GitError:
        commit = None
    try:
        branch: str | None = _git(root, "rev-parse", "--abbrev-ref", "HEAD").decode().strip()
    except GitError:
        branch = None
    return commit, branch


@contextmanager
def materialize_staged(root: Path, files: list[str]) -> Iterator[Path]:
    """Write the *staged* (index) content of ``files`` to an isolated temp dir.

    Scanning the index rather than the working tree means unstaged edits cannot hide or
    fake findings. The directory is removed afterwards, even on error.
    """
    with tempfile.TemporaryDirectory(prefix="repobouncer-staged-") as tmp:
        base = Path(tmp)
        for rel in files:
            try:
                safe_relative_path(rel)
                dest = resolve_inside(base, rel)
            except UnsafePathError:
                continue
            blob = _git(root, "show", f":{rel}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(blob)
        yield base


HOOK_MARKER = "# REPOBOUNCER-HOOK"
_OUR_MARKERS = (HOOK_MARKER, "# REPOSHIELD-HOOK")  # the second is from before the project was renamed
HOOK_SCRIPT = f"""#!/bin/sh
{HOOK_MARKER} (managed by `repobouncer install-hooks`)
# Note: Git hooks can be bypassed with `git commit --no-verify`.
# Use a server-side CI check for stronger enforcement.
if command -v repobouncer >/dev/null 2>&1; then
    exec repobouncer scan --staged
fi
echo "repobouncer is not on PATH; refusing to commit unscanned code." >&2
exit 1
"""


def _pre_commit_path(root: Path) -> Path:
    hooks_dir = Path(_git(root, "rev-parse", "--git-path", "hooks").decode().strip())
    return root / hooks_dir / "pre-commit"  # an absolute hooks_dir replaces root


def has_repobouncer_hook(root: Path) -> bool:
    hook = _pre_commit_path(root)
    return hook.is_file() and HOOK_MARKER in hook.read_text(encoding="utf-8", errors="replace")


def install_pre_commit_hook(root: Path, *, force: bool = False) -> Path:
    """Install the pre-commit hook; refuse to clobber a foreign hook unless ``force``."""
    hook = _pre_commit_path(root)
    hook.parent.mkdir(parents=True, exist_ok=True)
    if hook.exists() and not force:
        existing = hook.read_text(encoding="utf-8", errors="replace")
        if not any(marker in existing for marker in _OUR_MARKERS):
            raise GitError(f"A different pre-commit hook already exists at {hook}. Use --force to replace it.")
    hook.write_text(HOOK_SCRIPT, encoding="utf-8", newline="\n")
    os.chmod(hook, 0o700)  # owner-only: nobody else needs to execute a developer's hook
    return hook


def uninstall_pre_commit_hook(root: Path) -> bool:
    """Remove the RepoBouncer hook. Returns False if none exists; refuses to delete a foreign hook."""
    hook = _pre_commit_path(root)
    if not hook.exists():
        return False
    text = hook.read_text(encoding="utf-8", errors="replace")
    if not any(marker in text for marker in _OUR_MARKERS):
        raise GitError(f"{hook} was not installed by RepoBouncer; not removing it.")
    hook.unlink()
    return True
