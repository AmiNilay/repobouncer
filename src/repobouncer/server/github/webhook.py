"""GitHub webhook verification and event parsing. Payloads are untrusted until the signature checks out,
and every field used to build API URLs or file paths is validated against a strict pattern."""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Any

_SHA = re.compile(r"^[0-9a-f]{40}$")
_FULL_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_NULL_SHA = "0" * 40
PR_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}


def verify_signature(secret: str, body: bytes, header: str | None) -> bool:
    """Constant-time check of the X-Hub-Signature-256 header over the raw request body."""
    if not secret or not header or not header.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header[len("sha256="):])


@dataclass(frozen=True)
class ScanRequest:
    kind: str  # pull_request | push
    installation_id: int
    full_name: str
    head_sha: str
    base_sha: str | None  # PR base commit: its .repobouncer.yaml is the trusted policy source
    pr_number: int | None
    branch: str | None


def _get(d: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(d, dict):
            return None
        d = d.get(key)
    return d


def parse_event(event: str, payload: dict[str, Any]) -> ScanRequest | None:
    """Return a ScanRequest for events that should trigger a scan, else None. Invalid data raises ValueError."""
    installation_id = _get(payload, "installation", "id")
    full_name = _get(payload, "repository", "full_name")
    if event not in ("pull_request", "push"):
        return None
    if not isinstance(installation_id, int) or isinstance(installation_id, bool) or installation_id <= 0:
        raise ValueError("missing installation id")
    if not isinstance(full_name, str) or not _FULL_NAME.match(full_name) or ".." in full_name:
        raise ValueError("invalid repository name")

    if event == "pull_request":
        if payload.get("action") not in PR_ACTIONS:
            return None
        head, base = _get(payload, "pull_request", "head", "sha"), _get(payload, "pull_request", "base", "sha")
        number = _get(payload, "pull_request", "number")
        if not (isinstance(head, str) and _SHA.match(head) and isinstance(base, str) and _SHA.match(base)):
            raise ValueError("invalid commit sha")
        if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
            raise ValueError("invalid pull request number")
        ref = _get(payload, "pull_request", "head", "ref")
        return ScanRequest("pull_request", installation_id, full_name, head, base, number,
                           ref[:200] if isinstance(ref, str) else None)

    # push: only the default branch, never branch deletions
    ref, after = payload.get("ref"), payload.get("after")
    default_branch = _get(payload, "repository", "default_branch")
    if payload.get("deleted") or after == _NULL_SHA:
        return None
    if not isinstance(after, str) or not _SHA.match(after):
        raise ValueError("invalid commit sha")
    if not isinstance(default_branch, str) or ref != f"refs/heads/{default_branch}":
        return None
    return ScanRequest("push", installation_id, full_name, after, None, None, default_branch[:200])
