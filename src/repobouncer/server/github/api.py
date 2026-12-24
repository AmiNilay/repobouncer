"""Minimal GitHub REST client for a GitHub App.

* The app private key signs a short-lived JWT; that is exchanged for an installation token limited to the
  permissions we need (contents:read, pull_requests:read, checks:write, metadata:read).
* Installation tokens live only in memory (1 hour lifetime) and are never persisted or logged.
* Every path segment that comes from a webhook is validated and URL-quoted.
"""
from __future__ import annotations

import re
import tempfile
import threading
import time
from pathlib import Path
from urllib.parse import quote

import httpx
import jwt

from repobouncer.server.settings import Settings

_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_BRANCH = re.compile(r"^[A-Za-z0-9._/-]{1,200}$")
API_VERSION = "2022-11-28"
INSTALLATION_PERMISSIONS = {"contents": "read", "pull_requests": "read", "checks": "write", "metadata": "read"}


class GitHubError(Exception):
    """A GitHub API call failed. Messages never contain tokens or response bodies."""


def split_full_name(full_name: str) -> tuple[str, str]:
    owner, _, repo = full_name.partition("/")
    if not (_NAME.match(owner) and _NAME.match(repo)) or ".." in (owner, repo):
        raise GitHubError("invalid repository name")
    return owner, repo


class GitHubClient:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None) -> None:
        self._s = settings
        self._http = httpx.Client(base_url=settings.github_api_url, timeout=30.0, transport=transport,
                                  follow_redirects=False)
        self._download = httpx.Client(timeout=120.0, transport=transport, follow_redirects=False)
        self._tokens: dict[int, tuple[str, float]] = {}
        self._lock = threading.Lock()

    def close(self) -> None:
        self._http.close()
        self._download.close()

    # ---- authentication -------------------------------------------------------------------------
    def _app_jwt(self) -> str:
        if not self._s.github_app_id or not self._s.github_private_key:
            raise GitHubError("GitHub App is not configured")
        now = int(time.time())
        return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": self._s.github_app_id},
                          self._s.github_private_key, algorithm="RS256")

    def installation_token(self, installation_id: int) -> str:
        with self._lock:
            cached = self._tokens.get(installation_id)
            if cached and cached[1] - time.time() > 120:
                return cached[0]
        res = self._request("POST", f"/app/installations/{int(installation_id)}/access_tokens",
                            bearer=self._app_jwt(), json={"permissions": INSTALLATION_PERMISSIONS})
        data = res.json()
        token = data.get("token")
        if not isinstance(token, str) or not token:
            raise GitHubError("GitHub did not return an installation token")
        with self._lock:
            self._tokens[installation_id] = (token, time.time() + 3000)  # re-mint well before the 1h expiry
        return token

    # ---- plumbing ---------------------------------------------------------------------------------
    def _headers(self, bearer: str, accept: str = "application/vnd.github+json") -> dict[str, str]:
        return {"Authorization": f"Bearer {bearer}", "Accept": accept, "X-GitHub-Api-Version": API_VERSION,
                "User-Agent": "repobouncer"}

    def _request(self, method: str, path: str, *, bearer: str, accept: str = "application/vnd.github+json",
                 json: object | None = None, ok: tuple[int, ...] = (200, 201)) -> httpx.Response:
        for attempt in (1, 2):
            try:
                res = self._http.request(method, path, headers=self._headers(bearer, accept), json=json)
            except httpx.HTTPError as err:
                raise GitHubError(f"GitHub request failed: {type(err).__name__}") from None
            retry_after = res.headers.get("retry-after")
            limited = res.status_code == 429 or (res.status_code == 403 and res.headers.get("x-ratelimit-remaining") == "0")
            if limited and attempt == 1 and retry_after and retry_after.isdigit() and int(retry_after) <= 30:
                time.sleep(int(retry_after))
                continue
            if res.status_code in ok:
                return res
            raise GitHubError(f"GitHub returned HTTP {res.status_code} for {method} {path.split('?')[0][:60]}")
        raise GitHubError("GitHub rate limit exceeded")

    # ---- repository content -----------------------------------------------------------------------
    def download_tarball(self, token: str, full_name: str, sha: str, max_bytes: int) -> Path:
        """Stream the repository snapshot at ``sha`` to a temp file, enforcing a size cap. Caller deletes it."""
        owner, repo = split_full_name(full_name)
        if not _SHA.match(sha):
            raise GitHubError("invalid commit sha")
        path = f"/repos/{quote(owner)}/{quote(repo)}/tarball/{sha}"
        res = self._http.send(self._http.build_request("GET", path, headers=self._headers(token)), stream=True)
        try:
            if res.status_code in (301, 302, 307):
                location = res.headers.get("location", "")
                res.close()
                # Redirect target (codeload) is on another host: follow it WITHOUT our Authorization header.
                if not location.startswith("https://"):
                    raise GitHubError("unexpected redirect target")
                res = self._download.send(self._download.build_request("GET", location, headers={"User-Agent": "repobouncer"}),
                                          stream=True)
            if res.status_code != 200:
                raise GitHubError(f"GitHub returned HTTP {res.status_code} while downloading the repository")
            fd, name = tempfile.mkstemp(prefix="repobouncer-archive-", suffix=".tar.gz")
            total = 0
            try:
                with open(fd, "wb") as out:
                    for chunk in res.iter_bytes(64 * 1024):
                        total += len(chunk)
                        if total > max_bytes:
                            raise GitHubError("repository archive is too large")
                        out.write(chunk)
            except BaseException:
                Path(name).unlink(missing_ok=True)
                raise
            return Path(name)
        finally:
            res.close()

    def get_file(self, token: str, full_name: str, file_path: str, ref: str) -> str | None:
        """Raw file content at a ref, or None if it does not exist."""
        owner, repo = split_full_name(full_name)
        if not _SHA.match(ref):
            raise GitHubError("invalid ref")
        url = f"/repos/{quote(owner)}/{quote(repo)}/contents/{quote(file_path)}?ref={ref}"
        try:
            res = self._http.request("GET", url, headers=self._headers(token, "application/vnd.github.raw+json"))
        except httpx.HTTPError as err:
            raise GitHubError(f"GitHub request failed: {type(err).__name__}") from None
        if res.status_code == 404:
            return None
        if res.status_code != 200:
            raise GitHubError(f"GitHub returned HTTP {res.status_code} reading {file_path}")
        return res.text[:200_000]

    def get_default_head(self, token: str, full_name: str) -> tuple[str, str]:
        """(default branch, commit sha at its head)."""
        owner, repo = split_full_name(full_name)
        base = f"/repos/{quote(owner)}/{quote(repo)}"
        branch = self._request("GET", base, bearer=token, ok=(200,)).json().get("default_branch")
        if not isinstance(branch, str) or not _BRANCH.match(branch):
            raise GitHubError("unexpected default branch name")
        sha = self._request("GET", f"{base}/commits/{quote(branch, safe='')}", bearer=token,
                            accept="application/vnd.github.sha", ok=(200,)).text.strip()
        if not _SHA.match(sha):
            raise GitHubError("unexpected commit sha")
        return branch, sha

    # ---- checks -----------------------------------------------------------------------------------
    def create_check_run(self, token: str, full_name: str, head_sha: str, name: str) -> int:
        owner, repo = split_full_name(full_name)
        res = self._request("POST", f"/repos/{quote(owner)}/{quote(repo)}/check-runs", bearer=token,
                            json={"name": name, "head_sha": head_sha, "status": "in_progress"})
        return int(res.json()["id"])

    def complete_check_run(self, token: str, full_name: str, check_run_id: int, *, conclusion: str,
                           title: str, summary: str) -> None:
        owner, repo = split_full_name(full_name)
        self._request("PATCH", f"/repos/{quote(owner)}/{quote(repo)}/check-runs/{int(check_run_id)}", bearer=token,
                      json={"status": "completed", "conclusion": conclusion,
                            "output": {"title": title[:250], "summary": summary[:60000]}})
