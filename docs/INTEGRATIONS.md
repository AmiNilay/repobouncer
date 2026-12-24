# Git provider integrations

## GitHub (implemented, tested against a mocked GitHub API only)

> **Not yet verified against live GitHub.** All behaviour is covered by tests that use a fake GitHub (signed JWTs with
> a real RSA key, real tarballs, redirects, check runs), but nothing has run against github.com yet. Do a smoke test on a
> throwaway repository before relying on it.

### Setup (GitHub App)
Create a GitHub App (Settings -> Developer settings -> GitHub Apps) with the **minimum** permissions:

| Permission | Level | Why |
|---|---|---|
| Contents | Read | download the commit snapshot, read `.repobouncer.yaml` |
| Pull requests | Read | PR metadata in webhook payloads |
| Checks | Read & write | publish the "RepoBouncer" check run |
| Metadata | Read | mandatory |

Subscribe to events: **Pull request**, **Push**. Webhook URL: `https://<your-host>/api/v1/webhooks/github`
(use HTTPS), with a random webhook secret. No user OAuth, no personal access tokens, no repository write access.

Server environment:

| Variable | Meaning |
|---|---|
| `REPOBOUNCER_GITHUB_APP_ID` | the App id |
| `REPOBOUNCER_GITHUB_PRIVATE_KEY` or `..._PATH` | PEM private key (prefer a mounted secret file via `_PATH`) |
| `REPOBOUNCER_GITHUB_WEBHOOK_SECRET` | the webhook secret; **without it the endpoint answers 503** |
| `REPOBOUNCER_PUBLIC_BASE_URL` | used for "open the full report" links |
| `REPOBOUNCER_GITHUB_API_URL` | GitHub Enterprise Server API root (default `https://api.github.com`) |
| `REPOBOUNCER_MAX_ARCHIVE_BYTES`, `REPOBOUNCER_MAX_ARCHIVE_FILES` | snapshot limits (200 MB / 20 000 files) |

Then, as the administrator: register the installation id (`POST /api/v1/integrations/github/installations`), create the
repository in RepoBouncer with its `https://github.com/<owner>/<name>` URL, and link it
(`PUT /api/v1/repos/{id}/github`). **Only linked repositories are ever scanned**; events for anything else are ignored
without a single GitHub API call. The scan binaries (Gitleaks, OSV-Scanner, Semgrep) must be installed on the server.

### Behaviour
* `pull_request` (opened, synchronize, reopened, ready_for_review) and `push` to the default branch trigger a scan in the
  background. A **check run** named "RepoBouncer" is created `in_progress`, then completed as `failure` (policy violated,
  or a scanner could not run so the scan is incomplete) or `success`. Any error fails the check (fail closed).
* Results are stored like uploaded scans (history, new/resolved findings, dashboard).
* Continuous monitoring: see `REPOBOUNCER_MONITOR_INTERVAL_HOURS` in the main README.

### Security model
* **Webhook authentication:** HMAC-SHA256 (`X-Hub-Signature-256`) over the raw body, constant-time comparison, verified
  *before* the body is parsed. Replayed `X-GitHub-Delivery` ids are dropped. All payload fields used in URLs or paths are
  validated against strict patterns.
* **Policy source:** a PR's own `.repobouncer.yaml` is **ignored**; policy comes from the PR's *base* commit (or the pushed
  commit for default-branch pushes). Otherwise a PR could add an exception for its own findings. Timeouts from that file
  are clamped.
* **Tokens:** installation tokens (1 h) are requested with a reduced permission set, kept only in memory, never written to
  the database, logs or audit records, and never sent to the download host (the redirect to `codeload` carries no
  `Authorization` header). The App private key is read from the environment/secret file only.
* **Snapshots:** streamed with a size cap; extracted with path-traversal, symlink/hardlink, special-file, file-count and
  decompression-bomb protection; never executed; the temp directory is always removed.
* **Output:** check-run text contains rule, severity and location only: no code excerpts. Server paths are never exposed.
* **Tenancy:** installations are registered by an administrator, and only the registrant may link repositories to them, so
  naming someone else's repository cannot redirect its scan results to you.

### Known limitations
* Single-organization model: per-user verification of GitHub installation ownership (OAuth "user authorization")
  is not implemented. Do not expose administrator rights to untrusted users.
* The job queue is in-process threads (`REPOBOUNCER_JOB_WORKERS`); jobs in flight are lost if the server restarts (use GitHub's "Redeliver" button to
  run them again; it also works for failed or incomplete scans). A
  durable Redis/Celery runner can implement the small `JobRunner` protocol.
* Fork PRs are scanned from the base repository's copy of the head commit; commits GitHub cannot serve will fail the check.

## GitLab and Bitbucket (planned; not implemented)

The GitHub code is split so a second provider only needs the provider-specific parts:

| Concern | GitHub (done) | GitLab (plan) | Bitbucket (plan) |
|---|---|---|---|
| Webhook authentication | HMAC signature header | secret token header (`X-Gitlab-Token`, constant-time compare) | HMAC signature (`X-Hub-Signature`) |
| Events | pull_request, push | Merge Request Hook, Push Hook | `pullrequest:created/updated`, `repo:push` |
| Credentials | App installation token | project/group access token (least scope: `read_repository`, `api` for statuses), encrypted at rest | Repository access token / app password, encrypted at rest |
| Snapshot | tarball API | repository archive API | `get/downloads` source archive |
| Result publication | check runs | commit status / MR note | commit build status / PR comment |

Shared and reusable as-is: archive extraction, policy-from-base-ref logic, job runner, ingestion, deduplication, dashboard.
Unlike GitHub Apps, GitLab/Bitbucket tokens are long-lived: they must be encrypted at rest (key from
`REPOBOUNCER_TOKEN_ENCRYPTION_KEY`, Fernet) and never returned by the API. That storage layer is the main new work.
