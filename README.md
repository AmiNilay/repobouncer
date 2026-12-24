# RepoShield

Developer security and vulnerability prevention. The **CLI is the primary product**: it orchestrates
[Gitleaks](https://github.com/gitleaks/gitleaks) (secrets), [OSV-Scanner](https://google.github.io/osv-scanner/)
(dependencies), [Semgrep](https://semgrep.dev) (static analysis) and native configuration checks, and can block risky
commits through a Git pre-commit hook. A FastAPI backend and React dashboard are secondary interfaces
(see `server/` and `dashboard/`).

> A clean scan is not proof of security. Static analysis and vulnerability databases do not find everything, and
> Git hooks can be bypassed (`git commit --no-verify`); use a required server-side CI check for real enforcement
> (`docs/ci/`). Measured detection rates are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md) and apply to that corpus only.

## Install (development)
```
python -m venv .venv && .venv\Scripts\activate      # or: source .venv/bin/activate
pip install -e ".[dev]"
pipx install semgrep   # or a dedicated venv; keep it OUT of this venv (conflicting pins). Then set REPOSHIELD_SEMGREP_PATH if needed
pip install -e ".[server]"                           # optional: API server (FastAPI, SQLAlchemy, Alembic)
winget install Gitleaks.Gitleaks Google.OSVScanner   # or brew/apt/releases; or set REPOSHIELD_*_PATH
pytest
```
Scanner binaries are located on PATH or via `REPOSHIELD_GITLEAKS_PATH`, `REPOSHIELD_OSV_PATH`,
`REPOSHIELD_SEMGREP_PATH`. A missing scanner is reported as **skipped** and the scan exits 2 (incomplete); it is
never silently treated as clean.

## Commands
| Command | Purpose |
|---|---|
| `reposhield init` | Write a default `.reposhield.yaml` |
| `reposhield scan [PATH]` | Scan a directory (`--staged`, `--secrets`, `--dependencies`, `--code`, `--configuration`, `--config-ref REF`, `--format terminal\|json\|html`, `-o FILE`) |
| `reposhield report` | Re-render the last scan (`--format terminal\|json\|html`, `--no-evidence`) |
| `reposhield install-hooks` / `uninstall-hooks` | Manage the pre-commit hook (see [docs/GIT_HOOKS.md](docs/GIT_HOOKS.md)) |
| `reposhield serve` / `upload` | Run the API server; upload a scan report to it (see below) |
| `reposhield --version` | Print the version |

Exit codes: `0` clean, `1` policy failed (blocking findings), `2` error or incomplete scan.

## Scanners
**Secrets (Gitleaks).** Runs with a RepoShield-generated config, so a scanned repo's `.gitleaks.toml`, `.gitleaksignore` and inline
`gitleaks:allow` comments cannot hide secrets; use auditable `exceptions` in `.reposhield.yaml` instead. Adds custom
rules for database connection-string passwords and hardcoded password assignments. Provider tokens and private keys are
CRITICAL/confirmed; heuristic rules (`generic-api-key`, `jwt`, `hardcoded-password-assignment`) are *potential* and do
not block. Secrets are redacted before they enter any finding, report or log. Gitleaks' own defaults skip some paths
(`node_modules`, vendored code, images).

**Dependencies (OSV-Scanner).** `requirements*.txt`, `pyproject.toml` (exact `==` pins), `package-lock.json`,
`pnpm-lock.yaml`, `yarn.lock` (also `poetry.lock`, `Pipfile.lock`, `uv.lock`). `package.json` alone cannot be checked, so a
missing lockfile is reported as an INFO notice. **Privacy:** package names and versions (never source) are sent to
osv.dev (and deps.dev for transitive resolution). Severity comes only from advisory data (CVSS bands, else the advisory's
label, else *unknown* = INFO); fixed versions appear only when the advisory lists them. A scanned repo's
`osv-scanner.toml` is ignored, so it cannot hide vulnerabilities; use `exceptions` in `.reposhield.yaml` instead.

**Static analysis (Semgrep).** Registry packs from `scanners.semgrep_rulesets` (only `p/` and `r/` ids accepted).
`--metrics=off`; source is never uploaded. Repo `.gitignore`/`.semgrepignore` files and inline `nosemgrep` comments are ignored so they cannot hide code.
ERROR=HIGH (CRITICAL when impact and confidence are both HIGH), WARNING=MEDIUM, INFO=LOW; only HIGH-confidence rules are
*confirmed*. Non-security (best-practice) rules are dropped.

**Configuration (native, offline).** Dockerfiles, Compose files, `.env` (templates skipped), GitHub Actions
(pwn-request, script injection, pipe-to-shell, unpinned actions, write-all), `.npmrc`, disabled TLS verification.
Nothing from the scanned repo is executed.

## Policy and exceptions
`.reposhield.yaml` sets `fail_on_severity`, `block_on_secrets`, `block_on_critical_sast`, `max_allowed_findings`, path
and rule exclusions, scanner toggles and timeouts. Only **confirmed** findings block. `exceptions` entries require a
`reason` and `approved_by`, may expire, and every applied exception appears in the report.

By default the policy is read from the scanned folder, so a change could relax its own checks. In CI, pass
`--config-ref <base commit>` to read it from trusted history instead (see `docs/ci/`). Also protect the CI workflow file:
anyone who can change it can remove the scan.

## Security design
No shell is ever used to run tools (argument lists only); scanned repo content is never executed; staged scans read the
Git **index** from an isolated temp directory that is always removed; paths are checked against traversal; symlinks are
not followed; secrets are redacted before storage or logging; HTML reports escape all values, contain no scripts and
only link `https://` URLs.

## API server (optional)
`reposhield serve` runs the FastAPI backend (`pip install -e ".[server]"`). Configure with environment variables:
`REPOSHIELD_DATABASE_URL` (default SQLite; use `postgresql+psycopg://...` in production), `REPOSHIELD_ALLOW_REGISTRATION`
(the first registered user becomes admin; further sign-ups are closed unless enabled), `REPOSHIELD_CORS_ORIGINS`,
`REPOSHIELD_TRUST_PROXY`. Create the schema with `alembic upgrade head`.
Workflow: `reposhield scan` -> `REPOSHIELD_TOKEN=... reposhield upload --repo-id N`.
Security: scrypt password hashes; opaque bearer tokens stored only as SHA-256 hashes and shown once; per-IP/email login
throttling and request rate limits (in-process: use a shared store when running several workers); body-size limits;
strict input validation (validation errors never echo submitted values); security headers; generic 500 responses with a
request id; every query is scoped to the owner (foreign resources return 404); an admin-only audit log that never records
secrets; uploaded evidence is re-redacted server-side. The API does not clone or execute repositories.

## Operations
* `REPOSHIELD_MONITOR_INTERVAL_HOURS=24` re-scans the default branch of every GitHub-linked repository on a schedule, so a
  newly published advisory shows up as a *new* finding without any code change (no check runs are created for these).
* `REPOSHIELD_RETAIN_SCANS_PER_REPO=200` keeps the newest N scans per repository (0 = keep all); webhook delivery ids expire
  after 7 days. Both run during the monitor sweep.
* `GET /healthz` (liveness) and `GET /readyz` (readiness: database reachable; reveals no internals).
* List endpoints use a constant number of queries regardless of data size (guarded by tests); migrations are checked
  against the models for drift. Rate limiting is in-process: use a shared store if you run several workers.

## GitHub integration
Signed webhooks -> isolated snapshot scan -> "RepoShield" check run on the commit (details, setup, security model and the
GitLab/Bitbucket plan in [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)). Implemented and tested against a mocked GitHub
API only; **not yet verified against live GitHub**.

## Dashboard (optional)
React + TypeScript + Vite + Tailwind in `dashboard/` (overview with totals and 30-day trends, repositories, scan history with
new/resolved findings, scan details with filters; light/dark theme). The session token is kept in `sessionStorage` only.
```
cd dashboard && npm ci && npm run build          # typecheck + production build -> dashboard/dist
REPOSHIELD_DASHBOARD_DIR=dashboard/dist reposhield serve   # one process serves the SPA and the API
npm run dev                                      # development (proxies /api to 127.0.0.1:8000)
npm test                                         # Vitest + Testing Library
```
The SPA is served with a strict CSP (`script-src 'self'`, no inline scripts); the API keeps `default-src 'none'`.

## Tests
`pytest` runs unit, CLI, security, integration (real Git, Gitleaks, OSV-Scanner, Semgrep; skipped if a tool is absent
or offline) and benchmark-regression tests. Test credentials are synthetic and built at runtime.
