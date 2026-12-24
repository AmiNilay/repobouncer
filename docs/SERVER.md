# API server and dashboard (optional)

The command-line tool works without any of this.

## API server
`repobouncer serve` runs the FastAPI backend (`pip install -e ".[server]"`). Configure with environment variables:
`REPOBOUNCER_DATABASE_URL` (default SQLite; use `postgresql+psycopg://...` in production), `REPOBOUNCER_ALLOW_REGISTRATION`
(the first registered user becomes admin; further sign-ups are closed unless enabled), `REPOBOUNCER_CORS_ORIGINS`,
`REPOBOUNCER_TRUST_PROXY`. Create the schema with `alembic upgrade head`.
Workflow: `repobouncer scan` -> `REPOBOUNCER_TOKEN=... repobouncer upload --repo-id N`.
Security: scrypt password hashes (OWASP-recommended cost; older hashes are upgraded at the next login); opaque bearer tokens stored only as SHA-256 hashes and shown once; per-IP/email login
throttling and request rate limits (in-process: use a shared store when running several workers); body-size limits;
strict input validation (validation errors never echo submitted values); security headers; generic 500 responses with a
request id; every query is scoped to the owner (foreign resources return 404); an admin-only audit log that never records
secrets; uploaded evidence is re-redacted server-side. The API never executes repository
code; it downloads a repository only when you link it through the GitHub integration.

## Dashboard
React + TypeScript + Vite + Tailwind in `dashboard/` (overview with totals and 30-day trends, repositories, scan history with
new/resolved findings, scan details with filters; light/dark theme). The session token is kept in `sessionStorage` only.
```
cd dashboard && npm ci && npm run build          # typecheck + production build -> dashboard/dist
REPOBOUNCER_DASHBOARD_DIR=dashboard/dist repobouncer serve   # one process serves the SPA and the API
npm run dev                                      # development (proxies /api to 127.0.0.1:8000)
npm test                                         # Vitest + Testing Library
```
The SPA is served with a strict CSP (`script-src 'self'`, no inline scripts); the API keeps `default-src 'none'`.

## Operations
* `REPOBOUNCER_MONITOR_INTERVAL_HOURS=24` re-scans the default branch of every GitHub-linked repository on a schedule, so a
  newly published advisory shows up as a *new* finding without any code change (no check runs are created for these).
* `REPOBOUNCER_RETAIN_SCANS_PER_REPO=200` keeps the newest N scans per repository (0 = keep all); webhook delivery ids expire
  after 7 days. Both run during the monitor sweep.
* `GET /healthz` (liveness) and `GET /readyz` (readiness: database reachable; reveals no internals).
* List endpoints use a constant number of queries regardless of data size (guarded by tests); migrations are checked
  against the models for drift. Rate limiting is in-process: use a shared store if you run several workers.

## GitHub integration
Signed webhooks -> isolated snapshot scan -> "RepoBouncer" check run on the commit (details, setup, security model and the
GitLab/Bitbucket plan in [INTEGRATIONS.md](INTEGRATIONS.md)). Implemented and tested against a mocked GitHub
API only; **not yet verified against live GitHub**.
