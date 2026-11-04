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
pip install semgrep                                  # SAST engine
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
| `reposhield scan [PATH]` | Scan a directory (`--staged`, `--secrets`, `--dependencies`, `--code`, `--configuration`, `--format terminal\|json\|html`, `-o FILE`) |
| `reposhield report` | Re-render the last scan (`--format terminal\|json\|html`, `--no-evidence`) |
| `reposhield install-hooks` / `uninstall-hooks` | Manage the pre-commit hook (see [docs/GIT_HOOKS.md](docs/GIT_HOOKS.md)) |
| `reposhield --version` | Print the version |

Exit codes: `0` clean, `1` policy failed (blocking findings), `2` error or incomplete scan.

## Scanners
**Secrets (Gitleaks).** Runs with a RepoShield-generated config, so a scanned repo's `.gitleaks.toml` and inline
`gitleaks:allow` comments cannot hide secrets; use auditable `exceptions` in `.reposhield.yaml` instead. Adds custom
rules for database connection-string passwords and hardcoded password assignments. Provider tokens and private keys are
CRITICAL/confirmed; heuristic rules (`generic-api-key`, `jwt`, `hardcoded-password-assignment`) are *potential* and do
not block. Secrets are redacted before they enter any finding, report or log. Gitleaks' own defaults skip some paths
(`node_modules`, vendored code, images).

**Dependencies (OSV-Scanner).** `requirements*.txt`, `pyproject.toml` (exact `==` pins), `package-lock.json`,
`pnpm-lock.yaml`, `yarn.lock` (also `poetry.lock`, `Pipfile.lock`, `uv.lock`). `package.json` alone cannot be checked, so a
missing lockfile is reported as an INFO notice. **Privacy:** package names and versions (never source) are sent to
osv.dev (and deps.dev for transitive resolution). Severity comes only from advisory data (CVSS bands, else the advisory's
label, else *unknown* = INFO); fixed versions appear only when the advisory lists them.

**Static analysis (Semgrep).** Registry packs from `scanners.semgrep_rulesets` (only `p/` and `r/` ids accepted).
`--metrics=off`; source is never uploaded. Repo `.gitignore`/`.semgrepignore` files are ignored so they cannot hide code.
ERROR=HIGH (CRITICAL when impact and confidence are both HIGH), WARNING=MEDIUM, INFO=LOW; only HIGH-confidence rules are
*confirmed*. Non-security (best-practice) rules are dropped.

**Configuration (native, offline).** Dockerfiles, Compose files, `.env` (templates skipped), GitHub Actions
(pwn-request, script injection, pipe-to-shell, unpinned actions, write-all), `.npmrc`, disabled TLS verification.
Nothing from the scanned repo is executed.

## Policy and exceptions
`.reposhield.yaml` sets `fail_on_severity`, `block_on_secrets`, `block_on_critical_sast`, `max_allowed_findings`, path
and rule exclusions, scanner toggles and timeouts. Only **confirmed** findings block. `exceptions` entries require a
`reason` and `approved_by`, may expire, and every applied exception appears in the report.

## Security design
No shell is ever used to run tools (argument lists only); scanned repo content is never executed; staged scans read the
Git **index** from an isolated temp directory that is always removed; paths are checked against traversal; symlinks are
not followed; secrets are redacted before storage or logging; HTML reports escape all values, contain no scripts and
only link `https://` URLs.

## Tests
`pytest` runs unit, CLI, security, integration (real Git, Gitleaks, OSV-Scanner, Semgrep; skipped if a tool is absent
or offline) and benchmark-regression tests. Test credentials are synthetic and built at runtime.
