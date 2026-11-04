# RepoShield

Developer security & vulnerability prevention platform. The CLI is the primary product:
it orchestrates Gitleaks (secrets), OSV-Scanner (dependencies) and Semgrep (SAST), plus native
configuration checks, and can block risky commits via a Git pre-commit hook.

**Status:** Phases 1-5 done: CLI, engine, policy, Git hook, and all four scanners (Gitleaks secrets,
OSV-Scanner dependencies, Semgrep SAST, native configuration checks).

## Secret detection (Gitleaks)
Requires the `gitleaks` binary (`winget install Gitleaks.Gitleaks`, `brew install gitleaks`, or set
`REPOSHIELD_GITLEAKS_PATH`). RepoShield runs Gitleaks with its own generated config, so a scanned
repo's `.gitleaks.toml` and inline `gitleaks:allow` comments cannot hide secrets; use
`exclusions` in `.reposhield.yaml` for audited exceptions. Gitleaks' built-in default rules still skip
some paths (e.g. `node_modules`, vendored code, images, lockfiles). Severity is RepoShield's own
classification (Gitleaks provides none): provider-specific tokens and private keys are CRITICAL and
confirmed; generic/entropy rules (`generic-api-key`, `jwt`) are reported as *potential* and do not block.

## Dependency scanning (OSV-Scanner)
Needs the `osv-scanner` binary (`winget install Google.OSVScanner`, or `REPOSHIELD_OSV_PATH`).
Covers `requirements*.txt`, `pyproject.toml` (exact `==` pins; RepoShield reads them itself), `package-lock.json`,
`pnpm-lock.yaml`, `yarn.lock` (plus `poetry.lock`, `Pipfile.lock`, `uv.lock`). `package.json` alone cannot be
checked (no installed versions): a lockfile is required and RepoShield reports an INFO notice if it is missing.
**Privacy:** OSV-Scanner sends package names and versions (never source code) to osv.dev, and deps.dev for
transitive resolution of `requirements.txt`. Severity comes only from the advisory (CVSS bands, else the
advisory's own label, else *unknown* = INFO); fixed versions are shown only when the advisory lists them.

## Static analysis (Semgrep)
Needs `semgrep` (`pip install semgrep`, or `REPOSHIELD_SEMGREP_PATH`). Uses registry packs from
`scanners.semgrep_rulesets` (default: python, javascript, typescript, java, security-audit; only `p/` and `r/`
identifiers are accepted). Only rule-pack downloads leave the machine (`--metrics=off`); source is never uploaded.
Scanned repos' `.gitignore`/`.semgrepignore` are ignored so they cannot hide code. Severity: ERROR=HIGH (CRITICAL when
the rule's impact and confidence are both HIGH), WARNING=MEDIUM, INFO=LOW; only rules with HIGH confidence are
*confirmed* (and can block commits). Non-security (best-practice) rules are dropped. Static analysis does not find
every vulnerability.

## Configuration scanning
Native, static, offline. Dockerfiles, Compose files, `.env` files (templates like `.env.example` are skipped),
GitHub Actions workflows (pwn-request, script injection, pipe-to-shell, unpinned actions, write-all), `.npmrc`,
and disabled-TLS-verification settings in common config formats. Every rule id can be suppressed in `.reposhield.yaml`.

## Limitations
- Static analysis cannot detect every vulnerability; no detection rate of 100% is claimed.
- Git hooks can be bypassed (`git commit --no-verify`). Use server-side CI checks for
  stronger enforcement.

## Development
```
python -m venv .venv && .venv\Scripts\activate
pip install -e ".[dev]"
pytest
```
