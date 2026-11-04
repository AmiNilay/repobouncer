# RepoShield

Developer security & vulnerability prevention platform. The CLI is the primary product:
it orchestrates Gitleaks (secrets), OSV-Scanner (dependencies) and Semgrep (SAST), plus native
configuration checks, and can block risky commits via a Git pre-commit hook.

**Status:** Phases 1-3 done (CLI, engine, policy, git hook, Gitleaks secret scanning). OSV, Semgrep and config scanners are NOT implemented yet: a default scan reports them as skipped and exits 2. Until Phase 4/5, set `enable_dependencies/enable_sast/enable_configuration: false` in `.reposhield.yaml` (or scan with `--secrets`) before installing the pre-commit hook, otherwise it blocks every commit.

## Secret detection (Gitleaks)
Requires the `gitleaks` binary (`winget install Gitleaks.Gitleaks`, `brew install gitleaks`, or set
`REPOSHIELD_GITLEAKS_PATH`). RepoShield runs Gitleaks with its own generated config, so a scanned
repo's `.gitleaks.toml` and inline `gitleaks:allow` comments cannot hide secrets; use
`exclusions` in `.reposhield.yaml` for audited exceptions. Gitleaks' built-in default rules still skip
some paths (e.g. `node_modules`, vendored code, images, lockfiles). Severity is RepoShield's own
classification (Gitleaks provides none): provider-specific tokens and private keys are CRITICAL and
confirmed; generic/entropy rules (`generic-api-key`, `jwt`) are reported as *potential* and do not block.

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
