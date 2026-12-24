# Scanners, policy and security design

## Scanners
**Secrets (Gitleaks).** Runs with a RepoBouncer-generated config, so a scanned repo's `.gitleaks.toml`, `.gitleaksignore` and inline
`gitleaks:allow` comments cannot hide secrets; use auditable `exceptions` in `.repobouncer.yaml` instead. Adds custom
rules for database connection-string passwords and hardcoded password assignments. Provider tokens and private keys are
CRITICAL/confirmed; heuristic rules (`generic-api-key`, `jwt`, `hardcoded-password-assignment`) are *potential* and do
not block. Secrets are redacted before they enter any finding, report or log. Gitleaks' own defaults skip some paths
(`node_modules`, vendored code, images).

**Secrets in Git history (Gitleaks).** `repobouncer scan --history` reads every commit on every branch and tag, so it finds
secrets that were later changed or deleted. Each finding names the commit and date, but not the author. The same exclusions,
exceptions and policy apply. The project's `.gitleaksignore`, `.gitleaks.toml`, `.gitattributes` and `gitleaks:allow` comments
cannot hide anything. A shallow clone, or history that Git cannot fully read, is reported as incomplete (exit code 2). Merge
commits are not compared with their parents, so a secret typed only while resolving a merge conflict is not found here. For a
long history, raise `scanners.scanner_timeout_seconds`. History reports cannot be uploaded to the server.

**Dependencies (OSV-Scanner).** `requirements*.txt`, `pyproject.toml` (exact `==` pins), `package-lock.json`,
`pnpm-lock.yaml`, `yarn.lock` (also `poetry.lock`, `Pipfile.lock`, `uv.lock`). `package.json` alone cannot be checked, so a
missing lockfile is reported as an INFO notice. **Privacy:** package names and versions (never source) are sent to
osv.dev (and deps.dev for transitive resolution). Severity comes only from advisory data (CVSS bands, else the advisory's
label, else *unknown* = INFO); fixed versions appear only when the advisory lists them. A scanned repo's
`osv-scanner.toml` is ignored, so it cannot hide vulnerabilities; use `exceptions` in `.repobouncer.yaml` instead.

**Static analysis (Semgrep).** Registry packs from `scanners.semgrep_rulesets` (only `p/` and `r/` ids accepted).
`--metrics=off`; source is never uploaded. Repo `.gitignore`/`.semgrepignore` files and inline `nosemgrep` comments are ignored so they cannot hide code.
ERROR=HIGH (CRITICAL when impact and confidence are both HIGH), WARNING=MEDIUM, INFO=LOW; only HIGH-confidence rules are
*confirmed*. Non-security (best-practice) rules are dropped.

**Configuration (native, offline).** Dockerfiles, Compose files, `.env` (templates skipped), GitHub Actions
(pwn-request, script injection, pipe-to-shell, unpinned actions, write-all), `.npmrc`, disabled TLS verification.
Nothing from the scanned repo is executed.

**AI tool and editor settings (native, offline).** Finds what a project makes these tools do by themselves: Claude Code,
Codex, Cursor, Copilot, Gemini CLI, VS Code and dev containers. It reads their hooks, MCP servers, automatic tasks,
environment settings, approval settings and instruction files, plus any project script that a hook starts.

| Finding | Blocks a scan? |
|---|---|
| A command that downloads and runs code, hides itself, or sends keys away | Yes |
| A setting that swaps programs such as `git`, or turns off all approval prompts | Yes |
| Invisible text in instruction files | Yes |
| An ordinary hook, MCP server or automatic task | No. It is listed for review |
| A file that can't be read, or links outside the project | No. It is listed for review |

`repobouncer check` runs only this scanner. It ignores the project's `.repobouncer.yaml`, because a hostile project would use
that file to excuse itself. It also skips `node_modules`. What it can't see:
* a command that looks ordinary but starts a harmful program, such as `npm test`. Scripts named directly in a hook are read, but
  not what those scripts start in turn
* the `.git` folder. In a downloaded archive (not a clone), Git's own settings can also run commands
* plugins or MCP servers fetched from the internet, other tools' settings, and settings outside the folder you name

## Policy and exceptions
`.repobouncer.yaml` sets `fail_on_severity`, `block_on_secrets`, `block_on_critical_sast`, `max_allowed_findings`, path
and rule exclusions, scanner toggles and timeouts. Only **confirmed** findings block. `exceptions` entries require a
`reason` and `approved_by`, may expire, and every applied exception appears in the report.

By default the policy is read from the scanned folder, so a change could relax its own checks. In CI, pass
`--config-ref <base commit>` to read it from trusted history instead (see `ci/`). Also protect the CI workflow file:
anyone who can change it can remove the scan. See also [Git hooks and exceptions](GIT_HOOKS.md).

## Security design
No shell is ever used to run tools (argument lists only); scanned repo content is never executed; staged scans read the
Git **index** from an isolated temp directory that is always removed; paths are checked against traversal; symlinks are
not followed; secrets are redacted before storage or logging; HTML reports escape all values, contain no scripts and
only link `https://` URLs.
