<p align="center">
  <img src="docs/images/scan-result.png" alt="RepoBouncer scan result: a leaked GitHub token, a vulnerable package, a command injection and an unpinned Docker image. Policy failed with 26 findings in 4 files." width="820">
</p>

<h1 align="center">RepoBouncer</h1>

<p align="center">
  Check your code for leaked secrets, vulnerable packages, risky code and unsafe configuration before you commit it.
</p>

<p align="center">
  <a href="https://github.com/AmiNilay/repobouncer/actions/workflows/tests.yml"><img src="https://github.com/AmiNilay/repobouncer/actions/workflows/tests.yml/badge.svg?branch=main" alt="Test status"></a>
</p>

<p align="center">
  <a href="https://aminilay.github.io/repobouncer/">Website</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-doesnt-do">Limits</a> ·
  <a href="#documentation">Documentation</a>
</p>

RepoBouncer is a free command-line tool. It runs three established open-source scanners alongside its own configuration
checks, then gives you one report and one pass or fail result. Its Git hook can stop a commit that contains a serious problem.

## What it checks

| Check | Finds | Powered by |
|---|---|---|
| **Secrets** | API tokens, private keys, database passwords | [Gitleaks](https://github.com/gitleaks/gitleaks) |
| **Packages** | Known vulnerabilities in Python and JavaScript dependencies | [OSV-Scanner](https://google.github.io/osv-scanner/) |
| **Code** | Risky patterns in Python, JavaScript, TypeScript and Java | [Semgrep](https://semgrep.dev) |
| **Configuration** | Unsafe Dockerfiles, Compose files, `.env` files, GitHub Actions and `.npmrc` | Built in |
| **AI tools** | Settings that make Claude Code, Codex, Cursor, Copilot, Gemini CLI or VS Code run commands by themselves | Built in |

## Is this project safe to open?

Some projects run commands as soon as you open them in an AI coding tool or editor. Check a project you don't know before you
open it:

```sh
repobouncer check path/to/project
```

It lists every hook, MCP server and automatic task it finds, and warns you about dangerous ones, such as a fake `git` or text
hidden from you but not from the AI. It works offline, needs no other scanners and runs nothing from the project. It can't prove a
project is safe: see [what it checks and misses](docs/SCANNERS.md).

## Quick start

You need Python 3.10 or newer, Git and [pipx](https://pipx.pypa.io/stable/).

**1. Install RepoBouncer**

```sh
pipx install git+https://github.com/AmiNilay/repobouncer.git
```

Use this full address: RepoBouncer isn't on PyPI.

Coming from RepoShield, the earlier name? Run `pipx uninstall reposhield` first, then `repobouncer install-hooks` in each project.
Your `.reposhield.yaml` settings keep working. Environment variables now start with `REPOBOUNCER_`.

**2. Install the scanners**

```sh
repobouncer setup
```

This downloads [Gitleaks](https://github.com/gitleaks/gitleaks), [OSV-Scanner](https://github.com/google/osv-scanner) and
[Semgrep](https://semgrep.dev) into `.repobouncer` in your home folder, and keeps any working ones you already have. It takes a few
minutes. If something doesn't work, `repobouncer doctor` shows what's wrong and how to fix it.

**3. Scan your project**

```sh
cd your-project
repobouncer scan
```

**4. Check every commit**

```sh
repobouncer init            # writes .repobouncer.yaml, your settings
repobouncer install-hooks   # adds the Git pre-commit hook
```

## Commands

| Command | What it does |
|---|---|
| `repobouncer setup` | Install the scanners |
| `repobouncer doctor` | Check that everything needed is installed and working |
| `repobouncer check` | List what a project would run by itself in an AI tool or editor |
| `repobouncer scan` | Scan the current folder, or the one you name |
| `repobouncer scan --staged` | Scan only what is staged in Git |
| `repobouncer scan --secrets` | Run one check. Also `--dependencies`, `--code`, `--configuration` and `--agents` |
| `repobouncer scan --format html -o report.html` | Save a report you can open in a browser. `json` and `sarif` work too |
| `repobouncer scan --history` | Look for secrets in all past commits, including deleted files |
| `repobouncer scan --config-ref REF` | Read the settings from a trusted commit. Use this in CI |
| `repobouncer report` | Show the last full scan again |
| `repobouncer uninstall-hooks` | Remove the Git hook |

Every scan ends with an exit code that scripts and CI can use:

| Code | Meaning |
|---|---|
| `0` | **Passed.** Nothing found that your policy blocks |
| `1` | **Failed.** Confirmed problems need fixing |
| `2` | **Incomplete.** An error occurred or a scanner could not run. This is never treated as clean |

## Settings

`.repobouncer.yaml` controls what blocks a commit. By default, confirmed problems rated high or critical do, and so does any
confirmed secret. To accept a finding, record who approved it and why:

```yaml
policy:
  fail_on_severity: HIGH

exceptions:
  - rule_id: CVE-2023-0001
    path: "legacy/requirements.txt"
    reason: "Only used in build tooling"
    approved_by: jane.doe
    expires: 2027-03-31
```

Expired exceptions stop applying, and every exception used appears in the report.

## Use it in CI

A Git hook can be skipped, so add a required CI check as well. On GitHub, save this as `.github/workflows/repobouncer.yml`:

```yaml
name: repobouncer
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: AmiNilay/repobouncer@v0.2.0
```

It installs the scanners, fails when your policy does, and shows findings on the Security tab and on pull requests. The settings
come from the base commit, so a pull request can't relax its own checks.

- It needs a Linux runner.
- Showing findings inside GitHub works on public repositories. Private ones need GitHub Code Security. Without it, set
  `upload: "false"` and read the results in the job log.
- Pull requests from forks are scanned too, but GitHub doesn't let them upload findings.

For GitLab, start from the [GitLab CI example](docs/ci/gitlab-ci.yml).

## What it doesn't do

- **Prove your code is safe.** A clean scan can still miss problems. In our small [benchmark](docs/BENCHMARKS.md), the code
  check found 8 of 13 planted vulnerabilities.
- **Fix anything for you.** It suggests a fix, and you make the change.
- **Search your Git history automatically.** A normal scan checks the files as they are now. Run `repobouncer scan --history` to
  look for old secrets.
- **Force anyone to use it.** `git commit --no-verify` skips the hook.
- **Protect its own settings.** Anyone who can edit `.repobouncer.yaml` can add exceptions, so review changes to it like code.

## Privacy

Scans run on your computer, need no account and never execute the code they scan. Two checks use the internet:

- The package check sends package names and versions to osv.dev and deps.dev.
- The code check downloads its rules from Semgrep, with usage metrics turned off.

Secrets are redacted before they reach any report or log.

## Documentation

| Page | Covers |
|---|---|
| [Scanners and policy](docs/SCANNERS.md) | What each check reads, how severity is set, security design |
| [Git hooks and exceptions](docs/GIT_HOOKS.md) | How the hook behaves, how to record exceptions |
| [Server and dashboard](docs/SERVER.md) | Optional: host scan history and trends for your team |
| [GitHub integration](docs/INTEGRATIONS.md) | Optional and experimental: not yet tested against live GitHub |
| [Benchmarks](docs/BENCHMARKS.md) | Detection results, misses and how to repeat them |

## Development

```sh
git clone https://github.com/AmiNilay/repobouncer.git
cd repobouncer
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev,server]"
pytest
```

Install Semgrep with pipx rather than in this environment, because their dependencies can conflict. If a scanner isn't on your
`PATH`, set `REPOBOUNCER_GITLEAKS_PATH`, `REPOBOUNCER_OSV_PATH` or `REPOBOUNCER_SEMGREP_PATH`. Tests that need a missing scanner
are skipped. All test credentials are synthetic.

Found a bug or have an idea? [Open an issue](https://github.com/AmiNilay/repobouncer/issues).

## License

[Apache 2.0](LICENSE)
