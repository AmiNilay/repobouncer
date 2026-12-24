# Git hooks and exceptions

`repobouncer install-hooks` writes `.git/hooks/pre-commit` (respecting `core.hooksPath`). It runs
`repobouncer scan --staged` against the **staged content** of your commit, not your working tree.

* A foreign pre-commit hook is never overwritten without `--force`; `uninstall-hooks` only removes RepoBouncer's own.
* The hook fails closed: if `repobouncer` is not on PATH, or a scanner cannot run (exit code 2), the commit is blocked.
* **Hooks can be bypassed** with `git commit --no-verify` (and by never installing them). They are a convenience for
  developers, not an enforcement boundary. Enforce with a required server-side CI check (see `docs/ci/`).

## Exceptions (auditable)
Add to `.repobouncer.yaml`. `reason` and `approved_by` are mandatory, `expires` is optional. Expired exceptions stop
applying and are shown as warnings; every applied exception is listed in the report (`exceptions_applied`).

```yaml
exceptions:
  - finding_id: RS-1A2B3C4D5E6F
    reason: "Test credential for the local mock server, rotated monthly"
    approved_by: security-team
    expires: 2027-03-31
  - rule_id: CVE-2023-0001          # CVE / GHSA / rule id
    path: "legacy/requirements.txt" # optional glob
    reason: "Not reachable: only used in build tooling"
    approved_by: jane.doe
```

Review changes to `.repobouncer.yaml` like code (for example with CODEOWNERS): anyone who can edit it can add exceptions.
In CI, `repobouncer scan --config-ref <base commit>` stops a change from using its own edited policy.
