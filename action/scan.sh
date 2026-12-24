#!/usr/bin/env bash
# Scans the checked-out repository. Always exits 0 so the report can be uploaded; the last step sets the result.
set -euo pipefail

home="$RUNNER_TEMP/repobouncer"
sarif="$home/repobouncer.sarif"
rm -f "$sarif"
export REPOBOUNCER_GITLEAKS_PATH="${REPOBOUNCER_GITLEAKS_PATH:-$home/bin/gitleaks}"
export REPOBOUNCER_OSV_PATH="${REPOBOUNCER_OSV_PATH:-$home/bin/osv-scanner}"
export REPOBOUNCER_SEMGREP_PATH="${REPOBOUNCER_SEMGREP_PATH:-$home/semgrep/bin/semgrep}"
repobouncer="${REPOBOUNCER_COMMAND:-$home/app/bin/repobouncer}"
cd "$GITHUB_WORKSPACE"

# actions/checkout fetches one commit by default, so the base commit may be missing.
if [[ "$CONFIG_REF" =~ ^[0-9a-f]{40,64}$ ]] && ! git cat-file -e "$CONFIG_REF^{commit}" 2>/dev/null; then
  git fetch --quiet --no-tags --depth=1 origin "$CONFIG_REF" ||
    echo "::error::Could not fetch the base commit. Set fetch-depth: 0 on actions/checkout."
fi

# File names and messages come from the scanned code: stop them from being read as workflow commands.
token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
echo "::stop-commands::$token"
code=0
COLUMNS=120 "$repobouncer" scan . --config-ref "$CONFIG_REF" --no-save --format sarif --output "$sarif" || code=$?
echo
echo "::$token::"

complete=false
if [ -f "$sarif" ] && grep -q '"executionSuccessful": true' "$sarif"; then complete=true; fi
{
  echo "exit-code=$code"
  echo "complete=$complete"
  echo "sarif-file=$sarif"
} >> "$GITHUB_OUTPUT"
