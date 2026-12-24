#!/usr/bin/env bash
# Installs RepoBouncer (from this action's own code) and pinned, checksum-verified scanners into RUNNER_TEMP.
set -euo pipefail

GITLEAKS_VERSION=8.30.1
OSV_VERSION=2.7.0
SEMGREP_VERSION=1.183.0

if [ "$(uname -s)" != Linux ]; then
  echo "::error::The RepoBouncer action needs a Linux runner, for example runs-on: ubuntu-latest"
  exit 2
fi
case "$(uname -m)" in
  x86_64)
    gitleaks_arch=x64 gitleaks_sha=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
    osv_arch=amd64 osv_sha=160c6253e2922e9e0a6a9771c5c4c40a4b3c6090b34a3cdd5e80c96cc2e4218b ;;
  aarch64)
    gitleaks_arch=arm64 gitleaks_sha=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
    osv_arch=arm64 osv_sha=4061ef4c021ed3c47f203b818f337e351336cc5cd67c0274fc36bd1dfc728dd7 ;;
  *) echo "::error::Unsupported processor: $(uname -m)"; exit 2 ;;
esac

home="$RUNNER_TEMP/repobouncer"
if [ -f "$home/ready" ]; then exit 0; fi # the action already ran in this job
rm -rf "$home"
mkdir -p "$home/bin" "$home/source"
cd "$home" # never the scanned repository: Python would import modules from it

download() { curl --fail --silent --show-error --location --retry 3 --output "$2" "$1"; }
download "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${gitleaks_arch}.tar.gz" gitleaks.tar.gz
download "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_${osv_arch}" bin/osv-scanner
printf '%s  %s\n' "$gitleaks_sha" gitleaks.tar.gz "$osv_sha" bin/osv-scanner | sha256sum --check --quiet
tar -xzf gitleaks.tar.gz -C bin gitleaks
chmod 0755 bin/osv-scanner

# Build from a copy, so no build files are left in the action's folder.
cp -r "$GITHUB_ACTION_PATH/src" "$GITHUB_ACTION_PATH/pyproject.toml" "$GITHUB_ACTION_PATH/README.md" "$GITHUB_ACTION_PATH/LICENSE" source/
python3 -I -m venv app
app/bin/python -I -m pip install --quiet --disable-pip-version-check ./source
# Semgrep's pins can conflict with RepoBouncer's, so it gets its own environment.
python3 -I -m venv semgrep
semgrep/bin/python -I -m pip install --quiet --disable-pip-version-check "semgrep==${SEMGREP_VERSION}"

bin/gitleaks version
bin/osv-scanner --version
semgrep/bin/semgrep --version
app/bin/repobouncer --version
touch ready
