#!/usr/bin/env bash
# Install the four scanners on a Linux x86_64 CI runner with pinned versions.
# Release binaries are verified against the checksums file published with the
# same release before they are installed. Python tools go into pipx so their
# dependencies never mix with the application's (Semgrep pins OpenTelemetry).
set -euo pipefail

: "${GITLEAKS_VERSION:?}" "${TRIVY_VERSION:?}" "${SEMGREP_VERSION:?}" "${CHECKOV_VERSION:?}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fetch_verified() {  # url checksums_url file_name
  curl -sSfL "$1" -o "$WORK/$3"
  curl -sSfL "$2" -o "$WORK/checksums.txt"
  (cd "$WORK" && grep " $3\$" checksums.txt | sha256sum --check --strict -)
}

fetch_verified \
  "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
  "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_checksums.txt" \
  "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
sudo tar -xzf "$WORK/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" -C /usr/local/bin gitleaks

fetch_verified \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
  "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt" \
  "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"
sudo tar -xzf "$WORK/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" -C /usr/local/bin trivy

pipx install "semgrep==${SEMGREP_VERSION}"
pipx install "checkov==${CHECKOV_VERSION}"

gitleaks version && trivy --version | head -1 && semgrep --version && checkov --version
