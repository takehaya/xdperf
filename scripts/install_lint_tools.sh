#!/bin/bash

set -euo pipefail

echo "Installing lint tools required by lefthook..."

# This script supports only Debian-based systems (Debian, Ubuntu, etc.)
if ! command -v apt-get >/dev/null 2>&1; then
    echo "Error: This script requires apt-get (Debian-based systems only)"
    echo "Supported systems: Debian, Ubuntu, and derivatives"
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/libs/install_utils.sh"

# Ensure ~/.local/bin directory exists
mkdir -p "${HOME}/.local/bin"

# Update package list once
echo "Updating package list..."
sudo apt-get update -qq

# install_tool would accept v1, which cannot use the doublestar matcher.
LEFTHOOK_VERSION="2.1.4"
if [[ "$(lefthook version 2>/dev/null)" != "$LEFTHOOK_VERSION" ]]; then
    go install "github.com/evilmartians/lefthook/v2@v${LEFTHOOK_VERSION}"
    hash -r
    if [[ "$(lefthook version 2>/dev/null)" != "$LEFTHOOK_VERSION" ]]; then
        echo "Expected lefthook $LEFTHOOK_VERSION on PATH. Put the Go bin directory first." >&2
        exit 1
    fi
fi

# yamllint
install_tool "yamllint" "sudo apt-get install -y yamllint"

# jq
install_tool "jq" "sudo apt-get install -y jq"

# dos2unix
install_tool "dos2unix" "sudo apt-get install -y dos2unix"

# clang-format
install_tool "clang-format" "sudo apt-get install -y clang-format"

# buf
install_tool "buf" "curl -sSL https://github.com/bufbuild/buf/releases/latest/download/buf-$(uname -s)-$(uname -m) | install -m 755 /dev/stdin ~/.local/bin/buf"

# golangci-lint — pin to a v2 release. The unversioned (v1) module path with
# @latest resolves to golangci-lint v1, which cannot read the v2 .golangci.yml
# ("configuration file for golangci-lint v2 with golangci-lint v1"). Use the
# /v2 module path at a fixed version so CI matches the committed config.
install_tool "golangci-lint" "go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.11.4"

# cccc (complexity limits in cccc.toml), pinned with its sha256
"${SCRIPT_DIR}/install_cccc.sh"

# taplo (TOML linter)
install_tool "taplo" "curl -fsSL https://github.com/tamasfe/taplo/releases/latest/download/taplo-linux-x86_64.gz | gzip -d - | install -m 755 /dev/stdin ~/.local/bin/taplo"

echo ""
echo "✅ All lint tools have been installed successfully!"
echo ""
echo "You can now use lefthook for pre-commit hooks."
echo "Run 'lefthook install' to set up the git hooks."
