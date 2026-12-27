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

# CI builds with go.mod's Go 1.25.5 and GOTOOLCHAIN=local. 2.1.3 requires Go 1.26.
LEFTHOOK_VERSION="2.1.2"
compatible_lefthook() {
    [[ "$1" =~ ^2\.[0-9]+\.[0-9]+$ ]] &&
        printf '%s\n' "$LEFTHOOK_VERSION" "$1" | sort -V -C
}

found=$(lefthook version 2>/dev/null) || found=""
if ! compatible_lefthook "$found"; then
    go install "github.com/evilmartians/lefthook/v2@v${LEFTHOOK_VERSION}"
    hash -r
    found=$(lefthook version 2>/dev/null) || found=""
    if ! compatible_lefthook "$found"; then
        binary=$(command -v lefthook || true)
        gobin=$(go env GOBIN)
        echo "Expected lefthook v2 >= $LEFTHOOK_VERSION. Found ${binary:-no lefthook on PATH} (version ${found:-unknown})." >&2
        echo "Put ${gobin:-$(go env GOPATH)/bin} first on PATH." >&2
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
