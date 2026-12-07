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

# Ensure ~/.local/bin directory exists and is on PATH
mkdir -p "${HOME}/.local/bin"
CALLER_PATH="${PATH}"
export PATH="${HOME}/.local/bin:${PATH}"

# Update package list once
echo "Updating package list..."
sudo apt-get update -qq

# lefthook
install_tool "lefthook" "go install github.com/evilmartians/lefthook@latest"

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

# golangci-lint (configured by .golangci.yml). Installed from the release
# binary: building v2.15.0 with `go install` needs Go 1.26, newer than go.mod.
# To bump, change the version and both hashes from the release's
# golangci-lint-<version>-checksums.txt.
GOLANGCI_LINT_VERSION="2.15.0"
GOLANGCI_LINT_SHA256_AMD64="9b7fe6a6bf6334b98decf8d86b11415ea7889afdabdd1959fdce23af2a9ebcea"
GOLANGCI_LINT_SHA256_ARM64="b4d8f17068b35ee6060cc2f69a16fb48740d706fbba81661c318649c114a6998"

golangci_lint_version() {
    golangci-lint version 2>/dev/null | sed -nE 's/.*has version v?([0-9]+\.[0-9]+\.[0-9]+).*/\1/p'
}

install_golangci_lint() {
    local arch sha256 name tmp
    case "$(uname -m)" in
        x86_64|amd64) arch="amd64"; sha256="${GOLANGCI_LINT_SHA256_AMD64}" ;;
        aarch64|arm64) arch="arm64"; sha256="${GOLANGCI_LINT_SHA256_ARM64}" ;;
        *) echo "Unsupported architecture for golangci-lint: $(uname -m)" >&2; return 1 ;;
    esac
    name="golangci-lint-${GOLANGCI_LINT_VERSION}-linux-${arch}"
    tmp="$(mktemp -d)"
    curl -fsSL -o "${tmp}/${name}.tar.gz" \
        "https://github.com/golangci/golangci-lint/releases/download/v${GOLANGCI_LINT_VERSION}/${name}.tar.gz"
    echo "${sha256}  ${tmp}/${name}.tar.gz" | sha256sum -c --quiet -
    tar -xzf "${tmp}/${name}.tar.gz" -C "${tmp}"
    install -m 755 "${tmp}/${name}/golangci-lint" "${HOME}/.local/bin/golangci-lint"
    rm -rf "${tmp}"
}

install_pinned_tool "golangci-lint" "${GOLANGCI_LINT_VERSION}" "golangci_lint_version" "install_golangci_lint"
warn_if_shadowed "golangci-lint" "${GOLANGCI_LINT_VERSION}" "golangci_lint_version" "${CALLER_PATH}"

# taplo (TOML linter)
install_tool "taplo" "curl -fsSL https://github.com/tamasfe/taplo/releases/latest/download/taplo-linux-x86_64.gz | gzip -d - | install -m 755 /dev/stdin ~/.local/bin/taplo"

# cccc (Cognitive and Cyclomatic Complexity analyzer)
CCCC_VERSION="v1.10.2"
case "$(uname -m)" in
    x86_64|amd64) CCCC_TARGET="x86_64-unknown-linux-musl" ;;
    aarch64|arm64) CCCC_TARGET="aarch64-unknown-linux-musl" ;;
    *) echo "Unsupported architecture for cccc: $(uname -m)" >&2; exit 1 ;;
esac
install_tool "cccc" "curl -fsSL https://github.com/moznion/cccc/releases/download/${CCCC_VERSION}/cccc-${CCCC_VERSION}-${CCCC_TARGET}.tar.gz | tar -xzO cccc | install -m 755 /dev/stdin ~/.local/bin/cccc"

echo ""
echo "✅ All lint tools have been installed successfully!"
echo ""
echo "You can now use lefthook for pre-commit hooks."
echo "Run 'lefthook install' to set up the git hooks."
