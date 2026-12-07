#!/usr/bin/env bash
# Library of installer helpers for lint tools

# Function to check if a command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Function to install a tool
# how to use:
#   install_tool "lefthook" "go install github.com/evilmartians/lefthook@latest"
install_tool() {
    local tool="$1"
    local install_cmd="$2"

    if command_exists "$tool"; then
        echo "✓ ${tool} is already installed"
        return 0
    fi

    echo "Installing ${tool}..."
    # shellcheck disable=SC2086
    eval ${install_cmd}
    if command_exists "$tool"; then
        echo "✓ ${tool} installed successfully"
        return 0
    fi

    echo "✗ Failed to install ${tool}"
    return 1
}

# Function to install a tool pinned to one version
# how to use:
#   install_pinned_tool "golangci-lint" "2.15.0" "golangci_lint_version" "install_golangci_lint"
# <version_cmd> prints the installed version as X.Y.Z (nothing if unknown).
# A tool already on PATH is kept only when its version is exactly <version>;
# any other version (another major release, or one that cannot be read) is
# replaced by running <install_cmd>, and the tool on PATH must then report
# <version>.
install_pinned_tool() {
    local tool="$1"
    local version="$2"
    local version_cmd="$3"
    local install_cmd="$4"
    local found=""

    if command_exists "$tool"; then
        found="$(eval "${version_cmd}" || true)"
        if [[ "$found" == "$version" ]]; then
            echo "✓ ${tool} ${version} is already installed"
            return 0
        fi
        echo "${tool} on PATH ($(command -v "$tool")) reports version '${found:-unknown}', not ${version}"
    fi

    echo "Installing ${tool} ${version}..."
    # shellcheck disable=SC2086
    eval ${install_cmd}
    hash -r
    found="$(eval "${version_cmd}" || true)"
    if [[ "$found" == "$version" ]]; then
        echo "✓ ${tool} ${version} installed successfully ($(command -v "$tool"))"
        return 0
    fi

    echo "✗ ${tool} on PATH ($(command -v "$tool" || echo none)) reports version '${found:-unknown}' after installing ${version}"
    return 1
}

# This file is intended to be sourced as a library
# If executed directly, do nothing and exit
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    exit 0
fi
