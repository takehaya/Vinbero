#!/usr/bin/env bash
# Run the lefthook pre-commit jobs on the files changed since <base>.
#
# Usage: scripts/lint_changed_files.sh <base>
#
# <base> is any commit or ref (a branch tip, origin/main, a push's previous SHA).
# Files are taken from `git diff` between the merge base of <base> and HEAD, and
# HEAD, so commits that landed on <base> after HEAD forked from it are not
# linted. Deleted files are skipped. Any git failure fails the script instead of
# producing an empty file list.

set -euo pipefail

base="${1:?usage: $0 <base-commit-or-ref>}"

if ! git rev-parse --verify --quiet "${base}^{commit}" >/dev/null; then
    echo "error: ${base} is not a commit in this checkout" >&2
    exit 1
fi

if ! fork_point="$(git merge-base "${base}" HEAD)"; then
    echo "error: ${base} and HEAD have no common ancestor" >&2
    exit 1
fi

changed="$(git -c core.quotePath=false diff --name-only --diff-filter=d "${fork_point}" HEAD)"

if [[ -z "${changed}" ]]; then
    echo "No files changed between ${fork_point} (merge base with ${base}) and HEAD; nothing to lint."
    exit 0
fi

# lefthook takes one path per --file flag: `--file a b` lints only a and hands
# b to the hook as a git argument.
files=()
args=()
while IFS= read -r file; do
    files+=("${file}")
    args+=(--file "${file}")
done <<<"${changed}"

echo "Linting ${#files[@]} file(s) changed between ${fork_point} (merge base with ${base}) and HEAD:"
printf '  %s\n' "${files[@]}"

exec lefthook run pre-commit "${args[@]}"
