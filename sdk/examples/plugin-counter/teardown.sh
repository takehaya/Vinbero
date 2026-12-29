#!/bin/bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/counter_lab.sh"

[[ -d $LAB_DIR ]] || exit 0
lock_lab
for ns in "${namespaces[@]}"; do
    if [[ -f $LAB_DIR/$ns ]]; then check_namespace "$ns"; fi
done
for ns in "${namespaces[@]}"; do
    [[ -f $LAB_DIR/$ns ]] || continue
    ip netns del "$ns"
    rm -- "$LAB_DIR/$ns"
done
# Only the private directory created by setup, never the checkout's plugin.o.
rm -rf --one-file-system -- "$LAB_DIR"
