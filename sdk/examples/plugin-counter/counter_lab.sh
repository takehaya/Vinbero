#!/bin/bash
# Shared by setup, test and teardown. three_router.sh changes SCRIPT_DIR.
COUNTER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${COUNTER_DIR}/../../.."
export TOPO_NS_PREFIX="${TOPO_NS_PREFIX:-plgcnt-}"
source "${REPO_ROOT}/examples/common/topologies/three_router.sh"

# The longest interface suffix is six bytes. Keep the prefix safe in
# paths, sysctl keys and the generated config.
[[ $TOPO_NS_PREFIX =~ ^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,8}$ ]] || {
    echo "Invalid TOPO_NS_PREFIX: $TOPO_NS_PREFIX" >&2
    exit 1
}
umask 077
LAB_DIR="/run/vinbero-plugin-counter-$TOPO_NS_PREFIX"
ns_host1="${TOPO_NS_PREFIX}host1"
ns_router1="${TOPO_NS_PREFIX}router1"
ns_router2="${TOPO_NS_PREFIX}router2"
ns_router3="${TOPO_NS_PREFIX}router3"
# Used by the three scripts that source this file.
# shellcheck disable=SC2034
readonly -a namespaces=("$ns_host1" "$ns_router1" "$ns_router2" "$ns_router3" "${TOPO_NS_PREFIX}host2")

lab_owner() {
    printf '%s %s\n' "${SUDO_UID:-$EUID}" "$COUNTER_DIR"
}

lock_lab() {
    exec 9<"$LAB_DIR"
    flock -n 9 || { echo "Lab busy: $LAB_DIR" >&2; exit 1; }
    if [[ ! /proc/self/fd/9 -ef "$LAB_DIR" ]] || ! lab_owner | cmp -s "$LAB_DIR/owner" -; then
        echo "Run setup first, then use the same checkout and user: $LAB_DIR" >&2
        exit 1
    fi
}

write_config() {
    sed -e "s|/run/vinbero-plugin-counter-plgcnt-/|$1/|g" \
        -e "s/plgcnt-rt2/${TOPO_NS_PREFIX}rt2/g" \
        "$COUNTER_DIR/vinbero_config.yaml" > "$1/vinbero_config.yaml"
}

# Check every recorded namespace before changing any. A failed setup may
# have recorded only a subset. Never adopt a name simply because it exists.
check_namespace() {
    local ns=$1 id pids
    id=$(stat -Lc '%d:%i' "/run/netns/$ns") || return 1
    [[ $id == "$(<"$LAB_DIR/$ns")" ]] || {
        echo "Namespace changed: $ns" >&2
        return 1
    }
    pids=$(ip netns pids "$ns") || return 1
    [[ -z $pids ]] || {
        echo "Stop processes in $ns before continuing (PIDs: $pids)" >&2
        return 1
    }
}
