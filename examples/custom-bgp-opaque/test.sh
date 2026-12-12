#!/usr/bin/env bash
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
check_root

for f in "$VINBEROD_BIN" "$VINBERO_BIN" "$WASM" "$PLUGIN"; do
    [[ -s "$f" ]] || { print_error "missing artifact $f"; exit 1; }
done
for dep in jq ping timeout; do
    command -v "$dep" >/dev/null || { print_error "missing dependency $dep"; exit 1; }
done

work=$(mktemp -d /tmp/vinbero_obgp.XXXXXX)
declare -A pids=()
cleanup() {
    local rc=$?
    trap - EXIT
    for node in "${!pids[@]}"; do
        kill -TERM "${pids[$node]}" 2>/dev/null || true
    done
    for node in "${!pids[@]}"; do
        local p="${pids[$node]}"
        for _ in $(seq 1 50); do
            kill -0 "$p" 2>/dev/null || break
            sleep 0.1
        done
        kill -KILL "$p" 2>/dev/null || true
        wait "$p" 2>/dev/null || true
    done
    if ((rc != 0)); then
        for n in 1 2; do
            echo "=== PE$n log tail ===" >&2
            tail -n 30 "$work/pe$n.log" >&2 || true
        done
    fi
    rm -rf "$work"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

start_pe() {
    local n=$1 ns=$PE1
    [[ $n == 2 ]] && ns=$PE2
    sed "s|__STATE_PATH__|$work/state-pe$n.json|g" "$EXAMPLE_DIR/vinbero_pe$n.yaml" > "$work/pe$n.yaml"
    ip netns exec "$ns" "$VINBEROD_BIN" --bgp-enabled -c "$work/pe$n.yaml" > "$work/pe$n.log" 2>&1 &
    pids["pe$n"]=$!
}

register_xdp() {
    local ns=$1
    ctl "$ns" plugin register --type endpoint --index 32 --prog "$PLUGIN" --program plugin_opaque_session
}

register_cplane() {
    local ns=$1 cfg=$2 loc=$3 rx_pfx=$4
    ctl "$ns" plugin cplane register \
        --name opaque-session \
        --wasm "$WASM" \
        --config "$cfg" \
        --behavior 0x8002 \
        --family slice_session \
        --opaque-family slice_session \
        --tick-ms 1000 \
        --capability local_sid \
        --capability advertise \
        --capability headend \
        --locator "$loc" \
        --endpoint-slot 32 \
        --vrf vrf-cust \
        --headend-prefix "$rx_pfx"
}

has_headend_arg() {
    local ns=$1 pfx=$2 substr=$3
    ctl "$ns" --json headend-v4 list --vrf vrf-cust 2>/dev/null | \
        jq -e --arg p "$pfx" --arg s "$substr" \
            'any(.[]; .trigger_prefix == $p and ((.segments[0] // "") | contains($s)))' >/dev/null
}

no_headend() {
    local ns=$1 pfx=$2
    ctl "$ns" --json headend-v4 list --vrf vrf-cust 2>/dev/null | \
        jq -e --arg p "$pfx" 'all((. // [])[]; .trigger_prefix != $p)' >/dev/null
}

start_pe 1
start_pe 2
wait_for "PE1 RPC ready" ctl "$PE1" locator list
wait_for "PE2 RPC ready" ctl "$PE2" locator list

register_xdp "$PE1"
register_xdp "$PE2"
register_cplane "$PE1" "$EXAMPLE_DIR/pe1.json" LOC1 10.2.0.0/24
register_cplane "$PE2" "$EXAMPLE_DIR/pe2.json" LOC2 10.1.0.0/24

# 1. Cold bidirectional agreement (v2) with parameterized SID arguments (0x1001 / 0x2002).
wait_for "PE1 installed headend for 10.2.0.0/24 with arg 2002" has_headend_arg "$PE1" 10.2.0.0/24 ":2002:"
wait_for "PE2 installed headend for 10.1.0.0/24 with arg 1001" has_headend_arg "$PE2" 10.1.0.0/24 ":1001:"
wait_for "host1 -> host2 bidirectional opaque-session ping" ip netns exec "$HOST1" ping -c 3 -W 1 10.2.0.10
wait_for "host2 -> host1 bidirectional opaque-session ping" ip netns exec "$HOST2" ping -c 3 -W 1 10.1.0.10

# 2. Live session_arg renegotiation (PE2 changes 0x2002 -> 0x3003).
jq '.local_sessions[0].session_arg = 12291' "$EXAMPLE_DIR/pe2.json" > "$work/pe2-arg3003.json"
register_cplane "$PE2" "$work/pe2-arg3003.json" LOC2 10.1.0.0/24
wait_for "PE1 updated headend to new arg 3003" has_headend_arg "$PE1" 10.2.0.0/24 ":3003:"
wait_for "host1 -> host2 ping after live arg update" ip netns exec "$HOST1" ping -c 3 -W 1 10.2.0.10

# 3. Fail-closed version mismatch (PE2 requires min_ver=3, PE1 max_ver=2 -> both withdraw headends).
jq '.min_ver = 3 | .max_ver = 3' "$EXAMPLE_DIR/pe2.json" > "$work/pe2-v3.json"
register_cplane "$PE2" "$work/pe2-v3.json" LOC2 10.1.0.0/24
wait_for "PE1 withdrew headend on version mismatch" no_headend "$PE1" 10.2.0.0/24
wait_for "PE2 withdrew headend on version mismatch" no_headend "$PE2" 10.1.0.0/24
if ip netns exec "$HOST1" ping -c 1 -W 1 10.2.0.10 >/dev/null 2>&1; then
    print_error "ping unexpectedly succeeded during version mismatch"
    exit 1
fi
print_success "traffic blocked fail-closed during version mismatch"

# 4. Restore compatible version -> bidirectional traffic resumes.
register_cplane "$PE2" "$EXAMPLE_DIR/pe2.json" LOC2 10.1.0.0/24
wait_for "PE1 restored headend after version recovery" has_headend_arg "$PE1" 10.2.0.0/24 ":2002:"
wait_for "host1 -> host2 ping after recovery" ip netns exec "$HOST1" ping -c 3 -W 1 10.2.0.10

# 5. Clean unregister withdraws routes and removes headends.
ctl "$PE1" plugin cplane unregister --name opaque-session
ctl "$PE2" plugin cplane unregister --name opaque-session
wait_for "PE1 headends empty after unregister" no_headend "$PE1" 10.2.0.0/24
wait_for "PE2 headends empty after unregister" no_headend "$PE2" 10.1.0.0/24

print_success "custom-bgp-opaque passed all checks"
