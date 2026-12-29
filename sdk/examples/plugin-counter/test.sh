#!/bin/bash
# sdk/examples/plugin-counter/test.sh
# Plugin extension example: packet counter plugin
#
# Demonstrates:
#   1. Compiling a custom BPF plugin
#   2. Registering it via CLI (vinbero plugin register)
#   3. Creating a SID that dispatches to the plugin
#   4. Verifying the plugin processes packets

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/counter_lab.sh"
lock_lab
[[ -f $LAB_DIR/vinbero_config.yaml ]] || { print_error "Setup incomplete"; exit 1; }
for ns in "${namespaces[@]}"; do check_namespace "$ns"; done
resolve_bpftool

VINBEROD_BIN="${REPO_ROOT}/out/bin/vinberod"
VINBERO_BIN="${REPO_ROOT}/out/bin/vinbero"
PLUGIN_INDEX=32
TEST_DIR=$(mktemp -d "$LAB_DIR/test.XXXXXXXX")
PLUGIN_OBJ="$TEST_DIR/plugin.o"
write_config "$TEST_DIR"

VINBERO_PID=""
registered=false
baseline_sid=false
plugin_sid=false
route_changed=false
aux_sid=false
AUX_IDX=""

daemon_running() {
    [[ -n $VINBERO_PID ]] && jobs -pr | grep -Fxq "$VINBERO_PID"
}

# Never use an unrelated server that answered /health after a failed start.
router2_cli() {
    daemon_running && [[ /proc/$VINBERO_PID/ns/net -ef /run/netns/$ns_router2 &&
        /proc/$VINBERO_PID/exe -ef $VINBEROD_BIN ]] || {
        print_error "Test daemon is no longer running in $ns_router2" >&2
        return 1
    }
    ip netns exec "$ns_router2" "$VINBERO_BIN" -s http://127.0.0.1:8082 "$@"
}

free_aux() {
    if $aux_sid; then
        router2_cli sid delete --trigger-prefix fc00:2::aa/128 || return 1
        aux_sid=false
    fi
    if [[ $AUX_IDX =~ ^[1-9][0-9]*$ ]]; then
        router2_cli plugin aux free --map-type endpoint --slot "$PLUGIN_INDEX" --index "$AUX_IDX" || return 1
        AUX_IDX=""
    fi
}

cleanup() {
    local status=$?
    if $route_changed; then
        check_namespace "$ns_router1" &&
            ip netns exec "$ns_router1" ip -6 route replace fc00:3::/64 \
            encap seg6 mode encap segs fc00:2::1,fc00:3::3 dev "${TOPO_NS_PREFIX}rt1rt2" || status=1
    fi
    free_aux || status=1
    if $plugin_sid; then router2_cli sid delete --trigger-prefix fc00:2::32/128 || status=1; fi
    if $baseline_sid; then router2_cli sid delete --trigger-prefix fc00:2::1/128 || status=1; fi
    if $registered; then router2_cli plugin unregister --type endpoint --index "$PLUGIN_INDEX" || status=1; fi
    if daemon_running; then kill "$VINBERO_PID" || status=1; fi
    if [[ -n $VINBERO_PID ]]; then wait "$VINBERO_PID" || true; fi
    if (( status != 0 )) && [[ -f $TEST_DIR/vinberod.log ]]; then
        tail -n 80 "$TEST_DIR/vinberod.log" >&2
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Build in the run directory, leaving manual builds in the checkout alone.
ln -s "$COUNTER_DIR/plugin.c" "$TEST_DIR/plugin.c"
make -C "$TEST_DIR" -f "$COUNTER_DIR/Makefile" \
    MAKEFILE_PLUGIN="$REPO_ROOT/sdk/c/Makefile.plugin" \
    VINBERO_SDK_ROOT="$REPO_ROOT/sdk/c/include" VINBERO_CORE_ROOT="$REPO_ROOT/src"
print_success "Plugin compiled: $PLUGIN_OBJ"

print_info "Starting Vinbero on router2 (log: $TEST_DIR/vinberod.log)..."
ip netns exec "$ns_router2" "$VINBEROD_BIN" -c "$TEST_DIR/vinbero_config.yaml" \
    > "$TEST_DIR/vinberod.log" 2>&1 &
VINBERO_PID=$!
wait_vinbero_ready "$ns_router2" "127.0.0.1:8082"
pids=$(ip netns pids "$ns_router2")
[[ $pids == "$VINBERO_PID" ]] || {
    print_error "Expected only the test daemon in $ns_router2"
    exit 1
}

# ==========================================
# Phase 3: Register Plugin
# ==========================================
print_info "Registering plugin at slot ${PLUGIN_INDEX}..."
router2_cli \
    plugin register \
    --type endpoint \
    --index ${PLUGIN_INDEX} \
    --prog "${PLUGIN_OBJ}" \
    --program plugin_counter
registered=true
print_success "Plugin registered at slot ${PLUGIN_INDEX}"

# ==========================================
# Phase 4: Create SID pointing to plugin
# ==========================================
print_info "Creating SID fc00:2::32/128 → plugin (action=${PLUGIN_INDEX})..."

# Create an End function at router2's normal SID for baseline routing
router2_cli \
    sid create --trigger-prefix fc00:2::1/128 --action END
baseline_sid=true

# Warm up neighbour resolution through the built-in End. These requests
# never enter slot 32. The measured ping below must receive all 3 replies.
if ! ip netns exec "$ns_host1" ping -6 -c 3 -W 2 fc00:3::3 >/dev/null; then
    print_error "No reply on the baseline path through fc00:2::1"
    exit 1
fi

# Create the plugin SID — action=32 dispatches to our plugin at slot 32.
# Note: END_BPF resolves to enum value 16, not slot 32. Use the raw numeric
# index so the tail call goes to the correct PROG_ARRAY slot.
# The plugin aux carries an "increment" field (plugin_counter_aux); the
# server encodes the JSON via the plugin's BTF.
router2_cli \
    sid create --trigger-prefix fc00:2::32/128 --action ${PLUGIN_INDEX} \
    --plugin-aux-json '{"increment": 10}'
plugin_sid=true

# Update the route on router1 to use the plugin SID
ip netns exec "$ns_router1" ip -6 route replace fc00:3::/64 \
    encap seg6 mode encap segs fc00:2::32,fc00:3::3 dev "${TOPO_NS_PREFIX}rt1rt2"
route_changed=true

print_success "SID and route configured"

# ==========================================
# Phase 5: Send Traffic & Verify
# ==========================================
echo ""
echo "=========================================="
echo "Testing Plugin"
echo "=========================================="

PASSED=0
FAILED=0

# Test: send IPv6 packets from host1 that trigger router1's seg6 encap rule.
# The plugin counts each one and hands it to the built-in End, which
# forwards it to router3; router3 decapsulates it and the reply comes back.
print_info "Sending traffic from host1 towards fc00:3::3 (triggers SRv6 encap at router1)..."
if ip netns exec "$ns_host1" ping -6 -c 3 -w 8 -W 2 fc00:3::3; then
    print_success "3 replies from fc00:3::3 through the plugin SID fc00:2::32"
    PASSED=$((PASSED + 1))
else
    print_error "Expected 3 replies from fc00:3::3 through plugin SID fc00:2::32"
    FAILED=$((FAILED + 1))
fi

# stats_map is vinbero's global per-action counter across the XDP entry.
# Plugin invocations land here too, but so does unrelated traffic (NDP /
# RA / MLD), so the numbers won't exactly match plugin invocations.
print_info "stats_map (global per-action; includes non-plugin traffic):"
router2_cli stats show

# Per-slot invocation counter, plugin-only view. This is the canonical
# ground truth: vinbero increments slot_stats_endpoint[32] exactly once
# per plugin body execution via tailcall_epilogue.
print_info "stats slot show --type endpoint --plugin-only:"
SLOT_OUT=$(router2_cli \
    stats slot show --type endpoint --plugin-only)
echo "$SLOT_OUT"
SLOT_PACKETS=$(echo "$SLOT_OUT" | awk -v slot="${PLUGIN_INDEX}" '$2 == slot { print $4; exit }')
if [[ "$SLOT_PACKETS" != 3 ]]; then
    print_error "Expected 3 packets in slot ${PLUGIN_INDEX}, got ${SLOT_PACKETS:-none}"
    FAILED=$((FAILED + 1))
else
    print_success "plugin invoked $SLOT_PACKETS times (slot=${PLUGIN_INDEX})"
    PASSED=$((PASSED + 1))
fi

# plugin_counter_map is the plugin's private per-CPU counter — a second
# independent check against bpftool.
print_info "plugin_counter_map (plugin-private, read via bpftool):"
MAP_ID=$(ip netns exec "$ns_router2" "$BPFTOOL_BIN" map show 2>/dev/null \
    | awk '/name plugin_counter/ { sub(":","",$1); id = $1; n++ } END { if (n == 1) print id }')
if [ -n "$MAP_ID" ]; then
    COUNTER_TOTAL=$(ip netns exec "$ns_router2" "$BPFTOOL_BIN" map dump id "$MAP_ID" 2>/dev/null \
        | grep -Eo '"value": *[0-9]+' | awk -F: '{ s += $2 } END { if (!NR) exit 1; print s }')
    print_info "plugin_counter_map total=${COUNTER_TOTAL}"
    # The plugin aux sets increment=10, so with SLOT_PACKETS plugin
    # invocations the counter should equal SLOT_PACKETS * 10.
    EXPECTED=$((SLOT_PACKETS * 10))
    if [ "$COUNTER_TOTAL" -eq "$EXPECTED" ]; then
        print_success "counter matches increment=10 * ${SLOT_PACKETS} slot packets"
        PASSED=$((PASSED + 1))
    else
        print_error "counter mismatch: got ${COUNTER_TOTAL}, expected ${EXPECTED}"
        FAILED=$((FAILED + 1))
    fi
else
    print_error "Expected exactly one plugin_counter_map in ${BPFTOOL_BIN} map show"
    FAILED=$((FAILED + 1))
fi

# ==========================================
# Phase 6: PluginAux standalone lifecycle (alloc → bind → update → free)
# ==========================================
echo ""
echo "=========================================="
echo "PluginAux standalone flow"
echo "=========================================="

# 6.1 Allocate a stand-alone aux entry (no SID attached yet). The server
#     encodes {"increment":7} via the plugin's BTF and hands back an index.
print_info "PluginAuxAlloc (increment=7)..."
ALLOC_OUT=$(router2_cli \
    plugin aux alloc --map-type endpoint --slot ${PLUGIN_INDEX} \
    --json '{"increment": 7}')
echo "$ALLOC_OUT"
AUX_IDX=$(echo "$ALLOC_OUT" | awk -F'=' '/plugin_aux_index=/ { print $2; exit }')
if [ -z "$AUX_IDX" ] || [ "$AUX_IDX" -eq 0 ]; then
    print_error "PluginAuxAlloc returned no index"
    FAILED=$((FAILED + 1))
else
    print_success "Allocated plugin_aux_index=${AUX_IDX}"
    PASSED=$((PASSED + 1))
fi

# 6.2 Bind a second SID to that pre-allocated aux via --plugin-aux-index.
#     The server confirms the owner tag matches (endpoint, 32) before writing
#     sid_function_map, and does not touch auxAlloc (owner side manages it).
if [ -n "$AUX_IDX" ] && [ "$AUX_IDX" -ne 0 ]; then
    print_info "Creating SID fc00:2::aa/128 with --plugin-aux-index=${AUX_IDX}..."
    router2_cli \
        sid create --trigger-prefix fc00:2::aa/128 --action ${PLUGIN_INDEX} \
        --plugin-aux-index "${AUX_IDX}"
    aux_sid=true
    print_success "SID bound to plugin_aux_index=${AUX_IDX}"

    # 6.3 Read it back via PluginAuxGet. Owner tag must round-trip.
    print_info "PluginAuxGet:"
    GET_OUT=$(router2_cli \
        plugin aux get --map-type endpoint --slot ${PLUGIN_INDEX} --index "${AUX_IDX}")
    echo "$GET_OUT"
    if echo "$GET_OUT" | grep -q "owner=plugin:v1:endpoint:${PLUGIN_INDEX}"; then
        print_success "owner tag reflects (endpoint, ${PLUGIN_INDEX})"
        PASSED=$((PASSED + 1))
    else
        print_error "owner tag mismatch"
        FAILED=$((FAILED + 1))
    fi

    # 6.4 Rewrite payload (increment=7 → 9) without touching the SID.
    print_info "PluginAuxUpdate (increment=9)..."
    router2_cli \
        plugin aux update --map-type endpoint --slot ${PLUGIN_INDEX} \
        --index "${AUX_IDX}" --json '{"increment": 9}'

    # 6.5 Cross-slot free must be rejected (owner tag mismatch).
    print_info "Verifying cross-slot free is rejected..."
    if FREE_OUT=$(router2_cli \
        plugin aux free --map-type endpoint --slot 33 --index "${AUX_IDX}" 2>&1); then
        AUX_IDX=""
        print_error "cross-slot free unexpectedly succeeded"
        FAILED=$((FAILED + 1))
    elif [[ $FREE_OUT == *permission_denied* && $FREE_OUT == *"aux owner mismatch"* ]]; then
        print_success "cross-slot free rejected as expected"
        PASSED=$((PASSED + 1))
    else
        print_error "Unexpected cross-slot error: $FREE_OUT"
        FAILED=$((FAILED + 1))
    fi

    # 6.6 PluginList should show the registered plugin with owned/shared maps.
    print_info "PluginList (verbose):"
    router2_cli plugin list -v

    # 6.7 Delete the SID first (keeps aux alive because plugin owns it), then
    #     free the aux explicitly. Skipping the aux free here would leak the
    #     allocator slot until process restart.
    free_aux
    print_success "Standalone aux lifecycle complete"
fi

echo ""
echo "=========================================="
echo "Test Summary"
echo "=========================================="
echo "Passed: $PASSED"
echo "Failed: $FAILED"
if [ $FAILED -eq 0 ]; then
    print_success "All tests passed!"
else
    print_error "$FAILED test(s) failed"
    exit 1
fi
