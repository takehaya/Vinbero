#!/bin/bash
# examples/end-dt2/test.sh
# Test End.DT2 with Vinbero XDP (L2VPN with Bridge Domain + FDB)

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../common/test_utils.sh"

check_root

# A state file left by an earlier run would bring its L2 headend circuits back.
rm -f /tmp/vinbero_end_dt2_router1_state.json /tmp/vinbero_end_dt2_router3_state.json

VINBEROD_BIN="${SCRIPT_DIR}/../../out/bin/vinberod"
VINBERO_BIN="${SCRIPT_DIR}/../../out/bin/vinbero"
VINBERO_CONFIG_RT1="${SCRIPT_DIR}/vinbero_router1.yaml"
VINBERO_CONFIG_RT3="${SCRIPT_DIR}/vinbero_router3.yaml"

export TOPO_NS_PREFIX="${TOPO_NS_PREFIX:-dt2-}"
ns_host1="${TOPO_NS_PREFIX}host1"
ns_host2="${TOPO_NS_PREFIX}host2"
ns_router1="${TOPO_NS_PREFIX}router1"
ns_router3="${TOPO_NS_PREFIX}router3"

TESTS_PASSED=0
TESTS_FAILED=0
VINBERO_PID_RT1=""
VINBERO_PID_RT3=""

cleanup() {
    # Guard against PID reuse: only kill if the PID is still our vinberod.
    if [ -n "$VINBERO_PID_RT1" ] && [ "$(ps -o comm= -p "$VINBERO_PID_RT1" 2>/dev/null)" = "vinberod" ]; then
        kill "$VINBERO_PID_RT1" 2>/dev/null || true
        wait "$VINBERO_PID_RT1" 2>/dev/null || true
    fi
    if [ -n "$VINBERO_PID_RT3" ] && [ "$(ps -o comm= -p "$VINBERO_PID_RT3" 2>/dev/null)" = "vinberod" ]; then
        kill "$VINBERO_PID_RT3" 2>/dev/null || true
        wait "$VINBERO_PID_RT3" 2>/dev/null || true
    fi
}
trap cleanup EXIT

# Helper: run vinbero CLI inside a network namespace
vbctl_rt1() { ip netns exec "$ns_router1" ${VINBERO_BIN} -s http://127.0.0.1:8082 "$@"; }
vbctl_rt3() { ip netns exec "$ns_router3" ${VINBERO_BIN} -s http://127.0.0.1:8083 "$@"; }

echo "=========================================="
echo "SRv6 End.DT2 (L2VPN) Test"
echo "=========================================="
echo ""

# Phase 1: Baseline with Linux native End.DX2
echo "=========================================="
echo "Phase 1: Linux Native Baseline (End.DX2)"
echo "=========================================="

# Start Vinbero on router1 for H.Encaps.L2 (forward path)
print_info "Starting Vinbero on $ns_router1 (H.Encaps.L2)..."
start_vinbero "$ns_router1" "${VINBERO_CONFIG_RT1}" "/tmp/vinbero_dt2_rt1.log"
VINBERO_PID_RT1=$VINBERO_LAST_PID
wait_vinbero_ready "$ns_router1" "127.0.0.1:8082"

# Register H.Encaps.L2 on router1 (forward path)
print_info "Registering HeadendL2 on router1..."
vbctl_rt1 hl2 create \
  --interface "${TOPO_NS_PREFIX}rt1h1" \
  --vlan-id 100 \
  --src-addr fc00:1::1 \
  --segments fc00:2::1,fc00:3::3 \
  --bd-id 100

# Register BdPeer on router1 (BUM flood to router3)
print_info "Registering BdPeer on router1..."
vbctl_rt1 peer create \
  --bd-id 100 \
  --src-addr fc00:1::1 \
  --remote-src-addr fc00:3::3 \
  --segments fc00:2::1,fc00:3::3

# Also start Vinbero on router3 for H.Encaps.L2 (return path)
print_info "Starting Vinbero on $ns_router3 (H.Encaps.L2 return)..."
start_vinbero "$ns_router3" "${VINBERO_CONFIG_RT3}" "/tmp/vinbero_dt2_rt3.log"
VINBERO_PID_RT3=$VINBERO_LAST_PID
wait_vinbero_ready "$ns_router3" "127.0.0.1:8083"

# Register H.Encaps.L2 on router3 (return path)
print_info "Registering HeadendL2 on router3..."
vbctl_rt3 hl2 create \
  --interface "${TOPO_NS_PREFIX}rt3h2" \
  --vlan-id 100 \
  --src-addr fc00:3::3 \
  --segments fc00:2::2,fc00:1::2 \
  --bd-id 100

# Register BdPeer on router3 (BUM flood to router1)
print_info "Registering BdPeer on router3..."
vbctl_rt3 peer create \
  --bd-id 100 \
  --src-addr fc00:3::3 \
  --remote-src-addr fc00:1::1 \
  --segments fc00:2::2,fc00:1::2

sleep 1

# Test with Linux native End.DX2 on router3 (baseline)
test_ping_with_counter "$ns_host1" 172.16.100.2 "host1 -> host2 via L2VPN (H.Encaps.L2 + End.DX2 baseline)" "${TOPO_NS_PREFIX}h1rt1.100"

echo ""

# Phase 2: Replace End.DX2 with End.DT2 (Vinbero)
echo "=========================================="
echo "Phase 2: Vinbero XDP End.DT2"
echo "=========================================="

# Remove Linux native End.DX2
print_info "Removing Linux native End.DX2 from router3..."
ip netns exec "$ns_router3" ip -6 route del local fc00:3::3/128 2>/dev/null || true

# Register End.DT2 SID on router3
print_info "Registering End.DT2 SID on router3 (bd_id=100)..."
vbctl_rt3 sid create \
  --trigger-prefix fc00:3::3/128 \
  --action END_DT2 \
  --bd-id 100 \
  --bridge-name br100
print_success "End.DT2 SID registered"

sleep 1

test_ping_with_counter "$ns_host1" 172.16.100.2 "host1 -> host2 via L2VPN (H.Encaps.L2 + End.DT2)" "${TOPO_NS_PREFIX}h1rt1.100"

echo ""

# Phase 3: Verify FDB entries
echo "=========================================="
echo "Phase 3: FDB Verification"
echo "=========================================="

print_info "Checking FDB on router3..."
dmac_response=$(vbctl_rt3 --json fdb list)

print_info "FDB response: $dmac_response"
if echo "$dmac_response" | grep -q '"mac"'; then
    print_success "FDB API: PASS (entries found)"
    TESTS_PASSED=$((TESTS_PASSED + 1))
else
    # Phase 2's L2VPN ping already crossed the bridge on router3, so the FDB
    # must hold a learned MAC by now. An empty FDB here means MAC learning is
    # broken -> fail instead of masking it with a PASS.
    print_error "FDB API: FAIL (no FDB entries learned after L2VPN traffic)"
    TESTS_FAILED=$((TESTS_FAILED + 1))
fi

# End.DT2 learns host1's MAC as a remote entry only through the reverse
# entry of router3's peer: --remote-src-addr fc00:1::1, the outer source
# router1 encapsulates with.
host1_mac=$(ip netns exec "$ns_host1" cat "/sys/class/net/${TOPO_NS_PREFIX}h1rt1.100/address")
remote_learned=$(echo "$dmac_response" | python3 -c '
import json, sys
mac = sys.argv[1].lower()
print(sum(1 for e in (json.load(sys.stdin) or []) if e.get("bd_id") == 100 and e.get("is_remote") and e.get("mac", "").lower() == mac))
' "$host1_mac" 2> /dev/null || echo 0)
if [ "${remote_learned:-0}" -ge 1 ]; then
    print_success "FDB: router3 learned host1's MAC $host1_mac as a remote entry"
    TESTS_PASSED=$((TESTS_PASSED + 1))
else
    print_error "FDB: router3 did not learn host1's MAC $host1_mac from router1's frames"
    TESTS_FAILED=$((TESTS_FAILED + 1))
fi

echo ""
echo "=========================================="
echo "Test Summary"
echo "=========================================="
echo "Passed: $TESTS_PASSED"
echo "Failed: $TESTS_FAILED"
echo ""

if [ $TESTS_FAILED -gt 0 ]; then
    print_error "Some tests failed"
    exit 1
else
    print_success "All tests passed!"
    exit 0
fi
