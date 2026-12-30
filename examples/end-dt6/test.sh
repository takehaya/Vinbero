#!/bin/bash
# examples/end-dt6/test.sh
# Test End.DT6 with Vinbero XDP (VRF-aware FIB lookup)

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../common/test_utils.sh"

check_root

# A state file left by an earlier run would bring its records back.
rm -f /tmp/vinbero_end_dt6_router3_state.json

VINBEROD_BIN="${SCRIPT_DIR}/../../out/bin/vinberod"
VINBERO_BIN="${SCRIPT_DIR}/../../out/bin/vinbero"
VINBERO_CONFIG="${SCRIPT_DIR}/vinbero_router3.yaml"

export TOPO_NS_PREFIX="${TOPO_NS_PREFIX:-dt6-}"
ns_host1="${TOPO_NS_PREFIX}host1"
ns_host2="${TOPO_NS_PREFIX}host2"
ns_router3="${TOPO_NS_PREFIX}router3"

TESTS_PASSED=0
TESTS_FAILED=0
VINBERO_PID=""

cleanup() {
    # Guard against PID reuse: only kill if the PID is still our vinberod.
    if [ -n "$VINBERO_PID" ] && [ "$(ps -o comm= -p "$VINBERO_PID" 2>/dev/null)" = "vinberod" ]; then
        kill "$VINBERO_PID" 2>/dev/null || true
        wait "$VINBERO_PID" 2>/dev/null || true
    fi
}
trap cleanup EXIT

echo "=========================================="
echo "SRv6 End.DT6 (VRF) Test"
echo "=========================================="
echo ""

# Phase 1: Linux native baseline
echo "=========================================="
echo "Phase 1: Linux Native SRv6 (Baseline)"
echo "=========================================="

test_ping_with_counter "$ns_host1" 2001:2::1 "host1 -> host2 (Linux native End.DT6 VRF)"
test_ping_with_counter "$ns_host2" 2001:1::1 "host2 -> host1 (Linux native)"

print_info "Removing Linux native End.DT6 route from $ns_router3..."
ip netns exec "$ns_router3" ip -6 route del local fc00:3::3/128 2>/dev/null || true

echo ""

# Phase 2: Vinbero XDP End.DT6
echo "=========================================="
echo "Phase 2: Vinbero XDP End.DT6 (VRF)"
echo "=========================================="

print_info "Starting Vinbero on $ns_router3..."
start_vinbero "$ns_router3" "${VINBERO_CONFIG}" "/tmp/vinbero_end_dt6_test.log"
VINBERO_PID=$VINBERO_LAST_PID
wait_vinbero_ready "$ns_router3" "127.0.0.1:8082"

print_info "Registering SidFunction (End.DT6) entry with vrf_name=vrf100..."
ip netns exec "$ns_router3" ${VINBERO_BIN} -s http://127.0.0.1:8082 sid create \
  --trigger-prefix fc00:3::3/128 --action END_DT6 --vrf-name vrf100 > /dev/null

print_success "SidFunction (End.DT6) entry registered"

sleep 1

# Pre-resolve NDP
print_info "Pre-resolving NDP..."
resolve_neigh "$ns_router3" fc00:23::2

test_ping_with_counter "$ns_host1" 2001:2::1 "host1 -> host2 (Vinbero XDP End.DT6 VRF)"
test_ping_with_counter "$ns_host2" 2001:1::1 "host2 -> host1 (return path, native baseline)"

print_info "Stopping Vinbero..."
kill $VINBERO_PID 2>/dev/null || true
wait $VINBERO_PID 2>/dev/null || true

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
