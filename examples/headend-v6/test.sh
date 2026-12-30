#!/bin/bash
# examples/headend-v6/test.sh
# Test H.Encaps (Headend IPv6) with Vinbero XDP

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../common/test_utils.sh"

check_root

# A state file left by an earlier run would bring its records back.
rm -f /tmp/vinbero_headend_v6_router1_state.json

VINBEROD_BIN="${SCRIPT_DIR}/../../out/bin/vinberod"
VINBERO_BIN="${SCRIPT_DIR}/../../out/bin/vinbero"
VINBERO_CONFIG="${SCRIPT_DIR}/vinbero_router1.yaml"

# Set namespace prefix (must match setup.sh)
# Note: Linux interface names are limited to 15 chars, so use short prefix "hv6-"
export TOPO_NS_PREFIX="${TOPO_NS_PREFIX:-hv6-}"
ns_host1="${TOPO_NS_PREFIX}host1"
ns_host2="${TOPO_NS_PREFIX}host2"
ns_router1="${TOPO_NS_PREFIX}router1"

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
echo "SRv6 H.Encaps (Headend IPv6) Test"
echo "=========================================="
echo ""

# Phase 1: Test with Linux native SRv6
echo "=========================================="
echo "Phase 1: Linux Native SRv6 (Baseline)"
echo "=========================================="

print_info "Linux native T.Encaps is already configured on $ns_router1 (from setup.sh)"

test_ping_with_counter "$ns_host1" 2001:2::1 "host1 -> host2 (Linux native T.Encaps)"
test_ping_with_counter "$ns_host2" 2001:1::1 "host2 -> host1 (Linux native T.Encaps)"

print_info "Removing Linux native T.Encaps route from $ns_router1..."
ip netns exec "$ns_router1" ip -6 route del 2001:2::/64 2>/dev/null || true

echo ""

# Phase 2: Test with Vinbero XDP H.Encaps
echo "=========================================="
echo "Phase 2: Vinbero XDP H.Encaps"
echo "=========================================="

print_info "Starting Vinbero on $ns_router1..."
start_vinbero "$ns_router1" "${VINBERO_CONFIG}" "/tmp/vinbero_headend_v6_test.log"
VINBERO_PID=$VINBERO_LAST_PID
wait_vinbero_ready "$ns_router1" "127.0.0.1:8082"

print_info "Registering HeadendV6 entry..."
ip netns exec "$ns_router1" ${VINBERO_BIN} -s http://127.0.0.1:8082 hv6 create \
  --trigger-prefix 2001:2::/64 --src-addr fc00:1::1 --segments fc00:2::1,fc00:3::3 > /dev/null

print_success "HeadendV6 entry registered"

sleep 1

test_ping_with_counter "$ns_host1" 2001:2::1 "host1 -> host2 (Vinbero XDP H.Encaps)"
test_ping_with_counter "$ns_host2" 2001:1::1 "host2 -> host1 (Vinbero XDP)"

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
