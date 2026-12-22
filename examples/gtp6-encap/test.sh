#!/bin/bash
# examples/gtp6-encap/test.sh
# Test H.M.GTP6.D + End.M.GTP6.E with Vinbero XDP

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/../common/test_utils.sh"

check_root

# A state file left by an earlier run would bring its records back.
rm -f /tmp/vinbero_gtp6_encap_*_state.json

VINBEROD_BIN="${SCRIPT_DIR}/../../out/bin/vinberod"
VINBERO_BIN="${SCRIPT_DIR}/../../out/bin/vinbero"

export TOPO_NS_PREFIX="${TOPO_NS_PREFIX:-gtp6-}"
ns_host1="${TOPO_NS_PREFIX}host1"
ns_router1="${TOPO_NS_PREFIX}router1"
ns_router2="${TOPO_NS_PREFIX}router2"
ns_router3="${TOPO_NS_PREFIX}router3"

TESTS_PASSED=0
TESTS_FAILED=0
PIDS=""

cleanup() {
    for pid in $PIDS; do
        kill $pid 2>/dev/null || true
        wait $pid 2>/dev/null || true
    done
}
trap cleanup EXIT

echo "=========================================="
echo "SRv6 GTP-U/IPv6 (H.M.GTP6.D + End.M.GTP6.E) Test"
echo "=========================================="
echo ""

# Phase 1: Start Vinbero
print_info "Starting Vinbero on $ns_router1..."
start_vinbero "$ns_router1" "${SCRIPT_DIR}/vinbero_router1.yaml" "/tmp/vinbero_gtp6_r1.log"
PIDS="$VINBERO_LAST_PID $PIDS"
wait_vinbero_ready "$ns_router1" "127.0.0.1:8082" 10

print_info "Starting Vinbero on $ns_router3..."
start_vinbero "$ns_router3" "${SCRIPT_DIR}/vinbero_router3.yaml" "/tmp/vinbero_gtp6_r3.log"
PIDS="$VINBERO_LAST_PID $PIDS"
wait_vinbero_ready "$ns_router3" "127.0.0.1:8083" 10

# Phase 2: Register entries.
# router1 H.M.GTP6.D: intercept a raw GTP-U/IPv6 tunnel to 2001:db8:caf::/64 and
# rewrite it into SRv6 toward the End.M.GTP6.E SID. args-offset 8 places the
# Args.Mob.Session (TEID + QFI = 5 bytes) at bytes 8-12 so the /64 SID locator
# stays intact and routable. End.M.GTP6.E decodes at the same offset.
print_info "Registering H.M.GTP6.D on router1..."
ip netns exec "$ns_router1" ${VINBERO_BIN} -s http://127.0.0.1:8082 hv6 create \
  --trigger-prefix 2001:db8:caf::/64 --src-addr fc00:1::1 \
  --segments fc00:3::3 --mode H_M_GTP6_D --args-offset 8 > /dev/null

print_info "Registering End.M.GTP6.E on router3..."
ip netns exec "$ns_router3" ${VINBERO_BIN} -s http://127.0.0.1:8083 sid create \
  --trigger-prefix fc00:3::/56 --action END_M_GTP6_E \
  --src-addr fc00:3::3 --dst-addr fc00:100::1 --args-offset 8 > /dev/null

print_success "All entries registered"

# Resolve the underlay next hops. The capture below sits on router2's link
# from router1, so router1's entry for fc00:12::2 is the one the test depends
# on: with it resolved, H.M.GTP6.D redirects the SRv6 packet straight out of
# XDP (bpf_fib_lookup needs the next hop resolved), which is the path under
# test. The other two complete the underlay in both directions.
print_info "Resolving NDP entries..."
resolve_neigh "$ns_router1" fc00:12::2
resolve_neigh "$ns_router2" fc00:23::1
resolve_neigh "$ns_router3" fc00:23::2

# Phase 3: data-plane test. host1 (gNB) sends a raw GTP-U/IPv6 packet to the
# H.M.GTP6.D trigger; router1 rewrites it into SRv6 toward the End.M.GTP6.E SID
# (fc00:3::), which we capture on the r1->r2 link.
echo ""
echo "=========================================="
echo "Phase 3: GTP-U/IPv6 Packet Test"
echo "=========================================="

# Check every dependency send_gtpu_v6.py imports, not just scapy.all, so a
# partial scapy install skips cleanly instead of failing mid-run under set -e.
if ! python3 -c "from scapy.all import IPv6, UDP, ICMPv6EchoRequest, send, conf, raw; from scapy.contrib.gtp import GTPHeader, GTPPDUSessionContainer" 2>/dev/null; then
    print_info "scapy not installed, skipping data-plane test"
    print_info "Install with: apt-get install -y python3-scapy"
    print_success "Entry registration test passed (packet test skipped)"
    exit 0
fi

print_info "Capturing SRv6 on the router1->router2 link while sending..."
# Every one of the 3 packets host1 sends must cross router1 -> router2 as
# SRv6 toward the End.M.GTP6.E SID: the capture is listening before the first
# one leaves and router1's next hop is resolved, so nothing on the path may
# lose a packet. tcpdump ends by itself after -c 3.
GTP6_PCAP=/tmp/gtp6_encap.pcap
SENT=3
rm -f "$GTP6_PCAP"  # drop any stale capture so we never read a previous run's
capture_start "$ns_router2" "${TOPO_NS_PREFIX}rt2rt1" "$GTP6_PCAP" -c "$SENT" \
    'ip6 and dst net fc00:3::/64' || { PIDS="$CAPTURE_PID $PIDS"; exit 1; }
PIDS="$CAPTURE_PID $PIDS"  # also kill it on early exit

ip netns exec "$ns_host1" python3 "${SCRIPT_DIR}/send_gtpu_v6.py" \
    --dst 2001:db8:caf::1 --teid 0xAABBCCDD --qfi 5 --count "$SENT"

capture_stop "$CAPTURE_PID"
PIDS="${PIDS/$CAPTURE_PID /}"  # reaped; drop it so the EXIT trap can't kill a recycled PID

CAPTURED=$(capture_count "$GTP6_PCAP")
if [ "$CAPTURED" -eq "$SENT" ]; then
    print_success "H.M.GTP6.D PASS: $CAPTURED of $SENT SRv6 packets toward End.M.GTP6.E captured"
    tcpdump -r "$GTP6_PCAP" -n 2>/dev/null | head -3
    TESTS_PASSED=$((TESTS_PASSED + 1))
else
    print_error "H.M.GTP6.D FAIL: $CAPTURED of $SENT SRv6 packets toward End.M.GTP6.E captured on the r1->r2 link"
    TESTS_FAILED=$((TESTS_FAILED + 1))
fi
rm -f "$GTP6_PCAP" "$GTP6_PCAP.log"

echo ""
echo "=========================================="
echo "Test Summary"
echo "=========================================="
echo "Passed: $TESTS_PASSED"
echo "Failed: $TESTS_FAILED"

if [ $TESTS_FAILED -gt 0 ]; then
    print_error "Some tests failed"
    exit 1
else
    print_success "All tests passed!"
    exit 0
fi
