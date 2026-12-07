#!/usr/bin/env bash
# Two PE nodes joined by an IPv6 underlay, and empty pod namespaces the CNI
# plugin wires into an EVPN bridge domain in test.sh.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
source "$EXAMPLE_DIR/../common/netns.sh"
source "$EXAMPLE_DIR/../common/veth.sh"
check_root

for ns in "${NAMESPACES[@]}"; do
    if ip netns list | awk '{print $1}' | grep -Fxq "$ns"; then
        print_error "$ns already exists; run teardown.sh first"
        exit 1
    fi
done
for dev in cnil2-u1 cnil2-u2 cnil2-c1 cnil2-c2; do
    if ip link show "$dev" >/dev/null 2>&1; then
        print_error "$dev already exists"
        exit 1
    fi
done

created=()
cleanup_partial() {
    for ns in "${created[@]}"; do delete_netns "$ns"; done
    for dev in cnil2-u1 cnil2-u2 cnil2-c1 cnil2-c2; do
        ip link delete "$dev" 2>/dev/null || true
    done
}
trap cleanup_partial EXIT
for ns in "${NAMESPACES[@]}"; do
    ip netns add "$ns"
    created+=("$ns")
    ip -n "$ns" link set lo up
done

# Join PE1 and PE2 through a plain L2 core bridge rather than a direct
# veth-to-veth link: TC BUM's bpf_redirect keeps skb->redirected set across a
# direct veth peer, which causes generic XDP on the receiver to skip End.DT2M.
ip -n "$CORE" link add cnil2-cbr type bridge
ip -n "$CORE" link set cnil2-cbr up
for i in 1 2; do
    pe="cnil2-pe$i"
    ip link add "cnil2-u$i" netns "$pe" type veth peer name "cnil2-c$i" netns "$CORE"
    ip -n "$CORE" link set "cnil2-c$i" master cnil2-cbr
    ip -n "$CORE" link set "cnil2-c$i" up
    ip -n "$pe" link set "cnil2-u$i" name eth1
    ip -n "$pe" link set eth1 up
done

configure_veth "$PE1" eth1 2001:db8:12::1/64
configure_veth "$PE2" eth1 2001:db8:12::2/64
configure_veth "$PE1" lo 2001:db8:ff::1/128
configure_veth "$PE2" lo 2001:db8:ff::2/128
# A routable IPv4 address on each PE (a stand-in for a node address a pod must
# not reach through the bridge).
ip -n "$PE1" addr add 10.255.0.1/32 dev lo
ip -n "$PE2" addr add 10.255.0.2/32 dev lo
ip -n "$PE1" -6 route add 2001:db8:ff::2/128 via 2001:db8:12::2 src 2001:db8:ff::1
ip -n "$PE2" -6 route add 2001:db8:ff::1/128 via 2001:db8:12::1 src 2001:db8:ff::2
ip -n "$PE1" -6 route add fd00:2::/48 via 2001:db8:12::2
ip -n "$PE2" -6 route add fd00:1::/48 via 2001:db8:12::1
for ns in "$PE1" "$PE2"; do
    ns_sysctl "$ns" net.ipv4.ip_forward 1
    ns_sysctl "$ns" net.ipv6.conf.all.forwarding 1
    ns_sysctl "$ns" net.ipv6.conf.all.seg6_enabled 1
    ns_sysctl "$ns" net.ipv4.conf.all.rp_filter 0
    ns_sysctl "$ns" net.ipv4.conf.default.rp_filter 0
done
trap - EXIT
print_success "PE1 -- PE2 underlay and pod namespaces ready"
