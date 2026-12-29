#!/bin/bash
# sdk/examples/plugin-counter/setup.sh
# Setup plugin counter demonstration environment

set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/counter_lab.sh"

for ns in "${namespaces[@]}"; do
    if [[ -e /run/netns/$ns ]]; then
        echo "Namespace already exists: $ns" >&2
        exit 1
    fi
done
mkdir "$LAB_DIR"
lab_owner > "$LAB_DIR/owner"
lock_lab
trap 'echo "Setup failed. Run ./teardown.sh to remove the partial lab." >&2' EXIT

# Override the topology helpers locally. The shared versions first delete
# existing namespaces and host links, including any created after preflight.
create_netns() {
    ip netns add "$1"
    stat -Lc '%d:%i' "/run/netns/$1" > "$LAB_DIR/$1"
    ip -n "$1" link set lo up
}

create_veth_pair() {
    ip link add "$1" netns "$2" type veth peer name "$3" netns "$4"
    ip -n "$2" link set "$1" up
    ip -n "$4" link set "$3" up
}

setup_three_router_topology

# Add SRv6 routes using Linux native (baseline)
# Replace existing routes if they exist (three_router topology may add plain routes)
ip netns exec "$ns_router1" ip -6 route replace fc00:3::/64 encap seg6 mode encap segs fc00:2::1,fc00:3::3 dev "${TOPO_NS_PREFIX}rt1rt2"
ip netns exec "$ns_router3" ip -6 route replace fc00:1::/64 encap seg6 mode encap segs fc00:2::2,fc00:1::1 dev "${TOPO_NS_PREFIX}rt3rt2"

# host1 needs an IPv6 address + default route through router1 so that
# `ping6 fc00:3::3` from host1 actually leaves the netns and triggers
# router1's seg6 encap rule.
ip netns exec "$ns_router1" ip addr add fc00:101::2/64 dev "${TOPO_NS_PREFIX}rt1h1"
ip netns exec "${TOPO_NS_PREFIX}host1" ip addr add fc00:101::1/64 dev "${TOPO_NS_PREFIX}h1rt1"
ip netns exec "${TOPO_NS_PREFIX}host1" ip -6 route add default via fc00:101::2

# The reply goes back as plain IPv6: router3 and router2 need a route to
# host1's prefix. router3 decapsulates the probe itself (fc00:3::3 is its
# own address and the segment list has ended), which the kernel does only
# on an interface with seg6_enabled.
ip netns exec "$ns_router2" ip -6 route replace fc00:101::/64 via fc00:12::1
ip netns exec "$ns_router3" ip -6 route replace fc00:101::/64 via fc00:23::2
ns_sysctl "$ns_router3" "net.ipv6.conf.${TOPO_NS_PREFIX}rt3rt2.seg6_enabled" 1

write_config "$LAB_DIR"
echo ""
echo "Plugin demo topology ready."
echo "router2 will run Vinbero with the plugin at SID fc00:2::32/128"
echo "Config: $LAB_DIR/vinbero_config.yaml"
trap - EXIT
