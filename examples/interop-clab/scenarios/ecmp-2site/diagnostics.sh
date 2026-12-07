#!/usr/bin/env bash
# Read-only, best-effort state dump of every ecmp-2site node, run by CI when
# a step fails: the full vinberod log, ECMP groups and prober state of the
# Vinbero PE, the BGP / SRv6 state and frr.log of both FRR PEs, and the
# routes of core, the site LAN and the CEs.
set -u

P=clab-ecmp-2site

run() {
    printf '\n[diagnostics]'
    printf ' %q' "$@"
    printf '\n'
    timeout 20s "$@" 2>&1
    printf '[diagnostics] exit=%s\n' "$?"
    return 0
}

run date -u +%FT%TZ
run uname -a

node="$P-pe-tokyo"
run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
run docker exec "$node" cat /var/log/vinberod.log
run docker exec "$node" vbctl locator list
run docker exec "$node" vbctl sid list
run docker exec "$node" vbctl vrf show
run docker exec "$node" vbctl vrf-bgp list
run docker exec "$node" vbctl headend-v4 list --all-vrfs
run docker exec "$node" vbctl headend-group list
run docker exec "$node" vbctl prober status
run docker exec "$node" vbctl stats show
run docker exec "$node" ip -d link show
run docker exec "$node" ip address show
run docker exec "$node" ip route show table all
run docker exec "$node" ip -6 route show table all
run docker exec "$node" ip neigh show
run docker exec "$node" ip -6 neigh show
run docker exec "$node" ss -ntp

for site in pe-osaka-a pe-osaka-b; do
    node="$P-$site"
    run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
    run docker exec "$node" vtysh -c 'show bgp summary'
    run docker exec "$node" vtysh -c 'show bgp ipv4 vpn'
    run docker exec "$node" vtysh -c 'show bgp vrf vrf-cust ipv4 unicast'
    run docker exec "$node" vtysh -c 'show segment-routing srv6 locator'
    run docker exec "$node" vtysh -c 'show ip route vrf vrf-cust'
    run docker exec "$node" vtysh -c 'show ipv6 route'
    run docker exec "$node" cat /var/log/frr/frr.log
    run docker exec "$node" ip address show
    run docker exec "$node" ip route show vrf vrf-cust
    run docker exec "$node" ip -6 route show table all
    run docker exec "$node" ip neigh show
    run docker exec "$node" ip -6 neigh show
done

for site in core lan-osaka ce-tokyo ce-osaka; do
    node="$P-$site"
    run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
    run docker exec "$node" ip link show
    run docker exec "$node" ip address show
    run docker exec "$node" ip route show
    run docker exec "$node" ip -6 route show
    run docker exec "$node" ip neigh show
    run docker exec "$node" ip -6 neigh show
done

echo '[diagnostics] snapshot complete (command failures retained above)'
exit 0
