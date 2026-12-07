#!/usr/bin/env bash
# Read-only, best-effort state dump of every cplane-plugin-2site node, run by
# CI when a step fails: the full vinberod log, plugin state and SRv6 state of
# the two Vinbero PEs (both run Vinbero here, so the FRR-shaped
# `make status logs` does not fit), and the routes of core and the CEs.
set -u

P=clab-${LAB_NAME:-cplane-plugin-2site}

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
for site in pe-tokyo pe-osaka; do
    node="$P-$site"
    run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
    run docker exec "$node" cat /var/log/vinberod.log
    run docker exec "$node" vbctl plugin cplane list
    run docker exec "$node" vbctl plugin cplane stats
    run docker exec "$node" vbctl plugin list
    run docker exec "$node" vbctl locator list
    run docker exec "$node" vbctl sid list
    run docker exec "$node" vbctl vrf show
    run docker exec "$node" vbctl vrf-bgp list
    run docker exec "$node" vbctl headend-v4 list --all-vrfs
    run docker exec "$node" vbctl stats show
    run docker exec "$node" vbctl stats slot show
    run docker exec "$node" ip -d link show
    run docker exec "$node" ip address show
    run docker exec "$node" ip rule show
    run docker exec "$node" ip route show table all
    run docker exec "$node" ip -6 route show table all
    run docker exec "$node" ip neigh show
    run docker exec "$node" ip -6 neigh show
    run docker exec "$node" ss -ntp
done

for site in core ce-tokyo ce-osaka; do
    node="$P-$site"
    run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
    run docker exec "$node" ip address show
    run docker exec "$node" ip route show
    run docker exec "$node" ip -6 route show
    run docker exec "$node" ip neigh show
    run docker exec "$node" ip -6 neigh show
done

echo '[diagnostics] snapshot complete (command failures retained above)'
exit 0
