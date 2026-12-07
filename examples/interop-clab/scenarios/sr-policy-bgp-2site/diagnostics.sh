#!/usr/bin/env bash
# Read-only, best-effort state dump of every sr-policy-bgp-2site node, run by
# CI when a step fails: the full vinberod log and SR Policy state of the two
# Vinbero PEs, the boot-time tool install and End SID of the waypoint, and
# the routes of core and the CEs.
set -u

P=clab-sr-policy-bgp-2site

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
    run docker exec "$node" vbctl locator list
    run docker exec "$node" vbctl sid list
    run docker exec "$node" vbctl sr-policy list
    run docker exec "$node" vbctl vrf show
    run docker exec "$node" vbctl vrf-bgp list
    run docker exec "$node" vbctl headend-v4 list --all-vrfs
    run docker exec "$node" vbctl headend-v6 list --all-vrfs
    run docker exec "$node" vbctl prober status
    run docker exec "$node" vbctl stats show
    run docker exec "$node" ip -d link show
    run docker exec "$node" ip address show
    run docker exec "$node" ip route show table all
    run docker exec "$node" ip -6 route show table all
    run docker exec "$node" ip neigh show
    run docker exec "$node" ip -6 neigh show
    run docker exec "$node" ss -ntp
done

for site in waypoint core ce-tokyo ce-osaka; do
    node="$P-$site"
    run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
    if [ "$site" = waypoint ]; then
        # iproute2 and tcpdump are fetched by apk in the waypoint's start
        # script (busybox ip lists no seg6local); the resolver it used is on
        # the ExtServers line of resolv.conf.
        run docker exec "$node" sh -c 'ip route help 2>&1 | grep seg6local'
        run docker exec "$node" sh -c 'command -v tcpdump'
        run docker exec "$node" cat /tmp/apk.log
        run docker exec "$node" cat /etc/resolv.conf
    fi
    run docker exec "$node" ip address show
    run docker exec "$node" ip route show
    run docker exec "$node" ip -6 route show
    run docker exec "$node" ip neigh show
    run docker exec "$node" ip -6 neigh show
done

echo '[diagnostics] snapshot complete (command failures retained above)'
exit 0
