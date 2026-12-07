#!/usr/bin/env bash
# Read-only, best-effort state dump of every evpn-2site node, run by CI when
# a step fails: the full vinberod log and EVPN state of the two Vinbero PEs,
# the boot-time tool install of core, and the neighbour state of the CEs.
set -u

P=clab-evpn-2site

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
    run docker exec "$node" vbctl vrf show
    run docker exec "$node" vbctl vrf-bgp list
    run docker exec "$node" vbctl fdb list
    run docker exec "$node" vbctl bd-peer list
    run docker exec "$node" vbctl hl2 list
    run docker exec "$node" vbctl stats show
    run docker exec "$node" ip -d link show
    run docker exec "$node" ip address show
    run docker exec "$node" ip -6 route show table all
    run docker exec "$node" ip neigh show
    run docker exec "$node" ip -6 neigh show
    run docker exec "$node" bridge fdb show
    run docker exec "$node" ss -ntp
done

for site in core ce-tokyo ce-osaka; do
    node="$P-$site"
    run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
    if [ "$site" = core ]; then
        # tcpdump is fetched by apk in core's start script; the resolver it
        # used is on the ExtServers line of resolv.conf.
        run docker exec "$node" sh -c 'command -v tcpdump'
        run docker exec "$node" cat /tmp/apk.log
        run docker exec "$node" cat /etc/resolv.conf
    fi
    run docker exec "$node" ip link show
    run docker exec "$node" ip address show
    run docker exec "$node" ip route show
    run docker exec "$node" ip -6 route show
    run docker exec "$node" ip neigh show
    run docker exec "$node" ip -6 neigh show
done

echo '[diagnostics] snapshot complete (command failures retained above)'
exit 0
