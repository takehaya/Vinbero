#!/usr/bin/env bash
# Read-only, best-effort state dump of every evpn-rt5-irb-2site node, run by
# CI when a step fails: the setup log, full vinberod log and EVPN / IRB state
# of the two Vinbero PEs, the boot-time tool install of core, and the
# addresses, routes and neighbours of the hosts.
set -u

P=clab-evpn-rt5-irb-2site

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
for site in pe1 pe2; do
    node="$P-$site"
    run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
    run docker exec "$node" cat /var/run/setup.status
    run docker exec "$node" cat /var/log/setup.log
    run docker exec "$node" cat /var/log/vinberod.log
    run docker exec "$node" vinbero bgp peer list
    run docker exec "$node" vinbero locator list
    run docker exec "$node" vinbero sid list
    run docker exec "$node" vinbero vrf show
    run docker exec "$node" vinbero vrf irb-list
    run docker exec "$node" vinbero vrf-bgp list
    run docker exec "$node" vinbero headend-v4 list --vrf blue
    run docker exec "$node" vinbero fdb list
    run docker exec "$node" vinbero bd-peer list
    run docker exec "$node" vinbero hl2 list
    run docker exec "$node" vinbero stats show
    run docker exec "$node" ip -d link show
    run docker exec "$node" ip address show
    run docker exec "$node" ip rule show
    run docker exec "$node" ip route show table all
    run docker exec "$node" ip -6 route show table all
    run docker exec "$node" ip neigh show
    run docker exec "$node" ip -6 neigh show
    run docker exec "$node" bridge fdb show
    run docker exec "$node" ss -ntp
done

for site in core host1 host2; do
    node="$P-$site"
    run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
    if [ "$site" = core ]; then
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
