#!/usr/bin/env bash
# Read-only, best-effort state dump of every mup-2site-multivrf node, run by
# CI when a step fails: the full vinberod log and control-plane state of the
# three Vinbero nodes, and the boot-time tool install of the alpine nodes.
set -u

P=clab-mup-2site-multivrf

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
for site in mup-gw mup-pe mup-c; do
    node="$P-$site"
    run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
    run docker exec "$node" cat /var/log/vinberod.log
    run docker exec "$node" vbctl locator list
    run docker exec "$node" vbctl sid list
    run docker exec "$node" vbctl mup list
    run docker exec "$node" vbctl vrf show
    run docker exec "$node" vbctl vrf-bgp list
    run docker exec "$node" vbctl headend-v4 list --all-vrfs
    run docker exec "$node" vbctl stats show
    run docker exec "$node" ip -d link show
    run docker exec "$node" ip address show
    run docker exec "$node" ip rule show
    run docker exec "$node" ip route show table all
    run docker exec "$node" ip -6 route show table all
    run docker exec "$node" ip neigh show
    run docker exec "$node" ip -6 neigh show
    run docker exec "$node" ss -ntp
done

for site in gnb-a gnb-b dn-a dn-b core; do
    node="$P-$site"
    run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
    # The test tools are fetched by apk in the node's start script; the
    # resolver it used is on the ExtServers line of resolv.conf.
    case $site in
        gnb-*) run docker exec "$node" sh -c 'command -v python3' ;;
        dn-*) run docker exec "$node" sh -c 'command -v tcpdump' ;;
    esac
    case $site in
        gnb-*|dn-*)
            run docker exec "$node" cat /tmp/apk.log
            run docker exec "$node" cat /etc/resolv.conf
            ;;
    esac
    run docker exec "$node" ip address show
    run docker exec "$node" ip route show
    run docker exec "$node" ip -6 route show
    run docker exec "$node" ip neigh show
    run docker exec "$node" ip -6 neigh show
done

echo '[diagnostics] snapshot complete (command failures retained above)'
exit 0
