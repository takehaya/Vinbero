#!/usr/bin/env bash
# Read-only, best-effort diagnostics dump for evpn-irb-usid-ha, run by CI on
# test failure. Prints FRR rr-core & pe-nagoya BGP/BFD/EVPN/VPN state and
# Vinbero pe-tokyo & pe-osaka logs, /metrics, peer/BFD status, and forwarding
# tables. Never prints /etc/vinbero/bgp-secret.
set -u

P=clab-evpn-irb-usid-ha

run() {
    printf '\n[diagnostics]'
    printf ' %q' "$@"
    printf '\n'
    timeout 20s "$@" 2>&1
    printf '[diagnostics] exit=%s\n' "$?"
    return 0
}

run_metrics() {
    local node=$1
    printf '\n[diagnostics] GET http://127.0.0.1:8080/metrics (%s)\n' "$node"
    timeout 20s docker exec "$node" bash -c '
        exec 3<>/dev/tcp/127.0.0.1/8080
        printf "GET /metrics HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n" >&3
        cat <&3
        exec 3<&-
    ' 2>&1
    printf '[diagnostics] exit=%s\n' "$?"
    return 0
}

run date -u +%FT%TZ
run uname -a

for frr_node in rr-core pe-nagoya; do
    node="$P-$frr_node"
    run docker exec "$node" vtysh -c "show bgp summary"
    run docker exec "$node" vtysh -c "show bgp l2vpn evpn"
    run docker exec "$node" vtysh -c "show bgp ipv4 vpn"
    run docker exec "$node" vtysh -c "show bfd peers brief"
    run docker exec "$node" ip -6 route show table all
    run docker exec "$node" ip route show table all
    run docker exec "$node" tail -n 120 /var/log/frr/frr.log
done

for vin_node in pe-tokyo pe-osaka; do
    node="$P-$vin_node"
    run docker exec "$node" tail -n 160 /var/log/vinberod.log
    run docker exec "$node" vbctl bgp peer list
    run docker exec "$node" vbctl bgp bfd
    run docker exec "$node" vbctl sr-policy list
    run docker exec "$node" vbctl headend-v4 list --vrf vrf-tenant
    run docker exec "$node" vbctl sid list
    run docker exec "$node" vbctl fdb list
    run docker exec "$node" vbctl bd-peer list
    run docker exec "$node" vbctl vrf show
    run_metrics "$node"
    run docker exec "$node" ip -6 route show table all
    run docker exec "$node" ip route show table all
    run docker exec "$node" ip neigh show
done

for ce in ce-tokyo ce-osaka-a ce-osaka-b ce-nagoya; do
    node="$P-$ce"
    run docker exec "$node" ip address show
    run docker exec "$node" ip route show
    run docker exec "$node" ip neigh show
done

echo '[diagnostics] snapshot complete'
exit 0
