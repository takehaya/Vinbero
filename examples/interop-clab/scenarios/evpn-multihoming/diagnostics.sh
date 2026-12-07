#!/usr/bin/env bash
# Read-only, best-effort snapshots before route-withdrawal checks change state.
set -u

run() {
    printf '\n[diagnostics]'
    printf ' %q' "$@"
    printf '\n'
    timeout 5s "$@" 2>&1
    printf '[diagnostics] exit=%s\n' "$?"
    return 0
}

run date -u +%FT%TZ
run uname -a
for site in pe1 pe2 pe3; do
    node="clab-evpn-multihoming-$site"
    run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
    run docker exec "$node" sha256sum /usr/local/bin/vinberod /usr/local/bin/vinbero
    run docker exec "$node" tail -n 1000 /var/log/vinberod.log
    run docker exec "$node" vbctl --json fdb list
    run docker exec "$node" vbctl --json bd-peer list --bd-id 100
    run docker exec "$node" vbctl --json vrf show
    run docker exec "$node" vbctl --json vrf-bgp list
    run docker exec "$node" vbctl --json es list
    run docker exec "$node" vbctl --json hl2 list
    run docker exec "$node" vbctl --json headend-group list
    run docker exec "$node" vbctl --json sid list
    run docker exec "$node" vbctl --json stats show
    run docker exec "$node" vbctl --json stats slot show --all
    run docker exec "$node" ip -d link show
    run docker exec "$node" ip address show
    run docker exec "$node" ip -6 route show table all
    run docker exec "$node" ip neigh show
    # -s adds probes and last-used times: an underlay neighbour that needed
    # several solicitations shows here.
    run docker exec "$node" ip -6 -s neigh show
    run docker exec "$node" bridge fdb show
    run docker exec "$node" ss -ntp
    # Absolute kernel counters (TcpExtTCPSynRetrans, Ip6/Icmp6 drops), not
    # deltas; -s leaves nstat's history file alone.
    run docker exec "$node" nstat -asz
    # start.sh captures BGP and ICMPv6 on the underlay for the first 60 s, so a
    # session that came up late shows where its SYNs went.
    run docker exec "$node" cat /var/log/bgp-start.tcpdump.log
    run docker exec "$node" tcpdump -nn -tttt -r /var/log/bgp-start.pcap
done

for site in ce-mh ce-remote core; do
    node="clab-evpn-multihoming-$site"
    run docker inspect --format 'image={{.Image}} state={{.State.Status}} pid={{.State.Pid}}' "$node"
    run docker exec "$node" ip link show
    run docker exec "$node" ip address show
    run docker exec "$node" ip route show
    run docker exec "$node" ip -6 route show
    run docker exec "$node" ip neigh show
    # BusyBox ip has no -s, but its neigh output already carries probes/used.
    run docker exec "$node" ip -6 neigh show
    run docker exec "$node" bridge fdb show
    if [ "$site" = core ]; then
        # No nstat in Alpine: the raw IPv6 forwarding and ICMPv6 ND counters.
        run docker exec "$node" cat /proc/net/snmp6
    fi
    if [ "$site" = ce-mh ]; then
        # Alpine ships BusyBox brctl, without iproute2's bridge or ip -d.
        run docker exec "$node" brctl show
        run docker exec "$node" brctl showmacs br-ce
        run docker exec "$node" brctl showstp br-ce
    fi
done

# CLI projections are not raw BPF map or BGP RIB dumps.
echo '[diagnostics] snapshot complete (command failures retained above)'
exit 0
