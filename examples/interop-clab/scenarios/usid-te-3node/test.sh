#!/usr/bin/env bash
# Run against the lab brought up by make deploy SCENARIO=usid-te-3node.
set -euo pipefail

lab=clab-usid-te-3node
tokyo=$lab-pe-tokyo
osaka=$lab-pe-osaka
core=$lab-core

diagnostics() {
    docker exec "$core" ip -6 route show table all || true
    docker exec "$core" vtysh -c 'show running-config' || true
    docker exec "$core" tail -40 /var/log/frr/frr.log || true
    docker exec "$tokyo" vbctl sr-policy list || true
    docker exec "$tokyo" vbctl headend-v4 list --vrf global || true
    docker exec "$osaka" vtysh -c 'show bgp ipv4 vpn 10.2.0.0/24' || true
}
trap diagnostics ERR

retry() {
    for ((i=0; i<30; i++)); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    echo "Timed out waiting for $*" >&2
    return 1
}

# Check the actual kernel route installed by FRR, then both VPN routes.
transit_ready() {
    docker exec "$core" ip -6 route show table all exact fd00:200:3::/48 |
        grep -E 'seg6local action End .*next-csid'
}
vpn_ready() {
    docker exec "$tokyo" vbctl headend-v4 list --vrf global |
        awk '$1=="10.2.0.0/24" && /H_ENCAPS_RED/ && $NF=="fd00:200:2:1::" {ok=1} END {exit !ok}' &&
    docker exec "$osaka" ip route show vrf vrf-cust 10.1.0.0/24 | grep 'encap seg6'
}
policy_active() {
    docker exec "$tokyo" vbctl sr-policy list |
        awk '$1==100 && $2=="2001:db8:ff::2" && $6=="*" && $7=="fd00:200:3::" {ok=1} END {exit !ok}'
}

retry transit_ready
retry vpn_ready
transit_ready

# Create and update set the whole local candidate. Leave the route and
# transport address alone so only the fold information changes.
policy=(--color 100 --endpoint 2001:db8:ff::2 --segments fd00:200:3::)
for mode in folded srh; do
    echo "Checking color 100 ($mode)"
    if [[ $mode == folded ]]; then
        docker exec "$tokyo" vbctl sr-policy create "${policy[@]}" --segment-meta 0x002b:32/16/0/80
    else
        docker exec "$tokyo" vbctl sr-policy update "${policy[@]}"
    fi
    retry policy_active
    policy_active
    # Let NDP, ARP and the two decap routes settle before capturing a single ping.
    retry docker exec "$lab-ce-tokyo" ping -c 1 -W 1 10.2.0.10
    python3 "$(dirname "$0")/check_wire.py" "$lab" "$mode"
    docker exec "$lab-ce-osaka" ping -c 1 -W 3 10.1.0.10
done
