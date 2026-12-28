#!/usr/bin/env bash
# Shell fragments passed to docker exec expand in the container.
# shellcheck disable=SC2016
set -euo pipefail
export LC_ALL=C

node() { timeout "${limit:-35}" docker exec "clab-evpn-irb-usid-ha-$1" "${@:2}"; }
rr() { node rr vtysh -c "$1"; }

diagnose() (
    set +e
    # Keep diagnostics bounded even when a container stops responding.
    limit=3
    echo "Failed at line $1: $2" >&2
    node pe1 vinbero sid list
    rr 'show bgp summary'
    rr 'show bgp l2vpn evpn route detail'
    rr 'show bgp ipv4 vpn'
    rr 'show bgp neighbors 2001:db8:1::1'
    for pe in pe1 pe2; do
        node "$pe" vinbero headend-v4 list --vrf vrf-tenant
        node "$pe" vinbero vrf irb-list
        node "$pe" tail -80 /var/log/vinberod.log
    done
    node pe3 ip route show vrf vrf-tenant
    node ce1 sh -c 'for f in /run/ping-*; do tail -10 "$f"; done'
)
on_error() {
    diagnose "$2" "$3" || true
    exit "$1"
}
trap 'on_error "$?" "$LINENO" "$BASH_COMMAND"' ERR

await() {
    local end=$((SECONDS + $1))
    shift
    echo "Waiting for $*"
    until "$@"; do
        (( SECONDS < end )) || return 1
        sleep 0.5
    done
}

# FRR nests each path in an array. Query just PE1's RT5, so an unrelated
# route or an empty RIB cannot satisfy either state.
rt5() {
    rr 'show bgp l2vpn evpn route rd 65100:1000 prefix 10.10.0.0/24 json' |
        python3 -c '
import json, sys
paths = [p for group in json.load(sys.stdin).get("paths", []) for p in group]
sys.exit(not (paths and all(bool(p.get("stale")) == (sys.argv[1] == "stale") for p in paths)))
' "$1"
}

route() {
    node "$1" vinbero headend-v4 list --vrf vrf-tenant |
        awk -v prefix="$2" '$1 == prefix { found=1 } END { exit !found }'
}

# PE2 learns only EVPN and peers only with rr. Compare the installed
# segment with PE1's local SID because the function is allocated at startup.
reflected_sid() {
    local sid
    sid=$(node pe1 vinbero sid list |
        awk '$2 == "END_DT4" && /vrf-tenant/ { sub("/[0-9]+$", "", $1); print $1 }') || return 1
    [[ -n $sid ]] || return 1
    node pe2 vinbero headend-v4 list --vrf vrf-tenant |
        awk -v sid="$sid" '$1 == "10.10.0.0/24" && $NF == sid { print; found=1 } END { exit !found }'
}

ready() {
    rt5 fresh &&
        route pe1 10.20.0.0/24 &&
        reflected_sid &&
        route pe1 10.30.0.0/24 &&
        node pe3 ip route show vrf vrf-tenant 10.10.0.0/24 | grep -F 'encap seg6'
}

swept() {
    node pe1 tail -n "+$first" /var/log/vinberod.log |
        grep 'removed the forwarding state of the earlier run' | grep -F 'End-of-RIB from every peer'
}

# Write the PID before exec so only the probe we started receives SIGINT.
probe() {
    timeout 5 docker exec -d clab-evpn-irb-usid-ha-ce1 sh -c '
        echo $$ > "/run/probe-$1"
        exec ping -n -D -O -i 0.02 -w 150 "10.${1}0.0.10" > "/run/ping-$1" 2>&1
    ' sh "$1"
}

replies() { node ce1 grep -c 'bytes from' "/run/ping-$1"; }
progress() { local count; count=$(replies "$1") && (( count > $2 )); }
both_reply() {
    local a b
    a=$(replies 2) && b=$(replies 3) &&
        await 4 progress 2 "$a" && await 4 progress 3 "$b"
}

lossless() {
    node ce1 grep -E '^[1-9][0-9]* packets transmitted, [1-9][0-9]* received, 0% packet loss' "/run/ping-$1"
}

await 15 rr 'show version'
await 45 rt5 fresh
if ! await 30 reflected_sid; then
    echo "this FRR build does not reflect the EVPN SID" >&2
    on_error 1 "$LINENO" reflected_sid
fi
await 30 ready
for n in 2 3; do
    await 10 node ce1 ping -c 1 -W 1 "10.${n}0.0.10"
done
probe 2
probe 3
await 5 progress 2 0
await 5 progress 3 0

echo "Stopping PE1 under EVPN IRB and VPNv4 traffic"
node pe1 bash /vinberod.sh stop KILL
await 10 rt5 stale
both_reply

first=$(( $(node pe1 sh -c 'wc -l < /var/log/vinberod.log') + 1 ))
node pe1 bash /vinberod.sh start
await 60 swept
await 15 ready
both_reply
for n in 2 3; do
    node ce1 sh -ec 'pid=$(cat "/run/probe-$1"); test "$(cat /proc/$pid/comm)" = ping; kill -INT "$pid"' sh "$n"
    await 3 lossless "$n"
done
