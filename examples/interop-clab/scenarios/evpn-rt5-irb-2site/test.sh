#!/usr/bin/env bash
# evpn-rt5-irb-2site interop scenario assertions (Vinbero <-> Vinbero).
#
# The PEs were set up by their start.sh with the commands of "Routing between
# subnets with RT5 and IRB" (docs/design/en/srv6_bgp.md). This checks what
# that section says they do:
#   0. readiness: every command of the guide succeeded, the iBGP session is
#      up, and core has tcpdump for the captures below;
#   1. before any host has sent a packet, `vrf irb-list`, `sid list` and
#      `headend-v4 list --vrf blue` show what the guide lists: the gateway in
#      `blue` in mode symmetric, the local End.DT4 SID, and the other PE's
#      /24 and gateway /32 (its RT5s) toward the other PE's End.DT4 SID;
#   2. the guide's next step: each host pings its gateway, the first packet
#      it sends, and each PE then has the other PE's host /32 (its RT2);
#   3. the guide's last step: the hosts ping each other, encapsulated toward
#      the other PE's End.DT4 SID;
#   4. a ping each way to a second address of the other host that nothing
#      has used, so the ingress PE has only the RT5 /24 for it;
#   5. pe2's vinberod restarts: it restores the gateway, keeps its End.DT4
#      SID and advertises its RT5s and the host's RT2 again, and the pings
#      pass again;
#   6. asymmetric IRB on pe1 as "IRB forwarding" in docs/design/en/fdb_vrf.md
#      describes it: pe1 also takes BD 200, routes into it and bridges
#      toward pe2's End.DT2U SID.
#
# Exit non-zero if any assertion failed.
set -u

P=clab-evpn-rt5-irb-2site
PE1=$P-pe1
PE2=$P-pe2
CORE=$P-core
HOST1=$P-host1
HOST2=$P-host2

HOST1_ADDR=10.1.0.10
HOST1_ADDR2=10.1.0.11 # second addresses, added in section 4
HOST2_ADDR=10.2.0.20
HOST2_ADDR2=10.2.0.21
HOST2_MAC=aa:bb:cc:00:02:20

pass=0
fail=0
ok() { echo "  PASS: $1"; pass=$((pass + 1)); }
ng() { echo "  FAIL: $1"; fail=$((fail + 1)); }

dexec() { docker exec "$@"; }

retry() { retry_n 75 "$@"; }
retry_n() {
    local n=$1; shift
    for _ in $(seq 1 "$n"); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 2
    done
    return 1
}

show() { "$@" 2>&1 | sed 's/^/      /'; }

# The awk below reads the tables of the CLI by column. In `sid list`
# (TRIGGER PREFIX, ACTION, FLAVOR, VRF, BD_ID, ...) the auto-allocated SIDs
# have an empty FLAVOR, and End.DT2 SIDs an empty VRF, so the VRF of an
# End.DT4 SID and the BD_ID of an End.DT2 SID are both field 3. A change of
# that output makes these checks fail, not pass.

# dt4_sid PE: the End.DT4 SID of `blue` in PE's `sid list`, without /128.
dt4_sid() {
    dexec "$1" vinbero sid list 2>/dev/null | awk '$2 == "END_DT4" && $3 == "blue" { sub("/128$", "", $1); print $1 }'
}

# dt2u_sid PE BD: the End.DT2U SID (END_DT2) of bridge domain BD on PE.
dt2u_sid() {
    dexec "$1" vinbero sid list 2>/dev/null | awk -v bd="$2" '$2 == "END_DT2" && $3 == bd { sub("/128$", "", $1); print $1 }'
}

# route_to PE PREFIX SID: PE's `headend-v4 list --vrf blue` has PREFIX with
# SEGMENTS SID.
route_to() {
    dexec "$1" vinbero headend-v4 list --vrf blue 2>/dev/null | awk -v p="$2" -v s="$3" '$1 == p && $NF == s { f = 1 } END { exit !f }'
}

# no_route PE PREFIX: PE's `headend-v4 list --vrf blue` has no PREFIX.
no_route() {
    dexec "$1" vinbero headend-v4 list --vrf blue >/dev/null 2>&1 || return 1
    ! dexec "$1" vinbero headend-v4 list --vrf blue 2>/dev/null | awk '{ print $1 }' | grep -qx "$2"
}

# irb_mode PE VRF MODE: PE's `vrf irb-list` has VRF with L3_VRF blue in MODE.
irb_mode() {
    dexec "$1" vinbero vrf irb-list 2>/dev/null | awk -v v="$2" -v m="$3" '$1 == v && $4 == "blue" && $6 == m { f = 1 } END { exit !f }'
}

expect_route() {
    local pe=$1 prefix=$2 sid=$3 label=$4
    if retry route_to "$pe" "$prefix" "$sid"; then
        ok "$label"
    else
        ng "$label"
        show dexec "$pe" vinbero headend-v4 list --vrf blue
    fi
}

expect_no_route() {
    local pe=$1 prefix=$2 label=$3
    if no_route "$pe" "$prefix"; then
        ok "$label"
    else
        ng "$label"
        show dexec "$pe" vinbero headend-v4 list --vrf blue
    fi
}

# capture_ready PID ERRFILE: true once the tcpdump behind PID has opened its
# capture (it prints "listening on" to stderr then).
capture_ready() {
    local pid=$1 err=$2
    for _ in $(seq 1 25); do
        kill -0 "$pid" 2>/dev/null || return 1
        grep -q 'listening on' "$err" && return 0
        sleep 0.2
    done
    return 1
}

# ping_via SRC DST OUTER_DA LABEL: SRC pings DST, and core sees the echo
# request with outer destination OUTER_DA, the service SID the ingress PE
# encapsulated toward. One attempt, which passes with one reply of three
# (the first request may wait for ARP on the egress PE): the routes were
# checked before.
ping_via() {
    local src=$1 dst=$2 outer_da=$3 label=$4
    local cap err out
    cap=$(mktemp); err=$(mktemp)
    dexec "$CORE" timeout 10 tcpdump -nli eth1 "ip6 and dst $outer_da" >"$cap" 2>"$err" &
    local pid=$!
    if ! capture_ready "$pid" "$err"; then
        ng "$label: core capture did not start"
        show cat "$err"
    fi
    if out=$(dexec "$src" ping -c 3 -W 2 "$dst" 2>&1); then
        ok "$label: ping $dst"
    else
        ng "$label: ping $dst"
        echo "$out" | sed 's/^/      /'
    fi
    wait "$pid" 2>/dev/null
    if grep -q "> $outer_da: .*> $dst: ICMP echo request" "$cap"; then
        ok "$label: echo request encapsulated toward $outer_da"
        head -1 "$cap" | sed 's/^/      /'
    else
        ng "$label: no echo request to $dst with outer destination $outer_da on core"
        head -5 "$cap" | sed 's/^/      /'
    fi
    rm -f "$cap" "$err"
}

echo "=============================================="
echo " evpn-rt5-irb-2site interop test (EVPN RT5 + IRB over SRv6)"
echo "=============================================="

# --- 0. Readiness ------------------------------------------------------------
echo ""
echo "[0] readiness"
for pe in "$PE1" "$PE2"; do
    status=$(dexec "$pe" cat /var/run/setup.status 2>/dev/null)
    if [ "$status" = ok ]; then
        ok "${pe#"$P"-}: every command of the guide succeeded"
    else
        ng "${pe#"$P"-}: setup ${status:-did not finish}; its /var/log/setup.log:"
        show dexec "$pe" cat /var/log/setup.log
    fi
done
if dexec "$CORE" sh -c 'command -v tcpdump' >/dev/null 2>&1; then
    ok "core has tcpdump"
else
    ng "core has no tcpdump (apk add failed at boot); its /tmp/apk.log:"
    show dexec "$CORE" cat /tmp/apk.log
fi
established() { dexec "$1" vinbero bgp peer list 2>/dev/null | grep -q established; }
if retry established "$PE1" && retry established "$PE2"; then
    ok "iBGP session pe1 <-> pe2 established"
else
    ng "iBGP session pe1 <-> pe2 not established"
    show dexec "$PE1" vinbero bgp peer list
fi

# --- 1. The guide's checks while only the RT5s are there ---------------------
echo ""
echo "[1] irb-list, sid list and headend-v4 list before any host is learned"
for pe in "$PE1" "$PE2"; do
    vrf=evi-100
    [ "$pe" = "$PE2" ] && vrf=evi-200
    if irb_mode "$pe" "$vrf" symmetric; then
        ok "${pe#"$P"-}: irb-list shows $vrf with L3_VRF blue and MODE symmetric"
    else
        ng "${pe#"$P"-}: irb-list does not show $vrf with L3_VRF blue and MODE symmetric"
        show dexec "$pe" vinbero vrf irb-list
    fi
done
has_dt4() { [ -n "$(dt4_sid "$1")" ]; }
retry_n 15 has_dt4 "$PE1"
retry_n 15 has_dt4 "$PE2"
DT4_1=$(dt4_sid "$PE1")
DT4_2=$(dt4_sid "$PE2")
DT4_2_BEFORE=$DT4_2
expect_dt4() {
    local pe=$1 sid=$2
    if [ -n "$sid" ]; then
        ok "${pe#"$P"-}: sid list has the End.DT4 SID of blue, $sid"
    else
        ng "${pe#"$P"-}: sid list has no End.DT4 SID of blue"
        show dexec "$pe" vinbero sid list
    fi
}
expect_dt4 "$PE1" "$DT4_1"
expect_dt4 "$PE2" "$DT4_2"
[ -n "$DT4_1" ] || DT4_1=none
[ -n "$DT4_2" ] || DT4_2=none
expect_route "$PE1" 10.2.0.0/24 "$DT4_2" "pe1: 10.2.0.0/24 (RT5) toward pe2's End.DT4 SID"
expect_route "$PE1" 10.2.0.1/32 "$DT4_2" "pe1: gateway 10.2.0.1/32 (RT5) toward pe2's End.DT4 SID"
expect_route "$PE2" 10.1.0.0/24 "$DT4_1" "pe2: 10.1.0.0/24 (RT5) toward pe1's End.DT4 SID"
expect_route "$PE2" 10.1.0.1/32 "$DT4_1" "pe2: gateway 10.1.0.1/32 (RT5) toward pe1's End.DT4 SID"
expect_no_route "$PE1" "$HOST2_ADDR/32" "pe1: no $HOST2_ADDR/32 yet (host2 not learned)"
expect_no_route "$PE2" "$HOST1_ADDR/32" "pe2: no $HOST1_ADDR/32 yet (host1 not learned)"
show dexec "$PE1" vinbero headend-v4 list --vrf blue

# --- 2. The guide's order: gateways, then host routes ----------------------
echo ""
echo "[2] host routes (RT2) after each host pinged its gateway"
# Nothing has come from the hosts before: these pings make the PEs learn them.
ping_gateway() {
    if dexec "$1" ping -c 2 -W 2 "$2" >/dev/null 2>&1; then
        ok "${1#"$P"-} pings its gateway $2"
    else
        ng "${1#"$P"-} does not reach its gateway $2"
    fi
}
ping_gateway "$HOST1" 10.1.0.1
ping_gateway "$HOST2" 10.2.0.1
expect_route "$PE1" "$HOST2_ADDR/32" "$DT4_2" "pe1: $HOST2_ADDR/32 (RT2) toward pe2's End.DT4 SID"
expect_route "$PE2" "$HOST1_ADDR/32" "$DT4_1" "pe2: $HOST1_ADDR/32 (RT2) toward pe1's End.DT4 SID"
show dexec "$PE1" vinbero headend-v4 list --vrf blue
show dexec "$PE2" vinbero headend-v4 list --vrf blue

# --- 3. The guide's last step: host to host ---------------------------------
echo ""
echo "[3] host to host"
ping_via "$HOST1" "$HOST2_ADDR" "$DT4_2" "host1 -> host2"
ping_via "$HOST2" "$HOST1_ADDR" "$DT4_1" "host2 -> host1"

# --- 4. Pings over the RT5 only --------------------------------------------
echo ""
echo "[4] host to host over the RT5 only (destination address not learned)"
# Both hosts are learned by now, so each ping goes to a second address of the
# other host that nothing has used: the ingress PE has only the /24 for it.
dexec "$HOST1" ip addr add "$HOST1_ADDR2/24" dev eth1
dexec "$HOST2" ip addr add "$HOST2_ADDR2/24" dev eth1
expect_no_route "$PE1" "$HOST2_ADDR2/32" "pe1: no $HOST2_ADDR2/32 (not learned)"
ping_via "$HOST1" "$HOST2_ADDR2" "$DT4_2" "host1 -> host2 ($HOST2_ADDR2) over pe1's RT5 route"
expect_no_route "$PE2" "$HOST1_ADDR2/32" "pe2: no $HOST1_ADDR2/32 (not learned)"
ping_via "$HOST2" "$HOST1_ADDR2" "$DT4_1" "host2 -> host1 ($HOST1_ADDR2) over pe2's RT5 route"

# --- 5. Restart of pe2's vinberod -------------------------------------------
echo ""
echo "[5] pe2's vinberod restarts"
pe2_pid=$(dexec "$PE2" cat /var/run/vinberod.pid)
dexec "$PE2" kill -TERM "$pe2_pid"
# start.sh has exited, so nothing reaps the old daemon: a zombie counts as
# stopped.
pe2_stopped() {
    docker exec "$PE2" sh -c "[ ! -e /proc/$pe2_pid ] || grep -q '^State:[[:space:]]*Z' /proc/$pe2_pid/status"
}
if retry_n 15 pe2_stopped; then
    ok "pe2's vinberod stopped"
else
    ng "pe2's vinberod did not stop"
fi
# pe1 withdraws what pe2 advertised once the session is gone, so the routes
# checked below are the ones the new daemon advertised.
if retry_n 30 no_route "$PE1" 10.2.0.0/24; then
    ok "pe1 removed pe2's routes while pe2's vinberod was down"
else
    ng "pe1 kept pe2's routes while pe2's vinberod was down"
    show dexec "$PE1" vinbero headend-v4 list --vrf blue
fi
dexec -d "$PE2" sh -c \
    'echo $$ > /var/run/vinberod.pid; exec /usr/local/bin/vinberod --bgp-enabled -c /etc/vinbero/vinbero.yaml >> /var/log/vinberod.log 2>&1'
if retry_n 30 bash -c "docker exec $PE2 vinbero locator list"; then
    ok "pe2's vinberod is back"
else
    ng "pe2's vinberod did not come back"
    show dexec "$PE2" tail -30 /var/log/vinberod.log
fi
if irb_mode "$PE2" evi-200 symmetric; then
    ok "pe2: the gateway came back from the IRB record (irb-list)"
else
    ng "pe2: irb-list lost the gateway over the restart"
    show dexec "$PE2" vinbero vrf irb-list
fi
retry_n 15 has_dt4 "$PE2"
DT4_2=$(dt4_sid "$PE2")
if [ "$DT4_2" = "$DT4_2_BEFORE" ]; then
    ok "pe2: End.DT4 SID of blue reused over the restart ($DT4_2)"
else
    ng "pe2: End.DT4 SID of blue was $DT4_2_BEFORE, now ${DT4_2:-none}"
    show dexec "$PE2" vinbero sid list
fi
[ -n "$DT4_2" ] || DT4_2=none
# No packet from host2 after the restart: the RT2 is rebuilt from the SVI
# neighbours.
expect_route "$PE1" 10.2.0.0/24 "$DT4_2" "pe1: 10.2.0.0/24 (RT5) again"
expect_route "$PE1" 10.2.0.1/32 "$DT4_2" "pe1: 10.2.0.1/32 (RT5) again"
expect_route "$PE1" "$HOST2_ADDR/32" "$DT4_2" "pe1: $HOST2_ADDR/32 (RT2) again, before host2 sent anything"
expect_route "$PE2" 10.1.0.0/24 "$DT4_1" "pe2: 10.1.0.0/24 (RT5) imported again"
expect_route "$PE2" "$HOST1_ADDR/32" "$DT4_1" "pe2: $HOST1_ADDR/32 (RT2) imported again"
ping_via "$HOST1" "$HOST2_ADDR" "$DT4_2" "host1 -> host2 after the restart"
ping_via "$HOST2" "$HOST1_ADDR" "$DT4_1" "host2 -> host1 after the restart"

# --- 6. Asymmetric IRB on pe1 (fdb_vrf.md) ---------------------------------
echo ""
echo "[6] asymmetric IRB on pe1: route on pe1, bridge on pe2"
# fdb_vrf.md: --mode asymmetric on ingress BD 100, egress BD 200 on pe1 too,
# attached to blue with a gateway in 10.2.0.0/24, importing its RT2s with RT
# 65000:200. The gateway MAC is the one pe2 uses for BD 200.
asym_ok=1
for cmd in \
    "vrf bridge-attach --vrf evi-200 --name br200 --bd-id 200" \
    "vrf-bgp bind --vrf evi-200 --rt evpn:65000:200:import" \
    "vrf irb-attach --vrf evi-200 --l3-vrf blue --anycast-mac 02:00:00:00:02:01 --anycast-ipv4 10.2.0.1/24 --mode asymmetric" \
    "vrf irb-attach --vrf evi-100 --l3-vrf blue --anycast-mac 02:00:00:00:01:01 --anycast-ipv4 10.1.0.1/24 --mode asymmetric"; do
    # shellcheck disable=SC2086 # cmd is a list of arguments
    if out=$(dexec "$PE1" vinbero $cmd 2>&1); then
        echo "      vinbero $cmd"
    else
        ng "pe1: vinbero $cmd"
        echo "$out" | sed 's/^/      /'
        asym_ok=0
    fi
done
[ "$asym_ok" -eq 1 ] && ok "pe1: BD 200 attached, bound and both gateways asymmetric"
if irb_mode "$PE1" evi-100 asymmetric && irb_mode "$PE1" evi-200 asymmetric; then
    ok "pe1: irb-list shows evi-100 and evi-200 in MODE asymmetric"
else
    ng "pe1: irb-list does not show both gateways asymmetric"
    show dexec "$PE1" vinbero vrf irb-list
fi
# pe2's RT2 for host2 puts host2's MAC into pe1's BD 200 and, with BD 200
# asymmetric, its address into br200's neighbour table.
host2_neigh() {
    dexec "$PE1" ip neigh show "$HOST2_ADDR" dev br200 2>/dev/null | grep -i "$HOST2_MAC" | grep -q PERMANENT
}
if retry host2_neigh; then
    ok "pe1: br200 has $HOST2_ADDR at $HOST2_MAC from pe2's RT2"
else
    ng "pe1: br200 has no permanent neighbour $HOST2_ADDR at $HOST2_MAC"
    show dexec "$PE1" ip neigh show vrf blue
    show dexec "$PE1" vinbero fdb list
fi
DT2U_2=$(dt2u_sid "$PE2" 200)
[ -n "$DT2U_2" ] || DT2U_2=none
# pe1 still has host1 in br100's neighbour table, so it still advertises
# host1's RT2, now without an L3 SID: pe2 removes the host route and returns
# over pe1's RT5 /24.
if dexec "$PE1" ip neigh show "$HOST1_ADDR" dev br100 2>/dev/null | grep -qi 'aa:bb:cc:00:01:10'; then
    ok "pe1: br100 still has $HOST1_ADDR as a neighbour after the mode change"
else
    ng "pe1: br100 lost $HOST1_ADDR from its neighbours after the mode change"
    show dexec "$PE1" ip neigh show vrf blue
fi
if retry no_route "$PE2" "$HOST1_ADDR/32"; then
    ok "pe2: $HOST1_ADDR/32 removed after pe1 went asymmetric"
else
    ng "pe2: still has $HOST1_ADDR/32 after pe1 went asymmetric"
    show dexec "$PE2" vinbero headend-v4 list --vrf blue
fi
ping_via "$HOST1" "$HOST2_ADDR" "$DT2U_2" "host1 -> host2 bridged toward pe2's End.DT2U SID"
ping_via "$HOST2" "$HOST1_ADDR" "$DT4_1" "host2 -> host1 over pe1's RT5 route"

echo ""
echo "=============================================="
echo " RESULT: $pass passed, $fail failed"
echo "=============================================="
[ "$fail" -eq 0 ] || exit 1
