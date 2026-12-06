#!/usr/bin/env bash
# mup-2site-multivrf interop scenario assertions.
#
# Two VRFs (VPN-A / VPN-B) overlap everywhere a VPN may overlap: same N3
# endpoint, same TEID, same inner UE and DN addressing. The GW's ingress AC
# membership (vbctl vrf ac-add) classifies each access interface to a vrf_id,
# which keys the F-TEID lookup; the PE's per-VPN End.DT4 delivers into separate
# kernel VRFs. It proves, end to end:
#   0. readiness: the alpine nodes have the tools the checks run with
#      (tcpdump on dn-a / dn-b, python3 on gnb-a / gnb-b);
#   1. control plane: the GW applies both per-VPN DSDs and installs BOTH
#      T2STs — identical {endpoint, TEID} — under distinct vrf_ids, each
#      behind a gate of its own VRF;
#   2. uplink isolation A: a GTP-U burst from gnb-a reaches dn-a and ONLY
#      dn-a, even though dn-b would accept the byte-identical inner packet;
#   3. uplink isolation B: the mirror case from gnb-b.
# A capture-based check is evaluated only when its capture ran for the whole
# burst; otherwise it fails, so "nothing received" cannot pass without a
# capture behind it.
set -u

P=clab-mup-2site-multivrf
GNBA=$P-gnb-a; GNBB=$P-gnb-b; GW=$P-mup-gw; PE=$P-mup-pe; DNA=$P-dn-a; DNB=$P-dn-b

N3=172.16.0.254        # shared N3 endpoint (both VPNs)
TEID=256               # shared session TEID (both VPNs)
UE=10.1.0.1            # shared inner UE address (both VPNs)
DNHOST=10.0.0.1        # shared DN host (both VPNs)

pass=0; fail=0
ok() { echo "  PASS: $1"; pass=$((pass + 1)); }
ng() { echo "  FAIL: $1"; fail=$((fail + 1)); }
dexec() { docker exec "$@"; }
retry() { local i; for i in $(seq 1 30); do "$@" >/dev/null 2>&1 && return 0; sleep 2; done; return 1; }

echo "=============================================="
echo " mup-2site-multivrf interop (two VPNs, one GW, overlapping F-TEIDs)"
echo "=============================================="

# --- 0. Lab readiness: the tools the checks below run with ------------------
# dn/start.sh and gnb/start.sh fetch them with apk at boot. containerlab only
# logs a start script that exits non-zero and goes on with the deploy, so a
# failed fetch has to be caught here, not left to look like a quiet capture.
echo ""; echo "[0] lab readiness (test tools on the alpine nodes)"
need_tool() {
    local node=$1 tool=$2 label=$3
    if dexec "$node" sh -c "command -v $tool" >/dev/null 2>&1; then
        ok "$label has $tool"
    else
        ng "$label has no $tool (apk add failed at boot); its /tmp/apk.log:"
        dexec "$node" cat /tmp/apk.log 2>&1 | sed 's/^/      /'
    fi
}
need_tool "$DNA" tcpdump dn-a
need_tool "$DNB" tcpdump dn-b
need_tool "$GNBA" python3 gnb-a
need_tool "$GNBB" python3 gnb-b

# --- 1. Control plane: both T2STs install under distinct VRFs ---------------
echo ""; echo "[1] control plane (per-VRF F-TEID install)"
# Each per-VPN DSD must be applied: the latest DSD log line for its RD is an
# apply, not a withdraw, and carries that VPN's direct SID. Lines are not
# counted, because the same DSD can be applied more than once: a vrf-bgp bind
# that changes the import filter replays the received MUP routes through the
# applier, and each apply logs a line.
dsd_applied() {
    docker exec "$GW" grep 'MUP DSD segment discovery' /var/log/vinberod.log \
        | grep -F "\"rd\": \"$1\"" | tail -n 1 \
        | grep -F '"withdraw": false' | grep -qF "\"sid\": \"$2\""
}
if retry dsd_applied 65100:21 fd00:d:0:1:: && retry dsd_applied 65100:22 fd00:d:0:2::; then
    ok "mup-gw applied both per-VPN DSDs (65100:21 -> fd00:d:0:1::, 65100:22 -> fd00:d:0:2::)"
else
    ng "mup-gw did not apply both per-VPN DSDs"
    dexec "$GW" grep 'MUP DSD' /var/log/vinberod.log | sed 's/^/      /'
fi
# The two T2STs carry the SAME {endpoint, TEID}; without per-VRF keying the
# second install would overwrite the first. The install log carries the vrf_id
# the F-TEID entry was keyed under (ac-add order in mup-gw/start.sh allocates
# vpn-a=1, vpn-b=2).
if retry bash -c "docker exec $GW grep 'MUP T2ST uplink installed' /var/log/vinberod.log | grep -q '\"vrf_id\": 1'" \
   && retry bash -c "docker exec $GW grep 'MUP T2ST uplink installed' /var/log/vinberod.log | grep -q '\"vrf_id\": 2'"; then
    ok "mup-gw installed both overlapping T2STs under distinct vrf_ids (1 and 2)"
else
    ng "mup-gw did not install both T2STs under distinct vrf_ids"
    dexec "$GW" grep 'MUP T2ST' /var/log/vinberod.log | sed 's/^/      /' || true
fi
# The gate is a headend entry, looked up in the ingress VRF like any other:
# one in vpn-a, one in vpn-b, none in the global VRF.
gate_count() {
    docker exec "$GW" vbctl headend-v4 list --vrf "$1" 2>/dev/null | grep -c "$N3/32"
}
if retry bash -c "[ \"\$(docker exec $GW vbctl headend-v4 list --vrf vpn-a 2>/dev/null | grep -c '$N3/32')\" = 1 ] && [ \"\$(docker exec $GW vbctl headend-v4 list --vrf vpn-b 2>/dev/null | grep -c '$N3/32')\" = 1 ]" \
   && [ "$(gate_count global)" = 0 ]; then
    ok "the F-TEID gate on $N3/32 is installed once in vpn-a and once in vpn-b, not in the global VRF"
else
    ng "unexpected gate state for $N3 (vpn-a $(gate_count vpn-a), vpn-b $(gate_count vpn-b), global $(gate_count global))"
    dexec "$GW" vbctl headend-v4 list --all-vrfs || true
fi

# capture_ready PID ERRFILE: true once the tcpdump behind PID has opened its
# capture (it prints "listening on" to stderr then); false if the process
# exits first or does not get there within 5 seconds.
capture_ready() {
    local pid=$1 err=$2
    for _ in $(seq 1 25); do
        kill -0 "$pid" 2>/dev/null || return 1
        grep -q 'listening on' "$err" && return 0
        sleep 0.2
    done
    return 1
}

# run_isolation SENDER WANT_DN OTHER_DN LABEL_WANT LABEL_OTHER
# Sends a GTP-U burst from SENDER and asserts the decapped inner packet
# reaches WANT_DN and only WANT_DN. The inner packets of the two VPNs are
# byte-identical, so which DN container captures them is the entire signal.
# A capture that had not opened before the burst, or exited before it ended,
# fails its check instead of being read: the empty output of a tcpdump that
# never ran would otherwise pass the leak check.
run_isolation() {
    local sender=$1 want=$2 other=$3 lwant=$4 lother=$5
    local wcap ocap werr oerr wpid opid wok=1 ook=1
    wcap=$(mktemp); ocap=$(mktemp); werr=$(mktemp); oerr=$(mktemp)
    dexec "$want" timeout 15 tcpdump -nnli eth1 "icmp and src $UE" >"$wcap" 2>"$werr" &
    wpid=$!
    dexec "$other" timeout 15 tcpdump -nnli eth1 "icmp and src $UE" >"$ocap" 2>"$oerr" &
    opid=$!
    capture_ready "$wpid" "$werr" || wok=0
    capture_ready "$opid" "$oerr" || ook=0
    for _ in 1 2 3; do
        dexec "$sender" python3 /send_gtpu.py --n3-endpoint "$N3" --teid "$TEID" \
            --inner-src "$UE" --inner-dst "$DNHOST" --count 3 >/dev/null 2>&1
        sleep 1
    done
    kill -0 "$wpid" 2>/dev/null || wok=0
    kill -0 "$opid" 2>/dev/null || ook=0
    wait "$wpid" "$opid" 2>/dev/null
    if [ "$wok" -eq 0 ]; then
        ng "$lwant capture was not running for the whole burst; receive check not evaluated"
        sed 's/^/      /' "$werr" | head -5
    elif grep -q "$UE > $DNHOST" "$wcap"; then
        ok "$lwant received the decapped uplink inner packet"
        sed 's/^/      /' "$wcap" | head -2
    else
        ng "$lwant did not receive the uplink inner packet"
        echo "      mup-gw uplink state:"; dexec "$GW" vbctl headend-v4 list --all-vrfs 2>/dev/null | sed 's/^/      /' || true
    fi
    if [ "$ook" -eq 0 ]; then
        ng "$lother capture was not running for the whole burst; leak check not evaluated"
        sed 's/^/      /' "$oerr" | head -5
    elif grep -q "$UE > $DNHOST" "$ocap"; then
        ng "$lother received traffic that belongs to the other VPN (VRF leak)"
        sed 's/^/      /' "$ocap" | head -4
    else
        ok "$lother received nothing (no cross-VRF leak)"
    fi
    rm -f "$wcap" "$ocap" "$werr" "$oerr"
}

# --- 2. Uplink isolation, VPN-A ----------------------------------------------
echo ""; echo "[2] uplink isolation VPN-A (gnb-a -> vrf_id 1 -> vpn-a -> dn-a)"
run_isolation "$GNBA" "$DNA" "$DNB" "dn-a" "dn-b"

# --- 3. Uplink isolation, VPN-B ----------------------------------------------
echo ""; echo "[3] uplink isolation VPN-B (gnb-b -> vrf_id 2 -> vpn-b -> dn-b)"
run_isolation "$GNBB" "$DNB" "$DNA" "dn-b" "dn-a"

echo ""
echo "=============================================="
echo " RESULT: $pass passed, $fail failed"
echo "=============================================="
[ "$fail" -eq 0 ] || exit 1
