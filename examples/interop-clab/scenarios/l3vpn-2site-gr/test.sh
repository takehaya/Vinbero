#!/usr/bin/env bash
# l3vpn-2site-gr interop scenario assertions (Vinbero <-> FRR, graceful
# restart).
#
# Sections 1-4 are l3vpn-2site-auto's: the iBGP session, the VPN routes
# both ways with their SRv6 service SIDs, and ping both ways between
# ce-tokyo and ce-osaka. Section 5 then restarts the Vinbero PE's vinberod
# three times with SIGTERM and three times with SIGKILL while ce-tokyo pings
# ce-osaka every 2 ms, with settings.graceful_restart on: FRR keeps
# Vinbero's route as the graceful restart helper, and Vinbero keeps its
# data plane and FRR's route. Each restart must lose no ping; its RESULT
# line also gives the longest gap between replies and the time from the
# new daemon's start to its sweep of the earlier state.
#
# Exit non-zero on the first failed assertion.
set -u

PE_TOKYO=clab-l3vpn-2site-gr-pe-tokyo   # Vinbero PE
PE_OSAKA=clab-l3vpn-2site-gr-pe-osaka   # FRR PE
CORE=clab-l3vpn-2site-gr-core
CE_TOKYO=clab-l3vpn-2site-gr-ce-tokyo
CE_OSAKA=clab-l3vpn-2site-gr-ce-osaka

# Customer prefixes.
TOKYO_PREFIX=10.1.0.0/24      # ce-tokyo subnet, advertised by Vinbero
OSAKA_PREFIX=10.2.0.0/24      # ce-osaka subnet, advertised by FRR

# Data-plane endpoints: the two customer hosts.
CE_TOKYO_ADDR=10.1.0.10
CE_OSAKA_ADDR=10.2.0.10

# Loopback peering addresses.
VIN_LOOPBACK=2001:db8:ff::1   # pe-tokyo (Vinbero)
FRR_LOOPBACK=2001:db8:ff::2   # pe-osaka (FRR)

# FRR's End.DT4 service SID for the ce-osaka prefix. FRR carries the SID
# function bits transposed in the VPN label, so the SID *on the wire* is
# the bare locator fd00:200:: while FRR's seg6local localsid sits at the
# transposed full SID below (function index 1 from `sid vpn export 1`).
# Vinbero must fold the label back per RFC 9252 §4 and reconstruct it.
FRR_FULL_SID=fd00:200:0:1::

pass=0
fail=0
ok()   { echo "  PASS: $1"; pass=$((pass + 1)); }
ng()   { echo "  FAIL: $1"; fail=$((fail + 1)); }

dexec() { docker exec "$@"; }

# retry CMD... -- run a command until it succeeds, default ~60s.
# retry_n N CMD... -- same but with an explicit attempt count (2s each).
retry()   { retry_n 30 "$@"; }
retry_n() {
    local n=$1; shift
    local i
    for i in $(seq 1 "$n"); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 2
    done
    return 1
}

echo "=============================================="
echo " l3vpn-2site-gr interop scenario test (Vinbero <-> FRR, graceful restart)"
echo "=============================================="

# --- 0. Lab readiness: iputils ping on ce-tokyo ----------------------------
# ce-tokyo fetches it with apk at boot. containerlab only logs an exec that
# fails, so a failed fetch is caught here.
echo ""
echo "[0] lab readiness (iputils ping on ce-tokyo)"
if dexec "$CE_TOKYO" sh -c 'ping -V 2>&1 | grep -q iputils'; then
    ok "ce-tokyo has iputils ping"
else
    ng "ce-tokyo has no iputils ping (apk add failed at boot); its /tmp/apk.log:"
    dexec "$CE_TOKYO" cat /tmp/apk.log 2>&1 | sed 's/^/      /'
fi

# --- 1. iBGP session ESTABLISHED on both sides -----------------------------
echo ""
echo "[1] iBGP session ESTABLISHED"

frr_established() {
    dexec "$PE_OSAKA" vtysh -c "show bgp summary json" 2>/dev/null \
      | python3 -c "import sys,json; d=json.load(sys.stdin); \
sys.exit(0 if d.get('ipv4Vpn',{}).get('peers',{}).get('$VIN_LOOPBACK',{}).get('state')=='Established' else 1)"
}
if retry frr_established; then
    ok "FRR sees peer $VIN_LOOPBACK Established (ipv4 vpn)"
else
    ng "FRR peer $VIN_LOOPBACK not Established"
    dexec "$PE_OSAKA" vtysh -c "show bgp summary" || true
fi

# Vinbero side: the BGP applier logs the session; the in-process speaker
# has no `peers` CLI, so the daemon log is the source of truth.
if dexec "$PE_TOKYO" grep -q "BGP peer added" /var/log/vinberod.log 2>/dev/null; then
    ok "Vinbero BGP speaker started and peer configured"
else
    ng "Vinbero BGP speaker did not start"
fi

# --- 2. FRR -> Vinbero: SRv6 Service TLV decode ----------------------------
echo ""
echo "[2] FRR -> Vinbero  (SRv6 Service TLV decode)"

# Wait until FRR has actually advertised its VPNv4 route.
frr_has_export() {
    dexec "$PE_OSAKA" vtysh -c "show bgp ipv4 vpn $OSAKA_PREFIX" 2>/dev/null \
      | grep -q "Remote SID:"
}
retry frr_has_export || true

# 2a. FRR's VPNv4 route (ce-osaka subnet) lands in Vinbero's headend-v4 map.
if retry bash -c "docker exec $PE_TOKYO vbctl headend-v4 list --vrf vrf-cust 2>/dev/null | grep -q '$OSAKA_PREFIX'"; then
    ok "FRR VPNv4 route $OSAKA_PREFIX installed in Vinbero headend-v4 map"
    dexec "$PE_TOKYO" vbctl headend-v4 list --vrf vrf-cust | sed 's/^/      /'
else
    ng "FRR VPNv4 route $OSAKA_PREFIX missing from Vinbero headend-v4 map"
    dexec "$PE_TOKYO" vbctl headend-v4 list --vrf vrf-cust || true
fi
# The route is imported into vrf-cust only: the global VRF, where packets
# of a port with no AC are looked up, does not get it.
if dexec "$PE_TOKYO" vbctl headend-v4 list --vrf global 2>/dev/null | grep -q "$OSAKA_PREFIX"; then
    ng "$OSAKA_PREFIX is in the global VRF too"
else
    ok "$OSAKA_PREFIX is not in the global VRF"
fi

# frr_route_sid digs the first path's remoteSid out of vtysh JSON
# (`show bgp <afi> vpn <prefix> json` is keyed by route-distinguisher,
# each RD value carrying a `paths` list). Used here and in section 3.
frr_route_sid() {
    python3 -c "import sys,json; d=json.load(sys.stdin); \
rds=[v for v in d.values() if isinstance(v,dict) and 'paths' in v]; \
print(rds[0]['paths'][0].get('remoteSid','') if rds else '')"
}

# 2b. RFC 9252 §4 transposition. FRR carries the SID function bits in
#     the VPN label, so the SID *on the wire* is the bare locator.
#     Vinbero must fold the label back and reconstruct FRR's real
#     End.DT4 localsid -- the headend SEGMENTS column must show the
#     full SID, not the bare on-wire locator.
frr_wire_sid=$(dexec "$PE_OSAKA" vtysh -c "show bgp ipv4 vpn $OSAKA_PREFIX json" 2>/dev/null \
  | frr_route_sid 2>/dev/null)
vin_seg=$(dexec "$PE_TOKYO" vbctl headend-v4 list --vrf vrf-cust 2>/dev/null \
  | awk -v p="$OSAKA_PREFIX" '$1==p {print $NF}')
if [ "$vin_seg" = "$FRR_FULL_SID" ] && [ "$frr_wire_sid" != "$FRR_FULL_SID" ]; then
    ok "Vinbero folded the transposed SID: wire=$frr_wire_sid -> full=$vin_seg"
else
    ng "transposition decode wrong: wire='$frr_wire_sid' Vinbero='$vin_seg' want='$FRR_FULL_SID'"
fi

# --- 3. Vinbero -> FRR: SRv6 Service TLV encode ----------------------------
echo ""
echo "[3] Vinbero -> FRR  (SRv6 Service TLV encode)"

# Vinbero auto-advertises the ce-tokyo subnet (10.1.0.0/24): the exporter mints
# the End.DT4 SID from LOC1 and advertises the route with no vbctl call. The SID
# is dynamic, so discover it from Vinbero inside the retry -- it may not be in
# sid_function_map yet on the first poll, and an empty SID must NOT false-PASS
# the comparison (an empty FRR remote SID would otherwise match an empty VIN_SID).
VIN_SID=""
check_frr_rib() {
    local got sid
    sid=$(dexec "$PE_TOKYO" vbctl sid list 2>/dev/null \
      | awk 'tolower($0) ~ /end_dt4/ {print $1; exit}')
    sid=${sid%/128}
    [ -n "$sid" ] || return 1
    VIN_SID="$sid"
    got=$(dexec "$PE_OSAKA" vtysh -c "show bgp ipv4 vpn $TOKYO_PREFIX json" 2>/dev/null \
      | frr_route_sid 2>/dev/null)
    [ -n "$got" ] && [ "$got" = "$sid" ]
}
if retry check_frr_rib; then
    ok "FRR RIB has $TOKYO_PREFIX with SRv6 SID $VIN_SID"
    dexec "$PE_OSAKA" vtysh -c "show bgp ipv4 vpn $TOKYO_PREFIX" | sed 's/^/      /'
else
    ng "FRR RIB missing $TOKYO_PREFIX / wrong SID"
    dexec "$PE_OSAKA" vtysh -c "show bgp ipv4 vpn" || true
fi

# 3b. FRR installs the VPN route into vrf-cust as an SRv6 encap route.
# Inspect the kernel FIB directly: the `ip route` text reliably shows
# the `encap seg6` action, whereas `vtysh show ip route` text does not.
frr_vrf_route() {
    dexec "$PE_OSAKA" ip route show vrf vrf-cust "$TOKYO_PREFIX" 2>/dev/null \
      | grep -q "encap seg6"
}
if retry frr_vrf_route; then
    ok "FRR installed $TOKYO_PREFIX into vrf-cust as an SRv6 encap route"
else
    ng "FRR did not install $TOKYO_PREFIX into vrf-cust"
    dexec "$PE_OSAKA" vtysh -c "show ip route vrf vrf-cust" || true
fi

# --- 4. Data plane: bidirectional SRv6 L3VPN ping --------------------------
echo ""
echo "[4] Data plane  (SRv6 L3VPN ping, both directions)"

# 4.0 READINESS GATE. The data plane settles asynchronously; ping only
# once every precondition holds, so a slow settle cannot flake the test.

# (a) both BGP sessions Established (FRR side checked above; re-gate so
#     section 4 is self-contained even if section 1 was slow).
if retry frr_established; then
    echo "  gate: iBGP session Established"
else
    ng "gate: iBGP session never reached Established"
fi

# (b) the learned VPN routes are installed on both PEs.
gate_vin_headend() {
    dexec "$PE_TOKYO" vbctl headend-v4 list --vrf vrf-cust 2>/dev/null | grep -q "$OSAKA_PREFIX"
}
gate_frr_rib() {
    dexec "$PE_OSAKA" ip route show vrf vrf-cust "$TOKYO_PREFIX" 2>/dev/null \
      | grep -q "encap seg6"
}
if retry gate_vin_headend; then
    echo "  gate: ce-osaka prefix in Vinbero headend map"
else
    ng "gate: ce-osaka prefix never installed in Vinbero headend map"
fi
if retry gate_frr_rib; then
    echo "  gate: ce-tokyo prefix in FRR vrf-cust RIB"
else
    ng "gate: ce-tokyo prefix never installed in FRR vrf-cust RIB"
fi

# (c) the decap endpoints exist on both PEs.
gate_vin_sid() {
    # Auto-advertise installs an End.DT4 SID function; its address is dynamic.
    dexec "$PE_TOKYO" vbctl sid list 2>/dev/null | grep -qi "end_dt4"
}
gate_frr_localsid() {
    # FRR auto-installs an End.DT4 seg6local route at its transposed SID.
    dexec "$PE_OSAKA" ip -6 route show table all 2>/dev/null \
      | grep -qi "seg6local"
}
if retry gate_vin_sid; then
    echo "  gate: Vinbero End.DT4 SID function present"
else
    ng "gate: Vinbero End.DT4 SID function never appeared"
fi
if retry gate_frr_localsid; then
    echo "  gate: FRR seg6local End.DT4 localsid present"
else
    ng "gate: FRR seg6local End.DT4 localsid never appeared"
fi

# (d) underlay reachability end to end: both PE loopbacks mutually
#     reachable through the core, and the customer ARP/NDP resolved.
#     Source from the loopback explicitly -- without -I the kernel may
#     pick a link address the far PE has no route back to (the lab has
#     no IGP, only the per-loopback static routes).
gate_underlay_tokyo() {
    dexec "$PE_TOKYO" ping6 -c 1 -W 2 -I "$VIN_LOOPBACK" "$FRR_LOOPBACK" \
      >/dev/null 2>&1
}
gate_underlay_osaka() {
    dexec "$PE_OSAKA" ping6 -c 1 -W 2 -I "$FRR_LOOPBACK" "$VIN_LOOPBACK" \
      >/dev/null 2>&1
}
if retry gate_underlay_tokyo && retry gate_underlay_osaka; then
    echo "  gate: PE loopbacks mutually reachable through the core"
else
    ng "gate: PE loopbacks not mutually reachable"
fi

# Warm the customer-side ARP so the first End.DT4 decap egress and the
# first H.Encaps customer ingress do not race NDP/ARP resolution.
dexec "$PE_TOKYO" ping -c 1 -W 2 "$CE_TOKYO_ADDR" >/dev/null 2>&1 || true
dexec "$PE_OSAKA" ip vrf exec vrf-cust ping -c 1 -W 2 "$CE_OSAKA_ADDR" >/dev/null 2>&1 || true

echo "  --- gates passed, starting data-plane ping ---"

# 4a. ce-tokyo -> ce-osaka. ce-tokyo sends plaintext IPv4; Vinbero's XDP
# H.Encaps it towards FRR's service SID, the core forwards by the outer
# IPv6 header, FRR's seg6 End.DT4 decaps it into vrf-cust to ce-osaka.
# Generous retry: even with the gates above, the very first packet can
# still lose a beat behind XDP map propagation.
ce_tokyo_to_osaka() {
    dexec "$CE_TOKYO" ping -c 2 -W 2 "$CE_OSAKA_ADDR" >/dev/null 2>&1
}
if retry_n 45 ce_tokyo_to_osaka; then
    ok "ce-tokyo ($CE_TOKYO_ADDR) -> ce-osaka ($CE_OSAKA_ADDR) ping over SRv6 L3VPN"
    dexec "$CE_TOKYO" ping -c 3 -W 2 "$CE_OSAKA_ADDR" 2>&1 \
      | grep -E 'packets transmitted|rtt|round-trip' | sed 's/^/      /'
else
    ng "ce-tokyo -> ce-osaka ping failed"
    dexec "$CE_TOKYO" ping -c 3 -W 2 "$CE_OSAKA_ADDR" 2>&1 | sed 's/^/      /' || true
fi

# 4b. ce-osaka -> ce-tokyo (return direction). FRR H.Encaps the customer
# traffic towards Vinbero's End.DT4 SID; the core forwards it; Vinbero's
# XDP decaps it and forwards to ce-tokyo.
ce_osaka_to_tokyo() {
    dexec "$CE_OSAKA" ping -c 2 -W 2 "$CE_TOKYO_ADDR" >/dev/null 2>&1
}
if retry_n 45 ce_osaka_to_tokyo; then
    ok "ce-osaka ($CE_OSAKA_ADDR) -> ce-tokyo ($CE_TOKYO_ADDR) ping over SRv6 L3VPN"
    dexec "$CE_OSAKA" ping -c 3 -W 2 "$CE_TOKYO_ADDR" 2>&1 \
      | grep -E 'packets transmitted|rtt|round-trip' | sed 's/^/      /'
else
    ng "ce-osaka -> ce-tokyo ping failed"
    dexec "$CE_OSAKA" ping -c 3 -W 2 "$CE_TOKYO_ADDR" 2>&1 | sed 's/^/      /' || true
fi

# --- 5. Graceful restart of the Vinbero PE ---------------------------------
echo ""
echo "[5] Graceful restart of the Vinbero PE (SIGTERM x3, SIGKILL x3)"

# FRR's view of the restart capability Vinbero sent, for the log.
dexec "$PE_OSAKA" vtysh -c "show ip bgp neighbors $VIN_LOOPBACK" 2>&1 \
  | grep -i -A 12 'graceful' | sed 's/^/      /' | head -40 || true

# frr_route_stale: FRR holds Vinbero's route and marks it stale, as a
# graceful restart helper does while the restarting peer is down. A peer
# that is not a helper removes the route instead.
frr_route_stale() {
    dexec "$PE_OSAKA" vtysh -c "show bgp ipv4 vpn $TOKYO_PREFIX json" 2>/dev/null \
      | python3 -c "import sys,json; d=json.load(sys.stdin); \
p=[x for v in d.values() if isinstance(v,dict) for x in v.get('paths',[])]; \
sys.exit(0 if p and all(x.get('stale') for x in p) else 1)"
}

# frr_route_fresh: FRR holds Vinbero's route, not marked stale.
frr_route_fresh() {
    dexec "$PE_OSAKA" vtysh -c "show bgp ipv4 vpn $TOKYO_PREFIX json" 2>/dev/null \
      | python3 -c "import sys,json; d=json.load(sys.stdin); \
p=[x for v in d.values() if isinstance(v,dict) for x in v.get('paths',[])]; \
sys.exit(0 if p and not any(x.get('stale') for x in p) else 1)"
}

# probe_result N: stop ce-tokyo's probe N and print "<sent> <lost> <longest
# gap between replies in ms> <time of the last reply>". Lost counts the
# requests without a reply but the last 25 (50 ms), which can still be in
# flight when the probe is stopped. icmp_seq is 16 bits and wraps after
# 131 s at this rate; the count follows it.
probe_result() {
    local f=/tmp/ping-$1.txt _
    dexec "$CE_TOKYO" pkill -INT -x ping 2>/dev/null || true
    for _ in $(seq 1 30); do
        dexec "$CE_TOKYO" sh -c 'pgrep -x ping >/dev/null' || break
        sleep 1
    done
    dexec "$CE_TOKYO" awk -F'[][]' '
/ bytes from .*time=/ {
    if (match($0, /icmp_seq=[0-9]+/)) {
        s = substr($0, RSTART + 9, RLENGTH - 9) + base
        if (s + 32768 < last) { base += 65536; s += 65536 }
        seen[s] = 1
        if (s > last) last = s
    }
    if (p) { g = $2 - p; if (g > m) m = g }
    p = $2
}
/ packets transmitted/ { tx = $1 + 0 }
END {
    lost = 0
    for (i = 1; i <= tx - 25; i++) if (!(i in seen)) lost++
    printf "%d %d %.0f %.3f\n", tx, lost, m * 1000, p
}' "$f"
}

# sweep_after FROM: wait for the restarted daemon's sweep, logged after line
# FROM of its log, and print the seconds from its start to the log line and
# the time it saw the line. The sweep must come from FRR's End-of-RIB, not
# from the restart timer: FRR, as the helper, sends one.
sweep_after() {
    local from=$1 _ line
    for _ in $(seq 1 1800); do
        line=$(dexec "$PE_TOKYO" sh -c "tail -n +$from /var/log/vinberod.log | grep -m1 'removed the forwarding state of the earlier run'" || true)
        if [ -n "$line" ]; then
            case $line in
            *'End-of-RIB from every peer'*) ;;
            *) echo "not-eor"; return 1 ;;
            esac
            dexec "$PE_TOKYO" sh -c 'awk -v s=$(cat /var/run/vinberod.started) -v n=$(date +%s.%N) "BEGIN { printf \"%.2f %.3f\", n - s, n }"'
            return 0
        fi
        sleep 0.05
    done
    echo "timeout"
    return 1
}

# The probe runs until each restart is over (FRR holds the route again,
# fresh); it is a count far beyond that, and probe_result stops it.
n=0
for sig in TERM TERM TERM KILL KILL KILL; do
    n=$((n + 1))
    dexec "$CE_TOKYO" rm -f "/tmp/ping-$n.txt"
    dexec -d "$CE_TOKYO" sh -c "ping -D -O -i 0.002 -c 150000 $CE_OSAKA_ADDR > /tmp/ping-$n.txt 2>&1"
    sleep 1
    lines=$(dexec "$PE_TOKYO" sh -c 'wc -l < /var/log/vinberod.log') || lines=""
    if [ -z "$lines" ] || ! dexec "$PE_TOKYO" bash /vinberod.sh stop "$sig"; then
        ng "restart $n ($sig): vinberod did not stop; no further restart"
        probe_result "$n" >/dev/null
        break
    fi
    # While vinberod is down, FRR (the helper) keeps the route, stale.
    stale=no
    for _ in $(seq 1 50); do
        if frr_route_stale; then stale=yes; break; fi
        sleep 0.1
    done
    if [ "$stale" = yes ]; then
        ok "restart $n ($sig): FRR keeps $TOKYO_PREFIX, marked stale, while vinberod is down"
    else
        ng "restart $n ($sig): FRR did not keep $TOKYO_PREFIX as stale while vinberod was down"
        dexec "$PE_OSAKA" vtysh -c "show bgp ipv4 vpn $TOKYO_PREFIX" 2>&1 | sed 's/^/      /' || true
    fi
    if ! dexec "$PE_TOKYO" bash /vinberod.sh start; then
        ng "restart $n ($sig): vinberod did not come back; no further restart"
        probe_result "$n" >/dev/null
        break
    fi
    sweep=$(sweep_after "$((lines + 1))") || true
    read -r resync swept_at <<< "$sweep"
    if [ "$resync" != timeout ] && [ "$resync" != not-eor ]; then
        ok "restart $n ($sig): Vinbero swept the earlier state ${resync}s after it started, on FRR's End-of-RIB"
    else
        ng "restart $n ($sig): no sweep after FRR's End-of-RIB ($resync)"
        swept_at=0
    fi
    if retry frr_route_fresh; then
        ok "restart $n ($sig): FRR holds $TOKYO_PREFIX again, not stale"
    else
        ng "restart $n ($sig): FRR's route for $TOKYO_PREFIX is missing or still stale"
        dexec "$PE_OSAKA" vtysh -c "show bgp ipv4 vpn $TOKYO_PREFIX" | sed 's/^/      /' || true
    fi
    sleep 1
    read -r sent lost gap last < <(probe_result "$n")
    echo "  RESULT signal=$sig n=$n sent=$sent lost=$lost max_gap_ms=$gap resync_s=$resync"
    if [ "${sent:-0}" -gt 1000 ] && [ "${lost:-1}" -eq 0 ]; then
        ok "restart $n ($sig): no ping lost ($sent sent, longest gap ${gap} ms)"
    else
        ng "restart $n ($sig): $lost of $sent pings lost, longest gap ${gap} ms"
        dexec "$CE_TOKYO" sh -c "grep -v 'time=' /tmp/ping-$n.txt | head -20" | sed 's/^/      /'
    fi
    # The probe covered the whole restart: its last reply came after the sweep.
    if awk -v l="${last:-0}" -v s="${swept_at:-0}" 'BEGIN { exit !(s > 0 && l > s) }'; then
        ok "restart $n ($sig): the probe was still answered after the sweep"
    else
        ng "restart $n ($sig): the probe's last reply (${last:-none}) is not after the sweep (${swept_at:-none})"
    fi
done

# --- summary ---------------------------------------------------------------
echo ""
echo "=============================================="
echo " RESULT: $pass passed, $fail failed"
echo "=============================================="
[ "$fail" -eq 0 ] || exit 1
