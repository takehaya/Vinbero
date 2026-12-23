#!/usr/bin/env bash
# evpn-irb-usid-ha interop & HA chaos scenario assertions:
#   1. Lab readiness + BGP ESTABLISHED (TCP-MD5 on pe-tokyo, BFD up on pe-osaka)
#   2. Secret non-leakage on CLI & /metrics
#   3. Data-plane ping: L2 EVPN (F4816 uSID), EVPN Symmetric IRB (BD100<->BD200),
#      Color-100 REPLACE-C-SID steered L3VPN (via pe-osaka End(REP) -> pe-nagoya),
#      and inbound policy rejection of sentinel 10.254.254.0/24
#   4. Prometheus /metrics assertions on pe-tokyo & pe-osaka
#   5. SIGKILL pinned-bpffs HA chaos on pe-tokyo under concurrent 100 pps
#      EVPN IRB and REPLACE-C-SID steered L3VPN pings (0 lost pings)
set -u

RR_CORE=clab-evpn-irb-usid-ha-rr-core
PE_TOKYO=clab-evpn-irb-usid-ha-pe-tokyo
PE_OSAKA=clab-evpn-irb-usid-ha-pe-osaka
PE_NAGOYA=clab-evpn-irb-usid-ha-pe-nagoya
CE_TOKYO=clab-evpn-irb-usid-ha-ce-tokyo
CE_OSAKA_A=clab-evpn-irb-usid-ha-ce-osaka-a
CE_OSAKA_B=clab-evpn-irb-usid-ha-ce-osaka-b
CE_NAGOYA=clab-evpn-irb-usid-ha-ce-nagoya

PE_TOKYO_IP=2001:db8:1::1
PE_OSAKA_IP=2001:db8:2::1
PE_NAGOYA_IP=2001:db8:3::1

TOKYO_HOST_PREFIX=10.10.0.10/32
SENTINEL_PREFIX=10.254.254.0/24
MD5_SECRET=vinbero-ha-md5-secret-2026

CE_TOKYO_ADDR=10.10.0.10
CE_OSAKA_A_ADDR=10.10.0.20
CE_OSAKA_B_ADDR=10.20.0.10
CE_NAGOYA_ADDR=10.30.0.10

pass=0
fail=0
ok()   { echo "  PASS: $1"; pass=$((pass + 1)); }
ng()   { echo "  FAIL: $1"; fail=$((fail + 1)); }

dexec() { docker exec "$@"; }

retry()   { retry_n 30 "$@"; }
retry_n() {
    local n=$1; shift
    local _
    for _ in $(seq 1 "$n"); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 2
    done
    return 1
}

fetch_metrics() {
    local node=$1
    if dexec "$node" command -v curl >/dev/null 2>&1; then
        dexec "$node" curl -sf http://127.0.0.1:8080/metrics
        return $?
    fi
    dexec "$node" bash -c '
        exec 3<>/dev/tcp/127.0.0.1/8080
        printf "GET /metrics HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n" >&3
        cat <&3
        exec 3<&-
    ' | tr -d '\r' | sed '1,/^$/d'
}

metric_ge() {
    local body=$1 pattern=$2 min=$3
    printf '%s\n' "$body" | python3 -c "
import re, sys
pat = re.compile(sys.argv[1])
min_v = float(sys.argv[2])
for line in sys.stdin:
    line = line.strip()
    if not line or line.startswith('#'):
        continue
    if pat.search(line):
        val = float(line.split()[-1])
        if val >= min_v:
            sys.exit(0)
sys.exit(1)
" "$pattern" "$min"
}

echo "================================================================="
echo " evpn-irb-usid-ha interop & HA chaos scenario"
echo "================================================================="

# --- 1. Lab readiness + BGP ESTABLISHED + BFD UP --------------------------
echo ""
echo "[1] Lab readiness, BGP ESTABLISHED (MD5 / BFD), and BFD UP"

if dexec "$CE_TOKYO" sh -c 'ping -V 2>&1 | grep -q iputils'; then
    ok "ce-tokyo has iputils ping"
else
    ng "ce-tokyo missing iputils ping"
    dexec "$CE_TOKYO" cat /tmp/apk.log 2>&1 | sed 's/^/      /' || true
fi

rr_peer_established() {
    local af=$1 peer=$2
    dexec "$RR_CORE" vtysh -c "show bgp summary json" 2>/dev/null \
      | python3 -c "import sys,json; d=json.load(sys.stdin); \
sys.exit(0 if d.get('$af',{}).get('peers',{}).get('$peer',{}).get('state')=='Established' else 1)"
}

if retry rr_peer_established ipv4Vpn "$PE_TOKYO_IP" && retry rr_peer_established l2vpnEvpn "$PE_TOKYO_IP"; then
    ok "rr-core <-> pe-tokyo ($PE_TOKYO_IP, TCP-MD5) Established (vpnv4 + evpn)"
else
    ng "rr-core <-> pe-tokyo not Established"
fi

if retry rr_peer_established ipv4Vpn "$PE_OSAKA_IP" && retry rr_peer_established l2vpnEvpn "$PE_OSAKA_IP"; then
    ok "rr-core <-> pe-osaka ($PE_OSAKA_IP, BFD) Established (vpnv4 + evpn)"
else
    ng "rr-core <-> pe-osaka not Established"
fi

if retry rr_peer_established ipv4Vpn "$PE_NAGOYA_IP"; then
    ok "rr-core <-> pe-nagoya ($PE_NAGOYA_IP, FRR) Established (vpnv4)"
else
    ng "rr-core <-> pe-nagoya not Established"
fi

osaka_bfd_up() {
    dexec "$PE_OSAKA" vbctl bgp bfd 2>/dev/null | grep -qi "up"
}
rr_bfd_up() {
    dexec "$RR_CORE" vtysh -c "show bfd peers json" 2>/dev/null \
      | python3 -c "import sys,json; peers=json.load(sys.stdin); \
sys.exit(0 if any(p.get('peer')=='$PE_OSAKA_IP' and p.get('status')=='up' for p in peers) else 1)"
}
if retry osaka_bfd_up && retry rr_bfd_up; then
    ok "single-hop BFD session up on both pe-osaka and rr-core"
else
    ng "BFD session did not reach up on pe-osaka / rr-core"
fi

# --- 2. Secret non-leakage -------------------------------------------------
echo ""
echo "[2] Secret non-leakage (CLI & /metrics on pe-tokyo)"

peer_list_out=$(dexec "$PE_TOKYO" vbctl bgp peer list 2>&1 || true)
metrics_tokyo_init=$(fetch_metrics "$PE_TOKYO" 2>/dev/null || true)
if printf '%s\n' "$peer_list_out" | grep -Fq "$MD5_SECRET"; then
    ng "vbctl bgp peer list leaked TCP-MD5 secret"
else
    ok "vbctl bgp peer list does not contain TCP-MD5 secret"
fi
if [ -n "$metrics_tokyo_init" ] && ! printf '%s\n' "$metrics_tokyo_init" | grep -Fq "$MD5_SECRET"; then
    ok "pe-tokyo /metrics does not contain TCP-MD5 secret"
else
    ng "pe-tokyo /metrics empty or leaked TCP-MD5 secret"
fi

# --- 3. Data-plane assertions (L2 EVPN, Symmetric IRB, REPLACE-C-SID L3VPN) -
echo ""
echo "[3] Data plane (L2 EVPN F4816 uSID, Symmetric IRB, REPLACE-C-SID L3VPN, Policy)"

# Warm local CE ARPs on pe-tokyo & pe-osaka so NeighWatcher/FDBWatcher publish
# Dual-TLV EVPN RT2 routes even if start.sh warmed before BGP Established.
dexec "$PE_TOKYO" ip vrf exec vrf-tenant ping -c 1 -W 2 "$CE_TOKYO_ADDR" >/dev/null 2>&1 || true
dexec "$PE_OSAKA" ip vrf exec vrf-tenant ping -c 1 -W 2 "$CE_OSAKA_A_ADDR" >/dev/null 2>&1 || true
dexec "$PE_OSAKA" ip vrf exec vrf-tenant ping -c 1 -W 2 "$CE_OSAKA_B_ADDR" >/dev/null 2>&1 || true
dexec "$PE_NAGOYA" ip vrf exec vrf-tenant ping -c 1 -W 2 "$CE_NAGOYA_ADDR" >/dev/null 2>&1 || true

# Wait for expected L3 routes on pe-tokyo & pe-nagoya.
has_tokyo_route() {
    dexec "$PE_TOKYO" vbctl headend-v4 list --vrf vrf-tenant 2>/dev/null | grep -q "$1"
}
if retry has_tokyo_route "10.20.0.10/32" && retry has_tokyo_route "10.30.0.0/24"; then
    ok "pe-tokyo installed IRB host route 10.20.0.10/32 and FRR VPNv4 10.30.0.0/24"
else
    ng "pe-tokyo missing 10.20.0.10/32 or 10.30.0.0/24 in vrf-tenant"
fi

if has_tokyo_route "$SENTINEL_PREFIX"; then
    ng "sentinel prefix $SENTINEL_PREFIX leaked into pe-tokyo headend-v4"
else
    ok "inbound BGP route policy rejected sentinel prefix $SENTINEL_PREFIX from pe-tokyo headend-v4"
fi

nagoya_has_tokyo() {
    dexec "$PE_NAGOYA" ip route show vrf vrf-tenant "$TOKYO_HOST_PREFIX" 2>/dev/null | grep -q "encap seg6"
}
if retry nagoya_has_tokyo; then
    ok "pe-nagoya installed $TOKYO_HOST_PREFIX into vrf-tenant with SRv6 encap"
else
    ng "pe-nagoya missing $TOKYO_HOST_PREFIX SRv6 encap route"
fi

# 3a. L2 EVPN over F4816 uSID (ce-tokyo <-> ce-osaka-a, BD 100)
ping_pair() {
    dexec "$1" ping -c 2 -W 2 "$2" >/dev/null 2>&1
}
if retry_n 45 ping_pair "$CE_TOKYO" "$CE_OSAKA_A_ADDR" && retry_n 45 ping_pair "$CE_OSAKA_A" "$CE_TOKYO_ADDR"; then
    ok "L2 EVPN over F4816 uSID: ce-tokyo ($CE_TOKYO_ADDR) <-> ce-osaka-a ($CE_OSAKA_A_ADDR)"
else
    ng "L2 EVPN ping failed between ce-tokyo and ce-osaka-a"
fi

# 3b. EVPN Symmetric IRB across subnets (ce-tokyo BD100 <-> ce-osaka-b BD200)
if retry_n 45 ping_pair "$CE_TOKYO" "$CE_OSAKA_B_ADDR" && retry_n 45 ping_pair "$CE_OSAKA_B" "$CE_TOKYO_ADDR"; then
    ok "EVPN Symmetric IRB: ce-tokyo ($CE_TOKYO_ADDR) <-> ce-osaka-b ($CE_OSAKA_B_ADDR)"
else
    ng "EVPN Symmetric IRB ping failed between ce-tokyo and ce-osaka-b"
fi

# 3c. Color-100 REPLACE-C-SID steered L3VPN (ce-tokyo -> pe-osaka End(REP) -> pe-nagoya -> ce-nagoya)
if retry_n 45 ping_pair "$CE_TOKYO" "$CE_NAGOYA_ADDR" && retry_n 45 ping_pair "$CE_NAGOYA" "$CE_TOKYO_ADDR"; then
    ok "Color-100 REPLACE-C-SID steered L3VPN: ce-tokyo ($CE_TOKYO_ADDR) <-> ce-nagoya ($CE_NAGOYA_ADDR)"
else
    ng "Color-100 REPLACE-C-SID steered L3VPN ping failed between ce-tokyo and ce-nagoya"
fi

# Verify packets actually traversed pe-osaka's End(REP) waypoint via XDP slot stats.
metrics_osaka=$(fetch_metrics "$PE_OSAKA" 2>/dev/null || true)
if metric_ge "$metrics_osaka" '^vinbero_xdp_slot_packets_total\{[^}]*name="End\.Replace"[^}]*\}' 1; then
    ok "pe-osaka End(REP) waypoint counter incremented (REPLACE-C-SID steering proven on wire)"
else
    ng "pe-osaka End(REP) waypoint slot counter did not increment"
fi

# --- 4. Prometheus /metrics assertions on pe-tokyo & pe-osaka --------------
echo ""
echo "[4] Prometheus /metrics assertions"

metrics_tokyo=$(fetch_metrics "$PE_TOKYO" 2>/dev/null || true)
metrics_osaka=$(fetch_metrics "$PE_OSAKA" 2>/dev/null || true)

if metric_ge "$metrics_osaka" '^vinbero_bgp_bfd_session_up\{[^}]*\}' 1; then
    ok "pe-osaka /metrics: vinbero_bgp_bfd_session_up == 1"
else
    ng "pe-osaka /metrics missing vinbero_bgp_bfd_session_up == 1"
fi

tokyo_policy_rejected_metric() {
    local body
    body=$(fetch_metrics "$PE_TOKYO" 2>/dev/null || true)
    metric_ge "$body" '^vinbero_bgp_peer_prefixes_policy_rejected\{[^}]*family="vpnv4"[^}]*\}' 1
}
if retry tokyo_policy_rejected_metric; then
    ok "pe-tokyo /metrics: vinbero_bgp_peer_prefixes_policy_rejected{family=\"vpnv4\"} >= 1"
else
    ng "pe-tokyo /metrics missing vinbero_bgp_peer_prefixes_policy_rejected >= 1"
fi

if metric_ge "$metrics_tokyo" '^vinbero_bgp_evpn_irb_host_routes\{family="ipv4"\}' 1; then
    ok "pe-tokyo /metrics: vinbero_bgp_evpn_irb_host_routes{family=\"ipv4\"} >= 1"
else
    ng "pe-tokyo /metrics missing vinbero_bgp_evpn_irb_host_routes >= 1"
fi

if metric_ge "$metrics_tokyo" '^vinbero_bgp_evpn_rt5_routes\{family="ipv4"\}' 1; then
    ok "pe-tokyo /metrics: vinbero_bgp_evpn_rt5_routes{family=\"ipv4\"} >= 1"
else
    ng "pe-tokyo /metrics missing vinbero_bgp_evpn_rt5_routes >= 1"
fi

if metric_ge "$metrics_tokyo" '^vinbero_bgp_evpn_irb_svi_neighbors' 1; then
    ok "pe-tokyo /metrics: vinbero_bgp_evpn_irb_svi_neighbors >= 1"
else
    ng "pe-tokyo /metrics missing vinbero_bgp_evpn_irb_svi_neighbors >= 1"
fi

if printf '%s\n' "$metrics_tokyo" | grep -q '^vinbero_bgp_graceful_restart_phase_peers{'; then
    ok "pe-tokyo /metrics: vinbero_bgp_graceful_restart_phase_peers present"
else
    ng "pe-tokyo /metrics missing vinbero_bgp_graceful_restart_phase_peers"
fi

if metric_ge "$metrics_tokyo" '^vinbero_bpf_map_entries\{map="bd_irb_gw_map"\}' 1; then
    ok "pe-tokyo /metrics: vinbero_bpf_map_entries{map=\"bd_irb_gw_map\"} >= 1"
else
    ng "pe-tokyo /metrics missing vinbero_bpf_map_entries{map=\"bd_irb_gw_map\"} >= 1"
fi

# --- 5. SIGKILL Pinned-bpffs HA Chaos under 100 pps concurrent traffic -----
echo ""
echo "[5] SIGKILL Pinned-bpffs HA Chaos on pe-tokyo (100 pps IRB + REPLACE-C-SID L3VPN)"

rr_route_stale() {
    dexec "$RR_CORE" vtysh -c "show bgp ipv4 vpn $TOKYO_HOST_PREFIX json" 2>/dev/null \
      | python3 -c "import sys,json; d=json.load(sys.stdin); \
p=[x for v in d.values() if isinstance(v,dict) for x in v.get('paths',[])]; \
sys.exit(0 if p and all(x.get('stale') for x in p) else 1)"
}

rr_route_fresh() {
    dexec "$RR_CORE" vtysh -c "show bgp ipv4 vpn $TOKYO_HOST_PREFIX json" 2>/dev/null \
      | python3 -c "import sys,json; d=json.load(sys.stdin); \
p=[x for v in d.values() if isinstance(v,dict) for x in v.get('paths',[])]; \
sys.exit(0 if p and not any(x.get('stale') for x in p) else 1)"
}

sweep_after() {
    local from=$1 _ line
    for _ in $(seq 1 1800); do
        line=$(dexec "$PE_TOKYO" sh -c "tail -n +$from /var/log/vinberod.log | grep -m1 'removed the forwarding state of the earlier run'" || true)
        if [ -n "$line" ]; then
            case $line in
            *'End-of-RIB from every peer'*) ;;
            *) echo "not-eor 0"; return 1 ;;
            esac
            dexec "$PE_TOKYO" sh -c 'awk -v s=$(cat /var/run/vinberod.started) -v n=$(date +%s.%N) "BEGIN { printf \"%.2f %.3f\", n - s, n }"'
            return 0
        fi
        sleep 0.05
    done
    echo "timeout 0"
    return 1
}

parse_probe() {
    local f=$1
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
    for (i = 1; i <= tx - 10; i++) if (!(i in seen)) lost++
    printf "%d %d %.0f %.3f\n", tx, lost, m * 1000, p
}' "$f"
}

dexec "$CE_TOKYO" rm -f /tmp/ping-irb.txt /tmp/ping-l3vpn.txt
dexec -d "$CE_TOKYO" sh -c "ping -D -O -i 0.01 -c 12000 $CE_OSAKA_B_ADDR > /tmp/ping-irb.txt 2>&1"
dexec -d "$CE_TOKYO" sh -c "ping -D -O -i 0.01 -c 12000 $CE_NAGOYA_ADDR > /tmp/ping-l3vpn.txt 2>&1"
sleep 1

lines=$(dexec "$PE_TOKYO" sh -c 'wc -l < /var/log/vinberod.log') || lines=""
if [ -n "$lines" ] && dexec "$PE_TOKYO" bash /vinberod.sh stop KILL; then
    ok "SIGKILL stopped pe-tokyo vinberod"
else
    ng "failed to SIGKILL pe-tokyo vinberod"
fi

stale=no
for _ in $(seq 1 50); do
    if rr_route_stale; then stale=yes; break; fi
    sleep 0.1
done
if [ "$stale" = yes ]; then
    ok "rr-core retains $TOKYO_HOST_PREFIX marked stale during SIGKILL outage"
else
    ng "rr-core did not retain $TOKYO_HOST_PREFIX as stale during outage"
fi

if dexec "$PE_TOKYO" bash /vinberod.sh start; then
    ok "pe-tokyo vinberod restarted and RPC server ready"
else
    ng "pe-tokyo vinberod failed to restart"
fi

sweep=$(sweep_after "$((lines + 1))") || true
read -r resync swept_at <<< "$sweep"
if [ "$resync" != timeout ] && [ "$resync" != not-eor ]; then
    ok "pe-tokyo completed EoR sweep ${resync}s after restart"
else
    ng "pe-tokyo did not complete EoR sweep ($resync)"
    swept_at=0
fi

if retry rr_route_fresh; then
    ok "rr-core holds $TOKYO_HOST_PREFIX fresh again after restart"
else
    ng "rr-core route $TOKYO_HOST_PREFIX still stale or missing after restart"
fi

sleep 1
dexec "$CE_TOKYO" pkill -INT -x ping 2>/dev/null || true
for _ in $(seq 1 30); do
    dexec "$CE_TOKYO" sh -c 'pgrep -x ping >/dev/null' || break
    sleep 1
done

for stream in irb l3vpn; do
    read -r sent lost gap last < <(parse_probe "/tmp/ping-$stream.txt")
    echo "  RESULT stream=$stream sent=$sent lost=$lost max_gap_ms=$gap resync_s=$resync"
    if [ "${sent:-0}" -gt 100 ] && [ "${lost:-1}" -eq 0 ]; then
        ok "SIGKILL chaos ($stream): 0 lost pings ($sent sent, max gap ${gap} ms)"
    else
        ng "SIGKILL chaos ($stream): $lost of $sent pings lost (max gap ${gap} ms)"
        dexec "$CE_TOKYO" sh -c "grep -v 'time=' /tmp/ping-$stream.txt | head -20" | sed 's/^/      /' || true
    fi
    if awk -v l="${last:-0}" -v s="${swept_at:-0}" 'BEGIN { exit !(s > 0 && l > s) }'; then
        ok "SIGKILL chaos ($stream): replies continued after EoR sweep"
    else
        ng "SIGKILL chaos ($stream): last reply (${last:-none}) not after sweep (${swept_at:-none})"
    fi
done

echo ""
echo "================================================================="
echo " RESULT: $pass passed, $fail failed"
echo "================================================================="
[ "$fail" -eq 0 ] || exit 1
