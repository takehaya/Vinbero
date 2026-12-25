#!/usr/bin/env bash
# evpn-multihoming interop assertions (Vinbero 3-PE, dual-homed CE).
#
# pe1 + pe2 attach one Ethernet Segment (ES-1) for the dual-homed ce-mh; pe3 is
# the remote PE for ce-remote. It proves:
#   1. RT2/RT3/RT4 are exchanged (pe3 learns ce-mh's MAC; pe1 learns ce-remote's);
#   2. pe1 and pe2 independently elect the same DF (pe1, the lower encap source)
#      from each other's RT4;
#   3. data plane both directions: ce-mh <-> ce-remote over SRv6 EVPN;
#   4. once every PE floods to the other two PEs' End.DT2M SIDs (RT3), BUM
#      reaches ce-mh exactly once -- the DF forwards, the non-DF drops
#      (es_rx_verdict), and split-horizon stops a PE re-flooding the other's
#      BUM back to the shared CE -- so ce-remote sees no duplicate replies,
#      and neither PE of ES-1 takes ce-remote's MAC as moved onto the segment;
#   5. RT1 aliasing: both PEs advertise per-ES (all-active) + per-EVI A-D, so
#      pe3 folds ES-1 into one EVPN ECMP group with a member per PE;
#   6. RT1 mass withdraw: withdrawing pe2's per-ES route shrinks the group to
#      pe1 in one update, traffic and BUM survive, and re-advertising heals it.
#   7. BUM remains single-delivery with RT4/RT3 intact and both CE RT2s withdrawn,
#      then RT2 re-advertisement restores the MAC and positive ICMP delivery.
set -u
SCENARIO_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

PE1=clab-evpn-multihoming-pe1
PE2=clab-evpn-multihoming-pe2
PE3=clab-evpn-multihoming-pe3
CE_MH=clab-evpn-multihoming-ce-mh
CE_REMOTE=clab-evpn-multihoming-ce-remote

CE_MH_MAC=aa:bb:cc:00:00:10
CE_REMOTE_MAC=aa:bb:cc:00:00:30
CE_MH_ADDR=10.0.0.10
CE_REMOTE_ADDR=10.0.0.30
ESI=00:00:00:00:00:00:00:00:00:01
DF_SRC=fd00:100::   # pe1's encap source = the elected DF (lowest of pe1/pe2)

pass=0
fail=0
ok() { echo "  PASS: $1"; pass=$((pass + 1)); }
ng() { echo "  FAIL: $1"; fail=$((fail + 1)); }
dexec() { docker exec "$@"; }

# DF_PE is the 4th column of `vbctl es list` (ESI, LOCAL_ATTACHED, LOCAL_PE,
# DF_PE, MODE). Reading the column -- not grepping the whole line -- avoids a
# false pass: on pe1 the LOCAL_PE column is also fd00:100::, so a substring
# match would succeed even with no DF elected. When DF_PE is empty the columns
# shift and $4 holds MODE, which never equals an address, so the check fails.
df_pe() { docker exec "$1" vbctl es list 2>/dev/null | awk -v e="$ESI" '$1==e {print $4}'; }
df_is() { [ "$(df_pe "$1")" = "$2" ]; }

# Two PEs plus DF election can take a while to converge.
retry() { retry_n 75 "$@"; }
retry_n() {
    local n=$1; shift
    local i
    for i in $(seq 1 "$n"); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 2
    done
    return 1
}

# A MAC installed from a received RT2 is remote and route-owned, which the
# daemon marks static. A MAC the data plane learned from traffic is local (an
# oif) or remote without is_static, so flooded traffic alone cannot pass this.
rt2_mac_installed() {
    local container=$1 mac=$2 entries
    entries=$(docker exec "$container" vbctl --json fdb list 2>/dev/null) || return 1
    python3 -c '
import json, sys
entries = json.load(sys.stdin) or []
sys.exit(0 if any(e.get("bd_id") == 100 and e.get("mac", "").lower() == sys.argv[1]
                  and e.get("is_remote") and e.get("is_static") for e in entries) else 1)
' "$mac" <<<"$entries"
}

echo "=============================================="
echo " evpn-multihoming interop (RT4 DF + split-horizon)"
echo "=============================================="

# The bond must deliver what either leg receives: in active-backup the backup
# leg drops its frames, which would hide a second copy from the BUM probes.
if docker exec "$CE_MH" grep -q 'Bonding Mode: load balancing (round-robin)' /proc/net/bonding/bond0; then
    ok "ce-mh bonds its two ES legs in balance-rr"
else
    ng "ce-mh's bond0 is not a balance-rr bond (a bonding module option may set another mode)"
    dexec "$CE_MH" cat /proc/net/bonding/bond0 || true
fi

# --- 1. RT2 exchange --------------------------------------------------------
echo ""
echo "[1] MAC exchange over BGP EVPN (RT2)"
if retry rt2_mac_installed "$PE3" "$CE_MH_MAC"; then
    ok "pe3 learned ce-mh's MAC ($CE_MH_MAC) via RT2"
else
    ng "pe3 has no RT2-installed entry for ce-mh's MAC"
    dexec "$PE3" vbctl --json fdb list || true
fi
if retry rt2_mac_installed "$PE1" "$CE_REMOTE_MAC"; then
    ok "pe1 learned ce-remote's MAC ($CE_REMOTE_MAC) via RT2"
else
    ng "pe1 has no RT2-installed entry for ce-remote's MAC"
    dexec "$PE1" vbctl --json fdb list || true
fi

# --- 2. DF election: pe1 and pe2 agree DF = pe1 (lowest encap source) -------
echo ""
echo "[2] DF election (lowest PE source wins)"
# Assert the DF_PE column on both PEs equals fd00:100:: (pe1). Both PEs run the
# election independently, so agreement proves they computed the same result.
if retry df_is "$PE1" "$DF_SRC"; then
    ok "pe1 elected DF = $DF_SRC (pe1) [DF_PE column]"
else
    ng "pe1 did not elect DF $DF_SRC (DF_PE=$(df_pe "$PE1"))"
    dexec "$PE1" vbctl es list || true
fi
if retry df_is "$PE2" "$DF_SRC"; then
    ok "pe2 agrees DF = $DF_SRC (pe1) [DF_PE column]"
    dexec "$PE2" vbctl es list | sed 's/^/      /'
else
    ng "pe2 did not agree DF $DF_SRC (DF_PE=$(df_pe "$PE2"))"
    dexec "$PE2" vbctl es list || true
fi

# --- 3. Data plane both directions ------------------------------------------
echo ""
echo "[3] Data plane (ce-mh <-> ce-remote over SRv6 EVPN)"
if retry_n 45 bash -c "docker exec $CE_MH ping -c 2 -W 2 $CE_REMOTE_ADDR >/dev/null 2>&1"; then
    ok "ce-mh -> ce-remote: ping over the EVPN L2VPN"
else
    ng "ce-mh -> ce-remote: ping failed"
    dexec "$CE_MH" ping -c 2 -W 2 "$CE_REMOTE_ADDR" 2>&1 | sed 's/^/      /' || true
fi
if retry_n 45 bash -c "docker exec $CE_REMOTE ping -c 2 -W 2 $CE_MH_ADDR >/dev/null 2>&1"; then
    ok "ce-remote -> ce-mh: ping over the EVPN L2VPN"
else
    ng "ce-remote -> ce-mh: ping failed"
    dexec "$CE_REMOTE" ping -c 2 -W 2 "$CE_MH_ADDR" 2>&1 | sed 's/^/      /' || true
fi

# --- 4. BUM single delivery (DF forwards, non-DF drops, no re-flood) --------
echo ""
echo "[4] BUM single delivery to the dual-homed CE"
# DF election (step 2) needs only the pe1-pe2 session and the pings (step 3)
# can all run through pe2, so neither shows that pe3 floods to the DF. Until
# pe3 has pe1's RT3 it floods BUM to pe2 alone, the non-DF drops it, and a
# probe gets no reply. Wait until every PE floods to the other two: their
# End.DT2M SIDs enter the flood list only from RT3.
bum_peers_include() {
    local container=$1 entries; shift
    entries=$(docker exec "$container" vbctl --json bd-peer list --bd-id 100 2>/dev/null) || return 1
    python3 -c '
import json, sys
peers = json.load(sys.stdin) or []
sids = {s for p in peers for s in p.get("segments", [])}
sys.exit(0 if set(sys.argv[1:]).issubset(sids) else 1)
' "$@" <<<"$entries"
}
bum_flood_mesh_ready() {
    bum_peers_include "$PE1" fd00:200:0:3:: fd00:300:0:3:: \
        && bum_peers_include "$PE2" fd00:100:0:3:: fd00:300:0:3:: \
        && bum_peers_include "$PE3" fd00:100:0:3:: fd00:200:0:3::
}
mesh_wait_start=$(date +%s%N)
if retry bum_flood_mesh_ready; then
    mesh_wait_ms=$(( ($(date +%s%N) - mesh_wait_start) / 1000000 ))
    ok "every PE floods BUM to the other two PEs' End.DT2M SIDs (ready after ${mesh_wait_ms} ms)"
else
    ng "BUM flood lists did not converge: a PE still lacks another PE's End.DT2M SID (RT3)"
    for pe in "$PE1" "$PE2" "$PE3"; do
        echo "      $pe flood list (bd 100) and BGP sockets:"
        dexec "$pe" vbctl --json bd-peer list --bd-id 100 2>&1 | sed 's/^/        /'
        dexec "$pe" ss -nt '( sport = :179 or dport = :179 )' 2>&1 | sed 's/^/        /'
    done
fi

# Explicit broadcast ARP bypasses the neighbour cache, including a valid STALE
# entry. One request per process gives duplicate replies a full receive window;
# -b keeps the request broadcast and -f (quit on first reply) is deliberately absent.
# Check the expected reply IP/MAC and the send/receive totals before the existing
# positive ICMP/DUP check. Neither silence nor a successful unicast ping proves BUM.
bum_diagnostics_taken=0
single_bum_arp() {
    local replies
    if replies=$(docker exec "$CE_REMOTE" arping -b -c 1 -w 3 -I eth1 \
        -s "$CE_REMOTE_ADDR" "$CE_MH_ADDR" 2>&1) \
        && python3 "$SCENARIO_DIR/check_bum_arp.py" "$CE_MH_ADDR" "$CE_REMOTE_ADDR" "$CE_MH_MAC" <<<"$replies"; then
        return 0
    fi
    echo "$replies" | sed 's/^/      /'
    if [ "$bum_diagnostics_taken" -eq 0 ]; then
        bum_diagnostics_taken=1
        echo "[diagnostics] first BUM failure, before subsequent route changes"
        bash "$SCENARIO_DIR/diagnostics.sh" || true
    fi
    return 1
}
arp_ok=1
for probe in 1 2 3; do
    if ! single_bum_arp; then
        ng "ce-remote -> ce-mh: broadcast ARP probe $probe did not receive exactly one expected reply"
        arp_ok=0
        break
    fi
done
if [ "$arp_ok" -eq 1 ]; then
    if replies=$(docker exec "$CE_REMOTE" ping -c 3 -W 2 "$CE_MH_ADDR" 2>&1); then
        dup=$(grep -c "DUP!" <<<"$replies")
        if [ "$dup" -eq 0 ]; then
            ok "ce-remote -> ce-mh: three single-reply broadcast ARP probes and successful ICMP without duplicates"
        else
            ng "ce-remote -> ce-mh: $dup duplicate reply/replies (multi-homing double-delivery)"
        fi
    else
        ng "ce-remote -> ce-mh: BUM probe ping failed"
        echo "$replies" | sed 's/^/      /'
    fi
fi

# ce-mh bonds its legs, so no frame of ce-remote enters the segment from the
# CE side: neither PE of ES-1 may take ce-remote's MAC as moved onto its
# segment port, at any time since the start (the whole log is read). A CE that
# bridged its legs would send the BUM one PE delivers (the DF, or either PE
# before the election) back out on the other leg, and that PE would replace
# the RT2's entry with a local one.
moved_onto_segment() {
    docker exec "$1" grep -F 'EVPN MAC moved to a local port' /var/log/vinberod.log 2>/dev/null \
        | grep -F "\"$CE_REMOTE_MAC\""
}
for pe in "$PE1" "$PE2"; do
    name=${pe##*-}
    if moved=$(moved_onto_segment "$pe"); then
        ng "$name took ce-remote's MAC as moved onto ES-1"
        echo "$moved" | sed 's/^/      /'
    elif rt2_mac_installed "$pe" "$CE_REMOTE_MAC"; then
        ok "$name keeps ce-remote's RT2 entry after the BUM probes"
    else
        ng "$name lost ce-remote's RT2 entry after the BUM probes"
        dexec "$pe" vbctl --json fdb list || true
    fi
done

# --- 5. RT1 aliasing: pe3 aggregates ES-1 into one ECMP group ---------------
echo ""
echo "[5] RT1 aliasing (pe3 spreads ES-1 unicast across pe1+pe2)"
# pe1 and pe2 both advertise the two RT1 forms for ES-1 (per-ES all-active +
# per-EVI with their own End.DT2U SID), so pe3 must fold them into one EVPN
# ECMP group -- group ids at or above 0x80000000 are the EVPN partition -- with
# one member per PE, and point ce-mh's MAC at that group instead of a single PE.
EVPN_GROUP_BASE=2147483648

es_group_json() { docker exec "$PE3" vbctl --json headend-group list 2>/dev/null; }
es_group_members() {
    es_group_json | python3 -c "
import sys, json
groups = json.load(sys.stdin) or []
for g in groups:
    if (g.get('group_id') or 0) >= $EVPN_GROUP_BASE:
        print(len(g.get('members') or []))
        sys.exit(0)
print(0)"
}
es_group_member_count_is() { [ "$(es_group_members)" = "$1" ]; }

if retry es_group_member_count_is 2; then
    ok "pe3 built the EVPN ES group with one member per PE (pe1+pe2)"
else
    ng "pe3 has no two-member EVPN ES group (members=$(es_group_members))"
    es_group_json || true
fi

es_group_sids() {
    es_group_json | python3 -c "
import sys, json
groups = json.load(sys.stdin) or []
for g in groups:
    if (g.get('group_id') or 0) >= $EVPN_GROUP_BASE:
        for m in g.get('members') or []:
            print((m.get('segments') or [''])[0])
"
}
sids=$(es_group_sids)
if echo "$sids" | grep -q "fd00:100:" && echo "$sids" | grep -q "fd00:200:"; then
    ok "group members carry one End.DT2U SID per PE (fd00:100:: / fd00:200::)"
else
    ng "group member SIDs do not span both PEs: $sids"
fi

# Aliased unicast must still deliver (whichever member the flow hashes to).
if retry_n 10 bash -c "docker exec $CE_REMOTE ping -c 2 -W 2 $CE_MH_ADDR >/dev/null 2>&1"; then
    ok "ce-remote -> ce-mh unicast works over the aliased group"
else
    ng "ce-remote -> ce-mh unicast broken after aliasing"
fi

# --- 6. RT1 mass withdraw: dropping pe2's per-ES shrinks the group ----------
echo ""
echo "[6] RT1 mass withdraw (pe2 leaves, traffic survives, pe2 returns)"
# Withdrawing pe2's per-ES route is the RFC 7432 §8.2 mass-withdraw signal:
# pe3 must drop pe2 from the ES group in one update -- no per-MAC withdraws --
# while unicast keeps flowing through pe1.
docker exec "$PE2" vbctl bgp withdraw-evpn-ad --rd 65100:2 \
    --esi "$ESI" --per-es >/dev/null 2>&1 || true

if retry_n 15 es_group_member_count_is 1; then
    ok "pe3 shrank the ES group to pe1 only on pe2's per-ES withdraw"
else
    ng "pe3 did not converge to one member (members=$(es_group_members))"
    es_group_json || true
fi
if retry_n 10 bash -c "docker exec $CE_REMOTE ping -c 2 -W 2 $CE_MH_ADDR >/dev/null 2>&1"; then
    ok "ce-remote -> ce-mh unicast survives the mass withdraw"
else
    ng "ce-remote -> ce-mh unicast broken after the mass withdraw"
fi

if single_bum_arp; then
    ok "BUM has one expected reply after the RT1 mass withdraw"
else
    ng "BUM single delivery failed after the RT1 mass withdraw"
fi

# Re-advertise and the group must heal back to two members.
docker exec "$PE2" vbctl bgp advertise-evpn-ad --rd 65100:2 --esi "$ESI" \
    --route-targets 65000:100 --per-es --next-hop 2001:db8:ff::2 >/dev/null 2>&1 || true

if retry_n 15 es_group_member_count_is 2; then
    ok "pe3 restored the two-member group on pe2's re-advertise"
else
    ng "pe3 did not restore two members (members=$(es_group_members))"
    es_group_json || true
fi

if single_bum_arp; then
    ok "BUM has one expected reply after RT1 re-advertisement"
else
    ng "BUM single delivery failed after RT1 re-advertisement"
fi

# --- 7. RT2-only withdrawal must not remove same-ES BUM filtering ----------
echo ""
echo "[7] RT2 withdrawal with RT3/RT4 and the Ethernet Segment still attached"
# API success alone does not establish receiver convergence: require the CE's
# programmed MAC to disappear from pe3, while flood peers, DF, and RT1 survive.
ce_mh_mac_state_is() {
    local entries
    entries=$(docker exec "$PE3" vbctl --json fdb list 2>/dev/null) || return 1
    python3 -c '
import json, sys
entries = json.load(sys.stdin) or []
matches = [e for e in entries if e.get("bd_id") == 100 and e.get("mac", "").lower() == sys.argv[1]]
ready = any(e.get("is_static") for e in matches) if sys.argv[2] == "1" else not matches
sys.exit(0 if ready else 1)
' "$CE_MH_MAC" "$1" <<<"$entries"
}
bum_topology_intact() {
    df_is "$PE1" "$DF_SRC" && df_is "$PE2" "$DF_SRC" \
        && es_group_member_count_is 2 \
        && bum_flood_mesh_ready
}
rt2_withdraw_ok=1
if ! docker exec "$PE1" vbctl bgp withdraw-evpn-mac --rd 65100:1 --mac "$CE_MH_MAC"; then
    rt2_withdraw_ok=0
fi
if ! docker exec "$PE2" vbctl bgp withdraw-evpn-mac --rd 65100:2 --mac "$CE_MH_MAC"; then
    rt2_withdraw_ok=0
fi
if [ "$rt2_withdraw_ok" -eq 1 ] && retry_n 15 ce_mh_mac_state_is 0 && retry_n 15 bum_topology_intact; then
    ok "both CE RT2s withdrawn; flood peers, DF, and the two-member ES group remain"
    if single_bum_arp; then
        ok "BUM has one expected reply without either CE RT2"
    else
        ng "BUM loops or fails with RT3/RT4 intact but both CE RT2s withdrawn"
    fi
else
    ng "RT2-only withdrawal setup did not converge; BUM without RT2 was not asserted"
fi

# Restore both advertisements even when the withdrawal/probe failed.
rt2_restore_ok=1
if ! docker exec "$PE1" vbctl bgp advertise-evpn-mac --rd 65100:1 \
    --route-targets 65000:100 --mac "$CE_MH_MAC" --sid fd00:100:0:2:: \
    --next-hop 2001:db8:ff::1 --esi "$ESI"; then
    rt2_restore_ok=0
fi
if ! docker exec "$PE2" vbctl bgp advertise-evpn-mac --rd 65100:2 \
    --route-targets 65000:100 --mac "$CE_MH_MAC" --sid fd00:200:0:2:: \
    --next-hop 2001:db8:ff::2 --esi "$ESI"; then
    rt2_restore_ok=0
fi
if [ "$rt2_restore_ok" -eq 1 ] && retry_n 15 ce_mh_mac_state_is 1 && retry_n 15 bum_topology_intact; then
    ok "both CE RT2s re-advertised and the receiver MAC restored"
    if single_bum_arp; then
        ok "BUM has one expected reply after RT2 recovery"
    else
        ng "BUM single delivery failed after RT2 recovery"
    fi
    if replies=$(docker exec "$CE_REMOTE" ping -c 3 -W 2 "$CE_MH_ADDR" 2>&1) && ! grep -q "DUP!" <<<"$replies"; then
        ok "ce-remote -> ce-mh: successful ICMP without duplicates after RT2 recovery"
    else
        ng "ce-remote -> ce-mh: ICMP failed or duplicated after RT2 recovery"
        echo "$replies" | sed 's/^/      /'
    fi
else
    ng "RT2 recovery did not restore the receiver MAC and BUM topology"
fi

echo ""
echo "=============================================="
echo " RESULT: $pass passed, $fail failed"
echo "=============================================="
[ "$fail" -eq 0 ] || exit 1
