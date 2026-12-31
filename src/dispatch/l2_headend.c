#include "core/fdb.h"

// L2 headend pipeline — BD forwarding and L2 encapsulation dispatch.
// Included from xdp_prog.c — not compiled standalone.
// Depends on headend/srv6_encaps_l2.h (must be included before this file).

// Take one event of a per-CPU budget (fdb_held_budget_map or
// fdb_move_budget_map) of at most limit events per
// FDB_HELD_EVENT_INTERVAL_NS. false when the budget is spent.
static __always_inline bool fdb_event_budget_take(void *budget_map, __u64 now, __u32 limit)
{
    __u32 zero = 0;
    struct fdb_held_budget *b = bpf_map_lookup_elem(budget_map, &zero);
    if (!b)
        return false;
    if (now >= b->start + FDB_HELD_EVENT_INTERVAL_NS) {
        b->start = now;
        b->sent = 0;
    }
    if (b->sent >= limit)
        return false;
    b->sent++;
    return true;
}

// The ESI starts at byte 20 of the packed FDB value. Keep loads aligned.
static __always_inline bool fdb_esi_equal(const __u8 *a, const __u8 *b)
{
    return *(const __u32 *)a == *(const __u32 *)b &&
           *(const __u32 *)(a + 4) == *(const __u32 *)(b + 4) &&
           *(const __u16 *)(a + 8) == *(const __u16 *)(b + 8);
}

// Report a local frame from port (ifindex, vlan_id) whose source MAC has a
// remote entry the learner may not replace, at most
// once per FDB_HELD_EVENT_INTERVAL_NS per MAC and FDB_HELD_EVENTS_PER_CPU
// per interval on each CPU: the control plane takes the MAC over or lets
// the entry stand.
// On an automatic segment, report a return from the core in either
// mode. End.DT2U now protects the local learn from a crossing frame.
// A tc report for a static route still needs a matching segment.
static __always_inline void fdb_report_held(const struct fdb_key *key, __u32 ifindex, __u16 vlan_id,
                                            union fdb_forward old, __u8 mode, const struct ethhdr *eth,
                                            const struct fdb_entry *entry)
{
    struct fdb_held_report report = {};
    if (!old.is_static || mode != BUM_MODE_XDP) {
        struct headend_l2_key ac = { .ifindex = ifindex, .vlan_id = vlan_id };
        struct headend_l2_ext_val *x = bpf_map_lookup_elem(&headend_l2_ext_map, &ac);
        if (x && !esi_is_zero(x->esi)) {
            if ((old.is_static && !fdb_esi_equal(x->esi, entry->esi)) || !esi_auto_routes(x))
                return;
            __builtin_memcpy(report.esi, x->esi, ESI_LEN);
            vlan_id |= FDB_EVENT_SEGMENT;
            if (!old.is_static)
                vlan_id |= FDB_EVENT_CORE_HELD;
        } else if (!old.is_static && mode != BUM_MODE_XDP) {
            return;
        }
    }
    if (mode != BUM_MODE_XDP) {
        __u16 mac[3];
        __builtin_memcpy(mac, key->mac, ETH_ALEN);
        if (!(mac[0] | mac[1] | mac[2]))
            return;
        if (eth->h_proto == bpf_htons(ETH_P_8021AD))
            vlan_id |= FDB_EVENT_8021AD;
    }
    __u64 now = bpf_ktime_get_ns();
    struct fdb_held_report *last = bpf_map_lookup_elem(&fdb_held_event_map, key);
    if (last && now < last->at + FDB_HELD_EVENT_INTERVAL_NS)
        return;
    // More held MACs than the map holds would each be new again with every
    // frame: the budget bounds what they send.
    if (!fdb_event_budget_take(&fdb_held_budget_map, now, FDB_HELD_EVENTS_PER_CPU))
        return;
    report.at = now;
    report.kind = mode == BUM_MODE_XDP ? FDB_EVENT_REMOTE_HELD : FDB_EVENT_TC_HELD;
    report.ifindex = ifindex;
    if (mode != BUM_MODE_XDP || (vlan_id & FDB_EVENT_SEGMENT)) {
        report.peer_index = old.peer_index;
        report.vlan_id = vlan_id;
    }
    bpf_map_update_elem(&fdb_held_event_map, key, &report, BPF_ANY);
    bum_fdb_event_emit(key->bd_id, key->mac, ifindex, report.kind,
                       report.peer_index, report.vlan_id);
}

static __always_inline void fdb_learn_source(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    __u16 bd_id,
    __u8 bum_mode,
    __u16 vlan_id)
{
    // A group address (the I/G bit) names no single host: as an entry it
    // would send the BD's broadcast or multicast to one port. The remote
    // learner, the control plane and the kernel bridge refuse it too.
    if (eth->h_source[0] & 0x01)
        return;
    struct fdb_key key = { .bd_id = bd_id };
    __builtin_memcpy(key.mac, eth->h_source, ETH_ALEN);
    struct fdb_entry *existing = bpf_map_lookup_elem(&fdb_map, &key);
    if (!existing) {
        if (fdb_learn_full(bd_id))
            return;
        struct fdb_entry learn_val = {
            .oif = ctx->ingress_ifindex,
            .peer_index = vlan_id, // a local entry's circuit VLAN
            .last_seen = bpf_ktime_get_ns(),
        };
        if (bpf_map_update_elem(&fdb_map, &key, &learn_val, BPF_NOEXIST) != 0)
            return;
        fdb_learn_counted(bd_id);
        if (bum_mode == BUM_MODE_XDP)
            bum_fdb_event_emit(key.bd_id, eth->h_source, ctx->ingress_ifindex, FDB_EVENT_ADD, 0, 0);
        return;
    }

    union fdb_forward old = fdb_read_forward(existing);
    // In tc the bridge may still know the source on this port, or the
    // destination may bypass the bridge. Report a possible RT2 move in
    // either mode. A static local entry stays with its operator.
    if (old.is_static) {
        if (old.is_remote)
            fdb_report_held(&key, ctx->ingress_ifindex, vlan_id, old, bum_mode, eth, existing);
        return;
    }
    // A host that moves to another port, or to another circuit of the
    // same port, takes the entry with it. On an automatic segment the
    // advertised ESI can change even for a move within the port.
    if (!old.is_remote && (old.oif != ctx->ingress_ifindex || old.vlan_id != vlan_id)) {
        union fdb_forward next = { .oif = ctx->ingress_ifindex, .vlan_id = vlan_id };
        if (fdb_replace_forward(existing, old, next)) {
            __u64 now = bpf_ktime_get_ns();
            existing->last_seen = now;
            if (bum_mode == BUM_MODE_XDP && old.oif != ctx->ingress_ifindex &&
                fdb_event_budget_take(&fdb_move_budget_map, now, FDB_MOVE_EVENTS_PER_CPU))
                bum_fdb_event_emit(key.bd_id, eth->h_source, ctx->ingress_ifindex,
                                   FDB_EVENT_MOVE, 0, 0);
        }
    } else if (!old.is_remote) {
        existing->last_seen = bpf_ktime_get_ns();
    } else if (!bd_peer_index_is_es(old.peer_index)) {
        // A local frame is no sign of the remote host: last_seen stays, so
        // the entry of a host that moved here ages out while it sends.
        fdb_report_held(&key, ctx->ingress_ifindex, vlan_id, old, bum_mode, eth, existing);
    }
}

static __always_inline int fdb_flood_from_ac(
    struct xdp_md *ctx,
    __u16 bd_id,
    __u8 bum_mode,
    __u16 vlan_id)
{
    if (bum_mode == BUM_MODE_XDP)
        return bum_xdp_flood_from_ac(ctx, bd_id, vlan_id);
    return bum_mark_for_tc(ctx, bum_mode, vlan_id);
}

// Look up the BD peer to encap towards, given the local L2 entry. Returns:
//   non-NULL  -> encap with this headend_entry (caller does the tail-call)
//   NULL      -> no BD encap was selected; *out_action carries the action
//                the caller should bubble up (-1 means "no BD; fall through
//                to the no-BD path", XDP_PASS means "leave to kernel").
//
// FDB src learning, broadcast/multicast BUM meta, and missing-FDB BUM meta
// (or, for an xdp-mode BD, the devmap flood and the local unicast redirect)
// are all handled here so the caller stays simple. Keeping the bpf_tail_call
// out of this helper is intentional and enforced as an invariant: any second
// lexical bpf_tail_call site into headend_l2_progs in the same translation
// unit causes the kernel to silently drop the redirected frame on the first
// callsite, even when that branch is dead code at runtime.
//
// Repro (kernel 6.x, observed 2026-05): two lexical bpf_tail_call sites in
// xdp_main.c targeting the same PROG_ARRAY (headend_l2_progs) cause the
// first site's XDP_REDIRECT (set by the target program's bpf_redirect()
// call) to be silently dropped. The xdp:xdp_redirect{_err,_map_err}
// tracepoints do not fire. Collapsing all callers to a single inline
// bpf_tail_call instruction in try_l2_headend below restores delivery.
// Root cause is not yet pinned down — verifier register-state merge / JIT
// dispatch / per-CPU bpf_redirect_info aliasing are all suspects.

static __always_inline struct headend_entry *try_bd_peer_lookup(
    struct xdp_md *ctx,
    struct headend_entry *l2_entry,
    __u16 vlan_id,
    int *out_action,
    __u32 *out_irb_vrf_id)
{
    if (l2_entry->bd_id == 0) {
        *out_action = L2_RESULT_NO_CIRCUIT;
        return NULL;
    }

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        *out_action = XDP_PASS;
        return NULL;
    }

    __u16 bd_id = l2_entry->bd_id;
    // tc unless settings.l2 put this BD in xdp mode (see l2vpn/bum_xdp.h).
    __u8 bum_mode = bum_bd_mode(bd_id);

    fdb_learn_source(ctx, eth, bd_id, bum_mode, vlan_id);

    if (eth->h_dest[0] & 0x01) {
        *out_action = fdb_flood_from_ac(ctx, bd_id, bum_mode, vlan_id);
        return NULL;
    }

    // EVPN IRB: unicast frame to the BD's Anycast GW MAC transitions into
    // Asymmetric IRB (VRF FIB -> egress SVI -> remote L2 encap) when enabled,
    // or Symmetric IRB (L3 headend pipeline under gw->l3_vrf_id) otherwise.
    const struct bd_irb_gw_val *gw = irb_gw_lookup(bd_id, eth->h_dest);
    if (gw) {
        if (gw->asymmetric && gw->l3_vrf_ifindex != 0)
            return irb_asymmetric_resolve(ctx, gw, vlan_id, out_action, out_irb_vrf_id);
        *out_irb_vrf_id = gw->l3_vrf_id;
        *out_action = L2_RESULT_IRB_ROUTE;
        return NULL;
    }

    struct fdb_key key = { .bd_id = bd_id };
    __builtin_memcpy(key.mac, eth->h_dest, ETH_ALEN);
    struct fdb_entry *dst_fdb = bpf_map_lookup_elem(&fdb_map, &key);
    if (!dst_fdb) {
        *out_action = fdb_flood_from_ac(ctx, bd_id, bum_mode, vlan_id);
        return NULL;
    }

    union fdb_forward dst = fdb_read_forward(dst_fdb);
    if (dst.is_remote) {
        struct bd_peer_key pk = { .bd_id = bd_id, .index = dst.peer_index };
        struct headend_entry *pe = bpf_map_lookup_elem(&bd_peer_map, &pk);
        if (pe)
            return pe;
    } else if (bum_mode == BUM_MODE_XDP && bum_xdp_served(bd_id)) {
        // The bridge is off the path in xdp mode: deliver to the learned
        // port directly. A MAC learned on the ingress port itself is
        // dropped, as the bridge would (no hairpin). A BD without a
        // devmap is left to the bridge, like its BUM.
        *out_action = dst.oif == ctx->ingress_ifindex
            ? xdp_drop_ctx(ctx, STATS_L2_HAIRPIN_DROP)
            : xdp_redirect_dev_as_arrived(ctx, dst.oif);
        return NULL;
    }
    *out_action = XDP_PASS;
    return NULL;
}

static __always_inline int try_l2_headend(
    struct xdp_md *ctx,
    __u32 ifindex,
    __u16 vlan_id,
    __u64 pkt_len,
    __u32 *out_irb_vrf_id)
{
    struct headend_l2_key l2_key = { .ifindex = ifindex, .vlan_id = vlan_id };
    struct headend_entry *l2_entry = bpf_map_lookup_elem(&headend_l2_map, &l2_key);
    if (!headend_should_encaps_l2_any(l2_entry))
        return L2_RESULT_NO_CIRCUIT;

    int bd_action = XDP_PASS;
    struct headend_entry *encap = try_bd_peer_lookup(
        ctx, l2_entry, vlan_id, &bd_action, out_irb_vrf_id);
    if (!encap) {
        if (bd_action == L2_RESULT_NO_CIRCUIT)
            encap = l2_entry; // no-BD path: encap with the local L2 entry
        else
            return bd_action; // IRB handoff / BUM / pass / drop
    }

    // EVPN aliasing: a bd_peer that fronts a multi-homed segment carries an
    // ECMP group of the member PEs' entries; resolve it here so the single
    // bpf_tail_call site below stays the only one (see the invariant note on
    // try_bd_peer_lookup). An entry without a group resolves to itself, and
    // the hash also feeds the outer flow label for underlay entropy.
    __u32 flow_hash = ecmp_flow_hash_l2(ctx);
    encap = ecmp_resolve_headend(encap, flow_hash);
    if (!encap)
        return xdp_drop_stat(STATS_ECMP_DEAD_DROP, pkt_len);

    if (tailcall_ctx_write_headend(encap, 0, DISPATCH_HEADEND_L2, encap->mode, flow_hash) != 0)
        return xdp_drop_stat(STATS_PKT_PARSE_DROP, pkt_len);
    bpf_tail_call(ctx, &headend_l2_progs, encap->mode);
    return xdp_drop_stat(STATS_SLOT_EMPTY_DROP, pkt_len);
}
