#ifndef SRV6_ENDPOINT_L2_H
#define SRV6_ENDPOINT_L2_H

#include "endpoint/srv6_endpoint_core.h"
#include "core/xdp_map.h"
#include "core/xdp_stats.h"
#include "core/esi.h"
#include "core/fdb.h"
#include "l2vpn/bum_xdp.h"
#include "core/xdp_redirect.h"

// ========================================================================
// L2 Bridge Domain Endpoint Functions (End.DT2)
// ========================================================================

// Find peer_index by {bd_id, outer_src} via bd_peer_reverse_map.
// O(1) single hash lookup instead of iterating the BD's peers.
// Returns BD_PEER_INDEX_INVALID if not found.
static __always_inline __u16 find_peer_index_by_src(
    __u16 bd_id,
    struct in6_addr *outer_src)
{
    struct bd_peer_reverse_key rk = { .bd_id = bd_id };
    __builtin_memcpy(rk.src_addr, outer_src, sizeof(struct in6_addr));

    struct bd_peer_reverse_val *rv = bpf_map_lookup_elem(&bd_peer_reverse_map, &rk);
    if (!rv)
        return BD_PEER_INDEX_INVALID;
    return rv->index;
}

// ========================================================================
// Shared L2 FDB Helpers
// ========================================================================

// Learn inner source MAC as a remote FDB entry.
// Called after decap when the inner Ethernet header is accessible.
// Skips update if existing FDB entry already matches (avoids redundant map writes).
//
// Parameters:
//   inner_eth: pointer to inner Ethernet header (must be bounds-checked by caller)
//   bd_id:     Bridge Domain ID (must be non-zero)
//   peer_idx:  peer index from find_peer_index_by_src / bd_peer_reverse_map
static __always_inline void fdb_learn_remote_mac(
    struct ethhdr *inner_eth,
    __u16 bd_id,
    __u16 peer_idx)
{
    // Plugin peers use controlled FDB entries only. Dynamic references would
    // survive owner cleanup and could point at a subsequently reused slot.
    struct bd_peer_key peer_key = { .bd_id = bd_id, .index = peer_idx };
    struct aux_owner *peer_owner = bpf_map_lookup_elem(&bd_peer_owner_map, &peer_key);
    if (peer_owner && peer_owner->tag[0] == 'p' && peer_owner->tag[1] == 'l' &&
        peer_owner->tag[2] == 'u' && peer_owner->tag[3] == 'g' &&
        peer_owner->tag[4] == 'i' && peer_owner->tag[5] == 'n' && peer_owner->tag[6] == ':')
        return;

    // Only learn unicast source MACs (bit 0 of first octet = multicast flag)
    if (inner_eth->h_source[0] & 0x01)
        return;

    struct fdb_key learn_key = { .bd_id = bd_id };
    __builtin_memcpy(learn_key.mac, inner_eth->h_source, ETH_ALEN);

    struct fdb_entry *existing = bpf_map_lookup_elem(&fdb_map, &learn_key);
    // An entry pointing into the ES peer range is the control plane's EVPN
    // aliasing pointer (synthetic ES peer). The frame's sender is one member
    // PE of that segment; rewriting the entry to the sender's own peer would
    // pin every flow to whichever PE delivered the last frame and erase the
    // split-horizon ESI. last_seen stays untouched too: the control plane
    // writes it as 0 (never aged), and stamping a timestamp here would turn
    // the entry dynamic and let aging remove it behind the BGP ledger's
    // back, where an unchanged RT2 re-apply would never re-install it.
    if (existing) {
        union fdb_forward old = fdb_read_forward(existing);
        if (old.is_static || (old.is_remote && bd_peer_index_is_es(old.peer_index)))
            return;
        if (!old.is_remote || old.peer_index != peer_idx) {
            union fdb_forward next = { .is_remote = 1, .peer_index = peer_idx };
            if (!fdb_replace_forward(existing, old, next))
                return;
        }
        // Aging metadata is best effort and is not part of the identity CAS.
        existing->last_seen = bpf_ktime_get_ns();
    } else {
        struct fdb_entry learn_val = {
            .is_remote = 1,
            .peer_index = peer_idx,
            .bd_id = bd_id,
            .last_seen = bpf_ktime_get_ns(),
        };
        bpf_map_update_elem(&fdb_map, &learn_key, &learn_val, BPF_NOEXIST);
    }
    DEBUG_PRINT("FDB: learned remote MAC, bd_id=%d peer_index=%d\n", bd_id, peer_idx);
}

// FDB-based L2 forwarding decision after decapsulation.
// Looks up destination MAC in fdb_map and returns the appropriate XDP action.
//
// Returns:
//   redirect to oif              on local FDB hit (fast path)
//   devmap broadcast             on FDB miss or remote hit in an xdp-mode BD
//   redirect to bridge_ifindex   on FDB miss or remote hit (when bridge configured)
//   XDP_PASS                     when no bridge configured
static __always_inline int fdb_forward_l2(
    struct xdp_md *ctx,
    struct ethhdr *inner_eth,
    __u16 bd_id,
    __u32 bridge_ifindex)
{
    struct fdb_key dk = { .bd_id = bd_id };
    __builtin_memcpy(dk.mac, inner_eth->h_dest, ETH_ALEN);

    struct fdb_entry *fdb = bpf_map_lookup_elem(&fdb_map, &dk);
    if (!fdb) {
        // FDB miss in an xdp-mode BD: flood to the local ACs from XDP.
        int flood = bum_xdp_flood_from_tunnel(ctx, bd_id);
        if (flood >= 0)
            return flood;
        // FDB miss: redirect to bridge device for flooding.
        if (bridge_ifindex != 0) {
            DEBUG_PRINT("FDB: miss, redirect to bridge ifindex %d\n", bridge_ifindex);
            return xdp_redirect_dev(ctx, bridge_ifindex);
        }
        DEBUG_PRINT("FDB: miss, no bridge, passing to kernel\n");
        return XDP_PASS;
    }

    union fdb_forward dst = fdb_read_forward(fdb);
    if (!dst.is_remote) {
        // Local FDB hit: fast-path redirect
        DEBUG_PRINT("FDB: hit local, redirect to ifindex %d\n", dst.oif);
        return xdp_redirect_dev(ctx, dst.oif);
    }

    // Remote FDB hit on receiving PE — routing loop or stale entry
    int flood = bum_xdp_flood_from_tunnel(ctx, bd_id);
    if (flood >= 0)
        return flood;
    DEBUG_PRINT("FDB: hit remote on receiver, redirect to bridge\n");
    if (bridge_ifindex != 0)
        return xdp_redirect_dev(ctx, bridge_ifindex);
    return XDP_PASS;
}

// ========================================================================
// End.DT2 Implementations
// ========================================================================

// End.DT2: Decapsulation with L2 table lookup (FDB) + remote MAC learning
// RFC 8986 Section 4.11
// Strips outer headers (Eth + IPv6 + SRH), learns inner src MAC as remote,
// then looks up dst MAC in fdb_map for fast-path forwarding.
static __always_inline int process_end_dt2(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (!aux) return XDP_DROP;

    // 1. SL must be 0
    if (srh->segments_left != 0) {
        DEBUG_PRINT("End.DT2: SL != 0, passing\n");
        return XDP_PASS;
    }

    // 2. nexthdr must be IPPROTO_ETHERNET
    if (srh->nexthdr != IPPROTO_ETHERNET) {
        DEBUG_PRINT("End.DT2: nexthdr is not Ethernet (%d)\n", srh->nexthdr);
        return xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP);
    }

    __u16 bd_id = aux->l2.bd_id;
    __u32 bridge_ifindex = aux->l2.bridge_ifindex;

    // 3. Save outer IPv6 source for remote MAC learning (before decap)
    struct in6_addr outer_src;
    __builtin_memcpy(&outer_src, &ip6h->saddr, sizeof(struct in6_addr));

    // 4. Strip outer headers (Eth + IPv6 + SRH)
    int strip_len = calc_decap_strip_len(srh, l3_offset);
    if (bpf_xdp_adjust_head(ctx, strip_len)) {
        DEBUG_PRINT("End.DT2: bpf_xdp_adjust_head failed\n");
        return XDP_DROP;
    }

    // 5. Re-fetch pointers after adjust_head
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *inner_eth = data;
    if ((void *)(inner_eth + 1) > data_end)
        return XDP_DROP;

    // 6. Remote MAC learning
    if (bd_id != 0) {
        __u16 peer_idx = find_peer_index_by_src(bd_id, &outer_src);
        if (peer_idx != BD_PEER_INDEX_INVALID)
            fdb_learn_remote_mac(inner_eth, bd_id, peer_idx);
    }

    // 7. FDB forwarding decision
    return fdb_forward_l2(ctx, inner_eth, bd_id, bridge_ifindex);
}

// End.DT2 for Reduced SRH (no-SRH) single-segment packets.
// Same semantics as process_end_dt2 but strips only Eth + IPv6 (no SRH).
static __always_inline int process_end_dt2_nosrh(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    __u8 nexthdr,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (!aux) return XDP_DROP;

    // 1. nexthdr must be IPPROTO_ETHERNET
    if (nexthdr != IPPROTO_ETHERNET)
        return XDP_PASS;

    __u16 bd_id = aux->l2.bd_id;
    __u32 bridge_ifindex = aux->l2.bridge_ifindex;

    // 2. Resolve peer index BEFORE decap (ip6h->saddr is lost after adjust_head)
    __u16 peer_idx = BD_PEER_INDEX_INVALID;
    if (bd_id != 0)
        peer_idx = find_peer_index_by_src(bd_id, &ip6h->saddr);

    // 3. Strip outer Ethernet + IPv6 (no SRH to strip)
    if (srv6_decap_l2_nosrh(ctx, nexthdr, l3_offset) != 0)
        return XDP_DROP;

    // 4. Re-fetch inner Ethernet header after adjust_head
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *inner_eth = data;
    if ((void *)(inner_eth + 1) > data_end)
        return XDP_DROP;

    // 5. Remote MAC learning (if BD configured and peer was resolved)
    if (bd_id != 0 && peer_idx != BD_PEER_INDEX_INVALID)
        fdb_learn_remote_mac(inner_eth, bd_id, peer_idx);

    // 6. FDB forwarding decision
    return fdb_forward_l2(ctx, inner_eth, bd_id, bridge_ifindex);
}

// End.DT2M — RFC 8986 §4.12 + RFC 9252 split-horizon + static DF election (RX).
// TODO: `dt2m_rx_split_horizon` and `find_peer_index_by_src` both look up
// bd_peer_reverse_map for the same key; a follow-up can thread peer_idx
// through to save one BUM-path hash lookup.

static __always_inline bool dt2m_rx_split_horizon(__u16 bd_id, struct in6_addr *outer_src)
{
    if (bd_id == 0)
        return false;

    // RT2 withdrawal may remove the forwarding peer's reverse ESI while
    // RT4 still says the sender shares this BD's locally attached ES.
    __u32 bd_id32 = bd_id;
    struct bd_local_esi_val *lv = bpf_map_lookup_elem(&bd_local_esi_map, &bd_id32);
    if (lv && !esi_is_zero(lv->esi) && esi_is_local_attached(lv->esi)) {
        struct esi_peer_key peer = {};
        __builtin_memcpy(peer.esi, lv->esi, ESI_LEN);
        __builtin_memcpy(peer.src_addr, outer_src, IPV6_ADDR_LEN);
        __u8 *present = bpf_map_lookup_elem(&esi_peer_map, &peer);
        if (present && *present)
            return true;
    }

    // Keep manually configured forwarding peers' existing split-horizon.
    struct bd_peer_reverse_key rk = { .bd_id = bd_id };
    __builtin_memcpy(rk.src_addr, outer_src, sizeof(struct in6_addr));
    struct bd_peer_reverse_val *rv = bpf_map_lookup_elem(&bd_peer_reverse_map, &rk);
    if (!rv || esi_is_zero(rv->esi))
        return false;
    return esi_is_local_attached(rv->esi);
}

// RFC 7432 §8.5 / RFC 9252: on a PE that attaches to this ES, only the
// Designated Forwarder forwards BUM to the local AC. Non-DF PEs drop.
// Decision is per-BD (per local ES), NOT per sender: once the packet reaches
// the local bridge, the DF rule gates access to the shared CE regardless of
// which remote PE sent it.
static __always_inline bool dt2m_non_df_drop(__u16 bd_id)
{
    if (bd_id == 0)
        return false;

    __u32 bd_id32 = bd_id;
    struct bd_local_esi_val *lv = bpf_map_lookup_elem(&bd_local_esi_map, &bd_id32);
    if (!lv || esi_is_zero(lv->esi))
        return false; // BD has no local ES → DF n/a (single-homing)

    struct esi_key ek = {};
    __builtin_memcpy(ek.esi, lv->esi, ESI_LEN);
    struct esi_entry *e = bpf_map_lookup_elem(&esi_map, &ek);
    if (!e || !e->local_attached)
        return false;

    // DF not configured → fail-open until the operator sets one.
    if (ipv6_is_zero(e->df_pe_src_addr))
        return false;

    return !ipv6_equal(e->df_pe_src_addr, e->local_pe_src_addr);
}

// dt2m_bum_filter returns XDP_DROP (with stats) if the BUM frame should be
// filtered out, or DT2M_FILTER_CONTINUE (= -1) when the normal DT2 flow
// should run. Shared by the SRH and noSRH DT2M entrypoints.
#define DT2M_FILTER_CONTINUE (-1)

static __always_inline int dt2m_bum_filter(
    struct xdp_md *ctx, __u16 bd_id, struct in6_addr *outer_src)
{
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;
    __u64 pkt_len  = data_end - data;

    if (dt2m_rx_split_horizon(bd_id, outer_src)) {
        STATS_INC(STATS_SPLIT_HORIZON_RX, pkt_len);
        return XDP_DROP;
    }
    if (dt2m_non_df_drop(bd_id)) {
        STATS_INC(STATS_NON_DF_DROP, pkt_len);
        return XDP_DROP;
    }
    return DT2M_FILTER_CONTINUE;
}

static __always_inline int process_end_dt2m(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (aux) {
        int act = dt2m_bum_filter(ctx, aux->l2.bd_id, &ip6h->saddr);
        if (act != DT2M_FILTER_CONTINUE)
            return act;
    }
    return process_end_dt2(ctx, ip6h, srh, entry, aux, l3_offset);
}

static __always_inline int process_end_dt2m_nosrh(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    __u8 nexthdr,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (aux) {
        int act = dt2m_bum_filter(ctx, aux->l2.bd_id, &ip6h->saddr);
        if (act != DT2M_FILTER_CONTINUE)
            return act;
    }
    return process_end_dt2_nosrh(ctx, ip6h, nexthdr, entry, aux, l3_offset);
}

#endif // SRV6_ENDPOINT_L2_H
