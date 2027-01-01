#ifndef SRV6_ENDPOINT_L2_H
#define SRV6_ENDPOINT_L2_H

#include "endpoint/srv6_endpoint_core.h"
#include "core/xdp_map.h"
#include "core/xdp_stats.h"
#include "core/esi.h"
#include "core/fdb.h"
#include "l2vpn/bum_xdp.h"
#include "l2vpn/es_filter.h"
#include "core/xdp_redirect.h"

// ========================================================================
// L2 Bridge Domain Endpoint Functions (End.DT2)
// ========================================================================

// Find peer_index by {bd_id, outer_src} via bd_peer_reverse_map.
// O(1) single hash lookup instead of iterating the BD's peers.
// Returns BD_PEER_INDEX_INVALID if not found.
static __always_inline __u16 find_peer_index_by_src(
    __u16 bd_id,
    struct in6_addr *outer_src,
    struct bd_peer_reverse_key *rk)
{
    // The no-SRH path keeps this key through decapsulation to identify the sender.
    struct bd_peer_reverse_key scratch = { .bd_id = bd_id };
    if (rk)
        *rk = scratch;
    else
        rk = &scratch;
    __builtin_memcpy(rk->src_addr, outer_src, sizeof(struct in6_addr));

    struct bd_peer_reverse_val *rv = bpf_map_lookup_elem(&bd_peer_reverse_map, rk);
    if (!rv)
        return BD_PEER_INDEX_INVALID;
    return rv->index;
}

// ========================================================================
// Shared L2 FDB Helpers
// ========================================================================

// Match the FDB watcher's recentlySeen. A crossing frame must not extend
// the window or a real move to another circuit of the sender could stick.
#define FDB_LOCAL_RECENT_NS (30ULL * 1000000000)

static __always_inline bool fdb_shared_source(__u16 bd_id, union fdb_forward old, __u64 last_seen,
                                              const __u8 sender[IPV6_ADDR_LEN])
{
    if (bpf_ktime_get_ns() - last_seen >= FDB_LOCAL_RECENT_NS)
        return false;
    struct headend_l2_key ac = { .ifindex = old.oif, .vlan_id = old.vlan_id };
    struct headend_l2_ext_val *x = bpf_map_lookup_elem(&headend_l2_ext_map, &ac);
    // A port-only learn can match an untagged AC in another domain.
    if (!x || x->bd_id != bd_id || esi_is_zero(x->esi) || !esi_auto_routes(x))
        return false;

    struct esi_peer_key pk = {};
    __builtin_memcpy(pk.esi, x->esi, ESI_LEN);
    __builtin_memcpy(pk.src_addr, sender, IPV6_ADDR_LEN);
    __u8 *present = bpf_map_lookup_elem(&esi_peer_map, &pk);
    return present && *present;
}

// Learn inner source MAC as a remote FDB entry.
// Called after decap when the inner Ethernet header is accessible.
// Returns true only when an RT4 member left a recent local entry in place.
//
// Parameters:
//   inner_eth: pointer to inner Ethernet header (must be bounds-checked by caller)
//   bd_id:     Bridge Domain ID (must be non-zero)
//   peer_idx:  peer index from find_peer_index_by_src / bd_peer_reverse_map
//   sender:    outer source saved before decapsulation
static __always_inline bool fdb_learn_remote_mac(
    struct ethhdr *inner_eth,
    __u16 bd_id,
    __u16 peer_idx,
    const __u8 sender[IPV6_ADDR_LEN])
{
    // Plugin peers use controlled FDB entries only. Dynamic references would
    // survive owner cleanup and could point at a subsequently reused slot.
    struct bd_peer_key peer_key = { .bd_id = bd_id, .index = peer_idx };
    struct aux_owner *peer_owner = bpf_map_lookup_elem(&bd_peer_owner_map, &peer_key);
    if (peer_owner && peer_owner->tag[0] == 'p' && peer_owner->tag[1] == 'l' &&
        peer_owner->tag[2] == 'u' && peer_owner->tag[3] == 'g' &&
        peer_owner->tag[4] == 'i' && peer_owner->tag[5] == 'n' && peer_owner->tag[6] == ':')
        return false;

    // Only learn unicast source MACs (bit 0 of first octet = multicast flag)
    if (inner_eth->h_source[0] & 0x01)
        return false;

    struct fdb_key learn_key = { .bd_id = bd_id };
    // Keep the outer source live without assembling the inner MAC byte by byte.
    const __u16 *src = (const __u16 *)inner_eth->h_source;
    __u16 *dst = (__u16 *)learn_key.mac;
    dst[0] = src[0];
    dst[1] = src[1];
    dst[2] = src[2];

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
            return false;
        if (!old.is_remote && fdb_shared_source(bd_id, old, existing->last_seen, sender))
            return true;
        if (!old.is_remote || old.peer_index != peer_idx) {
            union fdb_forward next = { .is_remote = 1, .peer_index = peer_idx };
            if (!fdb_replace_forward(existing, old, next))
                return false;
        }
        // Aging metadata is best effort and is not part of the identity CAS.
        existing->last_seen = bpf_ktime_get_ns();
    } else if (!fdb_learn_full(bd_id)) {
        struct fdb_entry learn_val = {
            .is_remote = 1,
            .peer_index = peer_idx,
            .bd_id = bd_id,
            .last_seen = bpf_ktime_get_ns(),
        };
        if (bpf_map_update_elem(&fdb_map, &learn_key, &learn_val, BPF_NOEXIST) == 0)
            fdb_learn_counted(bd_id);
    }
    DEBUG_PRINT("FDB: learned remote MAC, bd_id=%d peer_index=%d\n", bd_id, peer_idx);
    return false;
}

// The ports a BUM frame at End.DT2M must not reach when they are some, not
// all, of the BD's (l2vpn/es_filter.h): t is the BD's table and sh / ndf the
// segments left out by split horizon / for want of DF. t is NULL when the
// frame goes to every port, as for End.DT2.
struct dt2m_es {
    const struct bd_es_ports *t;
    __u64 masks;              // bd_es_masks
    struct es_sender sender;
    struct bd_es_esi bd_esi;  // bd_local_esi_map's segment, for dt2m_es_flood's fallback
};

// Skip remote learning when split horizon excluded any port. A BD
// without a per-port table can miss a shared segment here. The learner
// still checks the segment of the recorded local circuit.
static __always_inline bool dt2m_es_learns(const struct dt2m_es *es)
{
    return !es || !es->t || !ES_MASK_SH(es->masks);
}

// Hand a flood that must leave out some ports of the BD to tc
// (DECAP_META_KIND_ES_FLOOD), which sends a copy to each other port. The
// bridge would flood to all of them. Without room for the metadata, the
// BD's segment decides for all of its ports, as before per-port verdicts:
// the frame is dropped, or DT2M_ES_FALLBACK sends it on as if no port were
// left out.
#define DT2M_ES_FALLBACK (-1)

static __always_inline int dt2m_es_flood(struct xdp_md *ctx, __u16 bd_id, const struct dt2m_es *es)
{
    __u64 pkt_len = (__u64)((long)ctx->data_end - (long)ctx->data);
    __u8 tags = xdp_frame_vlan_tags(ctx);
    if (xdp_meta_set_len(ctx, (int)sizeof(struct decap_meta)) != 0) {
        STATS_INC(STATS_ES_FLOOD_META_FAIL, pkt_len);
        int v = es_rx_bd_verdict(&es->bd_esi, bd_id, &es->sender);
        if (v == ES_RX_SPLIT_HORIZON)
            return xdp_drop_stat(STATS_SPLIT_HORIZON_RX, pkt_len);
        if (v == ES_RX_NON_DF)
            return xdp_drop_stat(STATS_NON_DF_DROP, pkt_len);
        return DT2M_ES_FALLBACK;
    }
    void *data = (void *)(long)ctx->data;
    struct decap_meta *m = (void *)(long)ctx->data_meta;
    if ((void *)(m + 1) > data)
        return xdp_drop_stat(STATS_ES_FLOOD_META_FAIL, pkt_len);
    __builtin_memset(m, 0, sizeof(*m));
    m->ifindex = bd_id;
    m->marker = DECAP_META_MARKER;
    m->kind = DECAP_META_KIND_ES_FLOOD;
    m->tags = tags;
    __builtin_memcpy(m->nh.ipv6_nh, es->sender.addr, IPV6_ADDR_LEN);
    STATS_INC(STATS_ES_FLOOD_HANDED, pkt_len);
    return XDP_PASS;
}

// Flood a frame after an FDB miss, or a remote hit on the receiving PE
// (a routing loop or a stale entry): to tc when es leaves out some ports of
// the BD, otherwise through the BD devmap in an xdp-mode BD or the bridge.
// Without either the frame is dropped.
static __always_inline int fdb_flood_l2(
    struct xdp_md *ctx,
    __u16 bd_id,
    __u32 bridge_ifindex,
    const struct dt2m_es *es)
{
    if (es && es->t) {
        int r = dt2m_es_flood(ctx, bd_id, es);
        if (r != DT2M_ES_FALLBACK)
            return r;
    }
    // In an xdp-mode BD: flood to the local ACs from XDP.
    int flood = bum_xdp_flood_from_tunnel(ctx, bd_id);
    if (flood >= 0)
        return flood;
    if (bridge_ifindex != 0) {
        DEBUG_PRINT("FDB: flood, redirect to bridge ifindex %d\n", bridge_ifindex);
        return xdp_redirect_dev(ctx, bridge_ifindex);
    }
    // No port to flood to. XDP_PASS would hand the tenant's frame to the
    // stack of the uplink it arrived on, as if the underlay had sent it: a
    // broadcast ARP or a multicast NA naming the underlay next hop's address
    // could rewrite this node's neighbour entry for it.
    return xdp_drop_ctx(ctx, STATS_L2_NO_FLOOD_DROP);
}

// Give an untagged decapsulated frame the 802.1Q tag of the circuit
// {oif, vlan_id} its destination MAC was learned on, as the frames from that
// circuit carry it. A frame with a tag of its own is sent as it is, and so
// is one whose circuit is no longer {oif, vlan_id} of this BD (the entry
// outlived it). The tag carries priority 0. Returns 1 to send the frame on,
// 0 when it could not be grown (dropped). Packet pointers are invalid
// afterwards.
static __always_inline int fdb_push_circuit_vlan(
    struct xdp_md *ctx,
    __u16 bd_id,
    __u32 oif,
    __u16 vlan_id)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end || xdp_eth_proto_is_vlan(eth->h_proto))
        return 1;
    struct headend_l2_key ck = { .ifindex = oif, .vlan_id = vlan_id };
    struct headend_entry *c = bpf_map_lookup_elem(&headend_l2_map, &ck);
    if (!c || c->bd_id != bd_id)
        return 1;

    __u8 macs[2 * ETH_ALEN];
    __builtin_memcpy(macs, eth, sizeof(macs));
    if (bpf_xdp_adjust_head(ctx, -(int)sizeof(struct vlan_hdr)))
        return 0;
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    // The EtherType stays where it was, behind the new tag.
    if (data + ETH_HLEN + sizeof(struct vlan_hdr) > data_end)
        return 0;
    __builtin_memcpy(data, macs, sizeof(macs));
    __be16 *tag = data + sizeof(macs);
    tag[0] = bpf_htons(ETH_P_8021Q);
    tag[1] = bpf_htons(vlan_id & 0x0fff);
    return 1;
}

// Send a frame to its local FDB port dst.oif, unless es leaves that port out
// (drop). A device es's table does not know is flooded to the ports left
// in, as for a miss. An untagged frame gets the tag of the entry's circuit
// (fdb_push_circuit_vlan).
static __always_inline int fdb_forward_local(
    struct xdp_md *ctx,
    __u16 bd_id,
    union fdb_forward dst,
    const struct dt2m_es *es)
{
    __u32 oif = dst.oif;
    if (es && es->t) {
        int v = bd_es_port_verdict(es->t, oif, es->masks);
        if (v == ES_RX_NOT_A_PORT) {
            int r = dt2m_es_flood(ctx, bd_id, es);
            if (r != DT2M_ES_FALLBACK)
                return r;
        } else if (v == ES_RX_SPLIT_HORIZON) {
            return xdp_drop_ctx(ctx, STATS_SPLIT_HORIZON_RX);
        } else if (v == ES_RX_NON_DF) {
            return xdp_drop_ctx(ctx, STATS_NON_DF_DROP);
        }
    }
    if (dst.vlan_id != 0 && !fdb_push_circuit_vlan(ctx, bd_id, oif, dst.vlan_id))
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    DEBUG_PRINT("FDB: hit local, redirect to ifindex %d\n", oif);
    return xdp_redirect_dev(ctx, oif);
}

// FDB-based L2 forwarding decision after decapsulation.
// Looks up destination MAC in fdb_map and returns the appropriate XDP action.
// es (End.DT2M only, NULL otherwise) names ports the frame must not reach.
//
// A group (broadcast or multicast) destination is never looked up and
// takes the miss path.
//
// Returns:
//   redirect to oif              on local FDB hit (fast path), unless es
//                                leaves out its port (drop); an untagged
//                                frame gets the tag of the entry's circuit
//   handed to tc                 on FDB miss or remote hit with es
//   devmap broadcast             on FDB miss or remote hit in an xdp-mode BD
//   redirect to bridge_ifindex   on FDB miss or remote hit (when bridge configured)
//   drop (L2_NO_FLOOD_DROP)      on FDB miss or remote hit with neither
static __always_inline int fdb_forward_l2(
    struct xdp_md *ctx,
    struct ethhdr *inner_eth,
    __u16 bd_id,
    __u32 bridge_ifindex,
    const struct dt2m_es *es,
    bool kept_local)
{
    // Flood group destinations. At DT2M a frame with identical MACs also
    // used to hit the remote row it had just learned. Keep flooding that
    // frame even when the sender check preserves the local row.
    if ((inner_eth->h_dest[0] & 0x01) ||
        (es && kept_local && !__builtin_memcmp(inner_eth->h_dest, inner_eth->h_source, ETH_ALEN)))
        return fdb_flood_l2(ctx, bd_id, bridge_ifindex, es);
    struct fdb_key dk = { .bd_id = bd_id };
    __builtin_memcpy(dk.mac, inner_eth->h_dest, ETH_ALEN);

    struct fdb_entry *fdb = bpf_map_lookup_elem(&fdb_map, &dk);
    if (!fdb)
        return fdb_flood_l2(ctx, bd_id, bridge_ifindex, es);
    union fdb_forward dst = fdb_read_forward(fdb);
    if (!dst.is_remote)
        return fdb_forward_local(ctx, bd_id, dst, es);
    return fdb_flood_l2(ctx, bd_id, bridge_ifindex, es);
}

// ========================================================================
// End.DT2 Implementations
// ========================================================================

#define DT2M_FILTER_CONTINUE (-1)

static __always_inline int dt2m_bum_filter(
    struct xdp_md *ctx, __u16 bd_id, struct in6_addr *outer_src, struct dt2m_es *es);

// End.DT2: Decapsulation with L2 table lookup (FDB) + remote MAC learning
// RFC 8986 Section 4.11
// Strips outer headers (Eth + IPv6 + SRH), learns inner src MAC as remote,
// then looks up dst MAC in fdb_map for fast-path forwarding. es: see
// fdb_forward_l2.
static __always_inline int end_dt2_srh(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_aux_entry *aux,
    __u16 l3_offset,
    struct dt2m_es *es)
{
    if (!aux) return XDP_DROP;

    // 1. SL must be 0 (see decap_and_fib_v4)
    if (srh->segments_left != 0)
        return xdp_drop_ctx(ctx, STATS_SEGMENTS_LEFT_DROP);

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

    // Check the SRH before the ES filter can charge a drop to a segment.
    int len = srv6_outer_len(ctx, srh, l3_offset);
    if (!len)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    if (es) {
        int act = dt2m_bum_filter(ctx, bd_id, &outer_src, es);
        if (act != DT2M_FILTER_CONTINUE)
            return act;
    }

    // 4. Strip outer headers (Eth + IPv6 + SRH)
    if (bpf_xdp_adjust_head(ctx, len)) {
        DEBUG_PRINT("End.DT2: failed to strip outer headers\n");
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    }

    // 5. Re-fetch pointers after adjust_head
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *inner_eth = data;
    if ((void *)(inner_eth + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    // 6. Remote MAC learning
    bool kept_local = false;
    if (bd_id != 0 && dt2m_es_learns(es)) {
        __u16 peer_idx = find_peer_index_by_src(bd_id, &outer_src, NULL);
        if (peer_idx != BD_PEER_INDEX_INVALID)
            kept_local = fdb_learn_remote_mac(inner_eth, bd_id, peer_idx, outer_src.s6_addr);
    }

    // 7. FDB forwarding decision
    return fdb_forward_l2(ctx, inner_eth, bd_id, bridge_ifindex, es, kept_local);
}

static __always_inline int process_end_dt2(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    return end_dt2_srh(ctx, ip6h, srh, aux, l3_offset, NULL);
}

// End.DT2 for Reduced SRH (no-SRH) single-segment packets.
// Same semantics as end_dt2_srh but strips only Eth + IPv6 (no SRH).
static __always_inline int end_dt2_nosrh(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    __u8 nexthdr,
    struct sid_aux_entry *aux,
    __u16 l3_offset,
    struct dt2m_es *es)
{
    if (!aux) return XDP_DROP;

    // 1. nexthdr must be IPPROTO_ETHERNET (see l2_nosrh_not_a_frame).
    if (nexthdr != IPPROTO_ETHERNET)
        return l2_nosrh_not_a_frame(ctx);

    __u16 bd_id = aux->l2.bd_id;
    __u32 bridge_ifindex = aux->l2.bridge_ifindex;

    if (es) {
        int act = dt2m_bum_filter(ctx, bd_id, &ip6h->saddr, es);
        if (act != DT2M_FILTER_CONTINUE)
            return act;
    }

    // 2. Resolve peer index BEFORE decap (ip6h->saddr is lost after adjust_head)
    struct bd_peer_reverse_key rk;
    __u16 peer_idx = BD_PEER_INDEX_INVALID;
    if (bd_id != 0)
        peer_idx = find_peer_index_by_src(bd_id, &ip6h->saddr, &rk);

    // 3. Strip outer Ethernet + IPv6 (no SRH to strip)
    if (srv6_decap_l2_nosrh(ctx, nexthdr, l3_offset) != 0)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    // 4. Re-fetch inner Ethernet header after adjust_head
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *inner_eth = data;
    if ((void *)(inner_eth + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    // 5. Remote MAC learning (if BD configured and peer was resolved)
    bool kept_local = false;
    if (bd_id != 0 && peer_idx != BD_PEER_INDEX_INVALID && dt2m_es_learns(es))
        kept_local = fdb_learn_remote_mac(inner_eth, bd_id, peer_idx, rk.src_addr);

    // 6. FDB forwarding decision
    return fdb_forward_l2(ctx, inner_eth, bd_id, bridge_ifindex, es, kept_local);
}

static __always_inline int process_end_dt2_nosrh(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    __u8 nexthdr,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    return end_dt2_nosrh(ctx, ip6h, nexthdr, aux, l3_offset, NULL);
}

// End.DT2M — RFC 8986 §4.12 with split horizon (RFC 7432 §8.3, by the
// sender's address; RFC 9252 §6.3) and DF filtering (RFC 7432 §8.5) per
// Ethernet Segment of the BD's ports (l2vpn/es_filter.h).
// TODO: the filter and find_peer_index_by_src both look up
// bd_peer_reverse_map for the same key; a follow-up can thread the entry
// through to save one BUM-path hash lookup.

// dt2m_bum_filter returns XDP_DROP (with stats) when the frame must reach
// no port of the BD, or DT2M_FILTER_CONTINUE (= -1) when the DT2 flow
// should run; es->t is then set when the frame must not reach some of the
// ports. A BD without a port on a segment has no DF check, and split
// horizon only by the sender's reverse entry, for the whole BD, as before
// the per-port verdicts. A BD whose ports are all on one segment takes that
// segment's verdict for the whole frame.
// Shared by the SRH and noSRH DT2M entrypoints.
static __always_inline int dt2m_bum_filter(
    struct xdp_md *ctx, __u16 bd_id, struct in6_addr *outer_src, struct dt2m_es *es)
{
    // Only a partial exclusion needs the masks, sender and fallback ESI
    // after decapsulation. Initialize those fields before returning a table.
    es->t = NULL;
    if (bd_id == 0)
        return DT2M_FILTER_CONTINUE;
    __u32 bd_id32 = bd_id;
    struct bd_local_esi_val *lv = bpf_map_lookup_elem(&bd_local_esi_map, &bd_id32);
    void *data_end = (void *)(long)ctx->data_end;
    void *data     = (void *)(long)ctx->data;
    __u64 pkt_len  = data_end - data;
    if (!lv || esi_is_zero(lv->esi)) {
        if (!es_rx_shares(bd_id, (const __u8 *)outer_src))
            return DT2M_FILTER_CONTINUE;
        STATS_INC(STATS_SPLIT_HORIZON_RX, pkt_len);
        return XDP_DROP;
    }
    __builtin_memcpy(es->sender.addr, outer_src, IPV6_ADDR_LEN);

    // The ESI starts at the aligned map value even though its type is packed.
    const __u8 *esi = __builtin_assume_aligned(lv->esi, 8);
    if (lv->flags & BD_LOCAL_ESI_MIXED) {
        struct bd_es_ports *t = bpf_map_lookup_elem(&bd_es_port_map, &bd_id32);
        if (t) {
            __u64 m = bd_es_masks(t, bd_id, &es->sender);
            if (!m)
                return DT2M_FILTER_CONTINUE;
            if (bd_es_all_left_out(t, m)) {
                STATS_INC(ES_MASK_SH(m) ? STATS_SPLIT_HORIZON_RX : STATS_NON_DF_DROP, pkt_len);
                return XDP_DROP;
            }
            es->t = t;
            es->masks = m;
            es->bd_esi = (struct bd_es_esi){};
            __builtin_memcpy(es->bd_esi.esi, esi, ESI_LEN);
            es->bd_esi.df_id = lv->df_id;
            return DT2M_FILTER_CONTINUE;
        }
        // The table is being replaced: the first segment's verdict.
    }

    int v = es_rx_verdict(esi, -1, bd_id, lv->df_id, es->sender.addr);
    if (v == ES_RX_SPLIT_HORIZON) {
        STATS_INC(STATS_SPLIT_HORIZON_RX, pkt_len);
        return XDP_DROP;
    }
    if (v == ES_RX_NON_DF) {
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
    struct dt2m_es es;
    return end_dt2_srh(ctx, ip6h, srh, aux, l3_offset, &es);
}

static __always_inline int process_end_dt2m_nosrh(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    __u8 nexthdr,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    struct dt2m_es es;
    return end_dt2_nosrh(ctx, ip6h, nexthdr, aux, l3_offset, &es);
}

#endif // SRV6_ENDPOINT_L2_H
