#ifndef TC_BUM_H
#define TC_BUM_H

#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "core/xdp_prog.h"
#include "core/xdp_map.h"
#include "core/srv6.h"
#include "core/srv6_fib.h"
#include "core/esi.h"
#include "core/xdp_stats.h"
#include "headend/srv6_headend.h"
#include "headend/srv6_headend_utils.h"
#include "l2vpn/bum_meta.h"
#include "l2vpn/bum_xdp.h"

// bd_id -> the flood slots that hold a bd_peer entry, bit i = slot i. The
// control plane sets a bit before it writes the slot's peer and clears it
// after the peer is gone (MapOperations), so the bits cover every flood
// peer; a bit whose peer is missing costs one lookup. The clone loop visits
// only these slots, so a BD with few peers does not pay for the empty ones.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1 << 16);
    __type(key, __u32);
    __type(value, __u32);
} bd_flood_slots_map SEC(".maps");

_Static_assert(MAX_BUM_NEXTHOPS <= 32, "bd_flood_slots_map holds a 32-bit slot set");

// The device every tc BUM copy is cloned into (index 0, an ifindex; 0 when
// there is none). The control plane makes it for this alone: a device with
// vinbero_tc_ingress on its tc ingress and no XDP program, so a copy goes
// from the source AC's tc program straight to the tc program that
// encapsulates it, without passing an XDP program again (pkg/vinbero,
// bum_copy_dev.go). With none, a copy is cloned back into its source AC's
// ingress, which is enough under native XDP only: generic XDP runs on the
// copy again, and by then the stack has moved the frame's VLAN tag out of
// the packet, so vinbero_main takes a copy from a tagged circuit for a frame
// of the port's untagged circuit.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
    __uint(map_flags, BPF_F_RDONLY_PROG);
} tc_bum_copy_dev_map SEC(".maps");

// A tc BUM copy carries its request in skb->cb[]: the magic (cb[0]), the BD
// (cb[1]), the flood slot (cb[2]), the circuit's VLAN as XDP read it (cb[3])
// and the source AC (cb[4]).
#define TC_CB_COPY_MAGIC 0x564E4243 // "VNBC"
// The layout before the copy device: the same fields but the source AC,
// and the copy back on its source AC. A program of that layout runs until a
// graceful restart replaces it, so its copies in flight then are taken, but
// only with the BUM metadata of the frame they were cloned from
// (vinbero_tc_ingress) and for the BD of the AC they are on
// (tc_cb_names_ac).
#define TC_CB_ENCAP_MAGIC BUM_META_MARKER

// Whether the request in skb->cb names the circuit of the AC skb is on:
// {skb->ifindex, cb[3]} is an AC of the BD in cb[1]. A request on an AC can
// be bytes the sender chose: the qdisc of a veth peer keeps its send time
// in cb[0] and cb[1] (fq takes it from SO_TXTIME). Held to the AC's own BD,
// such a request sends the frame to one peer of the BD it was sent into.
static __always_inline bool tc_cb_names_ac(const struct __sk_buff *skb)
{
    struct headend_l2_key k = { .ifindex = skb->ifindex, .vlan_id = (__u16)skb->cb[3] };
    if (skb->cb[3] > 0xffff)
        return false;
    struct headend_entry *l2 = bpf_map_lookup_elem(&headend_l2_map, &k);
    return headend_should_encaps_l2_any(l2) && l2->bd_id != 0 && l2->bd_id == skb->cb[1];
}

// Whether skb is a copy tc_dispatch_bum_clones made: it carries the magic
// and is on a device the copies are cloned into: the copy device, or the
// source AC that cb[4] names (without a copy device, or one named while the
// copy was on its way), for the AC's own circuit (tc_cb_names_ac). On any
// other device skb->cb is not this program's request: a qdisc or GRO of
// this node, or the stack of a veth peer, leaves its own bytes there, and a
// copy sent on from a node, this one or another, carries no magic (the
// encapsulation clears it before the redirect). Nothing but the copies
// reaches the copy device, whose peer is down. A copy in flight on the copy
// device while it is unnamed is not taken, and the device sends it nowhere.
static __always_inline bool tc_cb_is_copy(const struct __sk_buff *skb)
{
    if (skb->cb[0] != TC_CB_COPY_MAGIC)
        return false;
    if (skb->ifindex == skb->cb[4])
        return tc_cb_names_ac(skb);
    __u32 key = 0;
    __u32 *dev = bpf_map_lookup_elem(&tc_bum_copy_dev_map, &key);
    return dev && *dev && skb->ifindex == *dev;
}

// A tc BUM copy takes at most this many VLAN tags out of skb->vlan_tci into
// its inner frame: the circuit's tag and, in a QinQ frame, one inner tag. A
// frame with more is not copied.
#define TC_BUM_MAX_TAGS 2

// The VLAN tags of a frame, outermost first: TPID and TCI of each, in
// network byte order, as they go back into the inner frame.
struct tc_vlan_tags {
    __be16 hdr[2 * TC_BUM_MAX_TAGS];
    int n;
};

static __always_inline void tc_vlan_tags_add(struct tc_vlan_tags *t, __be16 proto, __u16 tci)
{
    if (t->n == 0) {
        t->hdr[0] = proto;
        t->hdr[1] = bpf_htons(tci);
        t->n = 1;
        return;
    }
    t->hdr[2] = proto;
    t->hdr[3] = bpf_htons(tci);
    t->n = 2;
}

static __always_inline bool tc_proto_is_vlan(__u32 proto)
{
    return proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD);
}

// Take a copy's VLAN tags out of skb->vlan_tci, so the outer SRv6 packet
// leaves untagged, and keep them for the inner frame. Before tc the stack
// moves the outer tag out of the packet into skb->vlan_tci (after generic
// and native XDP alike), unless the NIC already took it off before XDP (RX
// VLAN offload). bpf_skb_vlan_pop clears it and then moves the next tag,
// the inner tag of a QinQ frame, out of the packet in the same way, so that
// one is kept and popped as well. Each tag keeps its TPID and TCI (priority
// and DEI too), as the XDP paths carry the frame. That includes a priority
// tag (VID 0), which XDP reads as the untagged circuit's frame, and a tag
// the NIC took off, which XDP did not see.
//
// When nothing is in skb->vlan_tci, the frame still has its tags in the
// packet, where they stay, or has none, and then the circuit's tag is
// written from vlan_id, the circuit's VLAN as XDP read it.
// Returns -1 when a pop fails or would leave a third tag in skb->vlan_tci,
// where it would go out on the SRv6 packet.
static __always_inline int tc_take_vlan_tags(
    struct __sk_buff *skb,
    __u16 vlan_id,
    struct tc_vlan_tags *t)
{
    t->n = 0;
    if (!skb->vlan_present) {
        if (vlan_id > 0 && !tc_proto_is_vlan(skb->protocol))
            tc_vlan_tags_add(t, bpf_htons(ETH_P_8021Q), vlan_id);
        return 0;
    }
    tc_vlan_tags_add(t, (__be16)skb->vlan_proto, (__u16)skb->vlan_tci);
    if (bpf_skb_vlan_pop(skb))
        return -1;
    if (!skb->vlan_present)
        return 0;

    // The pop moved the next tag out of the packet.
    tc_vlan_tags_add(t, (__be16)skb->vlan_proto, (__u16)skb->vlan_tci);
    if (bpf_skb_vlan_pop(skb))
        return -1;
    if (skb->vlan_present)
        return -1;
    return 0;
}

// Write the kept tags back into the inner frame after encapsulation, between
// its source MAC and its EtherType.
//
// Layout after bpf_skb_change_head(new_headers_len + 4 * n):
//   [outer headers][4 * n byte gap][dst MAC][src MAC][ethertype][payload]
// After the tags are written:
//   [outer headers][dst MAC][src MAC][TPID][TCI]...[ethertype][payload]
static __always_inline int tc_restore_vlan_tags(
    struct __sk_buff *skb,
    int inner_off,
    const struct tc_vlan_tags *t)
{
    if (t->n == 0)
        return 0;
    int gap = t->n == 1 ? 4 : 8;
    __u8 mac_buf[12];
    if (bpf_skb_load_bytes(skb, inner_off + gap, mac_buf, 12))
        return -1;
    if (bpf_skb_store_bytes(skb, inner_off, mac_buf, 12, 0))
        return -1;
    if (t->n == 1)
        return bpf_skb_store_bytes(skb, inner_off + 12, t->hdr, 4, 0) ? -1 : 0;
    return bpf_skb_store_bytes(skb, inner_off + 12, t->hdr, 8, 0) ? -1 : 0;
}

// TC FIB lookup of a copy's outer header on its source AC (src_if), with
// the AC's ingress VRF, and update Ethernet header.
static __always_inline int tc_srv6_fib_lookup_and_update(
    struct __sk_buff *skb,
    struct ipv6hdr *ip6h,
    struct ethhdr *eth,
    __u32 *out_ifindex,
    __u32 src_if,
    __u32 vrf_id)
{
    if (srv6_fib_lookup_outer(skb, ip6h, eth, out_ifindex, src_if, vrf_id) != FIB_RESULT_REDIRECT)
        return -1;
    return 0;
}

static __always_inline int tc_compute_pe_srh_len(
    const struct headend_entry *entry,
    bool reduced,
    bool *out_no_srh,
    int *out_reduced_count,
    int *out_srh_len)
{
    bool no_srh = reduced && (entry->num_segments == 1);
    *out_no_srh = no_srh;
    *out_reduced_count = 0;
    *out_srh_len = 0;
    if (no_srh)
        return 0;

    if (reduced) {
        int reduced_count = entry->num_segments - 1;
        if (reduced_count < 1 || reduced_count > MAX_SEGMENTS - 1)
            return -1;
        *out_reduced_count = reduced_count;
        *out_srh_len = 8 + (16 * reduced_count);
    } else {
        *out_srh_len = 8 + (16 * entry->num_segments);
    }
    return 0;
}

static __always_inline int tc_write_pe_srh(
    struct ipv6_sr_hdr *srh,
    void *data_end,
    struct headend_entry *entry,
    int srh_len,
    int reduced_count,
    bool reduced)
{
    if ((void *)srh + 8 > data_end)
        return -1;
    // srh_len is bounded where it is computed, but the compiler may
    // keep it in a stack slot as an unbounded 64-bit value, which the
    // 6.6 verifier then refuses to add to a packet pointer. Check it
    // again where it is used; the barrier keeps the check.
    asm volatile("" : "+r"(srh_len));
    if (srh_len < 8 || srh_len > 8 + 16 * MAX_SEGMENTS)
        return -1;
    if ((void *)srh + 8 + srh_len - 8 > data_end)
        return -1;

    srh->nexthdr = IPPROTO_ETHERNET;
    srh->hdrlen = (srh_len >> 3) - 1;
    srh->type = IPV6_SRCRT_TYPE_4;
    srh->flags = 0;
    srh->tag = 0;

    void *srh_segments = (void *)srh + 8;
    if (reduced) {
        // RFC 8986 reduced SRH: the first segment is only in the DA, so
        // Segments Left is one past the Last Entry, as on the XDP paths.
        srh->segments_left = reduced_count;
        srh->first_segment = reduced_count - 1;
        return copy_segments_to_srh_reduced(srh_segments, data_end, entry->segments, entry->num_segments);
    }
    srh->segments_left = entry->num_segments - 1;
    srh->first_segment = entry->num_segments - 1;
    return copy_segments_to_srh(srh_segments, data_end, entry->segments, entry->num_segments);
}

// Unified Mode 2 encap: single clone for one PE, then redirect.
// Handles both full SRH (reduced=false) and reduced SRH (reduced=true).
// Uses bpf_skb_change_head (no skb->protocol restriction).
//
// VLAN tags: the stack has moved the frame's tags out of the packet into
// skb->vlan_tci (tc_take_vlan_tags). They are written back into the inner
// frame, so the decap side (End.DT2) delivers the frame with the tags it
// arrived with, and the outer packet leaves untagged.
static __noinline int tc_do_single_pe_encap_impl(
    struct __sk_buff *skb,
    __u32 cb_bd_id,
    __u32 cb_pe_index,
    bool reduced)
{
    // A copy can still arrive aggregated (e.g. GSO before generic XDP).
    // Segmentation after change_head would repeat the whole aggregate's
    // IPv6 Payload Length on every segment. Drop only this remote copy.
    if (skb->gso_size)
        goto drop;

    __u16 vlan_id = (__u16)skb->cb[3];
    // The copy is on the copy device (tc_bum_copy_dev_map) or back on its
    // source AC; cb[4] names the AC either way.
    __u32 src_if = skb->cb[4];
    // The source AC's ingress VRF, resolved as the front door did for the
    // frame: the AC with the frame's VLAN.
    __u32 vrf_id;
    ingress_vrf_lookup(src_if, vlan_id, &vrf_id);

    struct bd_peer_key pk = { .bd_id = (__u16)cb_bd_id, .index = (__u16)cb_pe_index };
    struct headend_entry *entry = bpf_map_lookup_elem(&bd_peer_map, &pk);
    if (!entry || entry->num_segments < 1 || entry->num_segments > MAX_SEGMENTS)
        goto drop;

    struct tc_vlan_tags tags;
    if (tc_take_vlan_tags(skb, vlan_id, &tags) != 0)
        goto drop;

    int vlan_extra = tags.n == 1 ? 4 : (tags.n == 2 ? 8 : 0);
    __u16 l2_frame_len = (__u16)(skb->len) + (__u16)vlan_extra;

    bool no_srh = false;
    int srh_len = 0;
    int reduced_count = 0;
    if (tc_compute_pe_srh_len(entry, reduced, &no_srh, &reduced_count, &srh_len) != 0)
        goto drop;

    int new_headers_len = (int)sizeof(struct ethhdr) + (int)sizeof(struct ipv6hdr) + srh_len;

    if (bpf_skb_change_head(skb, new_headers_len + vlan_extra, 0))
        goto drop;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    // Outer Ethernet
    struct ethhdr *new_eth = data;
    if ((void *)(new_eth + 1) > data_end)
        goto drop;

    __builtin_memset(new_eth->h_dest, 0, ETH_ALEN);
    __builtin_memset(new_eth->h_source, 0, ETH_ALEN);
    new_eth->h_proto = bpf_htons(ETH_P_IPV6);

    // Outer IPv6
    struct ipv6hdr *outer_ip6h = (struct ipv6hdr *)(new_eth + 1);
    if ((void *)(outer_ip6h + 1) > data_end)
        goto drop;

    if (no_srh) {
        build_outer_ipv6(outer_ip6h, IPPROTO_ETHERNET, l2_frame_len,
                         entry->src_addr, &entry->segments[0],
                         0 /* L2 dispatch does not hash; label 0 */);
    } else {
        build_outer_ipv6(outer_ip6h, IPPROTO_ROUTING, srh_len + l2_frame_len,
                         entry->src_addr, &entry->segments[0],
                         0 /* L2 dispatch does not hash; label 0 */);
        struct ipv6_sr_hdr *srh = (struct ipv6_sr_hdr *)(outer_ip6h + 1);
        if (tc_write_pe_srh(srh, data_end, entry, srh_len, reduced_count, reduced) != 0)
            goto drop;
    }

    // FIB lookup for next-hop MAC
    __u32 ifindex;
    if (tc_srv6_fib_lookup_and_update(skb, outer_ip6h, new_eth, &ifindex, src_if, vrf_id) != 0)
        goto drop;

    if (tc_restore_vlan_tags(skb, new_headers_len, &tags) != 0)
        goto drop;

    // The copy leaves without the request: through a veth, skb->cb reaches
    // the peer's tc program as it is.
    skb->cb[0] = 0;
    return bpf_redirect(ifindex, 0);

drop:
    STATS_INC(STATS_BUM_TC_COPY_DROP, skb->len);
    return TC_ACT_SHOT;
}

static __noinline int tc_do_single_pe_encap(
    struct __sk_buff *skb, __u32 cb_bd_id, __u32 cb_pe_index)
{
    return tc_do_single_pe_encap_impl(skb, cb_bd_id, cb_pe_index, false);
}

static __noinline int tc_do_single_pe_encap_red(
    struct __sk_buff *skb, __u32 cb_bd_id, __u32 cb_pe_index)
{
    return tc_do_single_pe_encap_impl(skb, cb_bd_id, cb_pe_index, true);
}

// Whether the peer in slot index of bd_id is on the Ethernet Segment of the
// AC {ifindex, vlan}: RFC 9252 split horizon, as tc_bum_clone_slot checks
// it.
static __always_inline bool tc_peer_on_ac_segment(__u32 bd_id, __u32 index, __u32 ifindex, __u32 vlan)
{
    struct headend_l2_key k = { .ifindex = ifindex, .vlan_id = (__u16)vlan };
    struct headend_l2_ext_val *src = bpf_map_lookup_elem(&headend_l2_ext_map, &k);
    if (!src || esi_is_zero(src->esi))
        return false;
    struct bd_peer_l2_ext_key ek = { .bd_id = (__u16)bd_id, .index = (__u16)index };
    struct bd_peer_l2_ext_val *pe = bpf_map_lookup_elem(&bd_peer_l2_ext_map, &ek);
    return pe && esi_equal(pe->esi, src->esi);
}

// One flood slot of tc_dispatch_bum_clones: clone the frame to the slot's
// peer unless it is missing, HEADEND_FLAG_FLOOD_EXCLUDE, or on the source AC's Ethernet
// Segment (src_ext, NULL when the AC has none), into the ingress of
// copy_if. The caller has written the request's other fields into cb[]. A
// global function on purpose: the verifier checks it once, not once per
// slot of the loop. The caller holds no packet pointer across the clone.
__noinline int tc_bum_clone_slot(struct __sk_buff *skb, __u32 bd_id, __u32 index, __u32 copy_if,
                                 const struct headend_l2_ext_val *src_ext)
{
    if (!skb)
        return 0;
    struct bd_peer_key key = { .bd_id = (__u16)bd_id, .index = (__u16)index };
    struct headend_entry *peer = bpf_map_lookup_elem(&bd_peer_map, &key);
    if (!peer)
        return 0; // Slot may be empty due to deletion

    // RT2 installs the unicast End.DT2U peer with HEADEND_FLAG_FLOOD_EXCLUDE set: it is a
    // known-unicast forwarding target, not a BUM flood destination. The RT3
    // End.DT2M peer (and manually-created peers) leave it 0 and are flooded.
    if (peer->flags & HEADEND_FLAG_FLOOD_EXCLUDE)
        return 0;

    if (src_ext) {
        struct bd_peer_l2_ext_key ext_key = { .bd_id = (__u16)bd_id, .index = (__u16)index };
        struct bd_peer_l2_ext_val *peer_ext = bpf_map_lookup_elem(&bd_peer_l2_ext_map, &ext_key);
        if (peer_ext && esi_equal(peer_ext->esi, src_ext->esi)) {
            STATS_INC(STATS_SPLIT_HORIZON_TX, skb->len);
            DEBUG_PRINT("TC dispatch: split-horizon skip peer=%d\n", index);
            return 0;
        }
    }

    skb->cb[0] = TC_CB_COPY_MAGIC;
    skb->cb[2] = index;
    // The clone goes through the CPU's backlog (netif_rx): with many peers
    // a burst can fill it (netdev_max_backlog), and the kernel drops the
    // clone and reports it here.
    __u32 len = skb->len;
    long clone_ret = bpf_clone_redirect(skb, copy_if, BPF_F_INGRESS);
    if (clone_ret != 0)
        STATS_INC(STATS_BUM_TC_CLONE_FAIL, len);
    DEBUG_PRINT("TC dispatch: clone pe=%d ret=%ld\n", index, clone_ret);
    return 0;
}

// Mode 1: one clone per remote PE in the BD, into the copy device
// (tc_bum_copy_dev_map), or back into the source AC without one. RFC 9252
// split-horizon: if the source AC's ESI matches a peer's ESI, the peer is on
// the same Ethernet Segment and would re-flood to the shared CE — skip it.
static __noinline int tc_dispatch_bum_clones(
    struct __sk_buff *skb,
    __u16 vlan_id)
{
    struct headend_l2_key l2_key = {
        .ifindex = skb->ifindex,
        .vlan_id = vlan_id,
    };
    struct headend_entry *l2 = bpf_map_lookup_elem(&headend_l2_map, &l2_key);
    if (!headend_should_encaps_l2_any(l2) || l2->bd_id == 0)
        return TC_ACT_OK;

    __u16 bd_id = l2->bd_id;
    DEBUG_PRINT("TC dispatch: bd_id=%d\n", bd_id);

    // An xdp-mode BD on the tc path. Counted here, on the frame XDP marked,
    // not in XDP: without the copy device, in generic XDP the clones below
    // pass through the XDP program again.
    // The bytes are the frame's length on the wire, as XDP counts it: by
    // now the stack has moved a VLAN tag out of the packet.
    if (bum_bd_mode(bd_id) != BUM_MODE_TC)
        STATS_INC(STATS_BUM_XDP_FALLBACK, skb->len + (skb->vlan_present ? 4 : 0));

    // Resolve source AC's ESI once, out of the per-peer loop.
    struct headend_l2_ext_val *src_ext = bpf_map_lookup_elem(&headend_l2_ext_map, &l2_key);
    bool src_esi_set = src_ext && !esi_is_zero(src_ext->esi);

    __u32 bd_key = bd_id;
    __u32 *slotsp = bpf_map_lookup_elem(&bd_flood_slots_map, &bd_key);
    __u32 slots = slotsp ? *slotsp : 0;

    __u32 dev_key = 0;
    __u32 *copy_devp = bpf_map_lookup_elem(&tc_bum_copy_dev_map, &dev_key);
    __u32 copy_if = copy_devp && *copy_devp ? *copy_devp : skb->ifindex;

    skb->cb[1] = bd_id;
    skb->cb[3] = vlan_id;
    skb->cb[4] = skb->ifindex;
    for (__u32 i = 0; i < MAX_BUM_NEXTHOPS; i++) {
        if (!(slots >> i))
            break;
        if (slots & (1u << i))
            tc_bum_clone_slot(skb, bd_id, i, copy_if, src_esi_set ? src_ext : NULL);
    }

    // Clear cb so the original packet doesn't trigger Mode 2
    skb->cb[0] = 0;

    // Original frame continues to bridge for local flood
    return TC_ACT_OK;
}

#endif // TC_BUM_H
