// TC ingress entry point — BUM flooding for L2VPN, the hand-over of
// decapsulated packets whose next hop has no neighbour (core/decap_meta.h),
// of redirects to devices that take no XDP redirect
// (core/xdp_redirect.h), and of End.DT2M floods that leave out the ports of
// some Ethernet Segments (l2vpn/es_filter.h).
// Included from xdp_prog.c — not compiled standalone.
// Depends on l2vpn/tc_bum.h (must be included before this file).

#include "core/decap_meta.h"

// The VLAN tags in the packet in front of its EtherType, at most
// DECAP_META_MAX_TAGS.
static __always_inline __u8 tc_packet_vlan_tags(struct __sk_buff *skb)
{
    __u8 n = 0;
#pragma unroll
    for (int i = 0; i < DECAP_META_MAX_TAGS; i++) {
        __be16 proto;
        if (bpf_skb_load_bytes(skb, 12 + 4 * i, &proto, sizeof(proto)) || !tc_proto_is_vlan(proto))
            break;
        n++;
    }
    return n;
}

// Send a redirect vinbero_main handed over (core/xdp_redirect.h) to
// ifindex, through the device's own transmit. The one bare bpf_redirect of
// this program: TC has no devmap bulk queue to keep consistent
// (pkg/bpf/tailcall_invariant_test.go).
//
// The frame is the one XDP built, with tags VLAN tags of its own. Before tc
// the kernel moved its outer tag into skb->vlan_tci, which the transmit puts
// back. A tag there with all of the frame's own tags still in the packet is
// one the NIC took off the ingress frame before XDP (RX VLAN offload), which
// XDP did not see and did not pop: it would go out on the egress, so it is
// removed. Told apart up to DECAP_META_MAX_TAGS tags of the frame. A frame
// sent on as it arrived (DECAP_META_TAGS_KEEP) keeps the tag: it is the
// frame's own, as in a redirect of generic XDP.
static __always_inline bool tc_pop_offloaded_tag(struct __sk_buff *skb, __u8 tags)
{
    return skb->vlan_present && tags != DECAP_META_TAGS_KEEP && tc_packet_vlan_tags(skb) >= tags &&
           bpf_skb_vlan_pop(skb);
}

static __always_inline int tc_send_handed_redirect(struct __sk_buff *skb, __u32 ifindex, __u8 tags)
{
    if (tc_pop_offloaded_tag(skb, tags))
        return TC_ACT_SHOT;
    STATS_INC(STATS_REDIRECT_TC_TX, skb->len);
    return bpf_redirect(ifindex, 0);
}

// One port of tc_es_flood: a copy out of the port's device, as the frame
// arrived, unless sh or ndf leaves out the port's segment. A global
// function on purpose: the verifier checks it once, not once per port.
// The caller holds no packet pointer across the clone.
__noinline int tc_es_flood_port(struct __sk_buff *skb, const struct bd_es_port *p, __u64 m)
{
    if (!skb || !p)
        return 0;
    __u32 es = p->es;
    if (es < BD_ES_MAX_ESIS && ((ES_MASK_SH(m) >> es) & 1)) {
        STATS_INC(STATS_SPLIT_HORIZON_RX, skb->len);
        return 0;
    }
    if (es < BD_ES_MAX_ESIS && ((ES_MASK_NDF(m) >> es) & 1)) {
        STATS_INC(STATS_NON_DF_DROP, skb->len);
        return 0;
    }
    __u32 len = skb->len;
    if (bpf_clone_redirect(skb, p->ifindex, 0) == 0)
        STATS_INC(STATS_ES_FLOOD_TC_TX, len);
    return 0;
}

// A flood End.DT2M handed over because it must leave out the ports of some
// Ethernet Segments of its BD (l2vpn/es_filter.h): one copy to each port
// of the BD's table whose segment the sender's verdicts leave in, from the
// table and the verdicts as they are now. The frame is the decapsulated
// one; a tag in skb->vlan_tci that is not the frame's own (the uplink's,
// taken off by the NIC) is removed as for a handed-over redirect. A BD
// whose table went since sends nothing.
static __always_inline int tc_es_flood(struct __sk_buff *skb, const struct decap_meta *dm)
{
    __u32 bd_key = dm->ifindex;
    struct bd_es_ports *t = bpf_map_lookup_elem(&bd_es_port_map, &bd_key);
    if (!t)
        return TC_ACT_SHOT;
    if (tc_pop_offloaded_tag(skb, dm->tags))
        return TC_ACT_SHOT;
    struct es_sender sender;
    __builtin_memcpy(sender.addr, dm->nh.ipv6_nh, IPV6_ADDR_LEN);
    __u64 m = bd_es_masks(t, bd_key, &sender);
    __u32 n = t->nports;
    for (__u32 i = 0; i < BD_ES_MAX_PORTS; i++) {
        if (i >= n)
            break;
        tc_es_flood_port(skb, &t->port[i], m);
    }
    return TC_ACT_SHOT;
}

// Remove the tags in skb->vlan_tci from a packet bpf_redirect_neigh sends,
// which builds its Ethernet header anew: a tag there (the ingress frame's,
// moved out of the packet by the kernel or taken off by the NIC) would go
// out on the egress. A pop moves the next tag of the packet there, so a
// QinQ frame takes two. Returns false when one is left.
static __always_inline bool tc_pop_neigh_vlan_tags(struct __sk_buff *skb)
{
    if (skb->vlan_present && bpf_skb_vlan_pop(skb))
        return false;
    if (skb->vlan_present && bpf_skb_vlan_pop(skb))
        return false;
    return !skb->vlan_present;
}

// Mode 2: Encap — a clone Mode 1 made, with its request in cb[]
// (l2vpn/tc_bum.h). A request for a BD or slot that cannot be is dropped:
// the key fields are 16 bits wide, and a cut value would name another peer.
// So is one for a peer the flood does not send to (tc_bum_clone_slot): a
// request on an AC may be bytes a sender chose.
static __always_inline int tc_take_copy(struct __sk_buff *skb)
{
    __u32 bd_id = skb->cb[1];
    __u32 index = skb->cb[2];
    if (bd_id == 0 || bd_id > 0xffff || index >= MAX_BUM_NEXTHOPS)
        goto drop;
    struct bd_peer_key pk = { .bd_id = (__u16)bd_id, .index = (__u16)index };
    struct headend_entry *pe = bpf_map_lookup_elem(&bd_peer_map, &pk);
    if (!pe || (pe->flags & HEADEND_FLAG_FLOOD_EXCLUDE) || tc_peer_on_ac_segment(bd_id, index, skb->cb[4], skb->cb[3]))
        goto drop;
    if (pe->mode == SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED)
        return tc_do_single_pe_encap_red(skb, bd_id, index);
    return tc_do_single_pe_encap(skb, bd_id, index);

drop:
    STATS_INC(STATS_BUM_TC_COPY_DROP, skb->len);
    return TC_ACT_SHOT;
}

SEC("tc")
int vinbero_tc_ingress(struct __sk_buff *skb)
{
    // A copy on the copy device or back on its source AC.
    if (tc_cb_is_copy(skb))
        return tc_take_copy(skb);

    // A packet whose next hop has no neighbour entry, after a decap into a
    // VRF, on a configured adjacency or towards the gNB of End.M.GTP4.E /
    // End.M.GTP6.E: the XDP program handed over the lookup's egress and next
    // hop (core/decap_meta.h). The kernel resolves the neighbour and sends
    // it.
    struct decap_meta dm;
    if (tc_read_decap_meta(skb, &dm)) {
        tc_clear_decap_meta(skb);
        // A redirect to a device that takes no XDP redirect
        // (core/xdp_redirect.h): the frame is final, send it as it is.
        if (dm.kind == DECAP_META_KIND_REDIRECT)
            return tc_send_handed_redirect(skb, dm.ifindex, dm.tags);
        if (dm.kind == DECAP_META_KIND_ES_FLOOD)
            return tc_es_flood(skb, &dm);
        if (!tc_pop_neigh_vlan_tags(skb))
            return TC_ACT_SHOT;
        if (dm.kind == DECAP_META_KIND_ADJ)
            STATS_INC(STATS_ADJ_TC_NEIGH, skb->len);
        else
            STATS_INC(STATS_DECAP_TC_NEIGH, skb->len);
        return bpf_redirect_neigh(dm.ifindex, &dm.nh, sizeof(dm.nh), 0);
    }

    // Mode 1: Dispatch — XDP wrote BUM meta, clone for each PE
    __u16 vlan_id;
    if (!tc_read_bum_meta(skb, &vlan_id))
        return TC_ACT_OK;

    // A copy an earlier program of the layout before the copy device made
    // (TC_CB_ENCAP_MAGIC): it shares the BUM metadata of its frame, and is
    // on its source AC. Dispatched again, it would be flooded a second time.
    if (skb->cb[0] == TC_CB_ENCAP_MAGIC && skb->cb[3] == vlan_id && tc_cb_names_ac(skb)) {
        skb->cb[4] = skb->ifindex;
        return tc_take_copy(skb);
    }
    // A copy tc did not take, with either marker: in flight on the copy
    // device while it was unnamed, or a request that does not name its AC's
    // circuit (an AC deleted or moved to another BD while it was on its way,
    // or bytes a sender chose). It is not flooded again, nor given to the
    // stack of the device it is on.
    if (skb->cb[0] == TC_CB_COPY_MAGIC || skb->cb[0] == TC_CB_ENCAP_MAGIC) {
        STATS_INC(STATS_BUM_TC_COPY_DROP, skb->len);
        return TC_ACT_SHOT;
    }

    return tc_dispatch_bum_clones(skb, vlan_id);
}
