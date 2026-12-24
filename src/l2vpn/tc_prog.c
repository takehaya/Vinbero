// TC ingress entry point — BUM flooding for L2VPN, the hand-over of
// decapsulated packets whose next hop has no neighbour (core/decap_meta.h),
// and of redirects to devices that take no XDP redirect
// (core/xdp_redirect.h).
// Included from xdp_prog.c — not compiled standalone.
// Depends on l2vpn/tc_bum.h (must be included before this file).

#include "core/decap_meta.h"

// Send a redirect vinbero_main handed over (core/xdp_redirect.h) to
// ifindex, through the device's own transmit. The one bare bpf_redirect of
// this program: TC has no devmap bulk queue to keep consistent
// (pkg/bpf/tailcall_invariant_test.go).
static __always_inline int tc_send_handed_redirect(struct __sk_buff *skb, __u32 ifindex)
{
    STATS_INC(STATS_REDIRECT_TC_TX, skb->len);
    return bpf_redirect(ifindex, 0);
}

SEC("tc")
int vinbero_tc_ingress(struct __sk_buff *skb)
{
    // Mode 2: Encap — a clone Mode 1 made, on the copy device or back on
    // its source AC, with its request in cb[] (l2vpn/tc_bum.h)
    if (tc_cb_is_copy(skb)) {
        struct bd_peer_key pk = { .bd_id = (__u16)skb->cb[1], .index = (__u16)skb->cb[2] };
        struct headend_entry *pe = bpf_map_lookup_elem(&bd_peer_map, &pk);
        if (pe && pe->mode == SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED)
            return tc_do_single_pe_encap_red(skb, skb->cb[1], skb->cb[2]);
        return tc_do_single_pe_encap(skb, skb->cb[1], skb->cb[2]);
    }

    // A packet whose next hop has no neighbour entry, after a decap into a
    // VRF or on a configured adjacency: the XDP program handed over the
    // lookup's egress and next hop (core/decap_meta.h). The kernel resolves
    // the neighbour and sends it.
    struct decap_meta dm;
    if (tc_read_decap_meta(skb, &dm)) {
        // A redirect to a device that takes no XDP redirect
        // (core/xdp_redirect.h): the frame is final, send it as it is.
        if (dm.kind == DECAP_META_KIND_REDIRECT)
            return tc_send_handed_redirect(skb, dm.ifindex);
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

    return tc_dispatch_bum_clones(skb, vlan_id);
}
