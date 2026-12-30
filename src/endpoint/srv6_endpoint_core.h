#ifndef SRV6_ENDPOINT_CORE_H
#define SRV6_ENDPOINT_CORE_H

#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>

#include "core/xdp_prog.h"
#include "core/srv6.h"
#include "core/decap_fib.h"
#include "headend/srv6_headend_utils.h"
#include "core/srv6_fib.h"
#include "endpoint/srv6_decaps.h"
#include "core/xdp_stats.h"
#include "core/xdp_redirect.h"

// Pick the VRF ifindex from aux->l3vrf, falling back to the ingress
// interface when aux is absent or carries a zero ifindex (e.g. End.T
// without a configured VRF). A VRF device carries SRV6_FIB_VRF_DEV.
static __always_inline __u32 aux_vrf_or_ingress_ifindex(
    struct sid_aux_entry *aux,
    struct xdp_md *ctx)
{
    if (!aux || !aux->l3vrf.vrf_ifindex)
        return ctx->ingress_ifindex;
    return aux->l3vrf.vrf_ifindex | (aux->l3vrf.vrf_device ? SRV6_FIB_VRF_DEV : 0);
}

// Endpoint processing context - shared by all endpoint functions
struct endpoint_ctx {
    struct xdp_md *ctx;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    struct sid_function_entry *entry;
    void *data_end;
    __u8 segments_left;
    __u8 new_sl;
    __u16 l3_offset;  // distance from packet start to IPv6 header (14/18/22)
};

// Whether an SRH (a Routing header of type 4) directly follows ip6h, which
// must be bounds-checked for a struct ipv6hdr.
static __always_inline int ipv6_srh_follows(const struct ipv6hdr *ip6h, const void *data_end)
{
    const struct ipv6_sr_hdr *srh = (const struct ipv6_sr_hdr *)(ip6h + 1);
    return ip6h->nexthdr == IPPROTO_ROUTING && (const void *)(srh + 1) <= data_end &&
           srh->type == IPV6_SRCRT_TYPE_4;
}

// An IPv4 or IPv6 payload behind the IPv6 header, without an SRH, at an L2
// SID (End.DX2, End.DX2V, End.DT2, End.DT2M), which takes an Ethernet frame only
// (nosrh_dispatchable admits the tunnel payloads to its slot). The kernel
// gets it when it is for this node, as RFC 8986 Sec.4.1.1 lets local
// configuration process an upper-layer header: a tunnel device of the
// kernel's own with the SID as its address, say. When the kernel would
// forward it instead, unchanged towards the route covering the SID, it is
// dropped as DECAP_PROTO_DROP, as an SRH with such a payload is.
static __always_inline int l2_nosrh_not_a_frame(struct xdp_md *ctx, __u16 l3_offset)
{
    return srv6_fib_kernel_verdict(ctx, l3_offset, 0, STATS_DECAP_PROTO_DROP);
}

// The SRH starts at the IPv6 payload. Even if the next segment is
// readable, the rest of the SRH (including TLVs) must fit both bounds.
static __always_inline int srh_fits_packet(const struct ipv6hdr *ip6h,
                                           const struct ipv6_sr_hdr *srh,
                                           const void *data_end)
{
    __u32 len = sizeof(*srh) + ((__u32)srh->hdrlen << 3);
    return len <= bpf_ntohs(ip6h->payload_len) && (const void *)srh + len <= data_end;
}

// The SID has no segment left to advance and leaves the packet intact.
// nh is the Next Header of the spent SRH, or of IPv6 without an SRH.
// A tunnel payload (IPv4, IPv6, Ethernet) without the USD flavor, or an
// Ethernet frame, which USD does not take, is treated as at an L2 SID
// (l2_nosrh_not_a_frame): the kernel gets it when it is for this node, and
// it is dropped as DECAP_PROTO_DROP when the kernel would forward it
// unchanged towards the route covering the SID. Any other upper-layer header
// goes to the kernel (RFC 8986 Sec.4.1.1).
static __always_inline int endpoint_not_decapsulated(struct xdp_md *ctx, __u8 nh,
                                                      __u16 l3_offset)
{
    if (nh == IPPROTO_IPIP || nh == IPPROTO_IPV6 || nh == IPPROTO_ETHERNET)
        return srv6_fib_kernel_verdict(ctx, l3_offset, 0, STATS_DECAP_PROTO_DROP);
    return XDP_PASS;
}

// Initialize endpoint context and perform common SL checks
// Returns:
//   0: Success, context initialized
//  -1: SL=0, pass to upper layer (not an error)
//  -2: Invalid SL, should drop
static __always_inline int endpoint_init(
    struct endpoint_ctx *ectx,
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    __u16 l3_offset)
{
    ectx->ctx = ctx;
    ectx->ip6h = ip6h;
    ectx->srh = srh;
    ectx->entry = entry;
    ectx->data_end = (void *)(long)ctx->data_end;
    ectx->segments_left = srh->segments_left;
    ectx->l3_offset = l3_offset;

    // RFC 8986: If SL=0, pass to upper layer
    if (ectx->segments_left == 0) {
        return -1;
    }

    // Decrement SL
    ectx->new_sl = ectx->segments_left - 1;

    // The received list is bounded by the SRH, not by the number of
    // segments that fit in a locally configured headend policy.
    if (!srh_has_segment(srh, ectx->new_sl) || !srh_fits_packet(ip6h, srh, ectx->data_end)) {
        return -2;
    }

    return 0;
}

// Update Destination Address with Segment List[new_sl]
// Common operation for End, End.X, End.T, etc.
static __always_inline int endpoint_update_da(struct endpoint_ctx *ectx)
{
    void *seg_base = (void *)ectx->srh + 8;
    if (copy_segment_by_index(&ectx->ip6h->daddr, seg_base, ectx->data_end, ectx->new_sl) != 0) {
        return -1;
    }
    ectx->srh->segments_left = ectx->new_sl;
    return 0;
}

// Core FIB lookup + redirect with explicit dst address
// Re-derives all packet pointers from ctx->data (safe after bpf_xdp_adjust_head)
static __always_inline int endpoint_fib_redirect_core(struct endpoint_ctx *ectx, void *dst, __u32 fib_ifindex)
{
    void *data = (void *)(long)ectx->ctx->data;
    void *data_end = (void *)(long)ectx->ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)eth + sizeof(*eth) > data_end) {
        return XDP_DROP;
    }

    struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + ectx->l3_offset);
    if ((void *)(ip6h + 1) > data_end) {
        return XDP_DROP;
    }

    __u32 ifindex;
    int fib_result = srv6_fib_lookup_v6_core(ectx->ctx, ip6h, eth, &ifindex, dst, fib_ifindex);

    switch (fib_result) {
    case FIB_RESULT_REDIRECT:
        return xdp_redirect_dev_l3(ectx->ctx, ifindex, ectx->l3_offset);
    case FIB_RESULT_DROP:
        return XDP_DROP;
    default:
        // Unresolved or unrouted: hand the packet to the kernel only when
        // the lookup ran in the ingress context, where the kernel repeats
        // the same decision (and resolves the neighbour on NO_NEIGH). A
        // VRF-bound lookup (End.T/uT) is one the kernel would not repeat
        // for a packet that arrived on a non-VRF interface, so it fails
        // closed instead of escaping the table binding.
        //
        // Classic End.X (dst is its adjacency) is the exception the kernel
        // does not repeat: it routes the packet by the DA, the next
        // segment, not via the adjacency, and never resolves the
        // adjacency. Kept, because the DA's route delivers those packets;
        // a known difference from the kernel's own End.X, which drops them
        // or resolves the adjacency (docs/design/ja/forwarding_model.md).
        if (fib_ifindex != ectx->ctx->ingress_ifindex)
            return XDP_DROP;
        return XDP_PASS;
    }
}

// FIB lookup on ip6h->daddr (for End, End.T)
static __always_inline int endpoint_fib_redirect(struct endpoint_ctx *ectx, __u32 fib_ifindex)
{
    void *data = (void *)(long)ectx->ctx->data;
    void *data_end = (void *)(long)ectx->ctx->data_end;
    struct ipv6hdr *ip6h = (void *)data + ectx->l3_offset;
    if ((void *)(ip6h + 1) > data_end) {
        return XDP_DROP;
    }
    return endpoint_fib_redirect_core(ectx, &ip6h->daddr, fib_ifindex);
}

// FIB lookup on explicit nexthop (for End.X)
static __always_inline int endpoint_fib_redirect_nexthop(struct endpoint_ctx *ectx, void *nexthop)
{
    return endpoint_fib_redirect_core(ectx, nexthop, ectx->ctx->ingress_ifindex);
}

// ========================================================================
// SRv6 Flavor Helpers (PSP, USP, USD)
// ========================================================================

// The headers endpoint_strip_srh_len puts back after the strip.
struct strip_saved {
    struct ethhdr eth;
    __u32 vlan[2];
    struct ipv6hdr ip6h;
};

// Strip SRH from packet, preserving Ethernet + IPv6 headers
//   1. Save Eth + IPv6 header to stack
//   2. Shorten the frame by the SRH's length via adjust_head(+)
//   3. Write the saved headers back, with updated nexthdr/payload_len
// The frame is never shortened by more than the SRH: bpf_xdp_adjust_head
// refuses to leave less than an Ethernet header, which a short upper-layer
// payload (an 8-byte UDP header) alone would be.
//
// Before: [Eth(14)][IPv6(40)][SRH][Upper Layer]
// After:  [Eth(14)][IPv6(40)][Upper Layer]
//
// Returns: 0 on success, -1 on failure
// Note: After success, caller must re-fetch all pointers from ctx->data
//
// inner_nexthdr and srh_len are the SRH's next header and its length in
// bytes; saved is room on the caller's stack, for one that has several
// copies of the strip (endpoint_pop_spent_srh).
static __always_inline int endpoint_strip_srh_len(
    struct xdp_md *ctx, __u16 l3_off, __u8 inner_nexthdr, __u32 srh_len,
    struct strip_saved *saved)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    // The barrier keeps the checks below in the program. A caller that has
    // checked the IPv6 header at a variable offset from data makes them
    // redundant to clang, but not to the verifier, to which such a check
    // proves nothing about data itself.
    asm volatile("" : "+r"(data));

    // At a constant offset the IPv6 bound also proves the Ethernet
    // header fits. Variable offsets need a separate proof for data.
    struct ethhdr *eth = data;
    if (!__builtin_constant_p(l3_off) && (void *)(eth + 1) > data_end)
        return -1;

    struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + l3_off);
    if ((void *)(ip6h + 1) > data_end)
        return -1;

    // Save Eth header (always 14 bytes)
    __builtin_memcpy(&saved->eth, eth, sizeof(saved->eth));

    // Save VLAN tag(s) between Eth and IPv6 (0, 4, or 8 bytes)
    save_vlan_tags(saved->vlan, data, data_end, l3_off);

    // Save IPv6 header
    __builtin_memcpy(&saved->ip6h, ip6h, sizeof(saved->ip6h));

    if (bpf_ntohs(saved->ip6h.payload_len) < srh_len)
        return -1; // the packet ends inside the SRH
    if (bpf_xdp_adjust_head(ctx, srh_len))
        return -1;

    // Re-fetch pointers
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;

    eth = data;
    if (!__builtin_constant_p(l3_off) && (void *)(eth + 1) > data_end)
        return -1;

    ip6h = (struct ipv6hdr *)(data + l3_off);
    if ((void *)(ip6h + 1) > data_end)
        return -1;

    // Restore Eth header
    __builtin_memcpy(eth, &saved->eth, sizeof(saved->eth));

    // Restore VLAN tag(s)
    if (restore_vlan_tags(saved->vlan, (void *)eth, data_end, l3_off) != 0)
        return -1;

    // Restore IPv6 header with updated nexthdr and payload_len
    __builtin_memcpy(ip6h, &saved->ip6h, sizeof(saved->ip6h));
    ip6h->nexthdr = inner_nexthdr;
    ip6h->payload_len = bpf_htons(bpf_ntohs(ip6h->payload_len) - srh_len);

    return 0;
}

static __always_inline int endpoint_strip_srh(struct endpoint_ctx *ectx)
{
    struct strip_saved saved;
    return endpoint_strip_srh_len(ectx->ctx, ectx->l3_offset, ectx->srh->nexthdr,
                                  8 + ((__u32)ectx->srh->hdrlen << 3), &saved);
}

// endpoint_strip_srh with a locally built context, for callers outside
// the endpoint_common_processing pipeline. Only the fields
// endpoint_strip_srh reads are meaningful; keep this the single place
// that knows which those are.
static __always_inline int endpoint_strip_srh_at(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    __u16 l3_offset)
{
    struct endpoint_ctx ectx;
    ectx.ctx = ctx;
    ectx.ip6h = ip6h;
    ectx.srh = srh;
    ectx.entry = entry;
    ectx.data_end = (void *)(long)ctx->data_end;
    ectx.l3_offset = l3_offset;
    return endpoint_strip_srh(&ectx);
}

// A spent SRH (Segments Left 0) with another SRH behind it: one that a
// policy inserted (End.B6.Insert, H.Insert) and whose last segment's node
// did not pop (no PSP). With Segments Left 0, RFC 8986 Sec.4.1 (S02) goes on
// to the next header: the SRH the policy was inserted in front of, which
// the SID of the DA serves. The spent SRH is popped, as USP would pop it,
// so that every behavior finds that SRH right behind the IPv6 header. One
// is popped; a spent SRH behind it is left to the behavior. The C-SID
// behaviors (uN, uA, uT, uB6, REPLACE-CSID) are not served this way: at Segments
// Left 0 their DA can still hold segments of the list. Nor is a plugin's
// slot (END_BPF and the slots at ENDPOINT_PLUGIN_BASE), which reads the
// packet as it arrived.
//
// Returns 0 when the packet is ready for the SID's behavior, popped or not,
// and -1 when the pop failed (drop it, as SRH_INVALID_DROP). Pointers into
// the packet are stale after a pop. unused: see srv6_fib_kernel_verdict.
static __noinline __attribute__((unused)) int endpoint_pop_spent_srh(
    struct xdp_md *ctx, __u16 l3_offset, const struct sid_function_entry *entry)
{
    __u8 action = entry->action;
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (action >= SRV6_LOCAL_ACTION_END_UN || action == SRV6_LOCAL_ACTION_END_BPF)
        return 0;
    if (l3_offset > 22)
        return 0;
    struct ipv6hdr *ip6h = data + l3_offset;
    struct ipv6_sr_hdr *srh = (struct ipv6_sr_hdr *)(ip6h + 1);
    if ((void *)srh + 8 > data_end || ip6h->nexthdr != IPPROTO_ROUTING)
        return 0;
    if (srh->type != IPV6_SRCRT_TYPE_4 || srh->segments_left != 0 ||
        srh->nexthdr != IPPROTO_ROUTING)
        return 0;
    if (action == SRV6_LOCAL_ACTION_END_B6_ENCAPS && (entry->flavor & B6_CSID_FLAG))
        return 0;
    __u32 len = 8 + ((__u32)srh->hdrlen << 3);
    struct ipv6_sr_hdr *next = (void *)srh + len;
    if ((void *)next + 8 > data_end || next->type != IPV6_SRCRT_TYPE_4)
        return 0;
    // One call per offset (0, 1 or 2 VLAN tags), as CALL_WITH_CONST_L3 does:
    // a caller may hold l3_offset as a variable (End.AM's return path), and
    // the verifier cannot follow the strip with one.
    struct strip_saved saved;
    if (l3_offset == ETH_HLEN + 4)
        return endpoint_strip_srh_len(ctx, ETH_HLEN + 4, IPPROTO_ROUTING, len, &saved);
    if (l3_offset == ETH_HLEN + 8)
        return endpoint_strip_srh_len(ctx, ETH_HLEN + 8, IPPROTO_ROUTING, len, &saved);
    return endpoint_strip_srh_len(ctx, ETH_HLEN, IPPROTO_ROUTING, len, &saved);
}

// Handle USD flavor: decapsulate inner packet at SL=0
// Performs full decap (strip Eth+IPv6+SRH) and FIB redirect on inner packet
static __always_inline int endpoint_handle_usd(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    __u32 fib_ifindex,
    __u16 l3_offset)
{
    __u8 inner_proto = srh->nexthdr;

    if (inner_proto == IPPROTO_IPIP) {
        DEBUG_PRINT("USD: Decapsulating inner IPv4\n");
        if (srv6_decap(ctx, srh, IPPROTO_IPIP, l3_offset) != 0)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

        void *data = (void *)(long)ctx->data;
        void *data_end = (void *)(long)ctx->data_end;
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) > data_end) return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        struct iphdr *iph = (void *)(eth + 1);
        if ((void *)(iph + 1) > data_end) return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        eth->h_proto = bpf_htons(ETH_P_IP);
        return decap_fib_forward_v4(ctx, eth, iph, fib_ifindex);
    }

    if (inner_proto == IPPROTO_IPV6) {
        DEBUG_PRINT("USD: Decapsulating inner IPv6\n");
        if (srv6_decap(ctx, srh, IPPROTO_IPV6, l3_offset) != 0)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

        void *data = (void *)(long)ctx->data;
        void *data_end = (void *)(long)ctx->data_end;
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) > data_end) return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        struct ipv6hdr *inner_ip6h = (void *)(eth + 1);
        if ((void *)(inner_ip6h + 1) > data_end) return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        return decap_fib_forward_v6(ctx, eth, inner_ip6h, fib_ifindex);
    }

    DEBUG_PRINT("USD: Unsupported inner protocol %d\n", inner_proto);
    return xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP);
}

// Spend one hop of the exposed inner packet's lifetime before it is
// forwarded: bpf_redirect bypasses the kernel's forwarding path, so
// nothing else decrements it. IPv4 needs the incremental header-checksum
// fold for the TTL byte. Returns -1 when the lifetime is exhausted.
static __always_inline int endpoint_spend_inner_hop(void *inner, __u8 inner_proto)
{
    if (inner_proto == IPPROTO_IPV6) {
        struct ipv6hdr *i6 = inner;
        if (i6->hop_limit <= 1)
            return -1;
        i6->hop_limit--;
    } else {
        struct iphdr *i4 = inner;
        if (i4->ttl <= 1)
            return -1;
        __u32 csum = i4->check;
        csum += bpf_htons(0x0100);
        i4->check = (__u16)(csum + (csum >> 16));
        i4->ttl--;
    }
    return 0;
}

// An adjacency lookup's outcome (endpoint_resolve_adjacency).
#define ADJ_RESOLVED 0  // route and neighbour: the MACs are written, redirect
#define ADJ_NO_NEIGH 1  // the neighbour is unresolved, or the adjacency is link-local: hand over (endpoint_adj_hand_over)
#define ADJ_UNUSABLE 2  // anything else: counted, the caller drops

// Hand a packet whose adjacency has no neighbour entry to tc: XDP cannot
// solicit the neighbour, and the kernel, given the packet, would route it
// by its destination address rather than via the adjacency. So the
// lookup's own answer (egress device and next hop) goes along as metadata,
// and vinbero_tc_ingress sends the packet with bpf_redirect_neigh, which
// resolves the neighbour, as the kernel's own End.X does
// (core/decap_meta.h). Leaving through tc is leaving this node like a
// redirect: the hop limit this node spent stands. Packet pointers are
// invalid afterwards.
static __always_inline int endpoint_adj_hand_over(struct xdp_md *ctx, const struct bpf_fib_lookup *p)
{
    __u64 len = ctx->data_end - ctx->data;
    if (!xdp_write_decap_meta(ctx, p, DECAP_META_KIND_ADJ, 0)) {
        STATS_INC(STATS_ADJ_META_FAIL, len);
        return XDP_DROP;
    }
    STATS_INC(STATS_ADJ_HANDED, len);
    return XDP_PASS;
}

// The hand-over of a link-local adjacency: an End.X-family aux (End.X,
// uA, End.X(REP), End.DX6; see SID_AUX_ADJ_OIF_OFF) whose nexthop.oif names the
// egress device of its link-local nexthop. bpf_fib_lookup never answers
// for a link-local address (BPF_FIB_LKUP_RET_NOT_FWDED), so XDP cannot
// resolve such an adjacency: every packet goes to tc with the egress and
// the next hop, as for an unresolved neighbour, and bpf_redirect_neigh
// resolves the neighbour on that device and sends it, as the kernel's own
// End.X with nh6 and oif does.
static __always_inline void endpoint_adj_link_params(const struct sid_aux_entry *adj,
                                                     struct bpf_fib_lookup *p)
{
    p->family = AF_INET6;
    p->ifindex = adj->nexthop.oif;
    __builtin_memcpy(p->ipv6_dst, adj->nexthop.nexthop, sizeof(p->ipv6_dst));
}

// Hand a packet with an SRH to a link-local adjacency (endpoint_adj_link_params).
// tc sends it out of the adjacency's device like a redirect, so it leaves
// without the ingress VLAN tags. The hop limit this node spent stands.
// Packet pointers are invalid afterwards.
static __always_inline int endpoint_adj_hand_over_link(struct xdp_md *ctx,
                                                       const struct sid_aux_entry *adj,
                                                       __u16 l3_offset)
{
    if (xdp_pop_vlan_tags(ctx, l3_offset) != 0)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    struct bpf_fib_lookup p = {};
    endpoint_adj_link_params(adj, &p);
    return endpoint_adj_hand_over(ctx, &p);
}

// Map an adjacency lookup's return value to ADJ_*: on success the MACs are
// written into eth, an unusable answer is counted.
static __always_inline int endpoint_adj_lookup_result(
    struct xdp_md *ctx, struct ethhdr *eth, const struct bpf_fib_lookup *p, int ret)
{
    if (ret == BPF_FIB_LKUP_RET_SUCCESS) {
        __builtin_memcpy(eth->h_dest, p->dmac, ETH_ALEN);
        __builtin_memcpy(eth->h_source, p->smac, ETH_ALEN);
        return ADJ_RESOLVED;
    }
    if (ret == BPF_FIB_LKUP_RET_NO_NEIGH)
        return ADJ_NO_NEIGH;
    STATS_INC(STATS_ADJ_DROP, ctx->data_end - ctx->data);
    return ADJ_UNUSABLE;
}

// Resolve an End.X-family adjacency adj (its nexthop and oif, see
// endpoint_adj_link_params): a plain neighbour/route resolution
// of the configured nexthop, with the source set to the packet that will
// actually leave (the exposed inner IPv6 source, or unspecified for an
// inner IPv4 packet) so source-specific routing cannot pick a different
// interface than the forwarded packet would. A link-local adjacency is not
// looked up: it is always handed over. p must be zeroed; it keeps the
// lookup's answer. Returns ADJ_*: on ADJ_RESOLVED the MACs are written into
// eth, an ADJ_UNUSABLE result is counted.
static __always_inline int endpoint_resolve_adjacency(
    struct xdp_md *ctx, struct ethhdr *eth,
    const void *inner_src6, const struct sid_aux_entry *adj, struct bpf_fib_lookup *p)
{
    if (adj->nexthop.oif) {
        endpoint_adj_link_params(adj, p);
        return ADJ_NO_NEIGH;
    }
    p->family = AF_INET6;
    p->ifindex = ctx->ingress_ifindex;
    if (inner_src6)
        __builtin_memcpy(p->ipv6_src, inner_src6, sizeof(p->ipv6_src));
    __builtin_memcpy(p->ipv6_dst, adj->nexthop.nexthop, sizeof(p->ipv6_dst));
    __u32 flags = srv6_fib_global_flags(AF_INET6, p->ipv6_dst);
    return endpoint_adj_lookup_result(ctx, eth, p, bpf_fib_lookup(ctx, p, sizeof(*p), flags));
}

// Resolve End.DX4's IPv4 adjacency (RFC 8986 Sec.4.5 S03): the nexthop in
// the first 4 bytes of adj's nexthop, looked up with the source of the
// inner IPv4 packet that will leave, as endpoint_resolve_adjacency does.
static __always_inline int endpoint_resolve_adjacency_v4(
    struct xdp_md *ctx, struct ethhdr *eth,
    __be32 inner_src4, const struct sid_aux_entry *adj, struct bpf_fib_lookup *p)
{
    p->family = AF_INET;
    p->ifindex = ctx->ingress_ifindex;
    p->ipv4_src = inner_src4;
    __builtin_memcpy(&p->ipv4_dst, adj->nexthop.nexthop, sizeof(p->ipv4_dst));
    __u32 flags = srv6_fib_global_flags(AF_INET, &p->ipv4_dst);
    return endpoint_adj_lookup_result(ctx, eth, p, bpf_fib_lookup(ctx, p, sizeof(*p), flags));
}

// Which packets a decapsulation towards an adjacency exposes (want_proto
// of endpoint_handle_usd_nexthop and nosrh_decap_and_adj): the End.X
// family's USD takes IPv4 and IPv6 and sends both to an IPv6 adjacency;
// End.DX4 (IPPROTO_IPIP) takes IPv4 to an IPv4 adjacency and End.DX6
// (IPPROTO_IPV6) IPv6 to an IPv6 one (RFC 8986 Sec.4.4 and 4.5).
#define ADJ_DECAP_ANY 0

// Resolve adj for inner, the exposed packet of inner_proto, which must be
// bounds-checked for its header: End.DX4's adjacency is IPv4, every other
// one IPv6.
static __always_inline int endpoint_resolve_adjacency_for(
    struct xdp_md *ctx, struct ethhdr *eth, void *inner, __u8 inner_proto,
    __u8 want_proto, const struct sid_aux_entry *adj, struct bpf_fib_lookup *p)
{
    if (want_proto == IPPROTO_IPIP)
        return endpoint_resolve_adjacency_v4(ctx, eth, ((struct iphdr *)inner)->saddr, adj, p);
    const void *inner_src6 = NULL;
    if (inner_proto == IPPROTO_IPV6) {
        // The caller checked this header already, in a branch on another
        // load of inner_proto. The verifiers up to 6.6 do not connect the
        // two, so check it here too, behind a barrier that keeps clang from
        // dropping the check as implied.
        asm volatile("" : "+r"(inner));
        if (inner + sizeof(struct ipv6hdr) > (void *)(long)ctx->data_end)
            return ADJ_UNUSABLE;
        inner_src6 = &((struct ipv6hdr *)inner)->saddr;
    }
    return endpoint_resolve_adjacency(ctx, eth, inner_src6, adj, p);
}

// USD towards an adjacency (RFC 8986 Sec.4.16.3 for End.X: the exposed
// packet is forwarded via a member of J, not by a FIB lookup on its
// destination), and End.DX4 and End.DX6 with a configured nexthop, which
// do the same at their last segment (want_proto, ADJ_DECAP_ANY).
// The adjacency is looked up on the still-encapsulated
// packet so the resolved MACs ride through the decap's eth save/restore.
// An unresolved neighbour hands the exposed packet to tc; any other
// unresolved result drops it before the decap.
static __always_inline int endpoint_handle_usd_nexthop(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    const struct sid_aux_entry *adj_aux,
    __u16 l3_offset,
    __u8 want_proto)
{
    __u8 inner_proto = srh->nexthdr;
    if (inner_proto != IPPROTO_IPIP && inner_proto != IPPROTO_IPV6)
        return xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP);
    if (want_proto != ADJ_DECAP_ANY && inner_proto != want_proto)
        return xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP);
    // The inner offset below comes from hdrlen alone, so a malformed SRH
    // whose Last Entry exceeds the declared length must be refused here
    // (endpoint_init does not cross-check them at SL=0), or segment list
    // bytes would be exposed as the inner packet.
    if (!srh_list_fits(srh))
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    // The exposed packet sits right behind the SRH: take its source for
    // the resolver, and refuse to expose a truncated inner header (the
    // decap would otherwise emit a bare Ethernet frame).
    void *inner = (void *)srh + 8 + (srh->hdrlen * 8);
    if (inner_proto == IPPROTO_IPV6) {
        if (inner + sizeof(struct ipv6hdr) > data_end)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    } else {
        if (inner + sizeof(struct iphdr) > data_end)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    }

    struct bpf_fib_lookup adj = {};
    int r = endpoint_resolve_adjacency_for(ctx, eth, inner, inner_proto, want_proto, adj_aux, &adj);
    if (r == ADJ_UNUSABLE)
        return XDP_DROP;

    if (endpoint_spend_inner_hop(inner, inner_proto) != 0)
        return xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);

    if (srv6_decap(ctx, srh, inner_proto, l3_offset) != 0)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    eth = data;
    if ((void *)(eth + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    eth->h_proto = bpf_htons(inner_proto == IPPROTO_IPIP ? ETH_P_IP : ETH_P_IPV6);
    if (r == ADJ_RESOLVED)
        return xdp_redirect_dev(ctx, adj.ifindex);
    return endpoint_adj_hand_over(ctx, &adj);
}

// Handle USP flavor: strip the SRH at SL=0 and hand the packet to the
// kernel, which processes the next header (RFC 8986 Sec.4.16.2 S03.4) when
// the SID is one of the node's addresses, and routes the packet otherwise.
// The DA is still this node's SID, so a FIB lookup on it would at best
// answer "local" and at worst forward the packet out of the node or drop
// it for want of a route in End.T's VRF.
static __always_inline int endpoint_handle_usp(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    __u16 l3_offset)
{
    if (endpoint_strip_srh_at(ctx, ip6h, srh, entry, l3_offset) != 0) {
        DEBUG_PRINT("USP: Failed to strip SRH\n");
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);
    }
    return XDP_PASS;
}

// The entry of sid_function_map that addr falls in, or NULL: the SID of
// this node a packet to addr is for (held addresses included).
static __always_inline struct sid_function_entry *local_sid_lookup(const __u8 *addr)
{
    struct lpm_key_v6 key = { .prefixlen = 128 };
    __builtin_memcpy(key.addr, addr, IPV6_ADDR_LEN);
    return bpf_map_lookup_elem(&sid_function_map, &key);
}

// Hand the packet to the slot of another local SID, next. Does not return
// when the tail call succeeds; returns on failure (empty slot, tail-call
// limit, no context), and the caller drops the packet.
//
// The tail call skips the running slot's epilogue, which counts the slot's
// invocation, and the context it reads describes next from here on: count
// the running slot first. After a failure the epilogue does run and records
// the final action, but next's slot did not run and is not counted.
static __always_inline void endpoint_handoff(
    struct xdp_md *ctx, struct sid_function_entry *next, __u16 l3_offset,
    __u8 dispatch_type, __u8 inner_proto)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read();
    if (!tctx)
        return;
    tailcall_count_slot(tctx, (void *)(long)ctx->data_end - (void *)(long)ctx->data);
    __u8 slot = next->action;
    // A service return still has the circuit VLAN in place of csid_end_seen.
    bool first_endpoint = tctx->dispatch_type == DISPATCH_SERVICE_RETURN;
    if (tailcall_ctx_write_sid_step(next, l3_offset, dispatch_type, inner_proto, slot, first_endpoint) == 0)
        bpf_tail_call(ctx, &sid_endpoint_progs, slot);
    tctx->dispatch_type = DISPATCH_HANDOFF_FAILED;
}

// The DA an advance produced (End, End.T, End.AN, REPLACE-CSID,
// End.M.GTP6.D, End.B6), or the one a service proxy's return path wrote
// (End.AS, End.AD, End.AM), can be a local SID of this node: the segment
// list names two SIDs of the same node in a row, e.g. [End, End.DT4]. XDP
// cannot reach it by forwarding to itself, and the kernel would route the
// packet by the DA without running the SID's behavior, so re-dispatch it to
// its own tail-call slot with its own entry/aux context, like uN's shift
// loop does. The hop limit the advance spent stands: the SID re-dispatched
// to is a further segment of the path.
//
// The caller applies its own PSP first, so the dispatch shape follows the
// packet: DISPATCH_LOCALSID while an SRH follows the IPv6 header (this one,
// or after a pop another one that an End.B6.Insert upstream had put behind
// it), DISPATCH_NOSRH with the packet's nexthdr otherwise, under the front
// door's rule for such packets (nosrh_dispatchable, nosrh_gtp6_d_bound).
// Pointers are re-derived here because a pop moves the packet.
//
// Each re-dispatch costs one tail call, so a chain of local SIDs longer
// than the kernel's tail-call limit (33) fails closed partway, counted as
// LOCAL_HANDOFF_DROP. That is far outside any real segment list or
// container plan.
//
// Returns 0 when no local SID matched (the caller forwards by FIB), 1 when
// the packet is finished here with *out_action: XDP_PASS when the kernel
// has to process its upper-layer header, XDP_DROP for a held SID address
// or on failure, counted here. Does not return when the tail call
// succeeds.
static __always_inline int endpoint_local_redispatch(
    struct xdp_md *ctx, __u16 l3_offset, int *out_action)
{
    *out_action = XDP_DROP;
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + l3_offset);
    if ((void *)(ip6h + 1) > data_end) {
        *out_action = xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        return 1;
    }
    struct sid_function_entry *next = local_sid_lookup((const __u8 *)&ip6h->daddr);
    if (!next)
        return 0;
    if (sid_entry_is_held(next)) {
        *out_action = xdp_drop_ctx(ctx, STATS_LOCAL_HANDOFF_DROP);
        return 1;
    }
    __u8 dispatch = DISPATCH_LOCALSID;
    __u8 inner = 0;
    if (!ipv6_srh_follows(ip6h, data_end)) {
        dispatch = DISPATCH_NOSRH;
        inner = ip6h->nexthdr;
        if (!nosrh_dispatchable(next, inner) && !nosrh_gtp6_d_bound(ctx, next, ip6h)) {
            *out_action = XDP_PASS;
            return 1;
        }
    } else if (endpoint_pop_spent_srh(ctx, l3_offset, next) != 0) {
        *out_action = xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);
        return 1;
    }
    endpoint_handoff(ctx, next, l3_offset, dispatch, inner);
    // The hand-off failed: fail closed.
    *out_action = xdp_drop_ctx(ctx, STATS_LOCAL_HANDOFF_DROP);
    return 1;
}

// Run the local SID at the DA of a packet that an encap or insert built
// with FIB_ENCAP_BUILD_ONLY (End.B6, a service proxy's return), its IPv6
// header at l3_offset. Does not return when the hand-off succeeds.
static __always_inline int endpoint_run_built_local(struct xdp_md *ctx, __u16 l3_offset)
{
    int action;
    if (endpoint_local_redispatch(ctx, l3_offset, &action))
        return action;
    // The SID was removed after the caller found it.
    return xdp_drop_ctx(ctx, STATS_LOCAL_HANDOFF_DROP);
}

// ========================================================================
// Common End/End.X/End.T Pipeline
// ========================================================================

// Shared processing for End, End.X, End.T:
//   init → SL=0 flavor handling (USD/USP) → DA update → PSP strip
//
// Returns >= 0: final XDP action (packet handled by SL=0 flavor or error).
// Returns -1:   the segment list advanced; the caller re-dispatches to a
//               local next SID (End, End.T) and otherwise performs its
//               variant-specific FIB redirect.
//
// sl0_fib_ifindex: FIB ifindex for the USD flavor at SL=0
// (End/End.X: ingress, End.T/uT: the bound VRF).
// usd_adj: the aux of an End.X-family SID, non-NULL for those, whose USD
// forwards the exposed packet via the adjacency instead of by a FIB lookup.
static __always_inline int endpoint_common_processing(
    struct endpoint_ctx *ectx,
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    __u16 l3_offset,
    __u32 sl0_fib_ifindex,
    const struct sid_aux_entry *usd_adj)
{
    int ret = endpoint_init(ectx, ctx, ip6h, srh, entry, l3_offset);

    if (ret == -1) {
        // USD decapsulates a tunnelled payload only (RFC 8986 Sec.4.16.3).
        // Any other upper-layer header, an ICMPv6 echo request to the SID
        // for one, goes to the kernel as at a SID without USD, as on the
        // REPLACE terminal and on the paths without an SRH.
        if (entry->flavor == SRV6_LOCAL_FLAVOR_USD &&
            (srh->nexthdr == IPPROTO_IPIP || srh->nexthdr == IPPROTO_IPV6)) {
            if (usd_adj)
                return endpoint_handle_usd_nexthop(ctx, ip6h, srh, usd_adj,
                                                   l3_offset, ADJ_DECAP_ANY);
            return endpoint_handle_usd(ctx, ip6h, srh, entry, sl0_fib_ifindex, l3_offset);
        }
        if (entry->flavor == SRV6_LOCAL_FLAVOR_USP)
            return endpoint_handle_usp(ctx, ip6h, srh, entry, l3_offset);
        return endpoint_not_decapsulated(ctx, srh->nexthdr, l3_offset);
    }
    if (ret == -2)
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);

    // RFC 8986 S05 and S12: the segment list is advancing, so this node is
    // a hop on the path and spends a hop limit. The behaviors that reach
    // here are the ones that forward the packet onward -- End, End.X,
    // End.T, and End.AN, which is End with its own slot. The decap
    // behaviors terminate the outer header instead and leave it alone, and
    // the SL=0 flavors above are the last segment.
    //
    // Two deliberate differences from the pseudocode. S06 asks for an
    // ICMPv6 Time Exceeded before discarding, which no behavior here
    // generates: the packet is dropped, so the node stays invisible to
    // traceroute. And the malformed-SRH check (S08-S11) already ran inside
    // endpoint_init, so a packet that is both malformed and out of hop
    // limit is dropped for the former; both outcomes are a drop either way.
    //
    // The decrement is undone when the FIB redirect hands the packet to the
    // kernel, because the kernel's own forwarding spends one. See
    // endpoint_settle_hop_limit. It stands when the next segment is a local
    // SID (endpoint_local_redispatch).
    if (ip6h->hop_limit <= 1)
        return xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);
    ip6h->hop_limit--;

    if (endpoint_update_da(ectx) != 0)
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);

    if (ectx->new_sl == 0 && entry->flavor == SRV6_LOCAL_FLAVOR_PSP)
        if (endpoint_strip_srh(ectx) != 0)
            return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);

    return -1;
}

// endpoint_settle_hop_limit reconciles the decrement made while advancing
// the segment list with what actually happened to the packet.
//
// A redirect leaves this node for good, so the hop stands. XDP_PASS hands
// the packet to the kernel, whose IPv6 forwarding decrements again --
// keeping our decrement too would spend two hop limits on one hop. Give it
// back and let the kernel account for it. A dropped packet is left alone;
// after a failed redirect its L3 header may have moved (xdp_redirect_dev_l3).
static __always_inline int endpoint_settle_hop_limit(struct endpoint_ctx *ectx, int action)
{
    if (action != XDP_PASS)
        return action;

    void *data = (void *)(long)ectx->ctx->data;
    void *data_end = (void *)(long)ectx->ctx->data_end;
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + ectx->l3_offset);
    if ((void *)(ip6h + 1) > data_end)
        return XDP_DROP;
    ip6h->hop_limit++;
    return action;
}

#endif // SRV6_ENDPOINT_CORE_H
