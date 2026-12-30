#ifndef SRV6_ENDPOINT_DECAP_H
#define SRV6_ENDPOINT_DECAP_H

#include "endpoint/srv6_endpoint_core.h"
#include "core/xdp_map.h"       // plugin_endt_vrf_map
#include "core/xdp_tailcall.h"  // ENDPOINT_PLUGIN_BASE
#include "core/xdp_redirect.h"

// ========================================================================
// Decapsulation Helpers
// ========================================================================

// resolve_decap_vrf authorizes plugin L3 decap handoffs (DX4/DX6/DT4/DT6/DT46).
//
// A built-in SID (action below ENDPOINT_PLUGIN_BASE) takes it from its aux, or
// falls back to the ingress interface when no VRF is configured (End.T). A
// plugin that tail-called the built-in behavior reaches here with its aux
// nulled by the discriminator, so its VRF cannot be read from the aux (the
// plugin_raw bytes are the plugin's own and reading them as l3vrf would let it
// decap into any VRF). Its VRF comes from plugin_endt_vrf_map instead, keyed by
// the SID's aux_index and written only by the control plane from the plugin's
// scope. A plugin SID with no grant is refused (returns non-zero) rather than
// falling back to the ingress table, which could forward into an unintended
// routing domain that happens to hold a matching route.
//
// Returns 0 and sets *out on success, non-zero to drop.
static __always_inline int resolve_decap_vrf(
    struct sid_function_entry *entry, struct sid_aux_entry *aux,
    struct xdp_md *ctx, __u32 *out)
{
    if (entry && entry->action >= ENDPOINT_PLUGIN_BASE) {
        __u32 idx = entry->aux_index;
        if (idx == 0) {
            return -1;  // no aux slot => no grant possible
        }
        struct plugin_endt_vrf *g =
            bpf_map_lookup_elem(&plugin_endt_vrf_map, &idx);
        if (!g || !g->vrf_ifindex) {
            return -1;
        }
        // The control plane grants only a VRF device (a managed VRF's).
        *out = g->vrf_ifindex | SRV6_FIB_VRF_DEV;
        return 0;
    }
    *out = aux_vrf_or_ingress_ifindex(aux, ctx);
    return 0;
}

// Decap + FIB forward for inner IPv4.
// SL check → strip outer headers → set EtherType → FIB lookup in the VRF
// (core/decap_fib.h decides redirect, hand-over to the kernel, or drop).
//
// A decap or cross-connect SID ends the segment list: with Segments Left
// above 0, RFC 8986 (S02-S04 of Sec.4.4-4.12) discards the packet. Passing it
// would have the kernel forward it unchanged towards the route covering the
// SID, or, on a node that owns the SID address with seg6_enabled, advance the
// segment list as if the SID were an End. No ICMPv6 Parameter Problem is
// sent, as for the other drops of this program.
static __always_inline int decap_and_fib_v4(
    struct xdp_md *ctx,
    struct ipv6_sr_hdr *srh,
    __u32 fib_ifindex,
    __u16 l3_offset)
{
    if (srh->segments_left != 0)
        return xdp_drop_ctx(ctx, STATS_SEGMENTS_LEFT_DROP);

    if (srh->nexthdr != IPPROTO_IPIP)
        return xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP);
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

// Decap + FIB forward for inner IPv6 (core/decap_fib.h).
static __always_inline int decap_and_fib_v6(
    struct xdp_md *ctx,
    struct ipv6_sr_hdr *srh,
    __u32 fib_ifindex,
    __u16 l3_offset)
{
    if (srh->segments_left != 0)
        return xdp_drop_ctx(ctx, STATS_SEGMENTS_LEFT_DROP);

    if (srh->nexthdr != IPPROTO_IPV6)
        return xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP);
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

// ========================================================================
// Decapsulation Endpoint Functions (End.DX2/4/6, End.DT4/6/46)
// ========================================================================

// End.DX4: Decap to IPv4 cross-connect (RFC 8986 Section 4.5). With a
// configured nexthop (aux, an IPv4 address in the first 4 bytes of its
// nexthop) the exposed packet goes to that adjacency (S03), as End.X's USD
// does; without one it is looked up on the ingress interface.
static __always_inline int process_end_dx4(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (aux && srh->segments_left == 0)
        return endpoint_handle_usd_nexthop(ctx, ip6h, srh, aux, l3_offset, IPPROTO_IPIP);
    // Built-in DX without a nexthop keeps its ingress lookup. A plugin
    // (whose aux the lookup nulls) must use the same trusted VRF grant as
    // DT, never its raw aux or an ingress fallback.
    __u32 fib_ifindex;
    if (resolve_decap_vrf(entry, NULL, ctx, &fib_ifindex) != 0)
        return XDP_DROP;
    return decap_and_fib_v4(ctx, srh, fib_ifindex, l3_offset);
}

// End.DX6: Decap to IPv6 cross-connect (RFC 8986 Section 4.4). With a
// configured nexthop (aux, laid out as End.X's: a link-local one with its
// oif) the exposed packet goes to that adjacency (S03); without one it is
// looked up on the ingress interface.
static __always_inline int process_end_dx6(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (aux && srh->segments_left == 0)
        return endpoint_handle_usd_nexthop(ctx, ip6h, srh, aux, l3_offset, IPPROTO_IPV6);
    // Built-in DX without a nexthop keeps its ingress lookup. A plugin
    // (whose aux the lookup nulls) must use the same trusted VRF grant as
    // DT, never its raw aux or an ingress fallback.
    __u32 fib_ifindex;
    if (resolve_decap_vrf(entry, NULL, ctx, &fib_ifindex) != 0)
        return XDP_DROP;
    return decap_and_fib_v6(ctx, srh, fib_ifindex, l3_offset);
}

// End.DX2: Decap to L2 cross-connect (RFC 8986 Section 4.10)
// Different pattern: strips to inner L2 frame, redirects to specified OIF.
static __always_inline int process_end_dx2(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (!aux) return XDP_DROP;

    if (srh->segments_left != 0) // see decap_and_fib_v4
        return xdp_drop_ctx(ctx, STATS_SEGMENTS_LEFT_DROP);

    if (srh->nexthdr != IPPROTO_ETHERNET) {
        DEBUG_PRINT("End.DX2: nexthdr is not Ethernet (%d)\n", srh->nexthdr);
        return xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP);
    }

    __u32 oif;
    __builtin_memcpy(&oif, aux->nexthop.nexthop, sizeof(__u32));
    if (oif == 0) {
        DEBUG_PRINT("End.DX2: OIF not configured\n");
        return XDP_DROP;
    }

    int strip_len = calc_decap_strip_len(srh, l3_offset);
    if (bpf_xdp_adjust_head(ctx, strip_len)) {
        DEBUG_PRINT("End.DX2: bpf_xdp_adjust_head failed\n");
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    }

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *inner_eth = data;
    if ((void *)(inner_eth + 1) > data_end) {
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    }

    DEBUG_PRINT("End.DX2: Decapsulated, redirect to ifindex %d\n", oif);
    return xdp_redirect_dev(ctx, oif);
}

// End.DT4: Decap to IPv4 with VRF table lookup (RFC 8986 Section 4.8)
static __always_inline int process_end_dt4(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    __u32 fib_ifindex;
    if (resolve_decap_vrf(entry, aux, ctx, &fib_ifindex) != 0) {
        return XDP_DROP;
    }
    return decap_and_fib_v4(ctx, srh, fib_ifindex, l3_offset);
}

// End.DT6: Decap to IPv6 with VRF table lookup (RFC 8986 Section 4.7)
static __always_inline int process_end_dt6(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    __u32 fib_ifindex;
    if (resolve_decap_vrf(entry, aux, ctx, &fib_ifindex) != 0) {
        return XDP_DROP;
    }
    return decap_and_fib_v6(ctx, srh, fib_ifindex, l3_offset);
}

// End.DT46: Dispatch to DT4 or DT6 based on inner protocol (RFC 8986 Section 4.9)
static __always_inline int process_end_dt46(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    // Detect inner protocol and dispatch (SL check is done by callee)
    __u8 inner_proto = srh->nexthdr;

    if (inner_proto == IPPROTO_IPIP) {
        DEBUG_PRINT("End.DT46: Inner protocol is IPv4, dispatching to DT4\n");
        return process_end_dt4(ctx, ip6h, srh, entry, aux, l3_offset);
    } else if (inner_proto == IPPROTO_IPV6) {
        DEBUG_PRINT("End.DT46: Inner protocol is IPv6, dispatching to DT6\n");
        return process_end_dt6(ctx, ip6h, srh, entry, aux, l3_offset);
    }

    DEBUG_PRINT("End.DT46: Unsupported inner protocol %d\n", inner_proto);
    return xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP);
}

#endif // SRV6_ENDPOINT_DECAP_H
