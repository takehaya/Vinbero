// Endpoint tail call targets.
// Included from xdp_prog.c — not compiled standalone.

// ========== Helpers shared by tail call targets (nosrh path) ==========

// nosrh_fib_v4/v6 finish a reduced-encap decap: the outer header is already
// stripped, so the VRF ifindex is resolved by the caller (which still has the
// SID's function entry) and passed in. A built-in behavior passes its aux VRF
// or the ingress ifindex; End.DT4/DT6/DT46 pass the plugin grant's VRF (or drop
// before calling here when a plugin SID has no grant).
static __always_inline int nosrh_fib_v4(
    struct xdp_md *ctx,
    __u32 fib_ifindex)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    eth->h_proto = bpf_htons(ETH_P_IP);

    return decap_fib_forward_v4(ctx, eth, iph, fib_ifindex);
}

static __always_inline int nosrh_fib_v6(
    struct xdp_md *ctx,
    __u32 fib_ifindex)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    struct ipv6hdr *inner_ip6h = (void *)(eth + 1);
    if ((void *)(inner_ip6h + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    eth->h_proto = bpf_htons(ETH_P_IPV6);

    return decap_fib_forward_v6(ctx, eth, inner_ip6h, fib_ifindex);
}

// Shared no-SRH tunnel decap: strip the outer IPv6 (no SRH on the wire)
// and forward the inner packet by FIB on fib_ifindex (srv6_fib_dev).
// Callers must not derive ip6h before this runs (see the End.AS note:
// clang would elide the decap helper's own eth bounds check and the
// verifier rejects it).
static __always_inline int nosrh_decap_and_fib_on(struct xdp_md *ctx,
                                                  __u32 fib_ifindex,
                                                  __u8 nh, __u16 l3_off)
{
    if (nh == IPPROTO_IPIP) {
        if (CALL_WITH_CONST_L3(l3_off, srv6_decap_nosrh, ctx, IPPROTO_IPIP, nh) != 0)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        return nosrh_fib_v4(ctx, fib_ifindex);
    }
    if (nh == IPPROTO_IPV6) {
        if (CALL_WITH_CONST_L3(l3_off, srv6_decap_nosrh, ctx, IPPROTO_IPV6, nh) != 0)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        return nosrh_fib_v6(ctx, fib_ifindex);
    }
    return xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP);
}

// nosrh_decap_and_fib_on with the VRF that aux selects through its leading
// bytes (the l3vrf view), falling back to the ingress interface.
static __always_inline int nosrh_decap_and_fib(struct xdp_md *ctx,
                                               struct sid_aux_entry *aux,
                                               __u8 nh, __u16 l3_off)
{
    return nosrh_decap_and_fib_on(ctx, aux_vrf_or_ingress_ifindex(aux, ctx), nh, l3_off);
}

// End, End.AN and End.T reached without an SRH
// (DEFINE_ENDPOINT_LOCALSID_OR): RFC 8986 Sec.4.16.3 decapsulates an IPv4
// or IPv6 payload for a USD SID, and every other packet is the SID's
// upper-layer header, which the kernel processes or refuses (Sec.4.1.1),
// as for classic End.X and uA without an SRH, unless the kernel would
// forward it (endpoint_not_decapsulated). The exposed packet is looked
// up in End.T's VRF, or on the ingress interface; a plugin SID that handed
// its packet to the built-in needs a VRF grant (resolve_decap_vrf).
static __always_inline int endpoint_nosrh_usd(struct xdp_md *ctx,
                                              struct tailcall_ctx *tctx,
                                              struct sid_aux_entry *aux,
                                              __u16 l3_off)
{
    __u8 nh = tctx->inner_proto;
    if (tctx->sid_entry.flavor != SRV6_LOCAL_FLAVOR_USD ||
        (nh != IPPROTO_IPIP && nh != IPPROTO_IPV6))
        return endpoint_not_decapsulated(ctx, nh, l3_off);
    __u32 fib_ifindex;
    if (resolve_decap_vrf(&tctx->sid_entry, aux, ctx, &fib_ifindex) != 0)
        return XDP_DROP;
    return nosrh_decap_and_fib_on(ctx, fib_ifindex, nh, l3_off);
}

// No-SRH USD decap towards an adjacency (End.X family), and End.DX4 and
// End.DX6 with a nexthop (want_proto, see ADJ_DECAP_ANY): look the nexthop
// up on the still-encapsulated packet (the MACs ride through the decap's
// eth save/restore), strip the outer IPv6, and redirect out of the
// resolved interface. An unresolved neighbour hands the exposed packet to
// tc; any other unresolved result drops it before the decap.
static __always_inline int nosrh_decap_and_adj(struct xdp_md *ctx,
                                               const struct sid_aux_entry *adj_aux,
                                               __u8 nh, __u16 l3_off, __u8 want_proto)
{
    if (want_proto != ADJ_DECAP_ANY && nh != want_proto)
        return xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP);
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    if (l3_off > 22)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + l3_off);
    if ((void *)(ip6h + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    // The exposed packet starts right behind the outer IPv6 header: take
    // its source for the resolver, and refuse to expose a truncated inner
    // header (the decap would otherwise emit a bare Ethernet frame).
    void *inner = ip6h + 1;
    if (nh == IPPROTO_IPV6) {
        if (inner + sizeof(struct ipv6hdr) > data_end)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    } else if (nh == IPPROTO_IPIP) {
        if (inner + sizeof(struct iphdr) > data_end)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    } else {
        return xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP);
    }

    struct bpf_fib_lookup adj = {};
    int r = endpoint_resolve_adjacency_for(ctx, eth, inner, nh, want_proto, adj_aux, &adj);
    if (r == ADJ_UNUSABLE)
        return XDP_DROP;

    if (endpoint_spend_inner_hop(inner, nh) != 0)
        return xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);

    if (nh == IPPROTO_IPIP) {
        if (CALL_WITH_CONST_L3(l3_off, srv6_decap_nosrh, ctx, IPPROTO_IPIP, nh) != 0)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    } else if (nh == IPPROTO_IPV6) {
        if (CALL_WITH_CONST_L3(l3_off, srv6_decap_nosrh, ctx, IPPROTO_IPV6, nh) != 0)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    } else {
        return xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP);
    }

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    eth = data;
    if ((void *)(eth + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    eth->h_proto = bpf_htons(nh == IPPROTO_IPIP ? ETH_P_IP : ETH_P_IPV6);
    if (r == ADJ_RESOLVED)
        return xdp_redirect_dev(ctx, adj.ifindex);
    return endpoint_adj_hand_over(ctx, &adj);
}

// ========== Pattern A: localsid-only actions ==========

DEFINE_ENDPOINT_LOCALSID_OR(tailcall_endpoint_end, process_end,
                            endpoint_nosrh_usd(ctx, tctx, NULL, l3_off))
DEFINE_ENDPOINT_LOCALSID_OR(tailcall_endpoint_end_m_gtp6_d_di, process_end_m_gtp6_d_di,
                            endpoint_not_decapsulated(ctx, tctx->inner_proto, l3_off))
// End.AN (service programming, SR-aware service): the packet processing
// is exactly End — the co-located service understands the SRH itself.
// The dedicated slot exists for per-SID accounting and as the anchor for
// future service-liveness wiring; the aux carries catalog metadata the
// data plane never reads.
DEFINE_ENDPOINT_LOCALSID_OR(tailcall_endpoint_end_an, process_end,
                            endpoint_nosrh_usd(ctx, tctx, NULL, l3_off))

DEFINE_ENDPOINT_LOCALSID_AUX_OR(tailcall_endpoint_end_t, process_end_t,
                                endpoint_nosrh_usd(ctx, tctx, aux, l3_off))
// End.X: handwritten dual body. The no-SRH dispatcher forwards tunnel
// payloads to any slot; classic End.X with reduced encap and the USD
// flavor decaps towards the adjacency rather than by a FIB lookup, and
// everything else goes to the kernel for local delivery (bare End.X SID,
// same as uA).
SEC("xdp")
int tailcall_endpoint_end_x(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);
    if (!aux) TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP));

    if (tctx->dispatch_type == DISPATCH_NOSRH) {
        if (tctx->sid_entry.flavor == SRV6_LOCAL_FLAVOR_USD &&
            (tctx->inner_proto == IPPROTO_IPIP ||
             tctx->inner_proto == IPPROTO_IPV6))
            TAILCALL_RETURN(ctx,nosrh_decap_and_adj(ctx, aux,
                                                    tctx->inner_proto, l3_off, ADJ_DECAP_ANY));
        TAILCALL_RETURN(ctx,endpoint_not_decapsulated(ctx, tctx->inner_proto, l3_off));
    }

    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);

    int action = CALL_WITH_CONST_L3(l3_off, process_end_x, ctx, ip6h, srh, &tctx->sid_entry, aux);
    TAILCALL_RETURN(ctx,action);
}
DEFINE_ENDPOINT_LOCALSID_AUX_OR(tailcall_endpoint_end_b6, process_end_b6_insert,
                                endpoint_not_decapsulated(ctx, tctx->inner_proto, l3_off))
SEC("xdp")
int tailcall_endpoint_end_b6_encaps(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx, XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);
    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);
    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    int action;
    if (tctx->dispatch_type == DISPATCH_NOSRH) {
        if (!(tctx->sid_entry.flavor & B6_CSID_FLAG))
            TAILCALL_RETURN(ctx, endpoint_not_decapsulated(ctx, tctx->inner_proto, l3_off));
        if (!aux)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP));
        // Without an SRH REPLACE ignores the index (RFC 9800 Sec.4.2).
        if (aux->b6_csid.kind == B6_REPLACE)
            TAILCALL_RETURN(ctx, endpoint_not_decapsulated(ctx, tctx->inner_proto, l3_off));
        if (aux->b6_csid.kind != B6_NEXT)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_USID_DROP));
        ip6h = (void *)(long)ctx->data + l3_off;
        if ((void *)(ip6h + 1) > (void *)(long)ctx->data_end)
            TAILCALL_RETURN(ctx, XDP_DROP);
        action = b6_next(ctx, ip6h, aux);
        if (action == B6_USE_SRH) {
            usid_count_end(ctx, tctx);
            TAILCALL_RETURN(ctx, endpoint_not_decapsulated(ctx, tctx->inner_proto, l3_off));
        }
    } else {
        TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);
        if (!aux)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP));
        action = b6_advance(ctx, ip6h, srh, aux, tctx);
        // S02-S03 of RFC 9800 A.4 and A.9. Only now do we know
        // that SL=0 really exhausted this C-SID list. Apply the same
        // single spent-header pop as classic B6, then serve the SRH
        // behind it. A live C-SID in the first SRH always wins.
        if (action == XDP_PASS && srh->nexthdr == IPPROTO_ROUTING &&
            (tctx->sid_entry.flavor & B6_CSID_FLAG)) {
            const struct sid_function_entry classic = { .action = SRV6_LOCAL_ACTION_END_B6_ENCAPS };
            if (endpoint_pop_spent_srh(ctx, l3_off, &classic) != 0)
                TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP));
            TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);
            action = b6_advance(ctx, ip6h, srh, aux, tctx);
        }
        // Both classic and REPLACE return PASS at the end of the list.
        if (action == XDP_PASS)
            TAILCALL_RETURN(ctx, endpoint_not_decapsulated(ctx, srh->nexthdr, l3_off));
    }
    if (action != B6_ADVANCED)
        TAILCALL_RETURN(ctx, action);
    action = CALL_WITH_CONST_L3(l3_off, end_b6_encaps_core, ctx, &aux->b6_policy);
    if (action == ENCAP_BUILT)
        action = endpoint_run_built_local(ctx, ETH_HLEN);
    TAILCALL_RETURN(ctx, action);
}

// ========== Pattern B: localsid + aux + SRH/no-SRH dual-path ==========
//
// One tailcall site handles both RFC 9433 §6.x nominal (SRH-present: SL 0,
// or SL 1 for End.M.GTP6.E) and RFC 8986 §4.1.1 single-SID H.Encaps reduced
// encap (no SRH on wire, IPv6 nexthdr is the inner protocol). See
// xdp_tailcall_macros.h for the per-path contract. Used for End.* that
// decapsulate the SR packet.

DEFINE_ENDPOINT_LOCALSID_AUX_DUAL(tailcall_endpoint_end_m_gtp4_e,
                                  process_end_m_gtp4_e, process_end_m_gtp4_e_nosrh)
DEFINE_ENDPOINT_LOCALSID_AUX_DUAL(tailcall_endpoint_end_m_gtp6_e,
                                  process_end_m_gtp6_e, process_end_m_gtp6_e_nosrh)

// DT2 and DT2M only add the VLAN-dependent offset to the length to
// strip. No later packet access needs it to be constant. Keep one copy
// of the bridge and Ethernet Segment processing for all three depths.
#define CALL_DT2(l3_off, fn, ...) fn(__VA_ARGS__, l3_off)
DEFINE_ENDPOINT_DUAL_WITH(tailcall_endpoint_end_dt2,
                          process_end_dt2, process_end_dt2_nosrh, CALL_DT2)
DEFINE_ENDPOINT_DUAL_WITH(tailcall_endpoint_end_dt2m,
                          process_end_dt2m, process_end_dt2m_nosrh, CALL_DT2)
#undef CALL_DT2

// End.M.GTP6.D converts GTP-U with a segment left. Any other packet is
// handled here, once, and not in the conversion, which CALL_WITH_CONST_L3
// copies for the three VLAN depths: the lookup in there pushes the stack
// chain over the 480-byte budget.
SEC("xdp")
int tailcall_endpoint_end_m_gtp6_d(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx, XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);
    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);

    struct ipv6hdr *ip6h;
    if (tctx->dispatch_type == DISPATCH_NOSRH) {
        ip6h = (void *)(long)ctx->data + l3_off;
        if ((void *)(ip6h + 1) > (void *)(long)ctx->data_end)
            TAILCALL_RETURN(ctx, XDP_DROP);
        int action = CALL_WITH_CONST_L3(l3_off, process_end_m_gtp6_d_nosrh, ctx, ip6h,
                                        tctx->inner_proto, &tctx->sid_entry, aux);
        TAILCALL_RETURN(ctx, action);
    }

    struct ethhdr *eth;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);
    if (!gtp6d_srh_fits_packet(ip6h, srh, (void *)(long)ctx->data_end))
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP));
    if (srh->segments_left == 0)
        TAILCALL_RETURN(ctx, endpoint_not_decapsulated(ctx, srh->nexthdr, l3_off));

    int action = GTP6D_NOT_CONVERTED;
    if (srh->nexthdr == IPPROTO_UDP)
        action = CALL_WITH_CONST_L3(l3_off, process_end_m_gtp6_d, ctx, ip6h, srh,
                                    &tctx->sid_entry, aux);
    if (action == GTP6D_NOT_CONVERTED) {
        // Read the offset again: holding l3_off across the conversion costs
        // the stack slot that takes the chain over the budget.
        tctx = tailcall_ctx_read_endpoint();
        if (!tctx) TAILCALL_RETURN(ctx, XDP_DROP);
        action = gtp6d_segments_left(ctx, tctx->l3_offset);
    }
    TAILCALL_RETURN(ctx, action);
}

// ========== Pattern C: localsid + nosrh decap helper + FIB redirect ==========
//
// These targets share the nosrh path shape "srv6_decap_nosrh + nosrh_fib_*"
// rather than calling a *_nosrh process function, so they keep their
// handwritten bodies (the *_DUAL macro assumes the *_nosrh fn does its own
// stripping internally).

SEC("xdp")
int tailcall_endpoint_end_dx2(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);

    if (tctx->dispatch_type == DISPATCH_NOSRH) {
        if (!aux) TAILCALL_RETURN(ctx,XDP_DROP);
        __u32 oif;
        __builtin_memcpy(&oif, aux->nexthop.nexthop, sizeof(__u32));
        if (oif == 0) TAILCALL_RETURN(ctx,XDP_DROP);
        if (tctx->inner_proto != IPPROTO_ETHERNET) // see l2_nosrh_not_a_frame
            TAILCALL_RETURN(ctx,l2_nosrh_not_a_frame(ctx, l3_off));
        if (CALL_WITH_CONST_L3(l3_off, srv6_decap_l2_nosrh, ctx, tctx->inner_proto) != 0)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP));
        TAILCALL_RETURN(ctx,xdp_redirect_dev(ctx, oif));
    }

    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);

    int action = CALL_WITH_CONST_L3(l3_off, process_end_dx2, ctx, ip6h, srh, &tctx->sid_entry, aux);
    TAILCALL_RETURN(ctx,action);
}

SEC("xdp")
int tailcall_endpoint_end_dx4(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);

    if (tctx->dispatch_type == DISPATCH_NOSRH) {
        // A configured nexthop (End.DX4 aux) is the adjacency; without
        // one the ingress lookup, or a plugin's VRF grant.
        if (aux)
            TAILCALL_RETURN(ctx,nosrh_decap_and_adj(ctx, aux, tctx->inner_proto, l3_off, IPPROTO_IPIP));
        __u32 fib_ifindex;
        if (resolve_decap_vrf(&tctx->sid_entry, NULL, ctx, &fib_ifindex) != 0)
            TAILCALL_RETURN(ctx,XDP_DROP);
        if (tctx->inner_proto != IPPROTO_IPIP)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP));
        TAILCALL_RETURN(ctx, nosrh_decap_and_fib_on(ctx, fib_ifindex, IPPROTO_IPIP, l3_off));
    }

    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);

    int action = CALL_WITH_CONST_L3(l3_off, process_end_dx4, ctx, ip6h, srh, &tctx->sid_entry, aux);
    TAILCALL_RETURN(ctx,action);
}

SEC("xdp")
int tailcall_endpoint_end_dx6(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);

    if (tctx->dispatch_type == DISPATCH_NOSRH) {
        // A configured nexthop (End.DX6 aux) is the adjacency; without
        // one the ingress lookup, or a plugin's VRF grant.
        if (aux)
            TAILCALL_RETURN(ctx,nosrh_decap_and_adj(ctx, aux, tctx->inner_proto, l3_off, IPPROTO_IPV6));
        __u32 fib_ifindex;
        if (resolve_decap_vrf(&tctx->sid_entry, NULL, ctx, &fib_ifindex) != 0)
            TAILCALL_RETURN(ctx,XDP_DROP);
        if (tctx->inner_proto != IPPROTO_IPV6)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP));
        TAILCALL_RETURN(ctx, nosrh_decap_and_fib_on(ctx, fib_ifindex, IPPROTO_IPV6, l3_off));
    }

    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);

    int action = CALL_WITH_CONST_L3(l3_off, process_end_dx6, ctx, ip6h, srh, &tctx->sid_entry, aux);
    TAILCALL_RETURN(ctx,action);
}

SEC("xdp")
int tailcall_endpoint_end_dt4(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);

    if (tctx->dispatch_type == DISPATCH_NOSRH) {
        // Resolve the decap VRF before the strip -- for a plugin handoff it
        // comes from the grant (keyed by the SID's aux_index in tctx), and a
        // plugin SID with no grant drops rather than using the ingress table.
        __u32 fib_ifindex;
        if (resolve_decap_vrf(&tctx->sid_entry, aux, ctx, &fib_ifindex) != 0)
            TAILCALL_RETURN(ctx,XDP_DROP);
        if (tctx->inner_proto != IPPROTO_IPIP)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP));
        TAILCALL_RETURN(ctx, nosrh_decap_and_fib_on(ctx, fib_ifindex, IPPROTO_IPIP, l3_off));
    }

    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);

    int action = CALL_WITH_CONST_L3(l3_off, process_end_dt4, ctx, ip6h, srh, &tctx->sid_entry, aux);
    TAILCALL_RETURN(ctx,action);
}

SEC("xdp")
int tailcall_endpoint_end_dt6(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);

    if (tctx->dispatch_type == DISPATCH_NOSRH) {
        __u32 fib_ifindex;
        if (resolve_decap_vrf(&tctx->sid_entry, aux, ctx, &fib_ifindex) != 0)
            TAILCALL_RETURN(ctx,XDP_DROP);
        if (tctx->inner_proto != IPPROTO_IPV6)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_DECAP_PROTO_DROP));
        TAILCALL_RETURN(ctx, nosrh_decap_and_fib_on(ctx, fib_ifindex, IPPROTO_IPV6, l3_off));
    }

    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);

    int action = CALL_WITH_CONST_L3(l3_off, process_end_dt6, ctx, ip6h, srh, &tctx->sid_entry, aux);
    TAILCALL_RETURN(ctx,action);
}

SEC("xdp")
int tailcall_endpoint_end_dt46(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);

    if (tctx->dispatch_type == DISPATCH_NOSRH) {
        __u32 fib_ifindex;
        if (resolve_decap_vrf(&tctx->sid_entry, aux, ctx, &fib_ifindex) != 0)
            TAILCALL_RETURN(ctx,XDP_DROP);
        TAILCALL_RETURN(ctx, nosrh_decap_and_fib_on(ctx, fib_ifindex, tctx->inner_proto, l3_off));
    }

    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);

    int action = CALL_WITH_CONST_L3(l3_off, process_end_dt46, ctx, ip6h, srh, &tctx->sid_entry, aux);
    TAILCALL_RETURN(ctx,action);
}

// End.AS: same handwritten shape as End.DX4/DX6 — the nosrh branch calls
// srv6_decap*_nosrh directly with a constant expected proto per family and
// must NOT pre-derive ip6h (the DUAL macro's ip6h bounds check lets clang
// elide the decap helper's own eth check, which the verifier then rejects
// on the merged path).
SEC("xdp")
int tailcall_endpoint_end_as(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);
    if (!aux) TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    __u8 inner_type = aux->service.inner_type;

    if (tctx->dispatch_type == DISPATCH_NOSRH) {
        if (inner_type == SVC_INNER_ETHERNET) {
            if (aux->service.iface_out == 0)
                TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
            if (CALL_WITH_CONST_L3(l3_off, srv6_decap_l2_nosrh, ctx, tctx->inner_proto) != 0)
                TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
            TAILCALL_RETURN(ctx,xdp_redirect_dev(ctx, aux->service.iface_out));
        }
        if (inner_type == SVC_INNER_IPV4) {
            if (CALL_WITH_CONST_L3(l3_off, srv6_decap_nosrh, ctx, IPPROTO_IPIP, tctx->inner_proto) != 0)
                TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
            TAILCALL_RETURN(ctx,svc_fwd_l3_out(ctx, aux, SVC_INNER_IPV4));
        }
        if (inner_type == SVC_INNER_IPV6) {
            if (CALL_WITH_CONST_L3(l3_off, srv6_decap_nosrh, ctx, IPPROTO_IPV6, tctx->inner_proto) != 0)
                TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
            TAILCALL_RETURN(ctx,svc_fwd_l3_out(ctx, aux, SVC_INNER_IPV6));
        }
        TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    }

    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);

    int action = CALL_WITH_CONST_L3(l3_off, process_end_as, ctx, ip6h, srh,
                                    &tctx->sid_entry, aux);
    TAILCALL_RETURN(ctx,action);
}

// End.AD: SRH-only (reduced encap carries no next segment, so there is no
// valid return state to cache — the front door would loop the return
// traffic back to this very SID). Cache seeding and delivery live in
// process_end_ad / svc_ad_cache_seed.
SEC("xdp")
int tailcall_endpoint_end_ad(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);
    if (!aux) TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    if (tctx->dispatch_type == DISPATCH_NOSRH)
        TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);

    int action = CALL_WITH_CONST_L3(l3_off, process_end_ad, ctx, ip6h, srh,
                                    &tctx->sid_entry, aux);
    TAILCALL_RETURN(ctx,action);
}

// End.AM: SRH-only like End.AD — the reduced-encap form carries no SRH to
// masquerade or de-masquerade against.
SEC("xdp")
int tailcall_endpoint_end_am(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);
    if (!aux) TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    if (tctx->dispatch_type == DISPATCH_NOSRH)
        TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);

    int action = CALL_WITH_CONST_L3(l3_off, process_end_am, ctx, ip6h, srh,
                                    &tctx->sid_entry, aux);
    TAILCALL_RETURN(ctx,action);
}

SEC("xdp")
int tailcall_endpoint_end_un(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);
    int fmt = aux ? usid_resolve_format(aux) : USID_FMT_INVALID;
    if (fmt == USID_FMT_INVALID)
        TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_USID_DROP));

    int action = CALL_WITH_CONST_L3(l3_off, process_end_un_core, ctx,
                                    tctx, aux, 0, fmt);
    // USD on a no-SRH container that ends here: same decap shape as
    // End.DT46's nosrh branch. The uN aux has no VRF, so nosrh_fib_*
    // falls back to the ingress ifindex.
    if (action == USID_RET_USD_NOSRH)
        TAILCALL_RETURN(ctx,nosrh_decap_and_fib(ctx, aux, tctx->inner_proto, l3_off));
    TAILCALL_RETURN(ctx,action);
}

// uT: uN with the FIB lookup bound to the aux VRF (RFC 9800 Sec.4.1.3).
// The aux carries the VRF ifindex in its leading bytes (the l3vrf view of
// the usid variant), so the USD decap below lands in the VRF too.
SEC("xdp")
int tailcall_endpoint_end_ut(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);
    int fmt = aux ? usid_resolve_format(aux) : USID_FMT_INVALID;
    if (fmt == USID_FMT_INVALID)
        TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_USID_DROP));

    int action = CALL_WITH_CONST_L3(l3_off, process_end_un_core, ctx,
                                    tctx, aux, 1, fmt);
    // USD decap in the VRF: the aux carries the ifindex in its leading
    // bytes, which is exactly what nosrh_decap_and_fib consumes.
    if (action == USID_RET_USD_NOSRH)
        TAILCALL_RETURN(ctx,nosrh_decap_and_fib(ctx, aux, tctx->inner_proto, l3_off));
    TAILCALL_RETURN(ctx,action);
}

// End / End.X with REPLACE-CSID (RFC 9800 Sec.4.2). The csid length
// (LNFL) comes from the aux and selects one of two constant-folded core
// variants; everything else mirrors the uN/uT shape, including the USD
// no-SRH sentinel (FIB forward for End, the adjacency for End.X).
static __always_inline int end_replace_tailcall(struct xdp_md *ctx, int is_endx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) return XDP_DROP;
    // Open-coded TAILCALL_BOUND_L3OFF: that macro returns through the
    // epilogue, which the SEC wrappers below already apply once.
    __u16 l3_off = tctx->l3_offset;
    if (l3_off > 22) return XDP_DROP;

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);
    if (!aux)
        return xdp_drop_ctx(ctx, STATS_REPLACE_CSID_DROP);

    int action;
    if (aux->usid.csid_len_bytes == 4)
        action = CALL_WITH_CONST_L3(l3_off, process_end_replace_core, ctx,
                                    &tctx->sid_entry, aux, is_endx, 4,
                                    tctx->dispatch_type, tctx->inner_proto);
    else if (aux->usid.csid_len_bytes == 2)
        action = CALL_WITH_CONST_L3(l3_off, process_end_replace_core, ctx,
                                    &tctx->sid_entry, aux, is_endx, 2,
                                    tctx->dispatch_type, tctx->inner_proto);
    else
        return xdp_drop_ctx(ctx, STATS_REPLACE_CSID_DROP);

    if (action == USID_RET_USD_NOSRH) {
        if (is_endx)
            return nosrh_decap_and_adj(ctx, aux,
                                       tctx->inner_proto, l3_off, ADJ_DECAP_ANY);
        return nosrh_decap_and_fib(ctx, aux, tctx->inner_proto, l3_off);
    }
    return action;
}

SEC("xdp")
int tailcall_endpoint_end_replace(struct xdp_md *ctx)
{
    TAILCALL_RETURN(ctx, end_replace_tailcall(ctx, 0));
}

SEC("xdp")
int tailcall_endpoint_end_x_replace(struct xdp_md *ctx)
{
    TAILCALL_RETURN(ctx, end_replace_tailcall(ctx, 1));
}

SEC("xdp")
int tailcall_endpoint_end_ua(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);
    int fmt = aux ? usid_resolve_format(aux) : USID_FMT_INVALID;
    if (fmt == USID_FMT_INVALID)
        TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_USID_DROP));

    int action = CALL_WITH_CONST_L3(l3_off, process_end_ua_core, ctx,
                                    tctx, aux, fmt);
    // USD on a bare uA SID with no SRH: decap and forward the exposed
    // packet over the adjacency.
    if (action == USID_RET_USD_NOSRH)
        TAILCALL_RETURN(ctx,nosrh_decap_and_adj(ctx, aux,
                                                tctx->inner_proto, l3_off, ADJ_DECAP_ANY));
    TAILCALL_RETURN(ctx,action);
}

SEC("xdp")
int tailcall_endpoint_end_dx2v(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx) TAILCALL_RETURN(ctx,XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    TAILCALL_BUILTIN_AUX_LOOKUP(tctx, aux);

    if (tctx->dispatch_type == DISPATCH_NOSRH) {
        if (!aux) TAILCALL_RETURN(ctx,xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP));
        int action = CALL_WITH_CONST_L3(l3_off, process_end_dx2v_nosrh, ctx,
                                        tctx->inner_proto, aux);
        TAILCALL_RETURN(ctx,action);
    }

    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh);

    int action = CALL_WITH_CONST_L3(l3_off, process_end_dx2v, ctx, ip6h, srh,
                                    &tctx->sid_entry, aux);
    TAILCALL_RETURN(ctx,action);
}
