// Service-programming return path (draft-ietf-spring-srv6-service-programming).
// Included from xdp_prog.c — not compiled standalone.
//
// A proxy IFACE-IN is a dedicated attachment circuit: every frame arriving
// on it belongs to the one proxy segment bound to that circuit. The front
// door (xdp_main) calls try_service_return before try_l2_headend; a miss
// returns -1 and the packet continues down the ordinary pipeline, so
// non-proxy traffic pays exactly one hash lookup.
//
// The bpf_tail_call into service_return_progs below must stay the single
// lexical site referencing that PROG_ARRAY in this translation unit: a
// second site silently breaks XDP_REDIRECT from the targets (see the
// repro note in dispatch/l2_headend.c).

// Map the outermost ethertype to the SVC_INNER_* capability required to
// accept the frame. An Ethernet-typed circuit accepts any frame (the whole
// frame is the payload); an L3-typed circuit accepts only its own family.
static __always_inline int svc_inner_type_ok(__u8 mask, __u16 eth_proto)
{
    if (mask & SVC_INNER_ETHERNET)
        return 1;
    if (eth_proto == bpf_htons(ETH_P_IP))
        return mask & SVC_INNER_IPV4;
    if (eth_proto == bpf_htons(ETH_P_IPV6))
        return mask & SVC_INNER_IPV6;
    return 0;
}

// The return paths re-derive the inner flow's ECMP hash with
// ecmp_flow_hash_l3 (core/srv6_ecmp.h) so the outer header carries per-flow
// entropy instead of a constant-zero flow label. Without it every flow a proxy
// returns collapses onto one underlay ECMP path: the outer {src, dst} is fixed
// per circuit, so the flow label is the only field a transit router can spread
// on. An Ethernet circuit passes l3_off 0 and stays unlabeled, matching the
// headend, which does not hash an L2 payload. End.AM needs none of this: it
// forwards the packet's original outer header, label included.

// ========== Next segment on this node ==========
//
// The next segment of the chain can be a SID of this node, e.g. a firewall
// in front of the VPN decap on the egress PE: [End.AS, End.DT4] on one node.
// The return path then runs that SID's behavior as End does
// (endpoint_local_redispatch) instead of looking it up in the FIB, which
// would drop the packet or send it out of the node still encapsulated.
//
// Only for a circuit in the global VRF: local SIDs serve only vrf_id 0
// (docs/design/en/vrf.md, Local SIDs and ACs), and a circuit that is an AC
// of a tenant VRF keeps the FIB lookup, so it reaches no local SID through
// this path. In the global VRF, End.AS's segment list is the operator's
// static cache and End.AD's was cached from an SRv6 packet that came to the
// proxy SID from the SR domain. End.AM's comes from the service, which
// writes the SRH it hands back (the DA check above binds only Segment
// List[0], which it writes too): it can name any SID, this node's included.
// That is the reach the global VRF gives every port that is no proxy
// circuit, since such a port runs local SIDs; a service that must not
// have it belongs on an AC of a tenant VRF.

// Whether the return program builds its packet for a local next SID:
// a circuit of the global VRF and a DA in sid_function_map.
static __always_inline int svc_next_is_local(const struct tailcall_ctx *tctx, const __u8 *da)
{
    return tctx->vrf_id == 0 && local_sid_lookup(da) != NULL;
}

// ========== Return tail-call targets ==========

// The packet the service hands back on an L3 circuit is one this node
// encapsulates and forwards into the SR domain, as a headend does, so it
// spends one hop of its lifetime (core/ip_hop.h). That is also what bounds a
// chain misconfigured to come back to the same proxy: End.AS builds a new
// outer header with hop limit 64 on every return, and End.AD replays the
// cached hop limit for as long as it stays within the update-skip margin.
// l3 is the payload's IP header. Returns -1 when the lifetime would expire
// here; the caller drops the packet, which IFACE-IN, a dedicated circuit,
// never hands to the kernel. A payload that is not a whole IPv4 or IPv6
// header is left to the caller's own checks.
static __always_inline int svc_return_spend_hop(void *l3, void *data_end)
{
    if (l3 + 1 > data_end)
        return 0;
    __u8 ver = (*(__u8 *)l3) >> 4;
    if (ver == 4) {
        struct iphdr *iph = l3;
        if ((void *)(iph + 1) > data_end)
            return 0;
        return ipv4_spend_hop(iph);
    }
    if (ver == 6) {
        struct ipv6hdr *ip6h = l3;
        if ((void *)(ip6h + 1) > data_end)
            return 0;
        return ipv6_spend_hop(ip6h);
    }
    return 0;
}

// Whether the payload the service hands back on an End.AD circuit is of the
// type nexthdr, the Next Header of the cached SRH, names. The front door
// checks only the frame's EtherType against the circuit's type, and the
// service writes the IP version behind it: an IPv6 packet behind EtherType
// 0x0800 must not leave under Next Header 4. l3 is the payload at l3_off; an
// Ethernet circuit (l3_off 0) carries a whole frame.
static __always_inline int svc_ad_payload_matches(__u8 nexthdr, __u16 l3_off, void *l3, void *data_end)
{
    if (l3_off == 0)
        return nexthdr == IPPROTO_ETHERNET;
    if (l3 + 1 > data_end)
        return 0;
    __u8 ver = (*(__u8 *)l3) >> 4;
    return (ver == 4 && nexthdr == IPPROTO_IPIP) || (ver == 6 && nexthdr == IPPROTO_IPV6);
}

// End.AM spent the outer hop on the forward path (process_end_am), and the
// return path forwards the header as the service hands it back. A packet the
// return hands to the kernel is forwarded by the kernel, which spends a hop
// of it again: give that one back, as endpoint_settle_hop_limit does.
static __always_inline void svc_am_return_give_back_hop(struct xdp_md *ctx, __u16 l3_off)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ipv6hdr *ip6h = data + l3_off;
    if ((void *)(ip6h + 1) > data_end || ip6h->hop_limit == 255)
        return;
    ip6h->hop_limit++;
}

// SVC_RET_AS: re-encapsulate the service's output from the static CACHE
// (tctx->headend, copied from service_ingress_entry.encap by the front
// door below). L3 circuits carry the real l3_offset; an Ethernet circuit
// carries 0 and the whole frame is the payload (see DISPATCH_SERVICE_RETURN).
SEC("xdp")
int tailcall_service_return_as(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read();
    if (!tctx) TAILCALL_RETURN(ctx, XDP_DROP);

    struct headend_entry *entry = &tctx->headend;
    if (entry->num_segments < 1 || entry->num_segments > MAX_SEGMENTS)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    // The cache's first segment is the DA of the packet built below.
    __u8 mode = svc_next_is_local(tctx, entry->segments[0])
                    ? FIB_ENCAP_BUILD_ONLY : FIB_ENCAP_STRICT_DROP;

    if (tctx->l3_offset == 0) {
        // Ethernet circuit: wrap the whole frame (H.Encaps.L2 shape).
        void *data = (void *)(long)ctx->data;
        void *data_end = (void *)(long)ctx->data_end;
        __u16 l2_frame_len = (__u16)(data_end - data);
        int action = do_h_encaps_l2_mode(ctx, entry, l2_frame_len, tctx->vrf_id, mode);
        if (action == ENCAP_BUILT)
            action = endpoint_run_built_local(ctx, ETH_HLEN);
        TAILCALL_RETURN(ctx, action);
    }

    TAILCALL_BOUND_L3OFF(tctx, l3_off);
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    struct ethhdr saved_eth;
    __builtin_memcpy(&saved_eth, eth, sizeof(saved_eth));

    // The front door validated the payload against the circuit's inner
    // type mask; the IP version nibble picks the concrete family here.
    void *l3 = data + l3_off;
    if (l3 + 1 > data_end)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    __u8 ver = (*(__u8 *)l3) >> 4;

    // The inner length that becomes the outer IPv6 payload_len must come
    // from the wire, not from the service's claimed header length: the NF
    // on the IFACE-IN circuit is outside the trust boundary, so a bug or
    // malice claiming a tot_len larger than the frame would inject a
    // malformed SR packet into the domain (and a smaller one truncates).
    // Clamp to the on-wire L3 length.
    __u16 wire_len = (__u16)((char *)data_end - (char *)l3);

    // Carry the inner flow's entropy into the outer flow label. The L3 encap
    // path (do_h_encaps_mode_core, reached below) builds the outer header from
    // headend_ctx_flow_label(0), which reads tctx->flow_hash (0 from the return
    // front door); seed it here so the re-encapsulated packet spreads over the
    // underlay's ECMP like a headend encap would. Set before the encap adjusts
    // headroom. The Ethernet branch returned above and is unaffected:
    // do_h_encaps_l2_mode hardcodes an unlabeled outer.
    tctx->flow_hash = ecmp_flow_hash_l3(ctx, l3_off);

    if (svc_return_spend_hop(l3, data_end) != 0)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP));

    int action;
    if (ver == 4) {
        struct iphdr *iph = (struct iphdr *)l3;
        if ((void *)(iph + 1) > data_end)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
        __u16 claimed = bpf_ntohs(iph->tot_len);
        if (claimed < sizeof(struct iphdr) || claimed > wire_len)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
        action = CALL_WITH_CONST_L3(l3_off, do_h_encaps_mode_core, ctx,
                                    &saved_eth, entry, IPPROTO_IPIP, claimed, tctx->vrf_id,
                                    false, mode);
    } else if (ver == 6) {
        struct ipv6hdr *inner_ip6h = (struct ipv6hdr *)l3;
        if ((void *)(inner_ip6h + 1) > data_end)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
        __u16 claimed = bpf_ntohs(inner_ip6h->payload_len) +
                        (__u16)sizeof(struct ipv6hdr);
        if (claimed < sizeof(struct ipv6hdr) || claimed > wire_len)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
        action = CALL_WITH_CONST_L3(l3_off, do_h_encaps_mode_core, ctx,
                                    &saved_eth, entry, IPPROTO_IPV6, claimed, tctx->vrf_id,
                                    false, mode);
    } else {
        action = xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP);
    }
    if (action == ENCAP_BUILT)
        action = endpoint_run_built_local(ctx, ETH_HLEN);
    if (action == XDP_PASS)
        action = xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP);
    TAILCALL_RETURN(ctx, action);
}

// SVC_RET_AD: prepend the dynamically cached outer IPv6 + SRH. The cache
// was seeded by the forward direction in the ready-to-prepend form
// (SL decremented, DA = next segment, flow label zeroed); only the
// payload length needs recomputing per packet. A miss or an invalid row
// drops: the chain has not taught us where this circuit's traffic goes.
SEC("xdp")
int tailcall_service_return_ad(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read();
    if (!tctx) TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    struct service_ingress_key key = {
        .ifindex = ctx->ingress_ifindex,
        .vlan_id = tctx->svc_vlan_id,
    };
    struct ad_cache_val *val = bpf_map_lookup_elem(&ad_cache_map, &key);
    if (!val || !val->valid)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    // Seqlock read: snapshot seq before the copy; an odd value means a
    // writer is mid-update. After the copy we re-check it (see below).
    __u64 seq0 = val->seq;
    if (seq0 & 1)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    asm volatile("" ::: "memory");
    __u32 hdr_len = val->hdr_len;
    if (hdr_len < sizeof(struct ipv6hdr) + 8 || hdr_len > AD_CACHE_HDR_MAX)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    __u16 l3_off = tctx->l3_offset; // 0 = Ethernet circuit (whole frame is payload)
    if (l3_off > 22)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u16 frame_len = (__u16)(data_end - data);
    if (l3_off >= frame_len)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    __u16 payload_total = frame_len - l3_off; // Ethernet circuit: the whole frame

    // The cached SRH's Next Header (hdr[40], behind the 40-byte IPv6 header)
    // names the payload the forward path delivered; the service must hand
    // back the same type, or the replayed header would mislabel it.
    if (!svc_ad_payload_matches(val->hdr[40], l3_off, data + l3_off, data_end))
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    // Re-derive the outer flow label from the inner flow before the header is
    // prepended (the cached outer carries a zeroed flow label). Computed here
    // while the inner still sits at l3_off, ahead of the headroom grow below.
    // AD folds the hash locally instead of seeding tctx->flow_hash because it
    // prepends the cached header itself rather than going through the headend
    // encap path that reads that field.
    __u32 flow_label = ecmp_flow_label(ecmp_flow_hash_l3(ctx, l3_off));

    if (l3_off != 0 && svc_return_spend_hop(data + l3_off, data_end) != 0)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP));

    struct ethhdr saved_eth = {};
    if (l3_off != 0) {
        struct ethhdr *eth = data;
        if ((void *)(eth + 1) > data_end)
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
        __builtin_memcpy(&saved_eth, eth, sizeof(saved_eth));
    }
    saved_eth.h_proto = bpf_htons(ETH_P_IPV6);

    // Grow headroom for [Eth][cached outer], consuming the original L2
    // bytes (l3_off; zero on an Ethernet circuit where the frame itself
    // is the payload).
    if (bpf_xdp_adjust_head(ctx, -(int)(ETH_HLEN + hdr_len - l3_off)))
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    struct ethhdr *new_eth = data;
    if ((void *)(new_eth + 1) > data_end)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    __builtin_memcpy(new_eth, &saved_eth, sizeof(saved_eth));

    // Constant-size store per possible header length (see the matching
    // switch in svc_ad_cache_seed for why a variable length is rejected).
    switch (hdr_len) {
#define AD_REPLAY_CASE(n)                                            \
    case (n):                                                        \
        if (bpf_xdp_store_bytes(ctx, ETH_HLEN, val->hdr, (n)))       \
            TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP)); \
        break;
    AD_REPLAY_CASE(48)  AD_REPLAY_CASE(64)  AD_REPLAY_CASE(80)
    AD_REPLAY_CASE(96)  AD_REPLAY_CASE(112) AD_REPLAY_CASE(128)
    AD_REPLAY_CASE(144) AD_REPLAY_CASE(160) AD_REPLAY_CASE(176)
    AD_REPLAY_CASE(192) AD_REPLAY_CASE(208)
#undef AD_REPLAY_CASE
    default:
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    }

    // Seqlock re-check: if a writer touched the row while we copied it, the
    // bytes just prepended may mix two chains. Drop rather than emit a
    // torn (well-formed, so silently mis-delivered) header. hdr_len and
    // hop_limit were read under the same snapshot, so re-reading seq alone
    // covers the whole read.
    asm volatile("" ::: "memory");
    if (val->seq != seq0)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    // The cached payload_len is from the seeding packet; recompute for
    // this one: SRH (hdr_len - 40) + the payload behind it.
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    struct ipv6hdr *outer = (struct ipv6hdr *)(data + ETH_HLEN);
    if ((void *)(outer + 1) > data_end)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    outer->payload_len = bpf_htons((__u16)(hdr_len - sizeof(struct ipv6hdr)) + payload_total);
    // ipv6_set_flow_label also zeroes the low nibble of the Traffic Class
    // (see the note on it in srv6_headend_utils.h). That is safe here only
    // because svc_ad_cache_seed normalizes the cached header's Traffic Class
    // to 0 alongside the flow label, so there is no DSCP or ECN value to lose.
    // A flow_label of 0 (unparseable inner / Ethernet circuit) leaves the
    // outer unlabeled.
    ipv6_set_flow_label(outer, flow_label);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    int action;
    if (tctx->vrf_id == 0 && endpoint_local_redispatch(ctx, ETH_HLEN, &action))
        TAILCALL_RETURN(ctx, action);
    __u32 out_ifindex;
    int fib_result = srv6_fib_lookup_encap(ctx, outer, eth, &out_ifindex, tctx->vrf_id);
    action = fib_encap_result_to_xdp_action(ctx, fib_result, out_ifindex, FIB_ENCAP_STRICT_DROP);
    TAILCALL_RETURN(ctx, action);
}

// SVC_RET_AM: de-masquerade. The chain state rides inside the packet —
// restore the destination from Segment List[SL] (for SL == 0 this
// rewrites the already-masqueraded final destination, a no-op) and let
// the FIB carry it onward. No SRH means a packet this base behavior
// cannot restore (the draft's Caching flavor covers it), so drop.
SEC("xdp")
int tailcall_service_return_am(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read();
    if (!tctx) TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    TAILCALL_BOUND_L3OFF(tctx, l3_off);
    if (l3_off == 0)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP)); // AM circuits are L3-only

    struct ethhdr *eth;
    struct ipv6hdr *ip6h;
    struct ipv6_sr_hdr *srh;
    TAILCALL_PARSE_SRH_OR(ctx, l3_off, eth, ip6h, srh,
                          xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    __u8 sl = srh->segments_left;
    void *data_end = (void *)(long)ctx->data_end;
    if (!srh_packet_fits(ip6h, srh, data_end) ||
        !srh_has_segment(srh, sl) || sl >= MAX_SEGMENTS)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    void *seg_base = (void *)srh + 8;

    // De-masquerade only frames in the masqueraded form. Forward
    // masquerading always writes DA = Segment List[0]; a frame whose DA is
    // anything else never traversed this proxy, so refuse to rewrite it.
    // This is not a defence against the service: it writes both the DA and
    // the segment list, so a service that sends DA = Segment List[0] = V
    // passes and its packet is forwarded to Segment List[SL]. End.AM trusts
    // its service for the restored DA (docs/design/en/service_programming.md,
    // "End.AM masquerading proxy").
    struct in6_addr expect;
    if (copy_segment_by_index(&expect, seg_base, data_end, 0) != 0)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));
    if (__builtin_memcmp(&ip6h->daddr, &expect, sizeof(expect)) != 0)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    if (copy_segment_by_index(&ip6h->daddr, seg_base, data_end, sl) != 0)
        TAILCALL_RETURN(ctx, xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP));

    int action;
    if (tctx->vrf_id == 0 && endpoint_local_redispatch(ctx, l3_off, &action))
        TAILCALL_RETURN(ctx, action);

    // The packet still carries the service circuit's VLAN tag (IFACE-IN
    // may be {port, VLAN}); a redirect to the uplink leaves without it,
    // while a packet handed to the kernel keeps it.
    __u32 out_ifindex;
    int fib = srv6_fib_lookup_encap(ctx, ip6h, eth, &out_ifindex, tctx->vrf_id);
    action = fib_encap_result_to_xdp_action_l3(ctx, fib, out_ifindex,
                                                   FIB_ENCAP_ALLOW_NO_NEIGH_PASS, l3_off);
    if (action == XDP_PASS)
        svc_am_return_give_back_hop(ctx, l3_off);
    TAILCALL_RETURN(ctx, action);
}

// Return-path front door. Returns -1 when {ifindex, vlan} is not a proxy
// IFACE-IN (caller continues the normal pipeline) or an XDP action.
// eth_proto is the ethertype at l3_offset (inner proto for VLAN frames).
static __always_inline int try_service_return(
    struct xdp_md *ctx,
    __u32 ifindex,
    __u16 vlan_id,
    __u16 l3_offset,
    __u16 eth_proto)
{
    struct service_ingress_key key = {
        .ifindex = ifindex,
        .vlan_id = vlan_id,
    };
    struct service_ingress_entry *entry =
        bpf_map_lookup_elem(&service_ingress_map, &key);
    if (!entry)
        return -1;

    // A frame that is not the circuit's payload type is link maintenance
    // (ARP on an IPv4 circuit, LLDP, ...) — hand it to the kernel so the
    // circuit's neighbour state stays alive. Only matching payloads enter
    // the proxy.
    if (!svc_inner_type_ok(entry->inner_type_mask, eth_proto))
        return XDP_PASS;

    if (entry->inner_type_mask & SVC_INNER_ETHERNET) {
        // Ethernet-typed circuit: the whole frame (offset 0) is the
        // payload to re-encapsulate, so l3_offset must not point the
        // return program at an L3 header it would strip.
        l3_offset = 0;
    } else {
        // L3 circuit: ND, multicast and link-local traffic is link
        // maintenance too (an IPv6 ethertype match includes NS/NA, unicast
        // ones to the gateway's global address as well), and must reach
        // the kernel instead of being encapsulated into the chain. IPv6
        // uses the headend lookup's test (l3_for_kernel_v6); IPv4 passes
        // every destination from 224.0.0.0 up, a superset of
        // l3_for_kernel_v4 that also takes in the reserved 240.0.0.0/4.
        void *data = (void *)(long)ctx->data;
        void *data_end = (void *)(long)ctx->data_end;
        if (eth_proto == bpf_htons(ETH_P_IPV6)) {
            struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + l3_offset);
            if ((void *)(ip6h + 1) > data_end)
                return XDP_PASS;
            if (l3_for_kernel_v6(ip6h, data_end))
                return XDP_PASS;
        } else {
            struct iphdr *iph = (struct iphdr *)(data + l3_offset);
            if ((void *)(iph + 1) > data_end)
                return XDP_PASS;
            __u8 d0 = ((__u8 *)&iph->daddr)[0];
            if (d0 >= 224)
                return XDP_PASS; // multicast / broadcast destination
        }
    }

    if (tailcall_ctx_write_headend(&entry->encap, l3_offset,
                                   DISPATCH_SERVICE_RETURN, entry->behavior,
                                   0) == 0) {
        tailcall_ctx_set_svc_vlan(vlan_id);
        bpf_tail_call(ctx, &service_return_progs, entry->behavior);
    }
    // Unpopulated slot (behavior not implemented yet) or ctx write failure:
    // the circuit is dedicated, so fail closed rather than leaking the raw
    // service frame into the normal pipeline.
    return xdp_drop_ctx(ctx, STATS_SERVICE_PROXY_DROP);
}
