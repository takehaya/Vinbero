// Main XDP entry point and L3 pipeline.
// Included from xdp_prog.c — not compiled standalone.

// ========== L3 Pipeline ==========

// vrf_id is the ingress VRF the front door resolved (0 = global/underlay).
static __always_inline int process_l3(struct xdp_md *ctx, __u16 l3_offset, __u16 proto,
                                      __u32 vrf_id)
{
    if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ethhdr *eth;
        struct ipv6hdr *ip6h;

        // Local SIDs serve the underlay: only a non-IRB packet that entered on
        // the global VRF looks up sid_function_map.
        if (vrf_id == 0 && !tailcall_ctx_is_irb_routed()) {
            // Stage 1: SRH-based endpoint processing
            REDERIVE_ETH_IP6(ctx, l3_offset, eth, ip6h);
            int action = process_srv6_localsid(ctx, eth, ip6h, l3_offset);
            if (action != XDP_PASS) return action;

            // Stage 2: Reduced SRH decap (no SRH present)
            REDERIVE_ETH_IP6(ctx, l3_offset, eth, ip6h);
            action = process_srv6_decap_nosrh(ctx, ip6h, l3_offset);
            if (action != XDP_PASS) return action;
        }

        // Stage 3: Headend encapsulation. The headend tables are keyed by
        // {vrf_id, prefix}: a packet is matched in its ingress VRF only, and
        // a miss is not looked up again in the global VRF.
        REDERIVE_ETH_IP6(ctx, l3_offset, eth, ip6h);
        return process_headend_v6(ctx, eth, ip6h, l3_offset, vrf_id);
    }

    if (proto == bpf_htons(ETH_P_IP)) {
        struct ethhdr *eth;
        struct iphdr *iph;
        REDERIVE_ETH_IP4(ctx, l3_offset, eth, iph);
        return process_headend_v4(ctx, eth, iph, l3_offset, vrf_id);
    }

    return XDP_PASS;
}

// Keep a single call site for each circuit dispatcher, tagged or not.
// Both inline here so a successful tail call replaces vinbero_main itself.
static __always_inline int process_packet(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    void *data_end,
    __u64 pkt_len)
{
    __u16 inner_proto = eth->h_proto;
    __u16 vlan_id = 0;
    __u16 l3_offset = 14;
    if (inner_proto == bpf_htons(ETH_P_8021Q) ||
        inner_proto == bpf_htons(ETH_P_8021AD)) {
        struct vlan_hdr *vhdr = (void *)(eth + 1);
        if ((void *)(vhdr + 1) > data_end)
            return XDP_PASS;
        vlan_id = bpf_ntohs(vhdr->h_vlan_TCI) & 0x0FFF;
        inner_proto = vhdr->h_vlan_encapsulated_proto;
        l3_offset = 18;
    }
    __u32 vrf_id = 0;

    // Ingress VRF front door: resolve {ifindex, vlan} -> vrf_id once, gate
    // unmapped ACs under default-deny, and stash vrf_id for all downstream
    // paths (L2 / SID / headend / MUP). Runs before try_l2_headend so the
    // policy covers every ingress path.
    // INGRESS_VRF_CIRCUIT_ONLY (a tag with no AC on a tenant port) still
    // runs the two circuit lookups below and is dropped after them.
    int vrf_verdict = resolve_ingress_vrf(ctx, vlan_id, &vrf_id);
    if (vrf_verdict >= 0) {
        if (vrf_verdict == XDP_DROP)
            STATS_INC(STATS_VRF_DENY_DROP, pkt_len);
        return vrf_verdict;
    }
    tailcall_ctx_set_vrf(vrf_id);

    // Service-proxy return path. Before try_l2_headend: a proxy
    // IFACE-IN is a dedicated circuit, so a hit preempts every other
    // ingress role of the port; a miss costs one hash lookup.
    int svc_action = try_service_return(ctx, ctx->ingress_ifindex, vlan_id,
                                        l3_offset, inner_proto);
    if (svc_action >= 0)
        return svc_action;

    __u32 irb_vrf_id = 0;
    int l2_action = try_l2_headend(ctx, ctx->ingress_ifindex, vlan_id, pkt_len, &irb_vrf_id);
    if (l2_action >= 0)
        return l2_action;

    if (l2_action == L2_RESULT_IRB_ROUTE) {
        vrf_id = irb_vrf_id;
        tailcall_ctx_set_irb_vrf(vrf_id);
    } else if (vrf_verdict == INGRESS_VRF_CIRCUIT_ONLY) {
        // No configured circuit took the unknown tag: it never reaches L3.
        return xdp_drop_stat(STATS_VLAN_UNMAPPED_DROP, pkt_len);
    }

    if (l3_offset == 14)
        return process_l3(ctx, 14, inner_proto, vrf_id);

    void *data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (inner_proto == bpf_htons(ETH_P_8021Q) ||
        inner_proto == bpf_htons(ETH_P_8021AD)) {
        struct vlan_hdr *v2a = (struct vlan_hdr *)(eth + 1);
        if ((void *)(v2a + 1) > data_end)
            return XDP_PASS;
        struct vlan_hdr *v2b = v2a + 1;
        if ((void *)(v2b + 1) > data_end)
            return XDP_PASS;
        return process_l3(ctx, 22, v2b->h_vlan_encapsulated_proto, vrf_id);
    }
    return process_l3(ctx, 18, inner_proto, vrf_id);
}

// ========== Main XDP Entry Point ==========

SEC("xdp_vinbero_main")
int vinbero_main(struct xdp_md *ctx)
{
    // The tc ingress program (the decap hand-over, core/decap_meta.h, and
    // tc-mode BUM) and the native xdp-mode BUM devmap egress program trust
    // metadata, so none may come from outside this program: it replaces
    // what the frame arrived with by 4 zero bytes of its own (core/xdp_meta.h).
    xdp_meta_own(ctx);

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u64 pkt_len = data_end - data;
    int action = XDP_PASS;

    STATS_INC(STATS_RX_PACKETS, pkt_len);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        goto out;

    action = process_packet(ctx, eth, data_end, pkt_len);

out:
    // Only paths without a successful tail call reach here, including
    // circuit decisions made locally and the fallback for an empty slot.
    stats_action_inc(action, pkt_len);

    return xdp_final_action(action);
}
