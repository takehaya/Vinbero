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

static __always_inline int process_vlan_packet(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    void *data_end,
    __u64 pkt_len)
{
    struct vlan_hdr *vhdr = (void *)(eth + 1);
    if ((void *)(vhdr + 1) > data_end)
        return XDP_PASS;

    __u16 vlan_id = bpf_ntohs(vhdr->h_vlan_TCI) & 0x0FFF;
    __u16 inner_proto = vhdr->h_vlan_encapsulated_proto;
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
                                        18, inner_proto);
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

static __always_inline int process_untagged_packet(
    struct xdp_md *ctx,
    __u16 eth_proto,
    __u64 pkt_len)
{
    __u32 vrf_id = 0;

    // Front door with vlan_id 0 (untagged AC).
    int vrf_verdict = resolve_ingress_vrf(ctx, 0, &vrf_id);
    if (vrf_verdict != INGRESS_VRF_CONTINUE) {
        if (vrf_verdict == XDP_DROP)
            STATS_INC(STATS_VRF_DENY_DROP, pkt_len);
        return vrf_verdict;
    }
    tailcall_ctx_set_vrf(vrf_id);

    // Service-proxy return path (untagged circuit). Same ordering
    // rationale as the VLAN branch above.
    int svc_action = try_service_return(ctx, ctx->ingress_ifindex, 0,
                                        14, eth_proto);
    if (svc_action >= 0)
        return svc_action;

    __u32 irb_vrf_id = 0;
    int l2_action = try_l2_headend(ctx, ctx->ingress_ifindex, 0, pkt_len, &irb_vrf_id);
    if (l2_action >= 0)
        return l2_action;

    if (l2_action == L2_RESULT_IRB_ROUTE) {
        vrf_id = irb_vrf_id;
        tailcall_ctx_set_irb_vrf(vrf_id);
    }

    return process_l3(ctx, 14, eth_proto, vrf_id);
}

// ========== Main XDP Entry Point ==========

SEC("xdp_vinbero_main")
int vinbero_main(struct xdp_md *ctx)
{
    // The tc ingress program (the decap hand-over, core/decap_meta.h, and
    // tc-mode BUM) and the native xdp-mode BUM devmap egress program trust
    // metadata, so none may come from outside this program: a frame
    // redirected in from another XDP program keeps that program's metadata
    // (see core/xdp_redirect.h).
    xdp_meta_clear(ctx);

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u64 pkt_len = data_end - data;
    int action = XDP_PASS;

    STATS_INC(STATS_RX_PACKETS, pkt_len);

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        goto out;

    __u16 eth_proto = eth->h_proto;
    if (eth_proto == bpf_htons(ETH_P_8021Q) ||
        eth_proto == bpf_htons(ETH_P_8021AD)) {
        action = process_vlan_packet(ctx, eth, data_end, pkt_len);
    } else {
        action = process_untagged_packet(ctx, eth_proto, pkt_len);
    }

out:
    // Note: When tail call succeeds, this epilogue is NOT reached.
    // Each tail call target runs tailcall_epilogue() instead.
    // This path handles: L2 headend, tail call fallback (empty slot), XDP_PASS.
    stats_action_inc(action, pkt_len);

    return xdp_final_action(action);
}
