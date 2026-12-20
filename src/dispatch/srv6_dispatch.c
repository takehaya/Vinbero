// SRv6 dispatchers — tail call entry points from the main pipeline.
// Included from xdp_prog.c — not compiled standalone.

#define ICMPV6_ND_FIRST 133 // Router Solicitation
#define ICMPV6_ND_LAST  137 // Redirect

// Packets that never leave the link they arrive on, whatever table covers
// their destination: the kernel of this node is their only receiver. The
// kernel does not forward them through a unicast route either, so a covering
// headend entry (a VRF's ::/0 or 0.0.0.0/0 above all) must not encapsulate
// them. They are IPv6 packets to a multicast (ff00::/8) or link-local
// (fe80::/10) destination and every Neighbor Discovery message (ICMPv6 types
// 133 to 137, which a neighbour also sends to a unicast global address), and
// IPv4 packets to a multicast destination (224.0.0.0/4) or the limited
// broadcast address. The node's own unicast addresses and an IPv4 subnet's
// directed broadcast are not recognized here.
//
// The headend lookup (process_headend_v4/v6) and the service-proxy return
// front door (try_service_return) both hand these packets to the kernel.
// ip6h must be bounds-checked for a struct ipv6hdr.
static __always_inline int l3_for_kernel_v6(struct ipv6hdr *ip6h, void *data_end)
{
    __u8 d0 = ip6h->daddr.s6_addr[0];
    if (d0 == 0xff)
        return 1;
    if (d0 == 0xfe && (ip6h->daddr.s6_addr[1] & 0xc0) == 0x80)
        return 1;
    if (ip6h->nexthdr != IPPROTO_ICMPV6)
        return 0;
    __u8 *icmp_type = (__u8 *)(ip6h + 1);
    if ((void *)(icmp_type + 1) > data_end)
        return 0;
    return *icmp_type >= ICMPV6_ND_FIRST && *icmp_type <= ICMPV6_ND_LAST;
}

// iph must be bounds-checked for a struct iphdr.
static __always_inline int l3_for_kernel_v4(struct iphdr *iph)
{
    __u8 d0 = ((__u8 *)&iph->daddr)[0];
    return (d0 & 0xf0) == 0xe0 || iph->daddr == 0xffffffff;
}

// vrf_id selects the VRF whose headend entries the packet is matched against.
static __always_inline int process_headend_v4(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    struct iphdr *iph,
    __u16 l3_offset,
    __u32 vrf_id)
{
    if (l3_for_kernel_v4(iph))
        return XDP_PASS;

    struct headend_v4_key key = { .prefixlen = HEADEND_KEY_VRF_BITS + 32 };
    __be32 instance = bpf_htonl(vrf_id);
    __builtin_memcpy(key.instance, &instance, sizeof(key.instance));
    __builtin_memcpy(key.addr, &iph->daddr, IPV4_ADDR_LEN);

    struct headend_entry *entry = bpf_map_lookup_elem(&headend_v4_map, &key);
    if (!entry)
        return XDP_PASS;

    // Hashed for every headend packet (not only grouped ones): the hash also
    // becomes the outer flow-label entropy that keeps the underlay's ECMP
    // from polarizing on the identical outer {src, dst} of a PE pair.
    __u32 flow_hash = ecmp_flow_hash_v4(ctx, iph, l3_offset);
    entry = ecmp_resolve_headend(entry, flow_hash);
    if (!entry)
        return XDP_DROP; // pure group reference with a dead group: no fallback

    if (tailcall_ctx_write_headend(entry, l3_offset, DISPATCH_HEADEND_V4, entry->mode, flow_hash) == 0)
        bpf_tail_call(ctx, &headend_v4_progs, entry->mode);

    return XDP_PASS;
}

static __always_inline int process_headend_v6(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    struct ipv6hdr *ip6h,
    __u16 l3_offset,
    __u32 vrf_id)
{
    if (l3_for_kernel_v6(ip6h, (void *)(long)ctx->data_end))
        return XDP_PASS;

    struct headend_v6_key key = { .prefixlen = HEADEND_KEY_VRF_BITS + 128 };
    __be32 instance = bpf_htonl(vrf_id);
    __builtin_memcpy(key.instance, &instance, sizeof(key.instance));
    __builtin_memcpy(key.addr, &ip6h->daddr, IPV6_ADDR_LEN);

    struct headend_entry *entry = bpf_map_lookup_elem(&headend_v6_map, &key);
    if (!entry)
        return XDP_PASS;

    __u32 flow_hash = ecmp_flow_hash_v6(ctx, ip6h, l3_offset);
    entry = ecmp_resolve_headend(entry, flow_hash);
    if (!entry)
        return XDP_DROP;

    if (tailcall_ctx_write_headend(entry, l3_offset, DISPATCH_HEADEND_V6, entry->mode, flow_hash) == 0)
        bpf_tail_call(ctx, &headend_v6_progs, entry->mode);

    return XDP_PASS;
}

static __always_inline int process_srv6_decap_nosrh(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    __u16 l3_offset)
{
    __u8 nh = ip6h->nexthdr;

    struct lpm_key_v6 key = { .prefixlen = 128 };
    __builtin_memcpy(key.addr, &ip6h->daddr, IPV6_ADDR_LEN);
    struct sid_function_entry *entry = bpf_map_lookup_elem(&sid_function_map, &key);
    if (!entry)
        return XDP_PASS;
    // A held SID address (the held marker) drops its packets: neither the
    // kernel nor a covering headend entry may serve an address kept for the
    // SID removed from it.
    if (sid_entry_is_held(entry))
        return XDP_DROP;

    // uN/uA/uT process any upper-layer protocol without an SRH (RFC 9800
    // Sec.4.1: NEXT-C-SID applies to SRH-less packets too). Everything
    // else keeps the reduced-encap gate: only tunnel payloads decap here.
    if (entry->action != SRV6_LOCAL_ACTION_END_UN &&
        entry->action != SRV6_LOCAL_ACTION_END_UA &&
        entry->action != SRV6_LOCAL_ACTION_END_UT &&
        entry->action != SRV6_LOCAL_ACTION_END_REPLACE &&
        entry->action != SRV6_LOCAL_ACTION_END_X_REPLACE &&
        nh != IPPROTO_IPIP && nh != IPPROTO_IPV6 && nh != IPPROTO_ETHERNET)
        return XDP_PASS;

    if (tailcall_ctx_write_sid(entry, l3_offset, DISPATCH_NOSRH, nh, entry->action) == 0)
        bpf_tail_call(ctx, &sid_endpoint_progs, entry->action);

    return XDP_PASS;
}

static __always_inline int process_srv6_localsid(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    struct ipv6hdr *ip6h,
    __u16 l3_offset)
{
    if (ip6h->nexthdr != IPPROTO_ROUTING)
        return XDP_PASS;

    void *data_end = (void *)(long)ctx->data_end;
    void *srh_ptr = (void *)(ip6h + 1);
    if (srh_ptr + 8 > data_end)
        return XDP_PASS;

    struct ipv6_sr_hdr *srh = (struct ipv6_sr_hdr *)srh_ptr;
    if (srh->type != IPV6_SRCRT_TYPE_4)
        return XDP_PASS;

    struct lpm_key_v6 key = { .prefixlen = 128 };
    __builtin_memcpy(key.addr, &ip6h->daddr, IPV6_ADDR_LEN);

    struct sid_function_entry *entry = bpf_map_lookup_elem(&sid_function_map, &key);
    if (!entry)
        return XDP_PASS;
    // A held SID address (the held marker) drops its packets: neither the
    // kernel nor a covering headend entry may serve an address kept for the
    // SID removed from it.
    if (sid_entry_is_held(entry))
        return XDP_DROP;

    if (tailcall_ctx_write_sid(entry, l3_offset, DISPATCH_LOCALSID, 0, entry->action) == 0)
        bpf_tail_call(ctx, &sid_endpoint_progs, entry->action);

    return XDP_PASS;
}
