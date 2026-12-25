// SRv6 dispatchers — tail call entry points from the main pipeline.
// Included from xdp_prog.c — not compiled standalone.

#define ICMPV6_ND_FIRST 133 // Router Solicitation
#define ICMPV6_ND_LAST  137 // Redirect
// Hop-by-Hop and Destination Options headers skipped in front of an ICMPv6
// header when looking for a Neighbor Discovery message.
#define ND_MAX_EXT_HDRS 2

// Whether the ICMPv6 message behind ip6h, after at most ND_MAX_EXT_HDRS
// Hop-by-Hop or Destination Options headers, is a Neighbor Discovery
// message. The type byte must lie inside both the frame and the IPv6
// payload length. ip6h must be bounds-checked for a struct ipv6hdr.
static __always_inline int ipv6_is_nd(struct ipv6hdr *ip6h, void *data_end)
{
    __u8 nh = ip6h->nexthdr;
    __u8 *p = (__u8 *)(ip6h + 1);
    __u32 off = 0; // bytes into the IPv6 payload
#pragma unroll
    for (int i = 0; i < ND_MAX_EXT_HDRS; i++) {
        if (nh != IPPROTO_HOPOPTS && nh != IPPROTO_DSTOPTS)
            break;
        struct ipv6_opt_hdr *ext = (struct ipv6_opt_hdr *)p;
        if ((void *)(ext + 1) > data_end)
            return 0;
        nh = ext->nexthdr;
        __u32 len = ((__u32)ext->hdrlen + 1) * 8;
        p += len;
        off += len;
    }
    if (nh != IPPROTO_ICMPV6)
        return 0;
    if ((void *)(p + 1) > data_end || bpf_ntohs(ip6h->payload_len) <= off)
        return 0;
    return *p >= ICMPV6_ND_FIRST && *p <= ICMPV6_ND_LAST;
}

// Packets a covering headend entry (a VRF's ::/0 or 0.0.0.0/0 above all)
// must not encapsulate, whatever table covers their destination: they are
// for this node's kernel, which no unicast route forwards them through.
// Link-scoped traffic needs the local kernel: IPv6 packets to a link-local
// destination (fe80::/10) and every Neighbor Discovery message (ICMPv6
// types 133 to 137, which a neighbour also sends to a unicast global
// address). Multicast (ff00::/8, 224.0.0.0/4) and the IPv4 limited
// broadcast are left to the kernel too, global-scope multicast included:
// Vinbero does not carry multicast over a headend entry, and the kernel's
// multicast routing, if any, handles it. The node's own unicast addresses
// and an IPv4 subnet's directed broadcast are not recognized here.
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
    return ipv6_is_nd(ip6h, data_end);
}

// iph must be bounds-checked for a struct iphdr.
static __always_inline int l3_for_kernel_v4(struct iphdr *iph)
{
    __u8 d0 = ((__u8 *)&iph->daddr)[0];
    return (d0 & 0xf0) == 0xe0 || iph->daddr == 0xffffffff;
}

// What becomes of a packet whose SID or headend entry names a slot with no
// program: a plugin slot before its plugin is registered, or one whose
// plugin failed to load again after a restart (docs/design/ja/persistence.md).
// Its behavior or encapsulation did not run, so it is the packet as it
// arrived. The kernel would forward a headend packet outside the tunnel its
// entry names, and a SID packet back towards the route that covers the
// SID: those are dropped and counted (SLOT_EMPTY_DROP). The kernel keeps
// the others: an address of this node (a SID the kernel owns too, the
// node's own address under a covering headend entry), a route with a
// lightweight tunnel of the kernel's own (seg6local, seg6 encap), a port
// that does not forward, and a destination it refuses (no route, a
// blackhole). The lookup is the one the kernel makes for the packet on its
// ingress port, ip rules and a VRF port's l3mdev table included.
//
// __noinline keeps the lookup's parameters off vinbero_main's stack.
static __noinline int slot_empty_verdict(struct xdp_md *ctx, __u32 l3_offset, __u32 is_v4)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct bpf_fib_lookup p = {};
    __u32 flags;

    if (l3_offset > 22)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    if (is_v4) {
        struct iphdr *iph = data + l3_offset;
        if ((void *)(iph + 1) > data_end)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        p.family = AF_INET;
        p.ipv4_src = iph->saddr;
        p.ipv4_dst = iph->daddr;
        flags = srv6_fib_global_flags(AF_INET, &p.ipv4_dst);
    } else {
        struct ipv6hdr *ip6h = data + l3_offset;
        if ((void *)(ip6h + 1) > data_end)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        p.family = AF_INET6;
        __builtin_memcpy(p.ipv6_src, &ip6h->saddr, sizeof(p.ipv6_src));
        __builtin_memcpy(p.ipv6_dst, &ip6h->daddr, sizeof(p.ipv6_dst));
        flags = srv6_fib_global_flags(AF_INET6, p.ipv6_dst);
    }
    p.ifindex = ctx->ingress_ifindex;

    int ret = bpf_fib_lookup(ctx, &p, sizeof(p), flags);
    if (ret == BPF_FIB_LKUP_RET_SUCCESS || ret == BPF_FIB_LKUP_RET_NO_NEIGH ||
        ret == BPF_FIB_LKUP_RET_FRAG_NEEDED)
        return xdp_drop_ctx(ctx, STATS_SLOT_EMPTY_DROP);
    return XDP_PASS;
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
        return xdp_drop_ctx(ctx, STATS_ECMP_DEAD_DROP); // pure group reference with a dead group: no fallback

    int irb = tailcall_ctx_is_irb_routed();
    if (irb && !irb_decrement_ttl_v4(iph))
        return xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);

    if (tailcall_ctx_write_headend(entry, l3_offset, DISPATCH_HEADEND_V4, entry->mode, flow_hash) == 0)
        bpf_tail_call(ctx, &headend_v4_progs, entry->mode);

    if (irb)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    return slot_empty_verdict(ctx, l3_offset, 1);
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
        return xdp_drop_ctx(ctx, STATS_ECMP_DEAD_DROP);

    int irb = tailcall_ctx_is_irb_routed();
    if (irb && !irb_decrement_hoplimit_v6(ip6h))
        return xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);

    if (tailcall_ctx_write_headend(entry, l3_offset, DISPATCH_HEADEND_V6, entry->mode, flow_hash) == 0)
        bpf_tail_call(ctx, &headend_v6_progs, entry->mode);

    if (irb)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    return slot_empty_verdict(ctx, l3_offset, 0);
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

    if (!nosrh_dispatchable(entry->action, nh))
        return XDP_PASS;

    if (tailcall_ctx_write_sid(entry, l3_offset, DISPATCH_NOSRH, nh, entry->action) == 0)
        bpf_tail_call(ctx, &sid_endpoint_progs, entry->action);

    return slot_empty_verdict(ctx, l3_offset, 0);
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
    if (endpoint_pop_spent_srh(ctx, l3_offset, entry->action) != 0)
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);

    if (tailcall_ctx_write_sid(entry, l3_offset, DISPATCH_LOCALSID, 0, entry->action) == 0)
        bpf_tail_call(ctx, &sid_endpoint_progs, entry->action);

    return slot_empty_verdict(ctx, l3_offset, 0);
}
