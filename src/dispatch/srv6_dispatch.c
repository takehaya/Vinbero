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
// multicast routing, if any, handles it.
//
// The node's own addresses, its connected subnets and an IPv4 subnet's
// directed broadcast are not recognized here but by the local prefix maps,
// after the headend lookup (local_prefix_takes_v4/v6). The VRF's other kernel
// routes (a static route to a CE, say) go by the headend entry first.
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

// Two bits per plugin slot, starting at the array's plugin base. Only
// vinbero_main reads these constants, and only when a tail call returns.
const volatile __u64 empty_endpoint_slots = 0;
const volatile __u64 empty_headend_v4_slots = 0;
const volatile __u64 empty_headend_v6_slots = 0;

#define EMPTY_SLOT_DROP  1
#define EMPTY_SLOT_LINUX 2

static __noinline int slot_empty_verdict(struct xdp_md *ctx, __u32 l3_offset,
                                         __u32 dispatch, __u32 vrf_id)
{
    int endpoint = dispatch == DISPATCH_LOCALSID || dispatch == DISPATCH_NOSRH;
    __u64 slots = endpoint ? empty_endpoint_slots :
        dispatch == DISPATCH_HEADEND_V4 ? empty_headend_v4_slots : empty_headend_v6_slots;
    if (slots) {
        struct tailcall_ctx *tctx = tailcall_ctx_read();
        if (!tctx)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        __u32 slot = tctx->slot;
        __u32 base = endpoint ? ENDPOINT_PLUGIN_BASE : HEADEND_PLUGIN_BASE;
        __u32 limit = endpoint ? ENDPOINT_PROG_MAX : HEADEND_PROG_MAX;
        if (slot >= base && slot < limit) {
            __u32 action = (slots >> (2 * (slot - base))) & 3;
            if (action == EMPTY_SLOT_DROP)
                return xdp_drop_ctx(ctx, STATS_SLOT_EMPTY_DROP);
            if (action == EMPTY_SLOT_LINUX)
                return XDP_PASS_FINAL;
        }
    }

    // auto: the port's FIB can miss a VRF on an upper device. Leave tenant
    // packets to Linux. For the global VRF, drop what the port would forward.
    // An ordinary SID pass still tries a covering headend (process_l3).
    if (vrf_id != 0)
        return XDP_PASS;
    return srv6_fib_kernel_verdict(ctx, l3_offset, dispatch == DISPATCH_HEADEND_V4,
                                   STATS_SLOT_EMPTY_DROP);
}

// Local prefixes of each VRF (LPM Tries): the connected prefixes and the own
// addresses (route types local, broadcast and anycast) of the VRF's kernel
// tables, written by vinberod's local prefix watcher alone. Key: the headend
// key of the prefix. Value: the key's own prefixlen (HEADEND_KEY_VRF_BITS +
// the prefix length). process_headend_v4/v6 look a destination up here only
// after it hit a headend entry, and hand it to the kernel when that entry is
// not more specific than the local prefix. Not pinned: vinberod fills them
// before its programs are attached or take over. Their capacity is
// settings.entries.local_prefix.capacity; without preallocation an entry
// costs memory only once written. Declared here and not in xdp_map.h, which
// the plugin SDK includes: a plugin would get empty copies of them.
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct headend_v4_key);
    __type(value, __u32);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_RDONLY_PROG | BPF_F_NO_PREALLOC);
} local_prefix_v4_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct headend_v6_key);
    __type(value, __u32);
    __uint(max_entries, 16384);
    __uint(map_flags, BPF_F_RDONLY_PROG | BPF_F_NO_PREALLOC);
} local_prefix_v6_map SEC(".maps");

// local_prefix_takes_v4/v6 report whether a local prefix of the VRF
// (local_prefix_v4_map / v6_map, written by vinberod for the connected
// prefixes and own addresses of the VRF's kernel tables) takes a packet whose
// destination key hit entry in the headend map: then the packet goes to the
// kernel unchanged, as with no entry. A covering entry, an operator's
// included, therefore does not take a packet for a connected subnet or an own
// address of the node. The longer prefix wins; on the same prefix the entry
// wins unless it has HEADEND_FLAG_YIELDS_LOCAL, which the BGP import sets: an
// operator's, a plugin's or a MUP gate's entry, then the local prefix, then
// the imported route.
//
// Skip the local trie unless vinberod marked this entry as covering a
// local prefix. A stale mark after withdrawal only costs a lookup.
// The local value is the local prefix's own key prefixlen L. The headend map
// is looked up again with the key cut to L (L - 1 when the entry wins the
// tie): the lookup returns the same entry exactly when that entry is not
// longer than the cut, since it is the longest match of the full key. Only a
// destination inside a local prefix pays for the second lookup.
// A concurrent withdrawal or replacement can also change the pointer.
// Before forwarding on a mismatch, confirm that the full lookup still
// selects the original entry. Otherwise leave the packet to the kernel.
static __always_inline int local_prefix_takes_v4(const struct headend_v4_key *key,
                                                 const struct headend_entry *entry)
{
    __u32 *local_len = bpf_map_lookup_elem(&local_prefix_v4_map, key);
    if (!local_len)
        return 0;
    struct headend_v4_key cut = *key;
    cut.prefixlen = *local_len;
    if (!(entry->flags & HEADEND_FLAG_YIELDS_LOCAL))
        cut.prefixlen -= 1;
    if (bpf_map_lookup_elem(&headend_v4_map, &cut) == entry)
        return 1;
    return bpf_map_lookup_elem(&headend_v4_map, key) != entry;
}

static __always_inline int local_prefix_takes_v6(const struct headend_v6_key *key,
                                                 const struct headend_entry *entry)
{
    __u32 *local_len = bpf_map_lookup_elem(&local_prefix_v6_map, key);
    if (!local_len)
        return 0;
    struct headend_v6_key cut = *key;
    cut.prefixlen = *local_len;
    if (!(entry->flags & HEADEND_FLAG_YIELDS_LOCAL))
        cut.prefixlen -= 1;
    if (bpf_map_lookup_elem(&headend_v6_map, &cut) == entry)
        return 1;
    return bpf_map_lookup_elem(&headend_v6_map, key) != entry;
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
    if ((entry->flags & HEADEND_FLAG_COVERS_LOCAL) && local_prefix_takes_v4(&key, entry))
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

    if (tailcall_ctx_write_headend(entry, l3_offset, DISPATCH_HEADEND_V4, entry->mode, flow_hash) != 0)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    bpf_tail_call(ctx, &headend_v4_progs, entry->mode);

    if (irb)
        return xdp_drop_ctx(ctx, STATS_SLOT_EMPTY_DROP);
    return slot_empty_verdict(ctx, l3_offset, DISPATCH_HEADEND_V4, vrf_id);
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
    if ((entry->flags & HEADEND_FLAG_COVERS_LOCAL) && local_prefix_takes_v6(&key, entry))
        return XDP_PASS;

    __u32 flow_hash = ecmp_flow_hash_v6(ctx, ip6h, l3_offset);
    entry = ecmp_resolve_headend(entry, flow_hash);
    if (!entry)
        return xdp_drop_ctx(ctx, STATS_ECMP_DEAD_DROP);

    int irb = tailcall_ctx_is_irb_routed();
    if (irb && !irb_decrement_hoplimit_v6(ip6h))
        return xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);

    if (tailcall_ctx_write_headend(entry, l3_offset, DISPATCH_HEADEND_V6, entry->mode, flow_hash) != 0)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    bpf_tail_call(ctx, &headend_v6_progs, entry->mode);

    if (irb)
        return xdp_drop_ctx(ctx, STATS_SLOT_EMPTY_DROP);
    return slot_empty_verdict(ctx, l3_offset, DISPATCH_HEADEND_V6, vrf_id);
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

    if (!nosrh_dispatchable(entry, nh) && !nosrh_gtp6_d_bound(ctx, entry, ip6h))
        return XDP_PASS;

    if (tailcall_ctx_write_sid(entry, l3_offset, DISPATCH_NOSRH, nh, entry->action) != 0)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    bpf_tail_call(ctx, &sid_endpoint_progs, entry->action);

    return slot_empty_verdict(ctx, l3_offset, DISPATCH_NOSRH, 0);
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
    if (endpoint_pop_spent_srh(ctx, l3_offset, entry) != 0)
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);

    if (tailcall_ctx_write_sid(entry, l3_offset, DISPATCH_LOCALSID, 0, entry->action) != 0)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    bpf_tail_call(ctx, &sid_endpoint_progs, entry->action);

    return slot_empty_verdict(ctx, l3_offset, DISPATCH_LOCALSID, 0);
}
