// Headend tail call targets (10 SEC("xdp") programs).
// Included from xdp_prog.c — not compiled standalone.

// ========== The hop of a built-in L3 encapsulation ==========

// H.Encaps, H.Encaps.Red, H.Insert and H.Insert.Red route the packet they
// encapsulate in the ingress VRF, as an IP router (or an MPLS VPN PE before
// it pushes its labels) does, and the redirect that sends the result
// bypasses the kernel's forwarding, so the packet spends one hop of its
// lifetime here (core/ip_hop.h): the inner packet of an encapsulation, the
// packet itself for an insertion (which gives it back when it hands the
// packet to the kernel, do_h_insert_impl). Linux's own seg6 encapsulation
// route does not: it encapsulates on input, before the kernel's forwarding,
// and leaves the inner TTL alone. The hop is spent by these programs, not by
// the dispatcher, so it is spent wherever they run: in their own slot,
// registered in a plugin slot, or reached by a plugin's tail call. An
// IRB-routed packet spent the hop of that routing in the dispatcher, which
// is the one hop of this node, so it does not spend another. The GTP-U
// conversions leave the packet's lifetime alone.
//
// A packet whose lifetime would expire is not encapsulated. The kernel
// answers with the ICMP Time Exceeded, so a traceroute shows this node, but
// only for a destination its own table for the ingress routes (the VRF's
// table for an AC enslaved to a VRF device): it looks the route up before it
// checks the TTL. That table need not hold the destinations of the headend
// entries, and the VRF tables vinberod manages end in an unreachable
// default, whose ICMP unreachable would end a traceroute at this node. So
// the kernel's lookup is made here first (flags 0, the full lookup the
// kernel makes for the ingress). The packet is handed to the kernel
// unchanged when the kernel would forward it with a TTL check (a route with
// a next hop, resolved or not; FRAG_NEEDED cannot come back, as no length
// is given) or deliver
// it (NOT_FWDED: a local destination, but also a table with no route at
// all, which the helper does not tell apart). It is dropped and counted for
// an error route (blackhole, unreachable, prohibit), and for an
// encapsulating route (UNSUPP_LWT), which the kernel may take on input
// without checking the TTL (seg6). Only an expiring packet pays for this
// lookup. A VLAN-tagged frame (l3_offset past ETH_HLEN) is received by the
// kernel on the port's VLAN device, whose table this lookup on the port
// cannot name, so it goes to the kernel unchanged and the kernel answers
// from that table. A {port, VLAN} AC need not have a VLAN device, and
// without one the kernel drops the frame as one for another host, counted
// only in the port's rx_otherhost_dropped, so it is counted here too
// (HOP_LIMIT_KERNEL).
static __always_inline int headend_expired(struct xdp_md *ctx, struct bpf_fib_lookup *p, __u16 l3_offset)
{
    if (l3_offset != ETH_HLEN) {
        STATS_INC(STATS_HOP_LIMIT_KERNEL, ctx->data_end - ctx->data);
        return XDP_PASS;
    }
    p->ifindex = ctx->ingress_ifindex;
    switch (bpf_fib_lookup(ctx, p, sizeof(*p), 0)) {
    case BPF_FIB_LKUP_RET_SUCCESS:
    case BPF_FIB_LKUP_RET_NO_NEIGH:
    case BPF_FIB_LKUP_RET_FRAG_NEEDED:
    case BPF_FIB_LKUP_RET_NOT_FWDED:
        return XDP_PASS;
    default:
        return xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);
    }
}

// Whether the dispatcher routed the packet by IRB. entry is the headend entry
// HEADEND_BODY passes, &tctx->headend of the per-CPU context it read, so
// irb_routed is read from that context without a second map lookup.
static __always_inline int headend_irb_routed(const struct headend_entry *entry)
{
    const struct tailcall_ctx *tctx =
        (const void *)entry - __builtin_offsetof(struct tailcall_ctx, headend);
    return tctx->irb_routed != 0;
}

// Spend the hop of the IPv4 packet iph. Returns 0 to go on with the
// encapsulation, or 1 with the action in *out_action for an expiring packet.
static __always_inline int headend_spend_hop_v4(struct xdp_md *ctx, struct iphdr *iph,
                                                const struct headend_entry *entry, __u16 l3_offset,
                                                int *out_action)
{
    if (headend_irb_routed(entry) || ipv4_spend_hop(iph) == 0)
        return 0;
    struct bpf_fib_lookup p = { .family = AF_INET };
    p.ipv4_src = iph->saddr;
    p.ipv4_dst = iph->daddr;
    *out_action = headend_expired(ctx, &p, l3_offset);
    return 1;
}

// As headend_spend_hop_v4, for the IPv6 packet ip6h.
static __always_inline int headend_spend_hop_v6(struct xdp_md *ctx, struct ipv6hdr *ip6h,
                                                const struct headend_entry *entry, __u16 l3_offset,
                                                int *out_action)
{
    if (headend_irb_routed(entry) || ipv6_spend_hop(ip6h) == 0)
        return 0;
    struct bpf_fib_lookup p = { .family = AF_INET6 };
    __builtin_memcpy(p.ipv6_src, &ip6h->saddr, sizeof(p.ipv6_src));
    __builtin_memcpy(p.ipv6_dst, &ip6h->daddr, sizeof(p.ipv6_dst));
    *out_action = headend_expired(ctx, &p, l3_offset);
    return 1;
}

// name: fn after headend_spend_hop_<fam>, with the signature HEADEND_BODY
// calls.
#define DEFINE_HEADEND_SPENDING(name, fn, hdr_type, fam)                         \
    static __always_inline int name(struct xdp_md *ctx, struct ethhdr *eth,     \
                                    hdr_type *hdr, struct headend_entry *entry, \
                                    __u32 vrf_id, __u16 l3_offset)              \
    {                                                                           \
        int action;                                                             \
        if (headend_spend_hop_##fam(ctx, hdr, entry, l3_offset, &action) != 0)  \
            return action;                                                      \
        return fn(ctx, eth, hdr, entry, vrf_id, l3_offset);                     \
    }

DEFINE_HEADEND_SPENDING(spent_h_encaps_v4, do_h_encaps_v4, struct iphdr, v4)
DEFINE_HEADEND_SPENDING(spent_h_encaps_red_v4, do_h_encaps_red_v4, struct iphdr, v4)
DEFINE_HEADEND_SPENDING(spent_h_encaps_v6, do_h_encaps_v6, struct ipv6hdr, v6)
DEFINE_HEADEND_SPENDING(spent_h_encaps_red_v6, do_h_encaps_red_v6, struct ipv6hdr, v6)
DEFINE_HEADEND_SPENDING(spent_h_insert_v6, do_h_insert_v6, struct ipv6hdr, v6)
DEFINE_HEADEND_SPENDING(spent_h_insert_red_v6, do_h_insert_red_v6, struct ipv6hdr, v6)

// ========== Headend v4 Tail Call Targets (4 programs) ==========

SEC("xdp")
int tailcall_headend_v4_h_encaps(struct xdp_md *ctx) { HEADEND_BODY(spent_h_encaps_v4, struct iphdr); }

SEC("xdp")
int tailcall_headend_v4_h_encaps_red(struct xdp_md *ctx) { HEADEND_BODY(spent_h_encaps_red_v4, struct iphdr); }

SEC("xdp")
int tailcall_headend_v4_h_m_gtp4_d(struct xdp_md *ctx) { HEADEND_BODY(do_h_m_gtp4_d, struct iphdr); }

SEC("xdp")
int tailcall_headend_v4_h_m_gtp4_d_teid(struct xdp_md *ctx) { HEADEND_BODY(do_h_m_gtp4_d_teid, struct iphdr); }

// ========== Headend v6 Tail Call Targets (6 programs) ==========

SEC("xdp")
int tailcall_headend_v6_h_encaps(struct xdp_md *ctx) { HEADEND_BODY(spent_h_encaps_v6, struct ipv6hdr); }

SEC("xdp")
int tailcall_headend_v6_h_encaps_red(struct xdp_md *ctx) { HEADEND_BODY(spent_h_encaps_red_v6, struct ipv6hdr); }

SEC("xdp")
int tailcall_headend_v6_h_insert(struct xdp_md *ctx) { HEADEND_BODY(spent_h_insert_v6, struct ipv6hdr); }

SEC("xdp")
int tailcall_headend_v6_h_insert_red(struct xdp_md *ctx) { HEADEND_BODY(spent_h_insert_red_v6, struct ipv6hdr); }

SEC("xdp")
int tailcall_headend_v6_h_m_gtp6_d(struct xdp_md *ctx) { HEADEND_BODY(do_h_m_gtp6_d, struct ipv6hdr); }

SEC("xdp")
int tailcall_headend_v6_h_m_gtp6_d_teid(struct xdp_md *ctx) { HEADEND_BODY(do_h_m_gtp6_d_teid, struct ipv6hdr); }

// L2 tail call targets live in tailcall_headend_l2.c, included AFTER
// srv6_encaps_l2.h in xdp_prog.c so do_h_encaps_l2{,_red} are in scope.
