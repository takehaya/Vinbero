// plugin.c -- SRv6 End (RFC 8986 Section 4.1) written as a plugin.
//
// The same per-packet steps as vinbero's built-in End, in the same order,
// built only from the SDK headers: check Segments Left, spend a hop limit,
// copy the next segment into the destination address, look the new
// destination up in the FIB, and give the hop limit back when the packet
// goes to the kernel. Registered in an endpoint plugin slot it lets the cost
// of a plugin slot be compared with the built-in program
// (pkg/bpf/plugin_slot_bench_test.go).
//
// Three differences from the built-in, all deliberate:
//   - No flavors. A SID with PSP, USP or USD is dropped.
//   - No redirect. A plugin cannot call bpf_redirect (ForbiddenHelpers), so
//     when the FIB resolves the next segment the packet goes to the kernel,
//     which forwards it. The built-in redirects it from XDP instead, with
//     the next hop's MAC addresses; the plugin leaves the frame's own.
//   - The packet is changed in a subprogram (plugin_end_process). The
//     plugin validator refuses a store in the entry body whose target it
//     cannot resolve to a map, and a store into the packet is one, so a
//     plugin that rewrites the packet pays one BPF-to-BPF call that the
//     built-in, which inlines End into its entry, does not.

#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>

#include <vinbero/plugin.h>
#include <vinbero/types.h>
#include <vinbero/maps.h>
#include <vinbero/helpers.h>
#include "core/srv6_fib.h"

// The FIB lookup on the new destination. A drop stays a drop; anything
// else goes to the kernel, which also forwards a resolved packet. A
// resolved lookup writes the next hop's MAC addresses, and the frame must
// not carry them to the kernel: addressed to another host, it would be
// dropped as PACKET_OTHERHOST instead of forwarded. So the lookup writes
// them into a scratch header and the frame keeps the addresses it came in
// with.
static __always_inline int plugin_end_forward(struct xdp_md *ctx, __u16 l3_offset)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ipv6hdr *ip6h = data + l3_offset;
    if ((void *)(ip6h + 1) > data_end)
        return XDP_DROP;

    struct ethhdr next_hop;
    __u32 oif;
    int fib = srv6_fib_lookup_v6_core(ctx, ip6h, &next_hop, &oif, &ip6h->daddr,
                                      ctx->ingress_ifindex);
    return fib == FIB_RESULT_DROP ? XDP_DROP : XDP_PASS;
}

// The kernel's forwarding spends a hop limit of its own, so the one spent
// while advancing the segment list is given back.
static __always_inline int plugin_end_give_back_hop(struct xdp_md *ctx, __u16 l3_offset,
                                                    int action)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ipv6hdr *ip6h = data + l3_offset;
    if ((void *)(ip6h + 1) > data_end)
        return XDP_DROP;
    ip6h->hop_limit++;
    return action;
}

static __noinline int plugin_end_process(struct xdp_md *ctx,
                                         struct sid_function_entry *entry,
                                         __u16 l3_offset)
{
    if (entry->flavor > SRV6_LOCAL_FLAVOR_NONE) // neither unspecified nor NONE
        return XDP_DROP;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ipv6hdr *ip6h = data + l3_offset;
    if ((void *)(ip6h + 1) > data_end)
        return XDP_DROP;
    // A packet without an SRH reaches the slot too (DISPATCH_NOSRH). What
    // follows its IPv6 header is the SID's upper-layer header, which must
    // not be read as an SRH: it is the kernel's.
    if (ip6h->nexthdr != IPPROTO_ROUTING)
        return XDP_PASS;
    struct ipv6_sr_hdr *srh = (void *)(ip6h + 1);
    if ((void *)srh + 8 > data_end)
        return XDP_DROP;
    if (srh->type != IPV6_SRCRT_TYPE_4)
        return XDP_PASS;

    __u8 segments_left = srh->segments_left;
    if (segments_left == 0)
        return XDP_PASS; // the last segment: local delivery
    __u8 new_sl = segments_left - 1;
    if (!srh_has_segment(srh, new_sl) || new_sl >= MAX_SEGMENTS)
        return XDP_DROP;

    if (ip6h->hop_limit <= 1)
        return XDP_DROP;
    ip6h->hop_limit--;

    void *segment = (void *)srh + 8 + new_sl * 16;
    if (segment + 16 > data_end)
        return XDP_DROP;
    __builtin_memcpy(&ip6h->daddr, segment, 16);
    srh->segments_left = new_sl;

    return plugin_end_give_back_hop(ctx, l3_offset, plugin_end_forward(ctx, l3_offset));
}

// A raw entry point rather than VINBERO_PLUGIN, shaped like the built-in
// endpoint programs: TAILCALL_BOUND_L3OFF returns through tailcall_epilogue
// itself, and the bounded L3 offset reaches the body as a constant.
SEC("xdp")
int plugin_end(struct xdp_md *ctx)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read_endpoint();
    if (!tctx)
        TAILCALL_RETURN(ctx, XDP_DROP);
    TAILCALL_BOUND_L3OFF(tctx, l3_off);

    int action = CALL_WITH_CONST_L3(l3_off, plugin_end_process, ctx, &tctx->sid_entry);
    TAILCALL_RETURN(ctx, action);
}

char _license[] SEC("license") = "GPL";
