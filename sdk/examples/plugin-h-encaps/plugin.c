// plugin.c -- SRv6 H.Encaps (RFC 8986 Section 5.1) of an IPv4 packet,
// written as a headend_v4 plugin.
//
// The same per-packet steps as vinbero's built-in H.Encaps for IPv4, in the
// same order, built only from the SDK headers: make room in front of the
// packet, write the outer IPv6 header (flow label from the dispatcher's flow
// hash) and an SRH holding the segment list in reverse order, put the
// Ethernet header back, and look the first segment up in the FIB. The
// encapsulation is a BPF-to-BPF call, as in the built-in. Registered in a
// headend_v4 plugin slot it lets the cost of a plugin slot be compared with
// the built-in program (pkg/bpf/plugin_slot_bench_test.go).
//
// Four differences from the built-in, all deliberate:
//   - No SR Policy steering. A headend entry with a policy_id is dropped,
//     unless the packet comes from a tenant AC (next item).
//   - No redirect. A plugin cannot call bpf_redirect (ForbiddenHelpers), so
//     when the FIB resolves the first segment the packet goes to the
//     kernel, which forwards it. The built-in redirects it from XDP instead,
//     with the next hop's MAC addresses; the plugin leaves the frame's own.
//   - No tenant VRF. A packet from a tenant AC (vrf_id != 0) goes to the
//     built-in H.Encaps and gets what the built-in gives a tenant packet:
//     an outer lookup in the main table and, normally, a redirect from
//     XDP. Handed to the kernel by the plugin, the outer header would
//     be routed in the VRF table of the ingress port when that port is
//     enslaved to the VRF device: a table that ends in an unreachable
//     default and may hold a tenant route that covers the SID.
//   - An expiring packet (TTL 1 or less) goes to the kernel unchanged,
//     whatever the kernel's route for it. The built-in first makes the
//     kernel's lookup and drops one the kernel would not forward, as the
//     kernel's ICMP unreachable would end a traceroute there.

#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include <vinbero/plugin.h>
#include <vinbero/types.h>
#include <vinbero/maps.h>
#include <vinbero/helpers.h>
#include "core/srv6_fib.h"

// The outer flow label: the dispatcher's flow hash folded into 20 bits
// (RFC 6437), never 0 for a hashed flow. The fold vinbero's own headends
// use.
static __always_inline __u32 plugin_h_encaps_flow_label(void)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read();
    __u32 hash = tctx ? tctx->flow_hash : 0;
    __u32 label = (hash ^ (hash >> 20)) & 0xFFFFF;
    if (hash != 0 && label == 0)
        label = 1;
    return label;
}

static __always_inline void plugin_h_encaps_outer_ipv6(struct ipv6hdr *ip6h, __u16 payload_len,
                                                       const struct headend_entry *entry)
{
    __u32 label = plugin_h_encaps_flow_label();
    ip6h->version = 6;
    ip6h->priority = 0;
    ip6h->flow_lbl[0] = (label >> 16) & 0x0F;
    ip6h->flow_lbl[1] = (label >> 8) & 0xFF;
    ip6h->flow_lbl[2] = label & 0xFF;
    ip6h->payload_len = bpf_htons(payload_len);
    ip6h->nexthdr = IPPROTO_ROUTING;
    ip6h->hop_limit = 64;
    __builtin_memcpy(&ip6h->saddr, entry->src_addr, sizeof(ip6h->saddr));
    __builtin_memcpy(&ip6h->daddr, entry->segments[0], sizeof(ip6h->daddr));
}

// The SRH stores the segment list last segment first (RFC 8754).
static __always_inline int plugin_h_encaps_segments(void *dst, void *data_end,
                                                    const struct headend_entry *entry)
{
    __u8 n = entry->num_segments;
    if (n < 1 || n > MAX_SEGMENTS)
        return -1;
    #pragma unroll
    for (__u8 i = 0; i < MAX_SEGMENTS; i++) {
        if (i < n) {
            void *slot = dst + i * 16;
            if (slot + 16 > data_end)
                return -1;
            __builtin_memcpy(slot, entry->segments[n - 1 - i], 16);
        }
    }
    return 0;
}

struct plugin_h_encaps_args {
    __u16 inner_total_len;
    __u16 l3_offset;
};

static __noinline int plugin_h_encaps_encap(struct xdp_md *ctx, struct ethhdr *saved_eth,
                                            struct headend_entry *entry,
                                            struct plugin_h_encaps_args *args)
{
    int srh_entries = entry->num_segments;
    if (srh_entries < 1 || srh_entries > MAX_SEGMENTS)
        return XDP_DROP;
    int srh_len = 8 + 16 * srh_entries;

    // The packet spends one hop of its TTL here, as in the built-in, unless
    // the dispatcher's IRB routing spent it. One that would expire goes to
    // the kernel unchanged (see the differences above).
    __u16 l3_offset = args->l3_offset;
    if (l3_offset > ETH_HLEN + 8)
        return XDP_DROP;
    struct iphdr *iph = (void *)(long)ctx->data + l3_offset;
    CHECK_BOUND(iph, (void *)(long)ctx->data_end, sizeof(*iph));
    if (!tailcall_ctx_is_irb_routed() && ipv4_spend_hop(iph) != 0)
        return XDP_PASS;

    // The VLAN tags, if any, are dropped with the inner L2 header.
    int vlan_len = args->l3_offset - ETH_HLEN;
    if (bpf_xdp_adjust_head(ctx, -((int)sizeof(struct ipv6hdr) + srh_len - vlan_len)))
        return XDP_DROP;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    CHECK_BOUND(eth, data_end, sizeof(*eth));
    struct ipv6hdr *outer = (struct ipv6hdr *)(eth + 1);
    CHECK_BOUND(outer, data_end, sizeof(*outer));

    plugin_h_encaps_outer_ipv6(outer, srh_len + args->inner_total_len, entry);

    struct ipv6_sr_hdr *srh = (struct ipv6_sr_hdr *)(outer + 1);
    CHECK_BOUND(srh, data_end, 8);
    CHECK_BOUND(srh, data_end, srh_len);
    srh->nexthdr = IPPROTO_IPIP;
    srh->hdrlen = (srh_len >> 3) - 1;
    srh->type = IPV6_SRCRT_TYPE_4;
    srh->segments_left = srh_entries - 1;
    srh->first_segment = srh_entries - 1;
    srh->flags = 0;
    srh->tag = 0;
    if (plugin_h_encaps_segments((void *)srh + 8, data_end, entry) != 0)
        return XDP_DROP;

    __builtin_memcpy(eth, saved_eth, sizeof(*eth));
    eth->h_proto = bpf_htons(ETH_P_IPV6);

    // A resolved lookup writes the next hop's MAC addresses, and the frame
    // must not carry them to the kernel: addressed to another host, it would
    // be dropped as PACKET_OTHERHOST instead of forwarded. So the lookup
    // writes them into a scratch header and the frame keeps the addresses it
    // came in with. Only vrf 0 gets here, whose lookup runs on the ingress
    // port as the kernel's own does.
    struct ethhdr next_hop;
    __u32 oif;
    int fib = srv6_fib_lookup_encap(ctx, outer, &next_hop, &oif, 0);
    return fib == FIB_RESULT_DROP ? XDP_DROP : XDP_PASS;
}

static __always_inline int plugin_h_encaps_v4(struct xdp_md *ctx, struct ethhdr *eth,
                                              struct iphdr *iph, struct headend_entry *entry,
                                              __u32 vrf_id, __u16 l3_offset)
{
    // A packet from a tenant AC goes to the built-in H.Encaps (see the
    // differences above), with or without a policy. It reads the same entry
    // from tctx.
    if (vrf_id != 0) {
        bpf_tail_call(ctx, &headend_v4_progs, SRV6_HEADEND_BEHAVIOR_H_ENCAPS);
        // Only reached when the built-in's slot is empty.
        return XDP_DROP;
    }
    if (entry->policy_id != 0)
        return XDP_DROP;
    if (entry->num_segments < 1 || entry->num_segments > MAX_SEGMENTS)
        return XDP_DROP;

    struct ethhdr saved_eth;
    __builtin_memcpy(&saved_eth, eth, sizeof(saved_eth));
    struct plugin_h_encaps_args args = {
        .inner_total_len = bpf_ntohs(iph->tot_len),
        .l3_offset = l3_offset,
    };
    return plugin_h_encaps_encap(ctx, &saved_eth, entry, &args);
}

// HEADEND_BODY is the entry the built-in headend programs use: it bounds
// the L3 offset, passes it on as a constant and returns through
// tailcall_epilogue.
SEC("xdp")
int plugin_h_encaps(struct xdp_md *ctx)
{
    HEADEND_BODY(plugin_h_encaps_v4, struct iphdr);
}

char _license[] SEC("license") = "GPL";
