#ifndef DECAP_FIB_H
#define DECAP_FIB_H

// Forwarding of a decapsulated inner L3 packet by a FIB lookup on the device
// fib_ifindex: the SID's VRF device, or the ingress port when there is none
// (End.DT4/DT6/DT46 with and without an SRH, End.DX4/DX6, the USD flavor, a
// service proxy in FIB mode, a plugin's L3 decap).
//
// What the lookup answers decides (docs/design/ja/forwarding_model.md):
//   - SUCCESS: redirect.
//   - BLACKHOLE, UNREACHABLE, PROHIBIT: drop, on purpose (the VRF's
//     unreachable default).
//   - NO_NEIGH, NOT_FWDED, FWD_DISABLED, UNSUPP_LWT, FRAG_NEEDED: the kernel
//     would still handle the packet (resolve the neighbour, deliver it
//     locally, encapsulate it). When the lookup ran on the ingress port, the
//     kernel's own lookup of the passed packet is the same one (same device,
//     ip rules included, or the direct mode only while it gives the same
//     answer): pass it. When it ran on a VRF device, passing it would route it
//     in the port's table, so only NO_NEIGH is handed over, through tc
//     (core/decap_meta.h); the others are dropped and counted.
//   - a lookup error, or a result this program does not ask for: drop.

#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>

#include "core/srv6_fib.h"
#include "core/xdp_stats.h"
#include "core/xdp_redirect.h"
#include "core/decap_meta.h"

// The lookup p did not resolve a next hop with its MAC: hand the packet to
// the kernel where that keeps it in the lookup's table, else drop it.
static __always_inline int decap_fib_unresolved(
    struct xdp_md *ctx,
    int ret,
    const struct bpf_fib_lookup *p,
    __u32 fib_ifindex,
    __u64 len)
{
    switch (ret) {
    case BPF_FIB_LKUP_RET_BLACKHOLE:
    case BPF_FIB_LKUP_RET_UNREACHABLE:
    case BPF_FIB_LKUP_RET_PROHIBIT:
        STATS_INC(STATS_DECAP_FIB_DROP, len);
        return XDP_DROP;
    case BPF_FIB_LKUP_RET_NO_NEIGH:
    case BPF_FIB_LKUP_RET_NOT_FWDED:
    case BPF_FIB_LKUP_RET_FWD_DISABLED:
    case BPF_FIB_LKUP_RET_UNSUPP_LWT:
    case BPF_FIB_LKUP_RET_FRAG_NEEDED:
        break;
    default:
        STATS_INC(STATS_DECAP_NOT_HANDED, len);
        return XDP_DROP;
    }
    if (fib_ifindex == ctx->ingress_ifindex) {
        STATS_INC(STATS_DECAP_KERNEL, len);
        return XDP_PASS;
    }
    if (ret != BPF_FIB_LKUP_RET_NO_NEIGH) {
        STATS_INC(STATS_DECAP_NOT_HANDED, len);
        return XDP_DROP;
    }
    if (!xdp_write_decap_meta(ctx, p)) {
        STATS_INC(STATS_DECAP_META_FAIL, len);
        return XDP_DROP;
    }
    STATS_INC(STATS_DECAP_KERNEL, len);
    return XDP_PASS;
}

static __always_inline int decap_fib_action(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    int ret,
    const struct bpf_fib_lookup *p,
    __u32 fib_ifindex)
{
    __u64 len = ctx->data_end - ctx->data;
    if (ret != BPF_FIB_LKUP_RET_SUCCESS)
        return decap_fib_unresolved(ctx, ret, p, fib_ifindex, len);
    __builtin_memcpy(eth->h_dest, p->dmac, ETH_ALEN);
    __builtin_memcpy(eth->h_source, p->smac, ETH_ALEN);
    STATS_INC(STATS_DECAP_REDIRECT, len);
    return xdp_redirect_dev(p->ifindex);
}

// Forward the decapsulated IPv4 packet iph (eth's ethertype already IPv4).
static __always_inline int decap_fib_forward_v4(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    struct iphdr *iph,
    __u32 fib_ifindex)
{
    struct bpf_fib_lookup p = {};
    int ret = srv6_fib_lookup_v4_params(ctx, &p, iph, fib_ifindex);
    return decap_fib_action(ctx, eth, ret, &p, fib_ifindex);
}

// Forward the decapsulated IPv6 packet ip6h.
static __always_inline int decap_fib_forward_v6(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    struct ipv6hdr *ip6h,
    __u32 fib_ifindex)
{
    struct bpf_fib_lookup p = {};
    int ret = srv6_fib_lookup_v6_params(ctx, &p, &ip6h->saddr, &ip6h->daddr, fib_ifindex, 0);
    return decap_fib_action(ctx, eth, ret, &p, fib_ifindex);
}

#endif // DECAP_FIB_H
