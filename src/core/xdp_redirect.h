#ifndef XDP_REDIRECT_H
#define XDP_REDIRECT_H

// XDP redirect to a device, for every redirect of the main program.
//
// xdp-mode BUM replication in native XDP (l2vpn/bum_xdp.h) runs one devmap
// egress program on the copies. Native XDP queues redirected frames per CPU
// and output device until the end of the NAPI poll, and the queue runs the
// egress program of the first frame queued (kernel/bpf/devmap.c,
// bq_enqueue) on all of them. A plain bpf_redirect to an uplink or AC that
// lands first in a poll would make that poll's BUM copies to the device
// skip the program: remote copies would leave without their encapsulation.
// So in that mode every redirect to such a device goes through bum_tx_map,
// whose entries carry the same egress program; it passes the frames that
// are not BUM copies through untouched.
//
// Not included by plugins (the SDK headers do not pull it in).

#include <linux/types.h>
#include <linux/bpf.h>
#include <stdbool.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "core/xdp_stats.h"
#include "core/decap_meta.h"

// Loader-set: 1 when xdp-mode BUM replication runs in native XDP. With 0,
// xdp_redirect_dev is a plain bpf_redirect.
const volatile __u8 bum_xdp_native = 0;

// ifindex -> {ifindex, bum_remote_egress}, one entry per device an xdp-mode
// BD devmap sends to (its local ACs and its slots' uplinks). The control
// plane adds a device before the first BD devmap that sends to it.
#define BUM_TX_MAX_ENTRIES 256

struct {
    __uint(type, BPF_MAP_TYPE_DEVMAP_HASH);
    __uint(max_entries, BUM_TX_MAX_ENTRIES);
    __type(key, __u32);
    __uint(value_size, sizeof(struct bpf_devmap_val));
} bum_tx_map SEC(".maps");

// The devices that take no redirect from native XDP, as a bit set: bit
// ifindex % 64 of entry ifindex / 64. Native XDP sends a redirected frame
// with the device's ndo_xdp_xmit, which a bridge, a VLAN device, a macvlan
// and others do not have, nor a veth whose peer has no XDP program and no
// GRO: the kernel drops the frame (NETDEV_XDP_ACT_NDO_XMIT missing from the
// device's xdp_features). The control plane keeps the set from xdp_features
// (pkg/vinbero/redirect_tc.go). A redirect to such a device is handed to
// vinbero_tc_ingress, which sends it with bpf_redirect: the stack's transmit
// takes any device. Generic XDP sends to them, as it transmits an skb, and
// a frame tc redirected would not pass the generic XDP program of a veth
// peer that runs one (the kernel skips a redirected skb there): so only a
// redirect from a port in native XDP is handed to tc. The XDP program cannot
// tell the two modes apart; the control plane keeps the ports it attached
// in native XDP in redirect_native_in_map.
#define REDIRECT_TC_MAX_IFINDEX (1 << 20)

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, REDIRECT_TC_MAX_IFINDEX / 64);
    __type(key, __u32);
    __type(value, __u64);
    __uint(map_flags, BPF_F_RDONLY_PROG);
} redirect_tc_dev_map SEC(".maps");

// The ports vinbero_main runs on in native XDP, as the same kind of bit set
// (pkg/vinbero/device.go).
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, REDIRECT_TC_MAX_IFINDEX / 64);
    __type(key, __u32);
    __type(value, __u64);
    __uint(map_flags, BPF_F_RDONLY_PROG);
} redirect_native_in_map SEC(".maps");

static __always_inline bool xdp_ifindex_bit(void *map, __u32 ifindex)
{
    __u32 key = ifindex / 64;
    __u64 *bits = bpf_map_lookup_elem(map, &key);
    return bits && (*bits >> (ifindex % 64)) & 1;
}

// ctx->ingress_ifindex, read at its offset: in some callers the compiler
// would read it through a pointer it derived from ctx, which the verifier
// refuses (dereference of modified ctx ptr).
static __always_inline __u32 xdp_ingress_ifindex(struct xdp_md *ctx)
{
    __u32 in;
    asm volatile("%[in] = *(u32 *)(%[ctx] + %[off])"
                 : [in] "=r"(in)
                 : [ctx] "r"(ctx), [off] "i"(__builtin_offsetof(struct xdp_md, ingress_ifindex)));
    return in;
}

// Whether a redirect to ifindex goes through tc: the device takes no
// redirect from native XDP, and the frame came in on a port in native XDP.
// The egress is looked up first, so a redirect to any other device pays for
// one lookup.
static __always_inline bool xdp_redirect_needs_tc(struct xdp_md *ctx, __u32 ifindex)
{
    return xdp_ifindex_bit(&redirect_tc_dev_map, ifindex) &&
           xdp_ifindex_bit(&redirect_native_in_map, xdp_ingress_ifindex(ctx));
}

static __always_inline bool xdp_eth_proto_is_vlan(__be16 proto)
{
    return proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD);
}

// The VLAN tags in front of the frame's EtherType, at most
// DECAP_META_MAX_TAGS: those the frame itself carries out, which tc keeps.
static __always_inline __u8 xdp_frame_vlan_tags(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u8 n = 0;
#pragma unroll
    for (int i = 0; i < DECAP_META_MAX_TAGS; i++) {
        __be16 *proto = data + 12 + 4 * i;
        if ((void *)(proto + 1) > data_end || !xdp_eth_proto_is_vlan(*proto))
            break;
        n++;
    }
    return n;
}

// Hand a redirect to ifindex to vinbero_tc_ingress (decap_meta.h,
// DECAP_META_KIND_REDIRECT). The frame is final: its MACs written and its
// ingress tags popped; the hand-over keeps how many tags of its own it
// has, or, for a frame sent on as it arrived (as_arrived), that tc keeps
// skb->vlan_tci. Returns false when the driver gives no room for the
// metadata: the frame is then redirected in XDP as before, which native
// XDP drops. Packet pointers are invalid afterwards.
static __always_inline bool xdp_hand_redirect_to_tc(struct xdp_md *ctx, __u32 ifindex, bool as_arrived)
{
    __u64 len = ctx->data_end - ctx->data;
    struct bpf_fib_lookup p = { .ifindex = ifindex };
    __u8 tags = as_arrived ? DECAP_META_TAGS_KEEP : xdp_frame_vlan_tags(ctx);
    if (!xdp_write_decap_meta(ctx, &p, DECAP_META_KIND_REDIRECT, tags)) {
        STATS_INC(STATS_REDIRECT_TC_META_FAIL, len);
        return false;
    }
    STATS_INC(STATS_REDIRECT_TC_HANDED, len);
    return true;
}

// Redirect the frame to ifindex (as_arrived: see xdp_redirect_dev_as_arrived).
// Returns XDP_REDIRECT, XDP_HAND_TO_TC (the device takes no XDP redirect),
// or what bpf_redirect returns. The bit set
// comes before bum_tx_map: a device of an xdp-mode BD that takes no XDP
// redirect would drop the frame through the devmap too, and a frame handed
// to tc queues nothing in XDP, so it cannot make a poll's BUM copies skip
// the egress program.
static __always_inline long xdp_redirect_dev_frame(struct xdp_md *ctx, __u32 ifindex, bool as_arrived)
{
    if (xdp_redirect_needs_tc(ctx, ifindex) && xdp_hand_redirect_to_tc(ctx, ifindex, as_arrived))
        return XDP_HAND_TO_TC;
    if (bum_xdp_native) {
        // XDP_PASS on a miss: no BD devmap sends to the device.
        long act = bpf_redirect_map(&bum_tx_map, ifindex, XDP_PASS);
        if (act != XDP_PASS)
            return act;
    }
    return bpf_redirect(ifindex, 0);
}

static __always_inline long xdp_redirect_dev(struct xdp_md *ctx, __u32 ifindex)
{
    return xdp_redirect_dev_frame(ctx, ifindex, false);
}

// xdp_redirect_dev for a frame sent on as it arrived, whose tags in
// skb->vlan_tci, if any, are its own: an L2 frame of a known local unicast.
static __always_inline long xdp_redirect_dev_as_arrived(struct xdp_md *ctx, __u32 ifindex)
{
    return xdp_redirect_dev_frame(ctx, ifindex, true);
}

// A packet the data plane forwards without re-encapsulating it (an
// endpoint's SRH step, the uSID shift, H.Insert, End.AM in both
// directions) keeps the Ethernet header it arrived with, including the
// 802.1Q/802.1ad tags in front of its L3 header (l3_off 18 or 22). Those
// tags name a VLAN of the ingress link; the redirect sends the frame out of
// whatever device the lookup or the configuration chose, as an
// encapsulation or a decapsulation does after removing them. So a
// redirect pops them first: the Ethernet header (already holding the next
// hop's MACs) moves up to the L3 header and takes its EtherType. A packet
// handed to the kernel keeps its tags, so the VLAN device it arrived on
// receives it. l3_off must be a compile-time constant here.
static __always_inline int xdp_pop_vlan_tags_at(struct xdp_md *ctx, const __u16 l3_off)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    if (data + l3_off > data_end)
        return -1;
    struct ethhdr eth;
    __builtin_memcpy(&eth, data, ETH_HLEN);
    __builtin_memcpy(&eth.h_proto, data + l3_off - sizeof(eth.h_proto),
                     sizeof(eth.h_proto));
    if (bpf_xdp_adjust_head(ctx, l3_off - ETH_HLEN))
        return -1;
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    if (data + ETH_HLEN > data_end)
        return -1;
    __builtin_memcpy(data, &eth, ETH_HLEN);
    return 0;
}

// xdp_pop_vlan_tags_at for the l3 offsets the front door produces (14
// untagged, 18 one tag, 22 two). Returns 0, or -1 when the frame could not
// be shortened. Packet pointers are invalid after a pop.
static __always_inline int xdp_pop_vlan_tags(struct xdp_md *ctx, __u16 l3_off)
{
    switch (l3_off) {
    case ETH_HLEN + 4:
        return xdp_pop_vlan_tags_at(ctx, ETH_HLEN + 4);
    case ETH_HLEN + 8:
        return xdp_pop_vlan_tags_at(ctx, ETH_HLEN + 8);
    default:
        return 0;
    }
}

// xdp_redirect_dev for a frame whose L3 header is at l3_off: the ingress
// VLAN tags are popped first (xdp_pop_vlan_tags). Returns XDP_REDIRECT,
// XDP_HAND_TO_TC or XDP_DROP as constants, never XDP_PASS: after a pop
// l3_off is stale, so a caller must not go on to touch the packet.
static __always_inline int xdp_redirect_dev_l3(struct xdp_md *ctx, __u32 ifindex, __u16 l3_off)
{
    if (xdp_pop_vlan_tags(ctx, l3_off) != 0)
        return XDP_DROP;
    long act = xdp_redirect_dev(ctx, ifindex);
    if (act == XDP_REDIRECT)
        return XDP_REDIRECT;
    return act == XDP_HAND_TO_TC ? XDP_HAND_TO_TC : XDP_DROP;
}

// Drop the metadata a frame arrived with. A frame redirected in from
// another native XDP program keeps that program's metadata, and the BUM
// egress program must only ever see metadata this program wrote.
static __always_inline void xdp_meta_clear(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *meta = (void *)(long)ctx->data_meta;
    if (meta < data)
        bpf_xdp_adjust_meta(ctx, (int)(data - meta));
}

#endif // XDP_REDIRECT_H
