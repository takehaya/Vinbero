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
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>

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

static __always_inline long xdp_redirect_dev(__u32 ifindex)
{
    if (bum_xdp_native) {
        // XDP_PASS on a miss: no BD devmap sends to the device.
        long act = bpf_redirect_map(&bum_tx_map, ifindex, XDP_PASS);
        if (act != XDP_PASS)
            return act;
    }
    return bpf_redirect(ifindex, 0);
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
// VLAN tags are popped first (xdp_pop_vlan_tags). The result is one of two
// constants, so neither the compiler nor the verifier follows a caller's
// path for a packet that was not redirected with l3_off past a pop.
static __always_inline int xdp_redirect_dev_l3(struct xdp_md *ctx, __u32 ifindex, __u16 l3_off)
{
    if (xdp_pop_vlan_tags(ctx, l3_off) != 0)
        return XDP_DROP;
    return xdp_redirect_dev(ifindex) == XDP_REDIRECT ? XDP_REDIRECT : XDP_DROP;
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
