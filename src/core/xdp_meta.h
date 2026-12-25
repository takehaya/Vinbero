#ifndef XDP_META_H
#define XDP_META_H

// The XDP metadata vinbero_main gives a packet. The tc ingress program (the
// hand-overs, core/decap_meta.h, and tc-mode BUM, l2vpn/bum_meta.h) and the
// native xdp-mode BUM devmap egress program trust metadata, so a packet
// carries only metadata this program wrote.
//
// On entry vinbero_main replaces what the frame arrived with by 4 zero
// bytes of its own (xdp_meta_own), too short for either reader. That drops
// the metadata of a frame another native XDP program redirected in, which
// the program can see, and also a length it cannot see: on XDP_PASS the skb
// takes the length the program leaves, but when it leaves none, generic
// XDP and the skb path of a veth keep the length the skb arrived with
// (bpf_prog_run_generic_xdp, veth_xdp_rcv_skb set it only when it is not
// 0), and tc would read the bytes in front of the frame as metadata: what
// another XDP program of the host left, or, once the head moved, the
// removed outer headers, which the sender chose. bpf_xdp_adjust_head moves
// the metadata with the head, so the 4 bytes stay in front of the frame
// through every tail call target, plugins included, which may not change
// metadata (bpf_xdp_adjust_meta is a forbidden helper). A writer sets the
// length it needs (xdp_meta_set_len), so its metadata is all there is.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// Make the metadata in front of the frame exactly n bytes long. Returns 0,
// or -1 when the driver gives no room for metadata. The new bytes are not
// cleared, and packet pointers are invalid afterwards.
static __always_inline int xdp_meta_set_len(struct xdp_md *ctx, int n)
{
    void *data = (void *)(long)ctx->data;
    void *meta = (void *)(long)ctx->data_meta;
    if (meta > data)
        return -1; // no metadata support
    return bpf_xdp_adjust_meta(ctx, (int)(data - meta) - n) ? -1 : 0;
}

// vinbero_main's entry: 4 zero bytes of metadata, in place of what the
// frame arrived with (above). A driver without metadata support builds a
// fresh skb, which has no length to keep.
static __always_inline void xdp_meta_own(struct xdp_md *ctx)
{
    if (xdp_meta_set_len(ctx, (int)sizeof(__u32)) != 0)
        return;
    __u32 *m = (void *)(long)ctx->data_meta;
    if ((void *)(m + 1) > (void *)(long)ctx->data)
        return;
    *m = 0;
}

#endif // XDP_META_H
