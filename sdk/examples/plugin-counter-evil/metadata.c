// metadata.c — Negative example: forging the hand-over to the tc program.
// expect-reject: bpf_xdp_adjust_meta
//
// The tc ingress program of a port sends a packet to the interface and next
// hop its XDP metadata names (src/core/decap_meta.h). A plugin that could
// write that metadata would choose any egress, whatever VRF it was granted.
// The store is in a __noinline function, where the RO-write scan accepts a
// store it cannot resolve, so the helper itself is what must be refused.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include <vinbero/plugin.h>
#include <vinbero/types.h>
#include <vinbero/maps.h>

struct forged_meta {
    __u32 ifindex;
    __u32 marker;
    __u8 rest[24];
};

static __noinline int forge_meta(struct xdp_md *ctx)
{
    if (bpf_xdp_adjust_meta(ctx, -(int)sizeof(struct forged_meta)))
        return -1;
    void *data = (void *)(long)ctx->data;
    struct forged_meta *m = (void *)(long)ctx->data_meta;
    if ((void *)(m + 1) > data)
        return -1;
    __builtin_memset(m, 0, sizeof(*m));
    m->ifindex = 2;
    m->marker = 0x564E4448; // DECAP_META_MARKER
    return 0;
}

VINBERO_PLUGIN(metadata_evil)
{
    return forge_meta(ctx) ? XDP_DROP : XDP_PASS;
}

char _license[] SEC("license") = "GPL";
