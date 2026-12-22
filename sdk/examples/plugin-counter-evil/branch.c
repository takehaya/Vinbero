// branch.c — Negative example: a write that only one branch aims at a shared map.
// expect-reject: store into read-only map "tailcall_ctx_map"
//
// The same store goes to the plugin's own map or to the tail-call context,
// depending on the packet. Whichever arm the compiler lays out last, the
// validator must see both.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include <vinbero/plugin.h>
#include <vinbero/types.h>
#include <vinbero/maps.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} branch_evil_map SEC(".maps");

VINBERO_PLUGIN(branch_evil)
{
    __u32 key = 0;
    __u32 *own = bpf_map_lookup_elem(&branch_evil_map, &key);
    if (!own)
        return XDP_DROP;

    __u32 *target = ctx->rx_queue_index ? own : (void *)&tctx->vrf_id;
    *(volatile __u32 *)target = 7;
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
