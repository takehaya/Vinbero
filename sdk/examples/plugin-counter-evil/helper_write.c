// helper_write.c — Negative example: a map write without a store instruction.
// expect-reject: which points into read-only map "tailcall_ctx_map"
//
// bpf_xdp_load_bytes copies packet bytes to the pointer it is given. Pointed
// into the tail-call context, it puts the sender's bytes where a built-in
// reads the SID's action and aux index after a tail call.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include <vinbero/plugin.h>
#include <vinbero/types.h>
#include <vinbero/maps.h>

VINBERO_PLUGIN(helper_write_evil)
{
    if (bpf_xdp_load_bytes(ctx, 0, &tctx->sid_entry, sizeof(tctx->sid_entry)))
        return XDP_DROP;
    bpf_tail_call(ctx, &sid_endpoint_progs, 1);
    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
