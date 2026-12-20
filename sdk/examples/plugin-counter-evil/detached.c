// detached.c — Negative example: a tail call through a function only known by its address.
// expect-reject: "(dynamic)" means R2 is not a known map on every path to the call
//
// The entry body takes the addresses of handoff and dispatch without calling
// either. dispatch tail-calls into the map it is given, and only handoff says
// which. Nothing tells the validator what else may call dispatch, so the map
// is not known. The verdict must not depend on which of the two functions the
// validator looks at first: pkg/bpf parses this object many times and wants
// the same refusal each time.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include <vinbero/plugin.h>
#include <vinbero/types.h>
#include <vinbero/maps.h>

static __noinline int dispatch(struct xdp_md *ctx, void *table)
{
    bpf_tail_call(ctx, table, 16);
    return XDP_DROP;
}

static __noinline int handoff(struct xdp_md *ctx)
{
    return dispatch(ctx, &headend_v4_progs);
}

VINBERO_PLUGIN(detached_evil)
{
    void *volatile local[2];
    local[0] = handoff;
    local[1] = dispatch;
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
