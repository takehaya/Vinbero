// tailcall.c — Negative example: one branch tail-calls into a foreign PROG_ARRAY.
// expect-reject: unauthorized map(s) [service_return_progs]
//
// service_return_progs holds the programs of the service return path, which
// plugins may not enter. The other branch uses an array that is allowed.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include <vinbero/plugin.h>
#include <vinbero/types.h>
#include <vinbero/maps.h>

VINBERO_PLUGIN(tailcall_evil)
{
    void *progs = ctx->rx_queue_index ? (void *)&sid_endpoint_progs
                                      : (void *)&service_return_progs;
    bpf_tail_call(ctx, progs, 1);
    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
