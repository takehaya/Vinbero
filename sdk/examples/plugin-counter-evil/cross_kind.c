// cross_kind.c — Negative example: an endpoint plugin enters a headend built-in.
// slot-type: endpoint
// expect-reject: unauthorized map(s) [headend_v6_progs]
//
// H.Encaps reads the tail-call context as a headend entry, but an endpoint
// dispatch only wrote the SID entry there. The segment list would be the one
// the last headend packet on this CPU left behind.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include <vinbero/plugin.h>
#include <vinbero/types.h>
#include <vinbero/maps.h>

VINBERO_PLUGIN(cross_kind_evil)
{
    bpf_tail_call(ctx, &headend_v6_progs, 1);
    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
