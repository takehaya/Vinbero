// tc_section.c — Negative example: a tc program registered as a plugin.
// program: tc_section_evil
// expect-reject: must be SEC("xdp") (got type SchedCLS from section "tc")
//
// The type is checked as the section gives it, before anything else and
// before it could be changed to XDP: a tc program that otherwise followed the
// plugin contract would run as XDP, where TC_ACT_SHOT is XDP_PASS (both 2) and
// the packet it means to drop would go to the kernel.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("tc")
int tc_section_evil(struct __sk_buff *skb)
{
    return 2; /* TC_ACT_SHOT */
}

char _license[] SEC("license") = "GPL";
