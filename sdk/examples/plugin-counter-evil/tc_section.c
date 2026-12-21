// tc_section.c — Negative example: a tc program registered as a plugin.
// program: tc_section_evil
// expect-reject: must be SEC("xdp") (got type SchedCLS from section "tc")
//
// The validator once set the type to XDP before it looked at it, so this
// program loaded as XDP. TC_ACT_SHOT and XDP_PASS are both 2: the packet
// the program means to drop would go to the kernel.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("tc")
int tc_section_evil(struct __sk_buff *skb)
{
    return 2; /* TC_ACT_SHOT */
}

char _license[] SEC("license") = "GPL";
