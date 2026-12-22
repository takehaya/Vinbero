// plugin_slot_evil.c — Negative example for the Vinbero plugin SDK.
// program: plugin_slot_evil
// expect-reject: plugin ELF declares contents for the shared map "sid_endpoint_progs"
//
// The registered program passes the checks of its instructions, but the ELF
// declares contents for the shared PROG_ARRAY `sid_endpoint_progs`. A loader
// that honoured them would put `unchecked` into slot 1, where the built-in
// End lives. The validator in `pkg/bpf/plugin_validate_contents.go` must refuse
// the ELF. `make sdk-test-negative` confirms the refusal in CI.
//
// Do not copy this as a starting point for real plugins; use the
// `plugin-counter` sample instead.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

SEC("xdp")
int unchecked(struct xdp_md *ctx)
{
    return bpf_redirect(ctx->ingress_ifindex, 0);
}

// Declared by hand: the SDK header's declaration has no contents.
struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, 64);
    __type(key, __u32);
    __array(values, int(struct xdp_md *));
} sid_endpoint_progs SEC(".maps") = {
    .values = {[1] = &unchecked},
};

SEC("xdp")
int plugin_slot_evil(struct xdp_md *ctx)
{
    bpf_tail_call(ctx, &sid_endpoint_progs, 0);
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
