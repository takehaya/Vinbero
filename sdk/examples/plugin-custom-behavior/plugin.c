// plugin.c -- the data-plane half of the custom-behavior example.
//
// Its control-plane half is sdk/examples/cplane-custom-behavior: a
// WebAssembly plugin that claims an endpoint behavior codepoint from
// IANA Private Use (0x8001), asks the daemon for a local SID pointing at
// this program's slot, and advertises that SID over BGP with the codepoint
// in the SID TLV. This is what the SID resolves to when a packet steered
// into it arrives.
//
// What it does is deliberately small: it counts the packets its own SID
// received. With next_csid_format and a nonzero argument it shifts the
// container and passes it to the kernel FIB. Otherwise it hands the packet
// to End.DT4. A real behavior would do its own work here -- that is the
// point of owning a slot -- but the example is about the wiring, and the
// wiring is what is hard to get right: an operator-defined codepoint that
// travels in BGP, resolves to an address the daemon allocated, and lands
// in a program the operator wrote.
//
// Handing off rather than forwarding directly is not a shortcut. A plugin
// cannot call bpf_redirect (ForbiddenHelpers): every packet-level redirect
// goes through the epilogue or a vinbero PROG_ARRAY, so tail-calling into
// a validated slot is how a plugin finishes a packet's journey.

#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>

#include <vinbero/plugin.h>
#include <vinbero/types.h>
#include <vinbero/maps.h>
#include <vinbero/csid.h>

// Packets this behavior handled, for the lab to read back. PERCPU_ARRAY
// keeps the increment lock-free in the per-packet path.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} plugin_custom_behavior_seen SEC(".maps");

// The control-plane example puts the format in plugin_raw[0]. Zero keeps
// the original terminal behavior, including for a grant-only aux entry.
static __noinline int advance_csid(struct xdp_md *ctx, __u16 off, __u8 format)
{
    if (off != 14 && off != 18 && off != 22)
        return XDP_DROP;
    struct ipv6hdr *ip6 = (void *)(long)ctx->data + off;
    if ((void *)(ip6 + 1) > (void *)(long)ctx->data_end || ip6->version != 6)
        return XDP_DROP;

    __u8 *da = ip6->daddr.in6_u.u6_addr8;
    switch (format) {
    case 1:
        if (vinbero_csid_f3216_arg_is_zero(da))
            return 0;
        vinbero_csid_f3216_shift(da);
        break;
    case 2:
        if (vinbero_csid_f4816_arg_is_zero(da))
            return 0;
        vinbero_csid_f4816_shift(da);
        break;
    case 3:
        if (vinbero_csid_f3232_arg_is_zero(da))
            return 0;
        vinbero_csid_f3232_shift(da);
        break;
    default:
        return XDP_DROP;
    }
    // Linux does the FIB lookup and decrements Hop Limit when forwarding.
    return XDP_PASS;
}

VINBERO_PLUGIN(plugin_custom_behavior)
{
    __u32 key = 0;
    __u64 *seen = bpf_map_lookup_elem(&plugin_custom_behavior_seen, &key);
    if (seen)
        __sync_fetch_and_add(seen, 1);

    TAILCALL_AUX_LOOKUP(tctx, aux);
    if (tctx->sid_entry.aux_index && !aux)
        return XDP_DROP;
    if (aux && aux->plugin_raw[0]) {
        int action = advance_csid(ctx, tctx->l3_offset, aux->plugin_raw[0]);
        if (action)
            return action;
    }

    // The control-plane half must request decap_vrf when terminating this
    // SID. End.DT4 uses the SID's aux to look up the host-owned VRF grant.
    // Without that grant it drops the packet; it does not fall back to
    // the ingress interface's table for a plugin-owned SID.
    bpf_tail_call(ctx, &sid_endpoint_progs, SRV6_LOCAL_ACTION_END_DT4);

    // Only reached when the slot is empty, which means the daemon is not
    // running End.DT4. Dropping is the honest outcome: the packet is
    // already inside a tunnel this node was meant to terminate.
    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
