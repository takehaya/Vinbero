// Validate a 32-bit SRv6 SID argument (LOC:FUNC:ARG::) against the
// cooperatively negotiated session parameters in aux->plugin_raw, then
// decapsulate through the host-owned End.DT4 VRF grant.
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include <vinbero/plugin.h>
#include <vinbero/types.h>
#include <vinbero/maps.h>

#define OPAQUE_SESSION_AUX_FLAG_HAS_PREV_ARG 0x01

struct plugin_opaque_session_aux {
    __u8 schema_version;
    __u8 min_ver;
    __u8 agreed_ver;
    __u8 flags;
    __be32 expected_arg;
    __be32 prev_expected_arg;
};
_Static_assert(sizeof(struct plugin_opaque_session_aux) == 12,
               "aux must match the Go encoder");
_Static_assert(sizeof(struct plugin_opaque_session_aux) <=
               sizeof(((struct sid_aux_entry *)0)->plugin_raw), "aux too large");
VINBERO_PLUGIN_AUX_TYPE(plugin_opaque_session, plugin_opaque_session_aux);

// Index 0 counts argument matches (allows), index 1 counts rejects.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 2);
} opaque_session_stats SEC(".maps");

static __always_inline void count_decision(__u32 key)
{
    __u64 *count = bpf_map_lookup_elem(&opaque_session_stats, &key);
    if (count)
        __sync_fetch_and_add(count, 1);
}

// Extract the 32-bit big-endian SID argument at bytes 8..11 (classic 32/16/16/32
// locator layout) and verify it matches aux->expected_arg.
static __always_inline int
arg_allowed(struct xdp_md *ctx,
            const struct plugin_opaque_session_aux *cfg,
            __u16 l3_off)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ipv6hdr *ip6h = data + l3_off;
    if ((void *)(ip6h + 1) > data_end || ip6h->version != 6)
        return 0;

    __be32 got = ip6h->daddr.in6_u.u6_addr32[2];
    if (got == cfg->expected_arg)
        return 1;
    if ((cfg->flags & OPAQUE_SESSION_AUX_FLAG_HAS_PREV_ARG) &&
        got == cfg->prev_expected_arg)
        return 1;
    return 0;
}

VINBERO_PLUGIN(plugin_opaque_session)
{
    TAILCALL_AUX_LOOKUP(tctx, aux);
    if (!aux)
        goto denied;

    const struct plugin_opaque_session_aux *cfg =
        VINBERO_PLUGIN_AUX_CAST(struct plugin_opaque_session_aux, aux);
    if (cfg->schema_version != 1 ||
        (cfg->flags & ~OPAQUE_SESSION_AUX_FLAG_HAS_PREV_ARG) != 0)
        goto denied;
    if (cfg->agreed_ver == 0 || cfg->agreed_ver < cfg->min_ver)
        goto denied;

    __u16 l3_off = tctx->l3_offset;
    if (l3_off != 14 && l3_off != 18 && l3_off != 22)
        goto denied;
    if (!CALL_WITH_CONST_L3(l3_off, arg_allowed, ctx, cfg))
        goto denied;

    count_decision(0);
    // Only the host-owned VRF grant selects the decap VRF.
    bpf_tail_call(ctx, &sid_endpoint_progs, SRV6_LOCAL_ACTION_END_DT4);
    return XDP_DROP;

denied:
    count_decision(1);
    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
