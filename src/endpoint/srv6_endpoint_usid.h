#ifndef SRV6_ENDPOINT_USID_H
#define SRV6_ENDPOINT_USID_H

#include "endpoint/srv6_endpoint_core.h"
#include "endpoint/srv6_endpoint_basic.h"
#include "core/xdp_redirect.h"

#define USID_F3216_BLOCK_BYTES 4
#define USID_F4816_BLOCK_BYTES 6
#define USID_CSID_16_BYTES     2
#define USID_CSID_32_BYTES     4

#define USID_RET_USD_NOSRH 0x7f

enum usid_format {
    USID_FMT_INVALID = 0,
    USID_FMT_F3216   = 1,
    USID_FMT_F4816   = 2,
    USID_FMT_F3232   = 3,
};

enum usid_loop_result {
    USID_LOOP_DROP        = -1,
    USID_LOOP_ARG_ZERO    = 0,
    USID_LOOP_FORWARD     = 1,
    USID_LOOP_PASS_KERNEL = 2,
    USID_LOOP_CONTINUE    = 3,
};

enum usid_ua_shift_result {
    USID_UA_DROP     = -1,
    USID_UA_ARG_ZERO = 0,
    USID_UA_SHIFTED  = 1,
};

static __always_inline int usid_resolve_format(const struct sid_aux_entry *aux)
{
    __u8 block = aux->usid.block_len_bytes;
    __u8 csid = aux->usid.csid_len_bytes;
    if (block == USID_F3216_BLOCK_BYTES && csid == 0)
        csid = USID_CSID_16_BYTES;
    if (block == USID_F3216_BLOCK_BYTES && csid == USID_CSID_16_BYTES)
        return USID_FMT_F3216;
    if (block == USID_F4816_BLOCK_BYTES && csid == USID_CSID_16_BYTES)
        return USID_FMT_F4816;
    if (block == USID_F3216_BLOCK_BYTES && csid == USID_CSID_32_BYTES)
        return USID_FMT_F3232;
    return USID_FMT_INVALID;
}

static __always_inline int usid_arg_is_zero(const __u8 *da, int arg_off)
{
    if (arg_off == 6) {
        __u64 hi;
        __u16 lo;
        __builtin_memcpy(&hi, da + 6, sizeof(hi));
        __builtin_memcpy(&lo, da + 14, sizeof(lo));
        return (hi | lo) == 0;
    }
    if (arg_off == 8) {
        __u64 hi;
        __builtin_memcpy(&hi, da + 8, sizeof(hi));
        return hi == 0;
    }
    if (arg_off == 10) {
        __u32 hi;
        __u16 lo;
        __builtin_memcpy(&hi, da + 10, sizeof(hi));
        __builtin_memcpy(&lo, da + 14, sizeof(lo));
        return (hi | lo) == 0;
    }
    __u32 hi;
    __builtin_memcpy(&hi, da + 12, sizeof(hi));
    return hi == 0;
}

static __always_inline void usid_shift(__u8 *da, int block_bytes, int arg_off)
{
    if (arg_off == 6) {
        __u8 tmp[10];
        __builtin_memcpy(tmp, da + 6, sizeof(tmp));
        __builtin_memcpy(da + 4, tmp, sizeof(tmp));
        __builtin_memset(da + 14, 0, 2);
    } else if (arg_off == 8 && block_bytes == 6) {
        __u8 tmp[8];
        __builtin_memcpy(tmp, da + 8, sizeof(tmp));
        __builtin_memcpy(da + 6, tmp, sizeof(tmp));
        __builtin_memset(da + 14, 0, 2);
    } else if (arg_off == 8) {
        __u8 tmp[8];
        __builtin_memcpy(tmp, da + 8, sizeof(tmp));
        __builtin_memcpy(da + 4, tmp, sizeof(tmp));
        __builtin_memset(da + 12, 0, 4);
    } else if (arg_off == 10) {
        __u8 tmp[6];
        __builtin_memcpy(tmp, da + 10, sizeof(tmp));
        __builtin_memcpy(da + 6, tmp, sizeof(tmp));
        __builtin_memset(da + 12, 0, 4);
    } else {
        __u8 tmp[4];
        __builtin_memcpy(tmp, da + 12, sizeof(tmp));
        __builtin_memcpy(da + 4, tmp, sizeof(tmp));
        __builtin_memset(da + 8, 0, 8);
    }
}

// Copy the compile-time-constant Argument slice [arg_off..15] from da into
// tmp[m..m+(16-arg_off)), re-checking m against 16 - arg_len for the verifier.
static __always_inline int usid_lbs_copy_arg(__u8 *tmp, const __u8 *da,
                                             int arg_off, __u8 m)
{
    if (arg_off == 6) {
        __u8 arg[10];
        __builtin_memcpy(arg, da + 6, sizeof(arg));
        if (m > 16 - (int)sizeof(arg))
            return -1;
        __builtin_memcpy(tmp + m, arg, sizeof(arg));
        return 0;
    }
    if (arg_off == 8) {
        __u8 arg[8];
        __builtin_memcpy(arg, da + 8, sizeof(arg));
        if (m > 16 - (int)sizeof(arg))
            return -1;
        __builtin_memcpy(tmp + m, arg, sizeof(arg));
        return 0;
    }
    if (arg_off == 10) {
        __u8 arg[6];
        __builtin_memcpy(arg, da + 10, sizeof(arg));
        if (m > 16 - (int)sizeof(arg))
            return -1;
        __builtin_memcpy(tmp + m, arg, sizeof(arg));
        return 0;
    }
    __u8 arg[4];
    __builtin_memcpy(arg, da + 12, sizeof(arg));
    if (m > 16 - (int)sizeof(arg))
        return -1;
    __builtin_memcpy(tmp + m, arg, sizeof(arg));
    return 0;
}

static __always_inline int usid_shift_lbs(__u8 *da, int arg_off,
                                          const struct sid_aux_entry *aux)
{
    __u8 tmp[16];
    __builtin_memcpy(tmp, aux->usid.target_block, 16);
    __u8 raw_m = aux->usid.target_block_len_bytes;
    if (raw_m < 1 || raw_m > arg_off)
        return -1;
    __u8 m = raw_m;
    // Keep the & 0xf mask visible to the verifier so tmp + m stays bounded.
    asm volatile("" : "+r"(m));
    m &= 0xf;
    if (usid_lbs_copy_arg(tmp, da, arg_off, m) != 0)
        return -1;
    __builtin_memcpy(da, tmp, 16);
    return 0;
}

static __always_inline int usid_apply_shift(struct xdp_md *ctx, __u8 *da,
                                            int block_bytes, int arg_off,
                                            const struct sid_aux_entry *aux)
{
    if (!aux->usid.target_block_len_bytes) {
        usid_shift(da, block_bytes, arg_off);
        return 0;
    }
    if (usid_shift_lbs(da, arg_off, aux) != 0) {
        STATS_INC(STATS_USID_DROP, ctx->data_end - ctx->data);
        return -1;
    }
    return 0;
}

static __always_inline enum usid_loop_result usid_relookup_and_dispatch(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    const __u8 *da,
    const struct sid_function_entry *entry,
    __u8 dispatch_type,
    __u8 inner_proto,
    __u16 l3_offset)
{
    struct lpm_key_v6 key = { .prefixlen = 128 };
    __builtin_memcpy(key.addr, da, IPV6_ADDR_LEN);
    struct sid_function_entry *next =
        bpf_map_lookup_elem(&sid_function_map, &key);
    if (!next)
        return USID_LOOP_FORWARD;
    if (sid_entry_is_held(next)) {
        STATS_INC(STATS_USID_DROP, ctx->data_end - ctx->data);
        return USID_LOOP_DROP;
    }
    if (next->action == entry->action && next->aux_index == entry->aux_index)
        return USID_LOOP_CONTINUE;
    // The no-SRH dispatcher's eligibility rule: a packet without an SRH
    // whose payload is not a tunnel's is the kernel's to deliver, unless
    // the SID processes any upper-layer protocol, or is an End.M.GTP6.D
    // bound to a policy and the packet GTP-U.
    if (dispatch_type == DISPATCH_NOSRH &&
        !nosrh_dispatchable(next, inner_proto) &&
        !nosrh_gtp6_d_bound(ctx, next, ip6h))
        return USID_LOOP_PASS_KERNEL;
    // A spent SRH an inserted policy left in front of the one next serves
    // (endpoint_pop_spent_srh). da is stale after a pop and not read again.
    if (dispatch_type == DISPATCH_LOCALSID &&
        endpoint_pop_spent_srh(ctx, l3_offset, next) != 0) {
        STATS_INC(STATS_SRH_INVALID_DROP, ctx->data_end - ctx->data);
        return USID_LOOP_DROP;
    }
    endpoint_handoff(ctx, next, l3_offset, dispatch_type, inner_proto);
    STATS_INC(STATS_USID_DROP, ctx->data_end - ctx->data);
    return USID_LOOP_DROP;
}

static __always_inline int usid_un_arg_is_zero(const __u8 *da, int usid_fmt)
{
    if (usid_fmt == USID_FMT_F3216)
        return usid_arg_is_zero(da, 6);
    return usid_arg_is_zero(da, 8);
}

static __always_inline int usid_un_apply_shift(struct xdp_md *ctx, __u8 *da,
                                               int usid_fmt,
                                               const struct sid_aux_entry *aux)
{
    if (usid_fmt == USID_FMT_F3216)
        return usid_apply_shift(ctx, da, 4, 6, aux);
    if (usid_fmt == USID_FMT_F4816)
        return usid_apply_shift(ctx, da, 6, 8, aux);
    return usid_apply_shift(ctx, da, 4, 8, aux);
}

// One bucket per CPU shared by NEXT and REPLACE. Store the time at which
// the bucket will be full. Each pass moves it forward by one token interval,
// with room for eight tokens (50 packets/s sustained).
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} csid_hop_bucket SEC(".maps");

static __always_inline int csid_hop_take_token(void)
{
    const __u64 interval = 1000000000ULL / 50;
    __u32 key = 0;
    __u64 *full = bpf_map_lookup_elem(&csid_hop_bucket, &key);
    if (!full)
        return 0;
    __u64 now = bpf_ktime_get_ns();
    __u64 next = (*full > now ? *full : now) + interval;
    if (next > now + 8 * interval)
        return 0;
    *full = next;
    return 1;
}

// Only a forwarding route on ingress can take the advanced packet to
// ip6_forward for Time Exceeded. Exclude local SIDs (including held ones)
// and table-bound behaviors: XDP_PASS cannot select the SID's VRF.
// Linux receives a tagged frame on its VLAN device, whose table may
// differ from the ingress port's. Keep this cold path out of the copies
// for each format and VLAN depth. Recompute ip6h here so the caller
// need not spill it before checking the hop limit.
static __noinline int csid_hop_expired(struct xdp_md *ctx,
                                       __u16 l3_offset, __u32 bound_ifindex)
{
    if (l3_offset != ETH_HLEN || bound_ifindex)
        goto drop;

    void *data = (void *)(long)ctx->data;
    struct ipv6hdr *ip6h = data + ETH_HLEN;
    if ((void *)(ip6h + 1) > (void *)(long)ctx->data_end)
        goto drop;

    struct bpf_fib_lookup p = {
        .family = AF_INET6,
        .ifindex = ctx->ingress_ifindex,
        .flowinfo = ipv6_flow_label(ip6h),
    };
    for (int i = 0; i < 4; i++) {
        p.ipv6_src[i] = ip6h->saddr.s6_addr32[i];
        p.ipv6_dst[i] = ip6h->daddr.s6_addr32[i];
    }
    if (local_sid_lookup((const __u8 *)p.ipv6_dst))
        goto drop;
    int ret = bpf_fib_lookup(ctx, &p, sizeof(p), 0);
    if (ret != BPF_FIB_LKUP_RET_SUCCESS && ret != BPF_FIB_LKUP_RET_NO_NEIGH)
        goto drop;
    if (!csid_hop_take_token())
        goto drop;
    STATS_INC(STATS_HOP_LIMIT_PASS, ctx->data_end - ctx->data);
    return XDP_PASS;
drop:
    STATS_INC(STATS_HOP_LIMIT_DROP, ctx->data_end - ctx->data);
    return XDP_DROP;
}

static __always_inline enum usid_loop_result usid_shift_loop(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    const struct sid_function_entry *entry,
    const struct sid_aux_entry *aux,
    int usid_fmt,
    int is_ut,
    __u8 dispatch_type,
    __u8 inner_proto,
    __u16 l3_offset)
{
    __u8 *da = (__u8 *)&ip6h->daddr;
    int max_shifts = (usid_fmt == USID_FMT_F3216) ? 5
                   : (usid_fmt == USID_FMT_F4816) ? 4 : 2;

#pragma clang loop unroll(disable)
    for (int i = 0; i < 5; i++) {
        if (i >= max_shifts)
            break;
        if (usid_un_arg_is_zero(da, usid_fmt))
            return USID_LOOP_ARG_ZERO;

        if (usid_un_apply_shift(ctx, da, usid_fmt, aux) != 0)
            return USID_LOOP_DROP;
        if (ip6h->hop_limit <= 1) {
            __u32 bound = is_ut ? aux->l3vrf.vrf_ifindex : 0;
            return csid_hop_expired(ctx, l3_offset, bound) == XDP_PASS
                 ? USID_LOOP_PASS_KERNEL : USID_LOOP_DROP;
        }
        ip6h->hop_limit--;

        enum usid_loop_result next_r = usid_relookup_and_dispatch(
            ctx, ip6h, da, entry, dispatch_type, inner_proto, l3_offset);
        if (next_r != USID_LOOP_CONTINUE)
            return next_r;
    }
    if (usid_un_arg_is_zero(da, usid_fmt))
        return USID_LOOP_ARG_ZERO;
    STATS_INC(STATS_USID_DROP, ctx->data_end - ctx->data);
    return USID_LOOP_DROP;
}

// Forward after a shift or replace: by the DA, or with adj (the aux of
// uA or End.X(REP)) via that adjacency, which a link-local one reaches
// only through tc (endpoint_adj_link_params).
static __always_inline int usid_forward(struct xdp_md *ctx, const struct sid_aux_entry *adj,
                                        __u16 l3_offset, __u32 fib_ifindex,
                                        enum stats_counter fib_drop_counter)
{
    if (adj && adj->nexthop.oif)
        return endpoint_adj_hand_over_link(ctx, adj, l3_offset);
    const void *dst = adj ? adj->nexthop.nexthop : NULL;
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + l3_offset);
    if ((void *)(ip6h + 1) > data_end)
        return XDP_DROP;

    struct bpf_fib_lookup p = { .flowinfo = ipv6_flow_label(ip6h) };
    srv6_fib_v6_params_set(&p, &ip6h->saddr, dst ? dst : &ip6h->daddr,
                           srv6_fib_dev(fib_ifindex), 0);
    int ret = bpf_fib_lookup(ctx, &p, sizeof(p),
                             srv6_fib_dev_flags(fib_ifindex, AF_INET6, p.ipv6_dst));
    __u32 out_ifindex;
    int r = srv6_fib_v6_result(ret, &p, eth, &out_ifindex);
    if (r == FIB_RESULT_REDIRECT)
        return xdp_redirect_dev_l3(ctx, out_ifindex, l3_offset);
    if (dst) {
        // tc sends the packet out of the adjacency's device like a
        // redirect, so it leaves without the ingress VLAN tags too.
        if (r == FIB_RESULT_NO_NEIGH) {
            if (xdp_pop_vlan_tags(ctx, l3_offset) != 0)
                return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
            return endpoint_adj_hand_over(ctx, &p);
        }
        STATS_INC(STATS_ADJ_DROP, data_end - data);
        return XDP_DROP;
    }
    if (r == FIB_RESULT_NO_NEIGH && fib_ifindex == ctx->ingress_ifindex) {
        ip6h->hop_limit++;
        return XDP_PASS;
    }
    return xdp_drop_stat(fib_drop_counter, data_end - data);
}

// The base End or End.T can advance to another local NEXT container.
static __always_inline void usid_count_end(struct xdp_md *ctx, struct tailcall_ctx *tctx)
{
    if (!enable_stats || tctx->csid_end_seen)
        return;
    tctx->csid_end_seen = 1;
    STATS_INC(STATS_CSID_END, ctx->data_end - ctx->data);
}

static __always_inline int process_end_un_core(
    struct xdp_md *ctx,
    struct tailcall_ctx *tctx,
    struct sid_aux_entry *aux,
    int is_ut,
    int usid_fmt,
    __u16 l3_offset)
{
    struct sid_function_entry *entry = &tctx->sid_entry;
    __u8 dispatch_type = tctx->dispatch_type, inner_proto = tctx->inner_proto;
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + l3_offset);
    if ((void *)(ip6h + 1) > data_end)
        return XDP_DROP;
    if (dispatch_type == DISPATCH_LOCALSID) {
        struct ipv6_sr_hdr *srh = (struct ipv6_sr_hdr *)(ip6h + 1);
        if ((void *)(srh + 1) > data_end || !srh_packet_fits(ip6h, srh, data_end))
            return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);
    }

    enum usid_loop_result r = usid_shift_loop(ctx, ip6h, entry, aux, usid_fmt, is_ut,
                                              dispatch_type, inner_proto, l3_offset);

    if (r == USID_LOOP_DROP)
        return XDP_DROP;
    if (r == USID_LOOP_FORWARD)
        return usid_forward(ctx, NULL, l3_offset,
                            is_ut ? aux_vrf_or_ingress_ifindex(aux, ctx)
                                  : ctx->ingress_ifindex,
                            STATS_USID_DROP);
    if (r == USID_LOOP_PASS_KERNEL)
        return XDP_PASS;

    usid_count_end(ctx, tctx);
    if (dispatch_type == DISPATCH_NOSRH) {
        if (entry->flavor == SRV6_LOCAL_FLAVOR_USD &&
            (inner_proto == IPPROTO_IPIP || inner_proto == IPPROTO_IPV6))
            return USID_RET_USD_NOSRH;
        return endpoint_not_decapsulated(ctx, inner_proto, l3_offset);
    }

    void *srh_ptr = (void *)(ip6h + 1);
    if (srh_ptr + 8 > data_end)
        return XDP_DROP;
    struct ipv6_sr_hdr *srh = (struct ipv6_sr_hdr *)srh_ptr;
    if (is_ut)
        return process_end_t(ctx, ip6h, srh, entry, aux, l3_offset);
    return process_end(ctx, ip6h, srh, entry, l3_offset);
}

static __always_inline enum usid_ua_shift_result usid_ua_try_shift(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    const struct sid_aux_entry *aux,
    int block_bytes,
    int arg_off)
{
    __u8 *da = (__u8 *)&ip6h->daddr;
    if (usid_arg_is_zero(da, arg_off))
        return USID_UA_ARG_ZERO;
    if (usid_apply_shift(ctx, da, block_bytes, arg_off, aux) != 0)
        return USID_UA_DROP;
    return USID_UA_SHIFTED;
}

static __always_inline int process_end_ua_core(
    struct xdp_md *ctx,
    struct tailcall_ctx *tctx,
    struct sid_aux_entry *aux,
    int usid_fmt,
    __u16 l3_offset)
{
    struct sid_function_entry *entry = &tctx->sid_entry;
    __u8 dispatch_type = tctx->dispatch_type, inner_proto = tctx->inner_proto;
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + l3_offset);
    if ((void *)(ip6h + 1) > data_end)
        return XDP_DROP;
    if (dispatch_type == DISPATCH_LOCALSID) {
        struct ipv6_sr_hdr *srh = (struct ipv6_sr_hdr *)(ip6h + 1);
        if ((void *)(srh + 1) > data_end || !srh_packet_fits(ip6h, srh, data_end))
            return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);
    }

    enum usid_ua_shift_result r;
    if (usid_fmt == USID_FMT_F3216)
        r = usid_ua_try_shift(ctx, ip6h, aux, 4, 8);
    else if (usid_fmt == USID_FMT_F4816)
        r = usid_ua_try_shift(ctx, ip6h, aux, 6, 10);
    else
        r = usid_ua_try_shift(ctx, ip6h, aux, 4, 12);
    if (r == USID_UA_DROP)
        return XDP_DROP;
    if (r == USID_UA_SHIFTED) {
        if (ip6h->hop_limit <= 1)
            return csid_hop_expired(ctx, l3_offset, 0);
        ip6h->hop_limit--;
        return usid_forward(ctx, aux, l3_offset,
                            ctx->ingress_ifindex, STATS_USID_DROP);
    }

    usid_count_end(ctx, tctx);
    if (dispatch_type == DISPATCH_NOSRH) {
        if (entry->flavor == SRV6_LOCAL_FLAVOR_USD &&
            (inner_proto == IPPROTO_IPIP || inner_proto == IPPROTO_IPV6))
            return USID_RET_USD_NOSRH;
        return endpoint_not_decapsulated(ctx, inner_proto, l3_offset);
    }

    void *srh_ptr = (void *)(ip6h + 1);
    if (srh_ptr + 8 > data_end)
        return XDP_DROP;
    struct ipv6_sr_hdr *srh = (struct ipv6_sr_hdr *)srh_ptr;
    return process_end_x(ctx, ip6h, srh, entry, aux, l3_offset);
}

#endif // SRV6_ENDPOINT_USID_H
