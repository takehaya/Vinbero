#ifndef SRV6_END_B6_H
#define SRV6_END_B6_H

#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "core/xdp_prog.h"
#include "core/srv6.h"
#include "headend/srv6_headend_utils.h"
#include "core/srv6_fib.h"
#include "endpoint/srv6_endpoint.h"
#include "headend/srv6_insert.h"
#include "headend/srv6_encaps.h"
#include "core/xdp_map.h"
#include "core/ip_hop.h"

// The policy's first segment can be a SID of this node, e.g. an End.X of
// this node that starts the policy's path. The insert or encap then builds
// the packet without the FIB lookup (FIB_ENCAP_BUILD_ONLY), which would
// pass it to a kernel that has no behavior for the SID or send it out of the
// node, and process_end_b6_* runs that SID (endpoint_run_built_local).
// End.B6 runs only for the global VRF, and the policy is the operator's.
static __always_inline __u8 b6_first_segment_mode(const struct headend_entry *policy)
{
    return local_sid_lookup(policy->segments[0]) ? FIB_ENCAP_BUILD_ONLY
                                                 : FIB_ENCAP_ALLOW_NO_NEIGH_PASS;
}

// End.B6.Insert / End.B6.Insert.Red (RFC 8986 Section 4.12)
//
// 1. Policy data is in aux->b6_policy (from sid_aux_map, already looked up)
// 2. Standard endpoint processing: decrement SL, update DA
// 3. Insert policy SRH (reuse H.Insert core functions)
//
// Policy headend_entry.mode selects the variant:
//   H_INSERT     -> do_h_insert_core
//   H_INSERT_RED -> do_h_insert_red_core
// Returns an XDP action, or ENCAP_BUILT (see b6_first_segment_mode).
// The __noinline body takes at most 5 parameters on purpose: BPF passes
// subprogram arguments 6+ on the caller's stack, which only kernels with
// stack-argument support verify. The former 6-parameter form loaded on
// older kernels only because clang dead-argument-eliminated `entry`
// (End.B6 takes everything it needs from aux) -- keeping the boundary at 5
// register arguments makes that ABI explicit instead of an optimizer
// artifact. The 6-argument process_end_b6_insert shim preserves the
// DEFINE_ENDPOINT_LOCALSID_AUX call shape.
static __noinline int end_b6_insert_core(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (!aux) return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    struct headend_entry *policy = &aux->b6_policy;

    // --- Phase 1: Endpoint processing ---
    // entry is NULL: End.B6 never reads ectx->entry (the policy lives in
    // aux), and the helpers it calls (endpoint_update_da, do_h_insert_*)
    // do not touch it either.
    struct endpoint_ctx ectx;
    int ret = endpoint_init(&ectx, ctx, ip6h, srh, NULL, l3_offset);

    if (ret == -1)
        return endpoint_not_decapsulated(ctx, srh->nexthdr, l3_offset);
    if (ret == -2) {
        DEBUG_PRINT("End.B6.Insert: Invalid SL\n");
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);
    }

    // RFC 8986 S05-S07 and S11: the segment list advances, so this node is
    // a hop on the path, as for End (endpoint_common_processing, whose
    // comment covers the missing ICMPv6 Time Exceeded). The hop stands for a
    // packet that leaves by a redirect, and for an encapsulated one handed
    // to the kernel, which forwards the new outer header; an inserted one
    // handed to the kernel gets it back (do_h_insert_impl).
    if (ipv6_spend_hop(ip6h) != 0)
        return xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);

    if (endpoint_update_da(&ectx) != 0) {
        DEBUG_PRINT("End.B6.Insert: Failed to update DA\n");
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);
    }

    // --- Phase 2: H.Insert on the updated packet ---
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    struct ipv6hdr *cur_ip6h = (struct ipv6hdr *)((void *)eth + l3_offset);
    if ((void *)(cur_ip6h + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    // Validate policy segments
    if (policy->num_segments < 1 || policy->num_segments > MAX_SEGMENTS - 1) {
        DEBUG_PRINT("End.B6.Insert: Invalid policy segment count %d\n", policy->num_segments);
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    }

    // Save headers before bpf_xdp_adjust_head
    struct ethhdr saved_eth;
    __builtin_memcpy(&saved_eth, eth, sizeof(struct ethhdr));
    // Save VLAN tag(s) (H.Insert preserves VLAN)
    __u32 saved_vlan[2];
    save_vlan_tags(saved_vlan, (void *)eth, (void *)(long)ctx->data_end, l3_offset);
    struct ipv6hdr saved_ip6h;
    __builtin_memcpy(&saved_ip6h, cur_ip6h, sizeof(struct ipv6hdr));

    // The policy's first segment is the new DA.
    __u8 mode = b6_first_segment_mode(policy);

    // Dispatch based on policy mode
    if (policy->mode == SRV6_HEADEND_BEHAVIOR_H_INSERT_RED) {
        DEBUG_PRINT("End.B6.Insert.Red: Inserting reduced policy SRH\n");
        return do_h_insert_red_core(ctx, &saved_eth, saved_vlan, &saved_ip6h, policy, 0, mode, l3_offset);
    }

    DEBUG_PRINT("End.B6.Insert: Inserting policy SRH\n");
    return do_h_insert_core(ctx, &saved_eth, saved_vlan, &saved_ip6h, policy, 0, mode, l3_offset);
}

static __always_inline int process_end_b6_insert(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    (void)entry; // unused: End.B6 parameters come from aux (see core comment)
    int action = end_b6_insert_core(ctx, ip6h, srh, aux, l3_offset);
    if (action == ENCAP_BUILT)
        action = endpoint_run_built_local(ctx, l3_offset);
    return action;
}

// RFC 9800 Sections 4.1.4 and 4.2.4. Only advance the inner DA here.
// Even if that address is local, it is the first SID of the *outer*
// policy that may be dispatched next.
#define B6_NEXT 1
#define B6_REPLACE 2
#define B6_ADVANCED 0x41
#define B6_USE_SRH  0x42

static __always_inline int b6_shift(struct xdp_md *ctx, struct ipv6hdr *ip6h,
                                    int block, int arg)
{
    __u8 *da = (__u8 *)&ip6h->daddr;
    if (usid_arg_is_zero(da, arg))
        return B6_USE_SRH;
    if (ipv6_spend_hop(ip6h) != 0)
        return xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);
    usid_shift(da, block, arg);
    return B6_ADVANCED;
}

static __noinline int b6_next(struct xdp_md *ctx, struct ipv6hdr *ip6h,
                              struct sid_aux_entry *aux)
{
    // Like uA, the SID covers both the node and the function.
    __u8 block = aux->b6_csid.block_len_bytes;
    __u8 len = aux->b6_csid.csid_len_bytes;
    if (block == 4 && len == 2)
        return b6_shift(ctx, ip6h, 4, 8);
    if (block == 6 && len == 2)
        return b6_shift(ctx, ip6h, 6, 10);
    if (block == 4 && len == 4)
        return b6_shift(ctx, ip6h, 4, 12);
    return xdp_drop_ctx(ctx, STATS_USID_DROP);
}

static __always_inline int b6_replace_step(struct xdp_md *ctx, struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh, __u8 block, int len)
{
    void *end = (void *)(long)ctx->data_end;
    __u8 *da = (__u8 *)&ip6h->daddr;
    __u8 mask = 16 / len - 1;
    __u8 idx = da[15] & mask;
    __u8 sl = srh->segments_left, last = srh->first_segment;
    if (block < 1 || block > 15 - len)
        return xdp_drop_ctx(ctx, STATS_REPLACE_CSID_DROP);
    if (last >= MAX_SEGMENTS || !srh_list_fits(srh) || !srh_fits_packet(ip6h, srh, end))
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);

    if (!sl) {
        __u32 c;
        if (!idx)
            return XDP_PASS;
        if (replace_read_csid(srh, end, sl, idx - 1, len, &c))
            return xdp_drop_ctx(ctx, STATS_REPLACE_CSID_DROP);
        if (!c)
            return XDP_PASS;
    }
    if (ip6h->hop_limit <= 1)
        return xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);

    // Only the block length is needed. The policy bytes are not a uSID
    // adjacency or an LBS target block.
    struct sid_aux_entry shape = { .usid.block_len_bytes = block };
    __u8 exhaust = 0;
    int step = idx ? replace_advance_in_container(srh, end, da, &shape,
                                                  len, idx, mask, sl, last, &exhaust)
                   : replace_cross_container(srh, end, da, &shape,
                                             len, mask, sl, last, &exhaust);
    if (step == REPLACE_STEP_COMMITTED) {
        ip6h->hop_limit--;
        return B6_ADVANCED;
    }
    // R06-R10: the next entry is a full SID, not another packed list.
    if (step != REPLACE_STEP_EXHAUST || !exhaust ||
        copy_segment_by_index(da, (void *)srh + 8, end, exhaust - 1))
        return xdp_drop_ctx(ctx, STATS_REPLACE_CSID_DROP);
    srh->segments_left = exhaust - 1;
    ip6h->hop_limit--;
    return B6_ADVANCED;
}

static __noinline int b6_replace(struct xdp_md *ctx, struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh, struct sid_aux_entry *aux)
{
    __u8 block = aux->b6_csid.block_len_bytes;
    if (aux->b6_csid.csid_len_bytes == 4)
        return b6_replace_step(ctx, ip6h, srh, block, 4);
    if (aux->b6_csid.csid_len_bytes == 2)
        return b6_replace_step(ctx, ip6h, srh, block, 2);
    return xdp_drop_ctx(ctx, STATS_REPLACE_CSID_DROP);
}

// NEXT with an empty Argument follows classic End.B6.Encaps (RFC 8986
// Section 4.13). REPLACE has its own terminal and SRH advance rules.
static __always_inline int b6_advance(struct xdp_md *ctx, struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh, struct sid_aux_entry *aux, struct tailcall_ctx *tctx)
{
    __u8 kind = aux->b6_csid.kind;
    if (kind) {
        void *data_end = (void *)(long)ctx->data_end;
        if (!srh_packet_fits(ip6h, srh, data_end))
            return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);
        if (kind == B6_REPLACE)
            return b6_replace(ctx, ip6h, srh, aux);
        if (kind != B6_NEXT)
            return xdp_drop_ctx(ctx, STATS_USID_DROP);
        int action = b6_next(ctx, ip6h, aux);
        if (action != B6_USE_SRH)
            return action;
        usid_count_end(ctx, tctx);
    }

    // --- Phase 1: Endpoint processing ---
    struct endpoint_ctx ectx;
    int ret = endpoint_init(&ectx, ctx, ip6h, srh, NULL, tctx->l3_offset);

    if (ret == -1) {
        DEBUG_PRINT("End.B6.Encaps: SL=0, pass to upper layer\n");
        return XDP_PASS;
    }
    if (ret == -2) {
        DEBUG_PRINT("End.B6.Encaps: Invalid SL\n");
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);
    }

    // RFC 8986 S05-S07 and S11: the segment list advances, so this node is
    // a hop on the path, as for End (endpoint_common_processing, whose
    // comment covers the missing ICMPv6 Time Exceeded). The hop stands for a
    // packet that leaves by a redirect, and for an encapsulated one handed
    // to the kernel, which forwards the new outer header; an inserted one
    // handed to the kernel gets it back (do_h_insert_impl).
    if (ipv6_spend_hop(ip6h) != 0)
        return xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);

    if (endpoint_update_da(&ectx) != 0) {
        DEBUG_PRINT("End.B6.Encaps: Failed to update DA\n");
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);
    }

    return B6_ADVANCED;
}

// The inner DA and hop limit are final. Use the same H.Encaps(.Red)
// builder and local first-segment handling for all three behaviors.
static __noinline int end_b6_encaps_core(
    struct xdp_md *ctx, struct headend_entry *policy, __u16 l3_offset)
{
    // --- Phase 2: H.Encaps on the updated packet ---
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    struct ipv6hdr *cur_ip6h = (struct ipv6hdr *)((void *)eth + l3_offset);
    if ((void *)(cur_ip6h + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    // Validate policy segments
    if (policy->num_segments < 1 || policy->num_segments > MAX_SEGMENTS) {
        DEBUG_PRINT("End.B6.Encaps: Invalid policy segment count %d\n", policy->num_segments);
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    }

    // Save Ethernet header before bpf_xdp_adjust_head
    struct ethhdr saved_eth;
    __builtin_memcpy(&saved_eth, eth, sizeof(struct ethhdr));

    // Inner packet total length
    __u16 inner_total_len = 40 + bpf_ntohs(cur_ip6h->payload_len);

    // The policy's first segment is the outer DA, reduced or not.
    __u8 mode = b6_first_segment_mode(policy);
    bool reduced = policy->mode == SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED;
    DEBUG_PRINT("End.B6.Encaps: Encapsulating with outer IPv6+SRH\n");
    return do_h_encaps_mode_core(ctx, &saved_eth, policy, IPPROTO_IPV6, inner_total_len, 0,
                                 reduced, mode, l3_offset);
}

#endif // SRV6_END_B6_H
