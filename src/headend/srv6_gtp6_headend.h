#ifndef SRV6_GTP6_HEADEND_H
#define SRV6_GTP6_HEADEND_H

#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "core/xdp_prog.h"
#include "core/srv6.h"
#include "core/srv6_gtp.h"
#include "headend/srv6_headend_utils.h"
#include "core/srv6_ecmp.h" // ecmp_flow_label (outer flow-label entropy)
#include "core/srv6_fib.h"

// ========== H.M.GTP6.D: GTP-U/IPv6 → SRv6 (RFC 9433) ==========
//
// Receives: [Eth][VLAN tags?][IPv6][UDP:2152][GTP-U(+ext)][Inner IP]
// Produces: [Eth][Outer IPv6][SRH(with Args.Mob.Session)][Inner IP]
//
// IPv6 counterpart of H.M.GTP4.D: a single bpf_xdp_adjust_head replaces the
// outer GTP-U/IPv6 stack, and any VLAN tags, with SRv6.
//   strip_len = IPv6 + UDP + GTP-U
//   add_len   = IPv6 + SRH
//   delta     = strip_len + VLAN tags - add_len
// This is a headend that intercepts a raw GTP-U/IPv6 tunnel by its outer IPv6
// destination. End.M.GTP6.D runs the same build for a raw GTP-U/IPv6 packet
// to its own SID, with the policy bound to the SID, and strips GTP-U carried
// inside an SRv6 packet on its other path.

// gtp6_d_policy is the SR policy a GTP-U/IPv6 packet is encapsulated into:
// a headend entry's (H.M.GTP6.D) or the policy bound to an End.M.GTP6.D SID.
struct gtp6_d_policy {
    const __u8 *src_addr;
    __u8 (*segments)[IPV6_ADDR_LEN];
    __u8 num_segments;
    __u8 args_offset;
};

// gtp6_d_build_srv6_policy performs the transform once the GTP-U header is
// parsed. patch_args != 0 writes the GTP6 Args.Mob.Session (TEID + QFI/RQI,
// 5 bytes; the gNB IPv6 is not carried in the SID) at pol->args_offset of
// the last SID, and of the DA too when the list has one SID. The F-TEID
// uplink toward a plain direct (End.DT6) SID passes patch_args=0.
static __always_inline int gtp6_d_build_srv6_policy(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    struct ipv6hdr *ip6h,
    const struct gtp6_d_policy *pol,
    struct gtpu_parsed *gtp_info,
    __u16 l3_offset,
    int patch_args,
    __u32 vrf_id)
{
    void *data_end = (void *)(long)ctx->data_end;

    if (pol->num_segments < 1 || pol->num_segments > MAX_SEGMENTS)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    struct ethhdr saved_eth;
    __builtin_memcpy(&saved_eth, eth, sizeof(struct ethhdr));

    // The outer IPv6 payload_len covers UDP + GTP-U + inner; after stripping
    // UDP + GTP-U the remainder is the inner packet.
    __u16 old_payload = bpf_ntohs(ip6h->payload_len);
    // The frame must hold that payload, or the new Payload Length would
    // count bytes the frame does not have. Compared as scalars, as in
    // End.M.GTP6.D: the 6.x verifiers keep no bounds on a byte-swapped value.
    __u32 frame_payload = (__u32)((char *)data_end - (char *)(ip6h + 1));
    if (old_payload > frame_payload)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);
    __u16 strip_after_ip6 = sizeof(struct udphdr) + gtp_info->hdr_total_len;
    if (strip_after_ip6 >= old_payload)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);
    __u16 inner_total_len = old_payload - strip_after_ip6;
    __u16 strip_len = sizeof(struct ipv6hdr) + strip_after_ip6;

    __u8 inner_proto;
    if (detect_inner_proto((void *)ip6h + strip_len, data_end, &inner_proto) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);
    // At least the inner IP header, as End.M.GTP6.D's SRv6 form asks.
    __u16 inner_min = inner_proto == IPPROTO_IPV6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
    if (inner_total_len < inner_min)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    int srh_len = 8 + (16 * pol->num_segments);
    int add_len = (int)sizeof(struct ipv6hdr) + srh_len;
    // The VLAN tags in front of the L3 header go too, as H.Encaps reclaims
    // them: the new outer header starts right after the Ethernet header, and
    // its SRH ends where the inner packet starts.
    int delta = (int)strip_len + (int)(l3_offset - ETH_HLEN) - add_len;

    __u32 teid = gtp_info->teid;
    __u8 qfi = gtp_info->qfi;
    __u8 rqi = gtp_info->rqi;
    __u8 args_offset = pol->args_offset;
    __u8 num_segments = pol->num_segments;

    // Single adjust_head: replace IPv6+UDP+GTP-U with IPv6+SRH.
    if (bpf_xdp_adjust_head(ctx, delta))
        return XDP_DROP;

    void *data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;

    struct ethhdr *new_eth = data;
    if ((void *)(new_eth + 1) > data_end)
        return XDP_DROP;

    struct ipv6hdr *outer_ip6h = (struct ipv6hdr *)(new_eth + 1);
    if ((void *)(outer_ip6h + 1) > data_end)
        return XDP_DROP;

    struct ipv6_sr_hdr *srh = (struct ipv6_sr_hdr *)(outer_ip6h + 1);
    if ((void *)srh + 8 > data_end)
        return XDP_DROP;
    if ((void *)srh + srh_len > data_end)
        return XDP_DROP;

    // Build outer IPv6 header
    outer_ip6h->version = 6;
    outer_ip6h->priority = 0;
    // Flow label from the dispatcher's flow hash (RFC 6437), with the TEID
    // mixed in: under fixed GTP-U ports the outer 5-tuple is one constant
    // tuple per eNB-UPF pair, so the TEID supplies the per-session entropy.
    ipv6_set_flow_label(outer_ip6h, headend_ctx_flow_label(teid));
    outer_ip6h->payload_len = bpf_htons(srh_len + inner_total_len);
    outer_ip6h->nexthdr = IPPROTO_ROUTING;
    outer_ip6h->hop_limit = 64;
    __builtin_memcpy(&outer_ip6h->saddr, pol->src_addr, sizeof(struct in6_addr));
    __builtin_memcpy(&outer_ip6h->daddr, &pol->segments[0], sizeof(struct in6_addr));

    // Build SRH
    srh->nexthdr = inner_proto;
    srh->hdrlen = (srh_len >> 3) - 1;
    srh->type = IPV6_SRCRT_TYPE_4;
    srh->segments_left = pol->num_segments - 1;
    srh->first_segment = pol->num_segments - 1;
    srh->flags = 0;
    srh->tag = 0;

    void *srh_segments = (void *)srh + 8;
    if (copy_segments_to_srh(srh_segments, data_end, pol->segments, pol->num_segments) != 0)
        return XDP_DROP;

    // Write the GTP6 Args.Mob.Session (5 bytes: QFI/RQI + TEID, RFC 9433 §6.1
    // order) into the last SID, SRH[0], as End.M.GTP6.D does (RFC 9433 §6.3
    // S08). The outer DA is the first SID; it carries the arguments only when
    // it is also the last one, so a transit SID keeps the value the operator
    // gave it. Max valid offset is 11 (offset + 5 <= 16). Skipped for the
    // F-TEID uplink toward a plain direct (End.DT6) SID.
    if (patch_args) {
        if (args_offset > 11)
            return xdp_drop_ctx(ctx, STATS_GTP_DROP);
        __be32 teid_be = bpf_htonl(teid);
        __u8 qfi_rqi = ENCODE_QFI_RQI(qfi, rqi);

        __u8 *last = (__u8 *)srh_segments + args_offset;
        if ((void *)(last + 5) > data_end)
            return XDP_DROP;
        last[0] = qfi_rqi;
        __builtin_memcpy(last + 1, &teid_be, 4);

        if (num_segments == 1) {
            __u8 *da = (__u8 *)&outer_ip6h->daddr + args_offset;
            if ((void *)(da + 5) > data_end)
                return XDP_DROP;
            da[0] = qfi_rqi;
            __builtin_memcpy(da + 1, &teid_be, 4);
        }
    }

    __builtin_memcpy(new_eth, &saved_eth, sizeof(struct ethhdr));
    new_eth->h_proto = bpf_htons(ETH_P_IPV6);

    return srv6_fib_redirect_encap(ctx, outer_ip6h, new_eth, vrf_id);
}

// gtp6_d_build_srv6 is gtp6_d_build_srv6_policy with a headend entry's policy.
static __always_inline int gtp6_d_build_srv6(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    struct ipv6hdr *ip6h,
    struct headend_entry *entry,
    struct gtpu_parsed *gtp_info,
    __u16 l3_offset,
    int patch_args,
    __u32 vrf_id)
{
    struct gtp6_d_policy pol = {
        .src_addr = entry->src_addr,
        .segments = entry->segments,
        .num_segments = entry->num_segments,
        .args_offset = entry->args_offset,
    };
    return gtp6_d_build_srv6_policy(ctx, eth, ip6h, &pol, gtp_info, l3_offset, patch_args, vrf_id);
}

// gtp6_d_parse validates the GTP-U/IPv6 packet and parses its header. Returns 0
// on success (gtp_info populated), or an XDP action (>0) to return immediately.
static __always_inline int gtp6_d_parse(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct gtpu_parsed *gtp_info)
{
    void *data_end = (void *)(long)ctx->data_end;

    // Plain GTP-U/IPv6: IPv6 directly followed by UDP (no extension headers).
    if (ip6h->nexthdr != IPPROTO_UDP)
        return XDP_PASS;

    void *udp_ptr = (void *)(ip6h + 1);
    if (udp_ptr + sizeof(struct udphdr) > data_end)
        return XDP_PASS;

    if (gtpu_parse(udp_ptr, data_end, gtp_info) != 0)
        return XDP_PASS;

    return 0;
}

// do_h_m_gtp6_d: prefix-keyed H.M.GTP6.D. The headend_v6_map entry carries the
// segment list and the Args.Mob.Session is patched from the parsed TEID/QFI.
static __always_inline int do_h_m_gtp6_d(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    struct ipv6hdr *ip6h,
    struct headend_entry *entry,
    __u32 vrf_id,
    __u16 l3_offset)
{
    struct gtpu_parsed gtp_info = {};
    int ret = gtp6_d_parse(ctx, ip6h, &gtp_info);
    if (ret != 0)
        return ret;

    return gtp6_d_build_srv6(ctx, eth, ip6h, entry, &gtp_info, l3_offset, /*patch_args=*/1, vrf_id);
}

// do_h_m_gtp6_d_teid: F-TEID-keyed H.M.GTP6.D (BGP MUP T2ST over GTP6). `entry`
// is the gate from headend_v6_map; its segments are unused. The per-session
// direct SID is resolved from mup_uplink_v6_map keyed on
// {instance, outer dst, TEID-prefix}.
static __always_inline int do_h_m_gtp6_d_teid(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    struct ipv6hdr *ip6h,
    struct headend_entry *entry,
    __u32 vrf_id,
    __u16 l3_offset)
{
    // entry is the headend_v6_map gate (mode trigger) only; the real per-session
    // segments come from the F-TEID lookup below, so it is unused.
    struct gtpu_parsed gtp_info = {};
    int ret = gtp6_d_parse(ctx, ip6h, &gtp_info);
    if (ret != 0)
        return ret;

    // Full-length lookup key: the LPM trie returns the longest installed prefix,
    // so the instance and endpoint are matched fully and the TEID as a prefix.
    // The instance is the packet's VRF id, resolved once at the XDP entry and
    // carried in tailcall_ctx.vrf_id (0 = global VRF), so overlapping
    // {endpoint, TEID} spaces stay separated per VRF (per ingress AC).
    struct mup_uplink_v6_key key = {};
    key.prefixlen = 192;
    __be32 inst_be = bpf_htonl(vrf_id);
    __builtin_memcpy(key.instance, &inst_be, 4);
    __builtin_memcpy(key.endpoint, &ip6h->daddr, IPV6_ADDR_LEN);
    __be32 teid_be = bpf_htonl(gtp_info.teid);
    __builtin_memcpy(key.teid, &teid_be, 4);

    struct headend_entry *session = bpf_map_lookup_elem(&mup_uplink_v6_map, &key);
    if (!session)
        return XDP_PASS;

    int patch_args = (session->args_offset != MUP_ARGS_OFFSET_NONE);
    return gtp6_d_build_srv6(ctx, eth, ip6h, session, &gtp_info, l3_offset, patch_args, vrf_id);
}

#endif // SRV6_GTP6_HEADEND_H
