#ifndef SRV6_GTP_HEADEND_H
#define SRV6_GTP_HEADEND_H

#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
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

// gtp4_write_args writes the 9 argument bytes of a GTP4 SID at p, in the
// RFC 9433 GTP4 layout: [IPv4 DA (4)][QFI|R|U (1)][TEID (4)]. The caller has
// checked that p + 9 is inside the packet.
static __always_inline void gtp4_write_args(
    __u8 *p, const __u8 *ipv4_dst, __u8 qfi_rqi, __be32 teid_be)
{
    p[0] = ipv4_dst[0];
    p[1] = ipv4_dst[1];
    p[2] = ipv4_dst[2];
    p[3] = ipv4_dst[3];
    p[4] = qfi_rqi;
    __builtin_memcpy(p + 5, &teid_be, 4);
}

// ========== H.M.GTP4.D: GTP-U/IPv4 → SRv6 (RFC 9433) ==========
//
// Receives: [Eth][VLAN tags?][IPv4][UDP:2152][GTP-U(+ext)][Inner IP]
// Produces: [Eth][Outer IPv6][SRH(with Args.Mob.Session)][Inner IP]
//
// Uses a single bpf_xdp_adjust_head to replace outer headers:
//   strip_len = IPv4 + UDP + GTP-U
//   add_len   = IPv6 + SRH
//   delta     = strip_len + VLAN tags - add_len (positive = shrink, negative = grow)
// gtp4_d_build_srv6 performs the H.M.GTP4.D transform once the GTP-U header has
// been parsed: strip IPv4+UDP+GTP-U, prepend outer IPv6+SRH from `entry`, and
// (when patch_args != 0) write Args.Mob.Session into the last SID, and into
// the DA too when the list has one SID.
// Shared by the prefix-keyed do_h_m_gtp4_d and the F-TEID-keyed
// do_h_m_gtp4_d_teid (BGP MUP T2ST). The direct-segment (End.DT4) case passes
// patch_args=0 so the TEID stays a lookup key only and is not re-encoded.
static __always_inline int gtp4_d_build_srv6(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    struct iphdr *iph,
    struct headend_entry *entry,
    struct gtpu_parsed *gtp_info,
    __u16 l3_offset,
    int patch_args,
    __u32 vrf_id)
{
    void *data_end = (void *)(long)ctx->data_end;

    if (entry->num_segments < 1 || entry->num_segments > MAX_SEGMENTS)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // Save state
    struct ethhdr saved_eth;
    __builtin_memcpy(&saved_eth, eth, sizeof(struct ethhdr));

    __u8 ipv4_dst[IPV4_ADDR_LEN];
    __builtin_memcpy(ipv4_dst, &iph->daddr, IPV4_ADDR_LEN);

    __u16 ipv4_hdr_len = iph->ihl * 4;
    __u16 strip_len = ipv4_hdr_len + sizeof(struct udphdr) + gtp_info->hdr_total_len;
    __u16 ipv4_total = bpf_ntohs(iph->tot_len);
    if (strip_len >= ipv4_total)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);
    __u16 inner_total_len = ipv4_total - strip_len;

    __u8 inner_proto;
    if (detect_inner_proto((void *)iph + strip_len, data_end, &inner_proto) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // Calculate single adjustment delta.
    // Positive delta = advance data pointer (shrink headers).
    // Negative delta = retreat data pointer (grow headers).
    int srh_len = 8 + (16 * entry->num_segments);
    int add_len = (int)sizeof(struct ipv6hdr) + srh_len;
    // The VLAN tags in front of the L3 header go too, as H.Encaps reclaims
    // them: the new outer header starts right after the Ethernet header, and
    // its SRH ends where the inner packet starts.
    int delta = (int)strip_len + (int)(l3_offset - ETH_HLEN) - add_len;

    __u32 teid = gtp_info->teid;
    __u8 qfi = gtp_info->qfi;
    __u8 rqi = gtp_info->rqi;
    __u8 args_offset = entry->args_offset;
    __u8 num_segments = entry->num_segments;

    // Single adjust_head: replace IPv4+UDP+GTP-U with IPv6+SRH
    if (bpf_xdp_adjust_head(ctx, delta))
        return XDP_DROP;

    // Re-derive pointers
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
    __builtin_memcpy(&outer_ip6h->saddr, entry->src_addr, sizeof(struct in6_addr));
    __builtin_memcpy(&outer_ip6h->daddr, &entry->segments[0], sizeof(struct in6_addr));

    // Build SRH
    srh->nexthdr = inner_proto;
    srh->hdrlen = (srh_len >> 3) - 1;
    srh->type = IPV6_SRCRT_TYPE_4;
    srh->segments_left = entry->num_segments - 1;
    srh->first_segment = entry->num_segments - 1;
    srh->flags = 0;
    srh->tag = 0;

    // Copy segments in reverse order
    void *srh_segments = (void *)srh + 8;
    if (copy_segments_to_srh(srh_segments, data_end, entry->segments, entry->num_segments) != 0)
        return XDP_DROP;

    // Write Args.Mob.Session into the last SID, SRH[0]: RFC 9433 §6.7 forms
    // SID B from the Destination UPF Prefix, and the End.M.GTP4.E or End.DT
    // that reads the arguments executes the last SID. The outer DA is the
    // first SID; it carries the arguments only when it is also the last one,
    // so a transit SID keeps the value the operator gave it.
    // Max valid offset is 7 (offset + 9 <= 16 = IPv6 addr len). Reject an
    // out-of-range offset rather than silently masking it (which would fold the
    // 9-byte args over the locator) -- matches the GTP6 path's explicit drop and
    // self-defends against a map value that bypassed the userspace offset guard.
    // Skipped entirely when patch_args == 0 (F-TEID uplink toward a plain
    // direct/End.DT4 SID).
    if (patch_args) {
        if (args_offset > 7)
            return xdp_drop_ctx(ctx, STATS_GTP_DROP);
        __be32 teid_be = bpf_htonl(teid);
        __u8 qfi_rqi = ENCODE_QFI_RQI(qfi, rqi);

        // Bounds check AFTER variable addition.
        __u8 *last = (__u8 *)srh_segments + args_offset;
        if ((void *)(last + 9) > data_end)
            return XDP_DROP;
        gtp4_write_args(last, ipv4_dst, qfi_rqi, teid_be);

        if (num_segments == 1) {
            __u8 *da = (__u8 *)&outer_ip6h->daddr + args_offset;
            if ((void *)(da + 9) > data_end)
                return XDP_DROP;
            gtp4_write_args(da, ipv4_dst, qfi_rqi, teid_be);
        }
    }

    // Restore Ethernet header
    __builtin_memcpy(new_eth, &saved_eth, sizeof(struct ethhdr));
    new_eth->h_proto = bpf_htons(ETH_P_IPV6);

    return srv6_fib_redirect_encap(ctx, outer_ip6h, new_eth, vrf_id);
}

// gtp4_d_parse validates the GTP-U/IPv4 packet and parses its header. Shared
// preamble for both H.M.GTP4.D variants. Returns 0 on success (gtp_info
// populated), or an XDP action (>0) to return immediately.
//
// A fragment (More Fragments set or a non-zero Fragment Offset) goes to the
// kernel as it is. The first one holds only part of the inner packet, and
// a later one starts with bytes of the inner packet, which the UE chooses,
// so parsing it as UDP and GTP-U would take them for a TEID. Over IPv6 a
// fragment has a Fragment header, so its Next Header is not UDP and the
// GTP6 paths leave it alone already.
static __always_inline int gtp4_d_parse(
    struct xdp_md *ctx,
    struct iphdr *iph,
    struct gtpu_parsed *gtp_info)
{
    void *data_end = (void *)(long)ctx->data_end;

    if (iph->protocol != IPPROTO_UDP)
        return XDP_PASS;
    if (iph->frag_off & bpf_htons(0x3FFF)) // IP_MF | IP_OFFSET
        return XDP_PASS;
    if (iph->ihl < 5)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    void *udp_ptr = (void *)iph + (iph->ihl * 4);
    if (udp_ptr + sizeof(struct udphdr) > data_end)
        return XDP_PASS;

    if (gtpu_parse(udp_ptr, data_end, gtp_info) != 0)
        return XDP_PASS;

    return 0;
}

// do_h_m_gtp4_d: prefix-keyed H.M.GTP4.D. The headend_v4_map entry carries the
// segment list directly and the Args.Mob.Session is patched from the parsed
// TEID/QFI (RFC 9433 §6.7).
static __always_inline int do_h_m_gtp4_d(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    struct iphdr *iph,
    struct headend_entry *entry,
    __u32 vrf_id,
    __u16 l3_offset)
{
    struct gtpu_parsed gtp_info = {};
    int ret = gtp4_d_parse(ctx, iph, &gtp_info);
    if (ret != 0)
        return ret;

    return gtp4_d_build_srv6(ctx, eth, iph, entry, &gtp_info, l3_offset, /*patch_args=*/1, vrf_id);
}

// do_h_m_gtp4_d_teid: F-TEID-keyed H.M.GTP4.D (BGP MUP T2ST,
// draft-mpmz-bess-mup-safi). `entry` is the gate entry from headend_v4_map on
// the N3/UPF endpoint prefix; its segment list is unused. The real per-session
// direct SID is resolved from mup_uplink_v4_map keyed on
// {instance, outer dst, TEID-prefix}.
// patch_args follows the resolved entry's args_offset sentinel: a plain direct
// (End.DT4) SID sets MUP_ARGS_OFFSET_NONE and skips Args.Mob.Session patching.
static __always_inline int do_h_m_gtp4_d_teid(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    struct iphdr *iph,
    struct headend_entry *entry,
    __u32 vrf_id,
    __u16 l3_offset)
{
    // entry is the headend_v4_map gate (mode trigger) only; the real
    // per-session segments come from the F-TEID lookup below, so it is unused.
    struct gtpu_parsed gtp_info = {};
    int ret = gtp4_d_parse(ctx, iph, &gtp_info);
    if (ret != 0)
        return ret;

    // Full-length lookup key: the LPM trie returns the longest installed prefix,
    // so the instance and endpoint are matched fully and the TEID as a prefix.
    // The instance is the packet's VRF id, resolved once at the XDP entry and
    // carried in tailcall_ctx.vrf_id (0 = global VRF), so overlapping
    // {endpoint, TEID} spaces stay separated per VRF (per ingress AC).
    struct mup_uplink_v4_key key = {};
    key.prefixlen = 96;
    __be32 inst_be = bpf_htonl(vrf_id);
    __builtin_memcpy(key.instance, &inst_be, 4);
    __builtin_memcpy(key.endpoint, &iph->daddr, IPV4_ADDR_LEN);
    __be32 teid_be = bpf_htonl(gtp_info.teid); // network order so the MSB aligns to the prefix
    __builtin_memcpy(key.teid, &teid_be, 4);

    struct headend_entry *session = bpf_map_lookup_elem(&mup_uplink_v4_map, &key);
    if (!session)
        return XDP_PASS; // no session mapping for this F-TEID

    int patch_args = (session->args_offset != MUP_ARGS_OFFSET_NONE);
    return gtp4_d_build_srv6(ctx, eth, iph, session, &gtp_info, l3_offset, patch_args, vrf_id);
}

#endif // SRV6_GTP_HEADEND_H
