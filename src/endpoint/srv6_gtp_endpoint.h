#ifndef SRV6_GTP_ENDPOINT_H
#define SRV6_GTP_ENDPOINT_H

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
#include "core/srv6_fib.h"

// ========== End.M.GTP6.D: GTP-U/IPv6 → SRv6 (RFC 9433) ==========

// Tiered fixed-size memcpy lengths for ETH(14)+IPv6(40)+SRH:
// 1seg=78, 2seg=94, 3seg=110, 4seg=126.
enum {
    GTP6D_TIER1 = 78,
    GTP6D_TIER2 = 94,
    GTP6D_TIER3 = 110,
    GTP6D_TIER4 = 126,
    GTP6D_SCR_IPV6_OFF = 14,
    GTP6D_SCR_SRH_OFF = 54,
};

// Save outer headers (unmodified) to scratch using tiered fixed-size memcpy.
// Returns -1 on success (*out_copy_size set), or an XDP action (>= 0) on abort.
static __always_inline int gtp6d_save_outer_headers(
    void *data,
    void *data_end,
    __u16 outer_headers,
    struct scratch_buf *scratch,
    __u16 *out_copy_size)
{
    if (outer_headers <= GTP6D_TIER1) {
        if (data + GTP6D_TIER1 > data_end)
            return XDP_DROP;
        __builtin_memcpy(scratch->data, data, GTP6D_TIER1);
        *out_copy_size = GTP6D_TIER1;
        return -1;
    }
    if (outer_headers <= GTP6D_TIER2) {
        if (data + GTP6D_TIER2 > data_end)
            return XDP_DROP;
        __builtin_memcpy(scratch->data, data, GTP6D_TIER2);
        *out_copy_size = GTP6D_TIER2;
        return -1;
    }
    if (outer_headers <= GTP6D_TIER3) {
        if (data + GTP6D_TIER3 > data_end)
            return XDP_DROP;
        __builtin_memcpy(scratch->data, data, GTP6D_TIER3);
        *out_copy_size = GTP6D_TIER3;
        return -1;
    }
    if (outer_headers <= GTP6D_TIER4) {
        if (data + GTP6D_TIER4 > data_end)
            return XDP_DROP;
        __builtin_memcpy(scratch->data, data, GTP6D_TIER4);
        *out_copy_size = GTP6D_TIER4;
        return -1;
    }
    return XDP_PASS;
}

// Mutate outer headers in scratch buffer: [ETH(14)][IPv6(40)][SRH(8+segments)].
// payload_len is in host byte order; it is stored most significant byte
// first, as the IPv6 header carries it.
// Returns 0 on success, or -1 when aux->gtp6d.args_offset exceeds 11.
static __always_inline int gtp6d_mutate_scratch(
    struct scratch_buf *scratch,
    __u8 new_sl,
    __u8 inner_nexthdr,
    __u16 payload_len,
    void *next_seg,
    struct sid_aux_entry *aux,
    __u32 teid,
    __u8 qfi,
    __u8 rqi)
{
    // offset + 5 <= 16. The packet is still untouched here (only the
    // scratch copy is changed), so an out-of-range offset drops it as is.
    __u8 g6off = aux ? aux->gtp6d.args_offset : 0;
    if (g6off > 11)
        return -1;

    scratch->data[GTP6D_SCR_SRH_OFF + 3] = new_sl;
    scratch->data[GTP6D_SCR_SRH_OFF + 0] = inner_nexthdr;

    scratch->data[GTP6D_SCR_IPV6_OFF + 4] = (__u8)(payload_len >> 8);
    scratch->data[GTP6D_SCR_IPV6_OFF + 5] = (__u8)(payload_len & 0xFF);

    __builtin_memcpy(scratch->data + GTP6D_SCR_IPV6_OFF + 24, next_seg, 16);

    // Encode Args.Mob.Session into the last SID, SRH[0] (RFC 9433 §6.3 S08),
    // where the End.DT or End.M.GTP6.E of the destination reads it. The new
    // DA carries it only when it is that last SID (new_sl == 0), so a transit
    // SID keeps the value the source gave it.
    // RFC 9433 §6.1 GTP6 order: [QFI|R|U (1)][TEID (4)].
    __be32 teid_be = bpf_htonl(teid);
    __u8 qfi_rqi = ENCODE_QFI_RQI(qfi, rqi);

    __u8 seg_off = GTP6D_SCR_SRH_OFF + 8 + g6off;
    scratch->data[seg_off] = qfi_rqi;
    __builtin_memcpy(scratch->data + seg_off + 1, &teid_be, 4);

    if (new_sl == 0) {
        __u8 da_off = GTP6D_SCR_IPV6_OFF + 24 + g6off;
        scratch->data[da_off] = qfi_rqi;
        __builtin_memcpy(scratch->data + da_off + 1, &teid_be, 4);
    }
    return 0;
}

// Write modified headers back from scratch (exact tier size, no inner overwrite).
static __always_inline int gtp6d_restore_outer_headers(
    void *data,
    void *data_end,
    struct scratch_buf *scratch,
    __u16 copy_size)
{
    if (copy_size == GTP6D_TIER1) {
        if (data + GTP6D_TIER1 > data_end)
            return -1;
        __builtin_memcpy(data, scratch->data, GTP6D_TIER1);
        return 0;
    }
    if (copy_size == GTP6D_TIER2) {
        if (data + GTP6D_TIER2 > data_end)
            return -1;
        __builtin_memcpy(data, scratch->data, GTP6D_TIER2);
        return 0;
    }
    if (copy_size == GTP6D_TIER3) {
        if (data + GTP6D_TIER3 > data_end)
            return -1;
        __builtin_memcpy(data, scratch->data, GTP6D_TIER3);
        return 0;
    }
    if (data + GTP6D_TIER4 > data_end)
        return -1;
    __builtin_memcpy(data, scratch->data, GTP6D_TIER4);
    return 0;
}

// Receives: [Eth][IPv6(DA=SID)][SRH][UDP:2152][GTP-U(+ext)][Inner IP]
// Produces: [Eth][IPv6(DA=next SID)][SRH(SL--)][Inner IP]
//
// The SRv6 packet carries GTP-U payload. This endpoint:
// 1. Verifies SL > 0 and the payload is GTP-U
// 2. Extracts TEID/QFI from GTP-U headers
// 3. Strips UDP + GTP-U portion, advances SRv6 (decrement SL, update DA)
// 4. Encodes Args.Mob.Session into the last SID (SRH[0]), and into the new
//    DA when that is the last SID
// 5. FIB lookup + redirect
//
// Note: This function processes the GTP-U tunnel carried WITHIN the SRv6 packet,
// NOT a GTP-U outer tunnel. The SRH nexthdr must be IPPROTO_UDP (17).
static __always_inline int process_end_m_gtp6_d(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    void *data_end = (void *)(long)ctx->data_end;

    // SRH nexthdr must indicate UDP (GTP-U payload) and SL must be > 0.
    if (srh->nexthdr != IPPROTO_UDP || srh->segments_left == 0)
        return XDP_PASS;

    // Parse GTP-U from the payload after SRH
    int srh_total_len = 8 + (srh->hdrlen * 8);
    void *udp_ptr = (void *)srh + srh_total_len;
    if (udp_ptr + sizeof(struct udphdr) > data_end)
        return XDP_PASS;

    struct gtpu_parsed gtp_info = {};
    if (gtpu_parse(udp_ptr, data_end, &gtp_info) != 0)
        return XDP_PASS;

    __u8 inner_nexthdr;
    if (detect_inner_proto((void *)udp_ptr + sizeof(struct udphdr) + gtp_info.hdr_total_len,
                           data_end, &inner_nexthdr) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    __u16 gtp_strip = sizeof(struct udphdr) + gtp_info.hdr_total_len;
    __u16 outer_headers = l3_offset + sizeof(struct ipv6hdr) + srh_total_len;

    // Compute next segment BEFORE any mutation (for fallback safety)
    __u8 new_sl = srh->segments_left - 1;
    if (!srh_has_segment(srh, new_sl))
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);
    void *seg_base = (void *)srh + 8;
    void *next_seg = seg_base + ((__u32)new_sl * 16);
    if (next_seg + 16 > data_end)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // Validate payload_len adjustment
    __u16 old_payload = bpf_ntohs(ip6h->payload_len);
    if (gtp_strip > old_payload)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // Check scratch feasibility BEFORE mutating any headers.
    // If we can't do mid-packet stripping, return XDP_PASS with the packet untouched.
    if (outer_headers > SCRATCH_BUF_SIZE)
        return XDP_PASS;

    __u32 scratch_key = 0;
    struct scratch_buf *scratch = bpf_map_lookup_elem(&scratch_map, &scratch_key);
    if (!scratch)
        return XDP_DROP;

    void *data = (void *)(long)ctx->data;
    __u16 copy_size = 0;
    int save_action = gtp6d_save_outer_headers(data, data_end, outer_headers, scratch, &copy_size);
    if (save_action >= 0)
        return save_action;

    // Step 2: Mutate headers in scratch buffer (not in the packet).
    __u16 new_payload = old_payload - gtp_strip;
    if (gtp6d_mutate_scratch(scratch, new_sl, inner_nexthdr, new_payload, next_seg,
                             aux, gtp_info.teid, gtp_info.qfi, gtp_info.rqi) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // Step 3: Strip ETH + IPv6 + SRH + UDP + GTP-U
    int total_strip = (int)(outer_headers + gtp_strip);
    if (bpf_xdp_adjust_head(ctx, total_strip))
        return XDP_DROP;

    // Step 4: Re-add space for outer headers
    if (bpf_xdp_adjust_head(ctx, -(int)outer_headers))
        return XDP_DROP;

    // Step 5: Write modified headers back from scratch (exact size, no inner overwrite)
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    if (gtp6d_restore_outer_headers(data, data_end, scratch, copy_size) != 0)
        return XDP_DROP;

    // FIB lookup and redirect
    struct ethhdr *new_eth = data;
    if ((void *)(new_eth + 1) > data_end)
        return XDP_DROP;
    struct ipv6hdr *new_ip6h = (struct ipv6hdr *)(new_eth + 1);
    if ((void *)(new_ip6h + 1) > data_end)
        return XDP_DROP;

    __u32 ifindex;
    int fib_result = srv6_fib_lookup_and_update(ctx, new_ip6h, new_eth, &ifindex, ctx->ingress_ifindex);
    return fib_result_to_xdp_action(fib_result, ifindex);
}

// ========== End.M.GTP6.D.Di: GTP-U/IPv6 → SRv6 Drop-In (RFC 9433) ==========
//
// Receives: [Eth][IPv6(DA=SID)][SRH][UDP:2152][GTP-U(+ext)][Inner IP]
// Produces: [Eth][IPv6(DA=SID, SL unchanged)][SRH][Inner IP]
//
// Drop-In mode: minimal changes to existing infrastructure.
// - Does NOT decrement SL or update DA
// - Simply strips GTP-U tunnel and updates SRH nexthdr
// - Passes to kernel for further SRv6 processing
//
// This allows deploying SRv6 with minimal changes to the existing GTP-U infrastructure.
// The kernel SRv6 stack handles the subsequent segment processing.
static __always_inline int process_end_m_gtp6_d_di(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    __u16 l3_offset)
{
    void *data_end = (void *)(long)ctx->data_end;

    // SRH nexthdr must indicate UDP (GTP-U payload)
    if (srh->nexthdr != IPPROTO_UDP)
        return XDP_PASS;

    // Parse GTP-U to determine header size
    int srh_total_len = 8 + (srh->hdrlen * 8);
    void *udp_ptr = (void *)srh + srh_total_len;
    if (udp_ptr + sizeof(struct udphdr) > data_end)
        return XDP_PASS;

    struct gtpu_parsed gtp_info = {};
    if (gtpu_parse(udp_ptr, data_end, &gtp_info) != 0)
        return XDP_PASS;

    // Drop-In: pass the packet to kernel without any modification.
    // Modifying nexthdr while GTP-U bytes remain would create an inconsistent
    // packet (nexthdr says IPv4/IPv6 but actual bytes are UDP+GTP-U).
    // The kernel processes the packet as-is with nexthdr=UDP.
    return XDP_PASS;
}

// ========== End.M.GTP6.E: SRv6 → GTP-U/IPv6 (RFC 9433) ==========
//
// Receives: [Eth][IPv6(DA=SID)][SRH?][Inner IP]
// Produces: [Eth][IPv6][UDP:2152][GTP-U(E=1)][PDU Session Container][Inner IP]
//
// Similar to End.M.GTP4.E but with IPv6 outer instead of IPv4. Same dual-path
// shape: the SRH-present variant is RFC 9433 §6.2 nominal, the no-SRH variant
// handles RFC 8986 §4.1.1 single-SID H.Encaps reduced encap (the common output
// of VPP's `sr policy add ... next SID encap` with one segment).
//
// GTP6E max encap: IPv6(40) + UDP(8) + GTP-U with PSC(16) = 64
#define GTP6E_OVERHEAD_MAX 64

// Parsed Args.Mob.Session view shared by both SRH-present and reduced-encap
// paths. Args layout in the IPv6 DA at aux->gtp6e.args_offset (RFC 9433 §6.1,
// QFI before TEID with QFI in the high 6 bits -- see srv6_gtp.h):
//   byte 0: flags = (QFI << 2) | (R << 1) | U
//   bytes 1-4: TEID (big-endian)
// Outer IPv6 src/dst come from the auxiliary entry, not from the SID.
struct gtp6e_args {
    __u32 teid;
    __u8 qfi;
    __u8 rqi;
    __u8 src_addr[16];
    __u8 dst_addr[16];
};

static __always_inline int gtp6e_parse_args(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct sid_aux_entry *aux,
    struct gtp6e_args *out)
{
    void *data_end = (void *)(long)ctx->data_end;
    // offset + 5 <= 16. Drop an out-of-range offset instead of masking it.
    __u8 off = aux->gtp6e.args_offset;
    if (off > 11)
        return -1;
    __u8 *da_ptr = (__u8 *)&ip6h->daddr + off;
    if ((void *)(da_ptr + 5) > data_end)
        return -1;

    // Single-shot read into a stack buffer to keep the verifier's
    // packet-pointer tracking happy across subsequent header adjustments
    // (same rationale as the GTP4.E parser).
    __u8 args[5];
    __builtin_memcpy(args, da_ptr, 5);

    out->qfi = DECODE_QFI(args[0]);
    out->rqi = DECODE_RQI(args[0]);

    __be32 teid_be;
    __builtin_memcpy(&teid_be, args + 1, 4);
    out->teid = bpf_ntohl(teid_be);

    __builtin_memcpy(out->src_addr, aux->gtp6e.src_addr, 16);
    __builtin_memcpy(out->dst_addr, aux->gtp6e.dst_addr, 16);
    return 0;
}

// Build the outer GTP-U/IPv6 encap on top of [Eth][Inner IP] (post-decap state)
// and FIB-redirect.
static __always_inline int gtp6e_build_and_redirect(
    struct xdp_md *ctx,
    const struct gtp6e_args *args)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    __u16 inner_len = (__u16)(data_end - (void *)(eth + 1));

    __u16 gtpu_hdr_len = gtpu_encap_hdr_len(args->qfi, args->rqi);
    int encap_len = (int)(sizeof(struct ipv6hdr) + sizeof(struct udphdr) + gtpu_hdr_len);

    if (bpf_xdp_adjust_head(ctx, -encap_len))
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;

    if (data + sizeof(struct ethhdr) + GTP6E_OVERHEAD_MAX > data_end)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    struct ethhdr *new_eth = data;
    struct ipv6hdr *outer_ip6h = (struct ipv6hdr *)(new_eth + 1);
    struct udphdr *udph = (struct udphdr *)((void *)outer_ip6h + sizeof(struct ipv6hdr));
    void *gtpu_start = (void *)(udph + 1);

    // Ethernet: only protocol matters; FIB redirect rewrites MACs.
    new_eth->h_proto = bpf_htons(ETH_P_IPV6);

    // Outer IPv6 header.
    outer_ip6h->version = 6;
    outer_ip6h->priority = 0;
    outer_ip6h->flow_lbl[0] = 0;
    outer_ip6h->flow_lbl[1] = 0;
    outer_ip6h->flow_lbl[2] = 0;
    outer_ip6h->payload_len = bpf_htons(sizeof(struct udphdr) + gtpu_hdr_len + inner_len);
    outer_ip6h->nexthdr = IPPROTO_UDP;
    outer_ip6h->hop_limit = 64;
    __builtin_memcpy(&outer_ip6h->saddr, args->src_addr, sizeof(struct in6_addr));
    __builtin_memcpy(&outer_ip6h->daddr, args->dst_addr, sizeof(struct in6_addr));

    // UDP header (checksum 0 per RFC 6935/6936 for tunnel-over-IPv6).
    udph->source = bpf_htons(GTPU_PORT);
    udph->dest = bpf_htons(GTPU_PORT);
    udph->len = bpf_htons(sizeof(struct udphdr) + gtpu_hdr_len + inner_len);
    udph->check = 0;

    if (gtpu_build_headers(gtpu_start, data_end, args->teid, args->qfi, args->rqi, inner_len) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    __u32 ifindex;
    int fib_result = srv6_fib_lookup_and_update(ctx, outer_ip6h, new_eth, &ifindex, ctx->ingress_ifindex);
    return fib_result_to_xdp_action(fib_result, ifindex);
}

// SRH-present (RFC 9433 §6.2 nominal) variant.
static __always_inline int process_end_m_gtp6_e(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (!aux) return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // SL must be 0 (we are the last segment).
    if (srh->segments_left != 0)
        return XDP_PASS;

    struct gtp6e_args args;
    if (gtp6e_parse_args(ctx, ip6h, aux, &args) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // Accept either IPIP or IPv6 inner.
    __u8 inner_nexthdr = srh->nexthdr;
    if (inner_nexthdr != IPPROTO_IPIP && inner_nexthdr != IPPROTO_IPV6)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    if (srv6_decap(ctx, srh, inner_nexthdr, l3_offset) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    return gtp6e_build_and_redirect(ctx, &args);
}

// Reduced-encap variant: outer IPv6 with no SRH (RFC 8986 §4.1.1 single-SID
// H.Encaps). Same dual-path treatment as End.M.GTP4.E. Strip is two-step like
// srv6_decap_nosrh(): drop outer L2 + IPv6 first, then re-expand ETH_HLEN so
// the head ends at [Eth][Inner IP] for gtp6e_build_and_redirect(). The new
// Ethernet header is left uninitialized -- the build helper rewrites h_proto
// and bpf_redirect (via FIB lookup) populates the MACs, so saving / restoring
// the original eth is unnecessary.
static __always_inline int process_end_m_gtp6_e_nosrh(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    __u8 inner_nexthdr,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (!aux) return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    if (inner_nexthdr != IPPROTO_IPIP && inner_nexthdr != IPPROTO_IPV6)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    struct gtp6e_args args;
    if (gtp6e_parse_args(ctx, ip6h, aux, &args) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // Two-step strip so the head ends at [Eth][Inner IP], matching what
    // gtp6e_build_and_redirect() expects (eth = data).
    int strip_len = (int)l3_offset + (int)sizeof(struct ipv6hdr);
    if (bpf_xdp_adjust_head(ctx, strip_len))
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);
    if (bpf_xdp_adjust_head(ctx, -(int)ETH_HLEN))
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    return gtp6e_build_and_redirect(ctx, &args);
}

#endif // SRV6_GTP_ENDPOINT_H
