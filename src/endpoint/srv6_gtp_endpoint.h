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
#include "endpoint/srv6_endpoint_core.h" // endpoint_not_decapsulated
#include "endpoint/srv6_gtp_encap.h" // gtp_e_save_macs, gtp_e_fib_action
#include "headend/srv6_gtp6_headend.h" // gtp6_d_parse, gtp6_d_build_srv6_policy

// ========== End.M.GTP6.D: GTP-U/IPv6 → SRv6 (RFC 9433) ==========

// End.M.GTP6.D moves the outer headers (Ethernet, VLAN tags, IPv6, SRH)
// forward over the UDP + GTP-U headers it removes, through scratch_map. The
// IPv6 header and the SRH, TLVs included, are a multiple of 8 bytes long, so
// they are copied in 8-byte chunks from l3_offset: exactly the outer headers
// are written back, and no byte of the inner packet is overwritten, whatever
// the tags in front or the SRH carries. The first GTP6D_HEAD_LEN bytes
// (Ethernet and up to two tags) are copied whole; for a frame with fewer
// tags they overlap the first chunk, which writes the same bytes again.
enum {
    GTP6D_CHUNK = 8,
    GTP6D_HEAD_LEN = ETH_HLEN + 8,
    // IPv6 + SRH chunks that fit scratch_buf behind the longest head.
    GTP6D_MAX_CHUNKS = (SCRATCH_BUF_SIZE - GTP6D_HEAD_LEN) / GTP6D_CHUNK,
};

// Keep the SRH bounds check out of the large GTP conversion frame. The
// endpoint also re-dispatches to a local next SID, whose spent-SRH helper is
// noinline; inlining this check there would put that call chain over the
// 480-byte stack budget on the verifier's 512-byte limit.
static __noinline int gtp6d_srh_fits_packet(const struct ipv6hdr *ip6h,
                                            const struct ipv6_sr_hdr *srh,
                                            const void *data_end)
{
    return srh_packet_fits(ip6h, srh, data_end);
}

// process_end_m_gtp6_d left the packet as it arrived: it is not a GTP-U
// packet, or one the SID cannot convert.
#define GTP6D_NOT_CONVERTED (-1)

// A packet with Segments Left above 0 that End.M.GTP6.D does not convert, or
// one other than UDP at End.M.GTP6.D.Di. RFC 9433 Sec.6.3 and 6.4 (S02-S03)
// discard it. Here it is dropped, as SEGMENTS_LEFT_DROP, only when it looks
// like a bounce: it is untagged, and the port's route sends it out of the
// port it came in on with its two MAC addresses swapped, back to the node
// whose route led here.
//
// The kernel gets every other one, since a lookup on the port cannot tell
// where it ends. The SID can be an address in the VRF of a VLAN device or of
// the bridge above the port, and the kernel then processes the segment; or
// the route leads to the node that owns the SID. A loop of tagged packets, or
// one through another interface, is therefore not stopped here: it ends with
// the Hop Limit. No ICMPv6 Parameter Problem is sent, as for the other drops
// of this program.
//
// Two devices above the port do not show in the frame: a VLAN device whose
// tag the NIC removed before XDP, and an ipvlan device. A SID that one of
// them owns in another VRF needs a port's route that does not lead back, for
// example a blackhole route for the locator.
//
// __noinline keeps the lookup's parameters off the caller's stack.
static __noinline int gtp6d_segments_left(struct xdp_md *ctx)
{
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = (void *)(long)ctx->data;
    struct ipv6hdr *ip6h = (void *)(eth + 1);
    struct bpf_fib_lookup p = {};

    if ((void *)(ip6h + 1) > data_end || eth->h_proto != bpf_htons(ETH_P_IPV6))
        return XDP_PASS;

    // Protocol and flow label pick the kernel's leg of a multipath route.
    p.family = AF_INET6;
    p.l4_protocol = ip6h->nexthdr;
    p.flowinfo = ipv6_flow_label(ip6h);
    __builtin_memcpy(p.ipv6_src, &ip6h->saddr, sizeof(p.ipv6_src));
    __builtin_memcpy(p.ipv6_dst, &ip6h->daddr, sizeof(p.ipv6_dst));
    p.ifindex = ctx->ingress_ifindex;

    __u32 flags = srv6_fib_global_flags(AF_INET6, p.ipv6_dst);
    if (bpf_fib_lookup(ctx, &p, sizeof(p), flags) == BPF_FIB_LKUP_RET_SUCCESS &&
        p.ifindex == ctx->ingress_ifindex &&
        !__builtin_memcmp(p.dmac, eth->h_source, ETH_ALEN) &&
        !__builtin_memcmp(p.smac, eth->h_dest, ETH_ALEN))
        return xdp_drop_ctx(ctx, STATS_SEGMENTS_LEFT_DROP);
    return XDP_PASS;
}

// Copy the nchunks * 8 bytes of IPv6 + SRH at l3_offset, and the head before
// them, from data to scratch. Returns 0, or -1 when the packet is shorter.
static __always_inline int gtp6d_save_outer_headers(
    void *data,
    void *data_end,
    __u16 l3_offset,
    __u16 nchunks,
    struct scratch_buf *scratch)
{
    if (data + GTP6D_HEAD_LEN > data_end)
        return -1;
    __builtin_memcpy(scratch->data, data, GTP6D_HEAD_LEN);

    #pragma unroll
    for (int i = 0; i < GTP6D_MAX_CHUNKS; i++) {
        if (i < nchunks) {
            __u16 off = l3_offset + i * GTP6D_CHUNK;
            if (data + off + GTP6D_CHUNK > data_end)
                return -1;
            __builtin_memcpy(scratch->data + off, data + off, GTP6D_CHUNK);
        }
    }
    return 0;
}

// Mutate the outer headers in the scratch copy: [Eth+tags (l3_offset)]
// [IPv6(40)][SRH(8+segments+TLVs)]. Every offset is a constant once
// l3_offset is; the session arguments, at the variable args_offset, are
// written into the packet afterwards (gtp6d_write_args).
// payload_len is in host byte order; it is stored most significant byte
// first, as the IPv6 header carries it.
static __always_inline void gtp6d_mutate_scratch(
    struct scratch_buf *scratch,
    __u16 l3_offset,
    __u8 new_sl,
    __u8 inner_nexthdr,
    __u16 payload_len,
    void *next_seg)
{
    __u16 ip6_off = l3_offset;
    __u16 srh_off = l3_offset + sizeof(struct ipv6hdr);

    scratch->data[srh_off + 3] = new_sl;
    scratch->data[srh_off + 0] = inner_nexthdr;

    scratch->data[ip6_off + 4] = (__u8)(payload_len >> 8);
    scratch->data[ip6_off + 5] = (__u8)(payload_len & 0xFF);
    // Spend this node's hop; the caller has checked Hop Limit > 1.
    scratch->data[ip6_off + 7] -= 1;

    __builtin_memcpy(scratch->data + ip6_off + 24, next_seg, 16);
}

// Encode Args.Mob.Session into the last SID, SRH[0] (RFC 9433 §6.3 S08),
// where the End.DT or End.M.GTP6.E of the destination reads it. The DA
// carries it only when it is that last SID (new_sl == 0), so a transit SID
// keeps the value the source gave it. RFC 9433 §6.1 GTP6 order:
// [QFI|R|U (1)][TEID (4)]. The writes go through packet pointers checked
// against data_end: a scratch_map index at the variable g6off would need
// the verifier to keep its bound across a stack spill, which 6.1 and 6.6
// do not. The caller has checked g6off <= 11. Returns 0, or -1 when the
// packet is shorter.
static __always_inline int gtp6d_write_args(
    void *data,
    void *data_end,
    __u16 l3_offset,
    __u8 g6off,
    __u8 new_sl,
    __u32 teid,
    __u8 qfi,
    __u8 rqi)
{
    __be32 teid_be = bpf_htonl(teid);
    __u8 qfi_rqi = ENCODE_QFI_RQI(qfi, rqi);

    __u8 *seg = (__u8 *)data + l3_offset + sizeof(struct ipv6hdr) + 8 + g6off;
    if ((void *)(seg + 5) > data_end)
        return -1;
    seg[0] = qfi_rqi;
    __builtin_memcpy(seg + 1, &teid_be, 4);

    if (new_sl == 0) {
        __u8 *da = (__u8 *)data + l3_offset + 24 + g6off;
        if ((void *)(da + 5) > data_end)
            return -1;
        da[0] = qfi_rqi;
        __builtin_memcpy(da + 1, &teid_be, 4);
    }
    return 0;
}

// Write the outer headers back from scratch at data: the head, then exactly
// nchunks * 8 bytes at l3_offset. Returns 0, or -1 when the packet is shorter.
static __always_inline int gtp6d_restore_outer_headers(
    void *data,
    void *data_end,
    __u16 l3_offset,
    __u16 nchunks,
    struct scratch_buf *scratch)
{
    if (data + GTP6D_HEAD_LEN > data_end)
        return -1;
    __builtin_memcpy(data, scratch->data, GTP6D_HEAD_LEN);

    #pragma unroll
    for (int i = 0; i < GTP6D_MAX_CHUNKS; i++) {
        if (i < nchunks) {
            __u16 off = l3_offset + i * GTP6D_CHUNK;
            if (data + off + GTP6D_CHUNK > data_end)
                return -1;
            __builtin_memcpy(data + off, scratch->data + off, GTP6D_CHUNK);
        }
    }
    return 0;
}

// Receives: [Eth][tags?][IPv6(DA=SID)][SRH][UDP:2152][GTP-U(+ext)][Inner IP]
// Produces: [Eth][tags?][IPv6(DA=next SID)][SRH(SL--)][Inner IP]
//
// The SRv6 packet carries GTP-U payload. This endpoint:
// 1. Verifies the UDP payload is GTP-U. For any other one, and for an SRH
//    too long for scratch_map, it returns GTP6D_NOT_CONVERTED with the
//    packet untouched
// 2. Extracts TEID/QFI from GTP-U headers
// 3. Strips UDP + GTP-U portion, advances SRv6 (decrement SL, update DA)
//    and spends a hop of the Hop Limit
// 4. Encodes Args.Mob.Session into the last SID (SRH[0]), and into the new
//    DA when that is the last SID
// 5. Run the next SID when it is one of this node (endpoint_local_redispatch),
//    otherwise FIB lookup + redirect. Like the other endpoints that forward the packet
//    they received, a redirect pops the ingress VLAN tags and XDP_PASS keeps
//    them for the VLAN device the frame arrived on.
//
// Note: This function processes the GTP-U tunnel carried WITHIN the SRv6 packet,
// NOT a GTP-U outer tunnel. The caller has checked that the SRH fits the
// packet, SL > 0 and the SRH nexthdr is IPPROTO_UDP (17).
static __always_inline int process_end_m_gtp6_d(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    void *data_end = (void *)(long)ctx->data_end;

    // Parse GTP-U from the payload after SRH
    int srh_total_len = 8 + (srh->hdrlen * 8);
    void *udp_ptr = (void *)srh + srh_total_len;

    struct gtpu_parsed gtp_info = {};
    if (gtpu_parse(udp_ptr, data_end, &gtp_info) != 0)
        return GTP6D_NOT_CONVERTED;

    void *inner_ptr = (void *)udp_ptr + sizeof(struct udphdr) + gtp_info.hdr_total_len;
    __u8 inner_nexthdr;
    if (detect_inner_proto(inner_ptr, data_end, &inner_nexthdr) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    __u16 gtp_strip = sizeof(struct udphdr) + gtp_info.hdr_total_len;
    __u16 nchunks = (sizeof(struct ipv6hdr) + srh_total_len) / GTP6D_CHUNK;

    // Compute next segment BEFORE any mutation (for fallback safety)
    __u8 new_sl = srh->segments_left - 1;
    if (!srh_has_segment(srh, new_sl))
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);
    void *seg_base = (void *)srh + 8;
    void *next_seg = seg_base + ((__u32)new_sl * 16);
    if (next_seg + 16 > data_end)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // The Payload Length must cover the SRH, the UDP + GTP-U headers that
    // follow it and at least the inner IP header, and the frame must hold
    // all of it; otherwise the shortened length would end inside the SRH or
    // leave a truncated inner packet behind it.
    __u16 inner_min = inner_nexthdr == IPPROTO_IPV6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr);
    __u16 old_payload = bpf_ntohs(ip6h->payload_len);
    if ((__u32)srh_total_len + gtp_strip + inner_min > old_payload)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);
    // Compared as scalars: the 6.x verifiers keep no bounds on a
    // byte-swapped value and reject adding it to a packet pointer.
    __u32 frame_payload = (__u32)((char *)data_end - (char *)(ip6h + 1));
    if (old_payload > frame_payload)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // End.M.GTP6.D forwards the IPv6 packet it received, so it spends one
    // hop like the other endpoints that advance the segment list (RFC 8200
    // §3, srv6_endpoint_core.h). A packet with no hop left is dropped before
    // it is changed, also when it is too large to be changed here.
    if (ip6h->hop_limit <= 1)
        return xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);

    // Check scratch feasibility BEFORE mutating any headers.
    if (nchunks > GTP6D_MAX_CHUNKS)
        return GTP6D_NOT_CONVERTED;

    __u32 scratch_key = 0;
    struct scratch_buf *scratch = bpf_map_lookup_elem(&scratch_map, &scratch_key);
    if (!scratch)
        return XDP_DROP;

    // offset + 5 <= 16. The packet is still untouched here, so an
    // out-of-range offset drops it as is.
    __u8 g6off = aux ? aux->gtp6d.args_offset : 0;
    if (g6off > 11)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    void *data = (void *)(long)ctx->data;
    if (gtp6d_save_outer_headers(data, data_end, l3_offset, nchunks, scratch) != 0)
        return XDP_DROP;

    // Mutate headers in scratch buffer (not in the packet).
    __u16 new_payload = old_payload - gtp_strip;
    gtp6d_mutate_scratch(scratch, l3_offset, new_sl, inner_nexthdr, new_payload, next_seg);

    // Remove gtp_strip bytes from the front; the outer headers are then
    // written back right in front of the inner packet.
    if (bpf_xdp_adjust_head(ctx, (int)gtp_strip))
        return XDP_DROP;

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    if (gtp6d_restore_outer_headers(data, data_end, l3_offset, nchunks, scratch) != 0)
        return XDP_DROP;
    if (gtp6d_write_args(data, data_end, l3_offset, g6off, new_sl,
                         gtp_info.teid, gtp_info.qfi, gtp_info.rqi) != 0)
        return XDP_DROP;

    // The next segment can be a SID of this node (an SRGW that is also the
    // PE, [End.M.GTP6.D, End.DT4]): run it.
    int local_action;
    if (endpoint_local_redispatch(ctx, l3_offset, &local_action))
        return local_action;

    // FIB lookup and redirect
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    struct ethhdr *new_eth = data;
    if ((void *)(new_eth + 1) > data_end)
        return XDP_DROP;
    struct ipv6hdr *new_ip6h = (struct ipv6hdr *)(data + l3_offset);
    if ((void *)(new_ip6h + 1) > data_end)
        return XDP_DROP;

    __u32 ifindex;
    int fib_result = srv6_fib_lookup_and_update(ctx, new_ip6h, new_eth, &ifindex, ctx->ingress_ifindex);
    switch (fib_result) {
    case FIB_RESULT_REDIRECT:
        return xdp_redirect_dev_l3(ctx, ifindex, l3_offset);
    case FIB_RESULT_DROP:
        return XDP_DROP;
    default:
        // The kernel's forwarding spends the hop itself: give ours back,
        // as endpoint_settle_hop_limit does.
        new_ip6h->hop_limit++;
        return XDP_PASS;
    }
}

// GTP-U/IPv6 without an SRH, destined to the SID (RFC 9433 §6.3, the form a
// legacy gNB sends): the IPv6, UDP and GTP-U headers are replaced with a new
// IPv6 header and an SRH of the SR Policy B bound to the SID, from its
// source S, with Args.Mob.Session in SRH[0], as H.M.GTP6.D does for a
// headend entry. A packet that is not GTP-U (S10-S11) goes to the kernel,
// and so does any packet to a SID with no policy bound, unless it carries a
// tunnel payload the kernel would forward (endpoint_not_decapsulated).
//
// Receives: [Eth][tags?][IPv6(DA=SID)][UDP:2152][GTP-U(+ext)][Inner IP]
// Produces: [Eth][IPv6(DA=first SID of B)][SRH(B, Args.Mob.Session in SRH[0])][Inner IP]
static __always_inline int process_end_m_gtp6_d_nosrh(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    __u8 nexthdr,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (ip6h->nexthdr != IPPROTO_UDP)
        return endpoint_not_decapsulated(ctx, ip6h->nexthdr, l3_offset);
    if (!aux || aux->gtp6d.num_segments == 0)
        return XDP_PASS;

    struct gtpu_parsed gtp_info = {};
    int ret = gtp6_d_parse(ctx, ip6h, &gtp_info);
    if (ret != 0)
        return ret;

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    // The check of ip6h behind it implies this one to the compiler, not to
    // the verifier, which knows ip6h by another pointer: keep it.
    asm volatile("" : "+r"(data));
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // The outer flow label, as for H.M.GTP6.D: the endpoint dispatch does
    // not hash, so hash the received GTP-U/IPv6 header here, and the build
    // mixes the TEID in (headend_ctx_flow_label).
    struct tailcall_ctx *tctx = tailcall_ctx_read();
    if (tctx)
        tctx->flow_hash = ecmp_flow_hash_v6(ctx, ip6h, l3_offset);

    struct gtp6_d_policy pol = {
        .src_addr = aux->gtp6d.src_addr,
        .segments = aux->gtp6d.segments,
        .num_segments = aux->gtp6d.num_segments,
        .args_offset = aux->gtp6d.args_offset,
    };
    return gtp6_d_build_srv6_policy(ctx, eth, ip6h, &pol, &gtp_info, l3_offset, /*patch_args=*/1, 0);
}

// ========== End.M.GTP6.D.Di: GTP-U/IPv6 → SRv6 Drop-In (RFC 9433) ==========
//
// Receives: [Eth][IPv6(DA=SID)][SRH][UDP:2152][GTP-U(+ext)][Inner IP]
// Produces: the packet as it arrived, for the kernel
//
// Drop-In mode: the kernel's SRv6 stack processes the segment, which needs
// the SID to be an address of this node with seg6_enabled, or to have a
// seg6local route. Nothing is converted: changing the SRH's Next Header while
// the UDP and GTP-U headers stay would make the packet inconsistent. UDP
// goes to the kernel without a lookup. For any other payload a packet that
// only bounces is dropped (gtp6d_segments_left).
static __always_inline int process_end_m_gtp6_d_di(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    __u16 l3_offset)
{
    void *data_end = (void *)(long)ctx->data_end;

    if (!gtp6d_srh_fits_packet(ip6h, srh, data_end))
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);

    if (srh->segments_left == 0)
        return endpoint_not_decapsulated(ctx, srh->nexthdr, l3_offset);
    if (srh->nexthdr == IPPROTO_UDP)
        return XDP_PASS;
    return gtp6d_segments_left(ctx);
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
// Outer IPv6 src/dst come from the auxiliary entry, not from the SID; with
// Segments Left 1 the destination is SRH[0] (gtp6e_dst_from_srh).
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

// RFC 9433 §6.5 S01 (upper-layer processing): with Segments Left 1, the gNB
// address is SRH[0], the last segment, behind this SID. It replaces the aux
// destination in out. The SRH may hold this SID as SRH[1] or leave it out,
// as a reduced SRH does (RFC 8754 §4.1.1, H.Encaps.Red). Returns 0, or -1
// when the SRH holds no SRH[0] or the packet is shorter than it.
static __always_inline int gtp6e_dst_from_srh(
    struct xdp_md *ctx,
    struct ipv6_sr_hdr *srh,
    struct gtp6e_args *out)
{
    void *data_end = (void *)(long)ctx->data_end;
    if (!srh_has_segment(srh, 0))
        return -1;
    __u8 *seg0 = (__u8 *)srh + 8;
    if ((void *)(seg0 + IPV6_ADDR_LEN) > data_end)
        return -1;
    __builtin_memcpy(out->dst_addr, seg0, IPV6_ADDR_LEN);
    return 0;
}

// Build the outer GTP-U/IPv6 encap on top of [Eth][Inner IP] (post-decap state)
// and send it to the gNB (gtp_e_fib_action), behind rx_macs, the received
// frame's addresses.
static __always_inline int gtp6e_build_and_redirect(
    struct xdp_md *ctx,
    const struct gtp6e_args *args,
    const __u8 *rx_macs)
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

    // The received frame's addresses until the lookup gives the next hop's.
    __builtin_memcpy(new_eth, rx_macs, 2 * ETH_ALEN);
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

    // UDP header. Checksum 0, which RFC 6935/6936 allow for a tunnel over
    // IPv6: the receiver must accept it (on Linux, UDP_NO_CHECK6_RX), as
    // docs/design/en/srv6_bgp.md states. Computing it would mean summing the
    // whole inner packet.
    udph->source = bpf_htons(GTPU_PORT);
    udph->dest = bpf_htons(GTPU_PORT);
    udph->len = bpf_htons(sizeof(struct udphdr) + gtpu_hdr_len + inner_len);
    udph->check = 0;

    if (gtpu_build_headers(gtpu_start, data_end, args->teid, args->qfi, args->rqi, inner_len) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    struct bpf_fib_lookup p = {};
    int ret = srv6_fib_lookup_v6_params(ctx, &p, &outer_ip6h->saddr, &outer_ip6h->daddr,
                                        ctx->ingress_ifindex, 0);
    return gtp_e_fib_action(ctx, new_eth, ret, &p);
}

// SRH-present variant. RFC 9433 §6.5 makes End.M.GTP6.E the penultimate
// SID: Segments Left 1, the gNB in SRH[0] (S02-S03 discard any other
// value). Vinbero also takes Segments Left 0, this SID being the last one,
// with the gNB from the SID's aux, as for the reduced encap below: one gNB
// per SID, an extension of its own. Segments Left 2 or more is dropped.
static __always_inline int process_end_m_gtp6_e(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (!aux) return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    __u8 sl = srh->segments_left;
    if (sl > 1)
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);

    struct gtp6e_args args;
    if (gtp6e_parse_args(ctx, ip6h, aux, &args) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);
    if (sl == 1 && gtp6e_dst_from_srh(ctx, srh, &args) != 0)
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);
    __u8 rx_macs[2 * ETH_ALEN];
    if (gtp_e_save_macs(ctx, rx_macs) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // Accept either IPIP or IPv6 inner.
    __u8 inner_nexthdr = srh->nexthdr;
    if (inner_nexthdr != IPPROTO_IPIP && inner_nexthdr != IPPROTO_IPV6)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    if (srv6_decap(ctx, srh, inner_nexthdr, l3_offset) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    return gtp6e_build_and_redirect(ctx, &args, rx_macs);
}

// Reduced-encap variant: outer IPv6 with no SRH (RFC 8986 §4.1.1 single-SID
// H.Encaps). Same dual-path treatment as End.M.GTP4.E. Strip is two-step like
// srv6_decap_nosrh(): drop outer L2 + IPv6 first, then re-expand ETH_HLEN so
// the head ends at [Eth][Inner IP] for gtp6e_build_and_redirect(). The new
// Ethernet header is left uninitialized: the build helper writes the whole
// header in front of the outer IPv6, with the received frame's addresses
// saved here.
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
    __u8 rx_macs[2 * ETH_ALEN];
    if (gtp_e_save_macs(ctx, rx_macs) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // Two-step strip so the head ends at [Eth][Inner IP], matching what
    // gtp6e_build_and_redirect() expects (eth = data).
    int strip_len = (int)l3_offset + (int)sizeof(struct ipv6hdr);
    if (bpf_xdp_adjust_head(ctx, strip_len))
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);
    if (bpf_xdp_adjust_head(ctx, -(int)ETH_HLEN))
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    return gtp6e_build_and_redirect(ctx, &args, rx_macs);
}

#endif // SRV6_GTP_ENDPOINT_H
