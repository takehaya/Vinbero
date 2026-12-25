#ifndef SRV6_GTP_ENCAP_H
#define SRV6_GTP_ENCAP_H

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
#include "endpoint/srv6_decaps.h"
#include "core/srv6_fib.h"
#include "core/decap_meta.h"
#include "core/xdp_redirect.h"

// ========== Sending what End.M.GTP4.E / End.M.GTP6.E build ==========
//
// Both behaviors replace the outer headers of the frame they received with
// a new IP, UDP and GTP-U header towards the gNB, behind an Ethernet header
// that keeps the received frame's addresses (gtp_e_save_macs). The lookup p
// of the new outer header, on the ingress device, decides where it goes:
//   - SUCCESS: the lookup's addresses are written and the frame redirected.
//   - BLACKHOLE, UNREACHABLE, PROHIBIT: dropped.
//   - NO_NEIGH: XDP cannot solicit the gNB or the gateway towards it, and
//     the kernel's forwarding would drop an IPv4 packet whose source is an
//     address of this node as a martian. So the lookup's answer goes to tc
//     (core/decap_meta.h), whose bpf_redirect_neigh resolves the neighbour
//     and sends the packet.
//   - anything else (no route, a local destination, forwarding off): the
//     kernel gets the frame, addressed to this node as it arrived, and
//     handles it as a packet it received.

// Copy the MAC addresses of the received frame, before any adjust_head.
// Returns 0, or -1 when the frame is shorter.
static __always_inline int gtp_e_save_macs(struct xdp_md *ctx, __u8 macs[2 * ETH_ALEN])
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    // The caller's check of the IPv6 header behind the Ethernet header
    // tells the compiler this one holds, but not the verifier, which knows
    // that header by another pointer: keep the check.
    asm volatile("" : "+r"(data));
    if (data + 2 * ETH_ALEN > data_end)
        return -1;
    __builtin_memcpy(macs, data, 2 * ETH_ALEN);
    return 0;
}

static __always_inline int gtp_e_fib_action(
    struct xdp_md *ctx,
    struct ethhdr *eth,
    int ret,
    const struct bpf_fib_lookup *p)
{
    __u64 len = ctx->data_end - ctx->data;
    switch (ret) {
    case BPF_FIB_LKUP_RET_SUCCESS:
        __builtin_memcpy(eth->h_dest, p->dmac, ETH_ALEN);
        __builtin_memcpy(eth->h_source, p->smac, ETH_ALEN);
        return xdp_redirect_dev(ctx, p->ifindex);
    case BPF_FIB_LKUP_RET_BLACKHOLE:
    case BPF_FIB_LKUP_RET_UNREACHABLE:
    case BPF_FIB_LKUP_RET_PROHIBIT:
        return XDP_DROP;
    case BPF_FIB_LKUP_RET_NO_NEIGH:
        if (!xdp_write_decap_meta(ctx, p, DECAP_META_KIND_DECAP, 0))
            return xdp_drop_stat(STATS_GTP_DROP, len);
        STATS_INC(STATS_ENCAP_NO_NEIGH_PASS, len);
        return XDP_PASS;
    default:
        return XDP_PASS;
    }
}

// ========== End.M.GTP4.E: SRv6 → GTP-U/IPv4 (RFC 9433) ==========
//
// Receives: [Eth][IPv6(DA=SID)][SRH?][Inner IP]
// Produces: [Eth][IPv4][UDP:2152][GTP-U(E=1)][PDU Session Container][Inner IP]
//
// 1. Verify SL == 0 (last segment) when SRH is present, else drop
// 2. Decode Args.Mob.Session from DA → gtp4_dst, TEID, QFI, RQI
// 3. Strip outer IPv6 (+ SRH if present) → [Eth][Inner IP]
// 4. Prepend IPv4 + UDP + GTP-U + PDU Session Container
// 5. IPv4 FIB lookup + redirect
//
// GTP-U encap overhead: IPv4(20) + UDP(8) + GTP-U header (8 or 16)
// With PSC: 20+8+16 = 44, Without PSC: 20+8+8 = 36
#define GTP4E_OVERHEAD_WITH_PSC 44
#define GTP4E_OVERHEAD_NO_PSC   36

// Parsed Args.Mob.Session view shared by both SRH-present and reduced-encap paths.
struct gtp4e_args {
    __u8 gtp4_dst[IPV4_ADDR_LEN];
    __u8 gtp4_src[IPV4_ADDR_LEN];
    __u32 teid;
    __u8 qfi;
    __u8 rqi;
};

// Decode Args.Mob.Session (9 bytes) from the IPv6 DA at aux->gtp4e.args_offset,
// and resolve the GTP4 source IPv4: extracted from the outer IPv6 SA at
// aux->gtp4e.v4src_position when v4src_from_outer is set (RFC 9433 §6.6, the
// peer embeds it right after its source prefix), the static
// aux->gtp4e.gtp_v4_src_addr otherwise. Returns 0 on success. Callers run this
// before stripping the outer headers, so the SA is still in the packet.
//
// The 9 DA bytes are first copied into a stack buffer in a single memcpy. This
// matters for the no-SRH path: the verifier can lose packet-pointer provenance
// across subsequent header adjustments when individual byte reads are
// interleaved with stack writes inside an inlined caller.
static __always_inline int gtp4e_parse_args(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct sid_aux_entry *aux,
    struct gtp4e_args *out)
{
    void *data_end = (void *)(long)ctx->data_end;
    // offset + 9 <= 16. Drop an out-of-range offset instead of masking it,
    // which would read the arguments from another position in the DA.
    __u8 off = aux->gtp4e.args_offset;
    if (off > 7)
        return -1;
    __u8 *da_ptr = (__u8 *)&ip6h->daddr + off;
    if ((void *)(da_ptr + 9) > data_end)
        return -1;

    __u8 args[9];
    __builtin_memcpy(args, da_ptr, 9);

    // RFC 9433 GTP4 Args.Mob.Session: [IPv4 DA (4)][QFI|R|U (1)][TEID (4)].
    // QFI is the high 6 bits of args[4]; the TEID follows it (see srv6_gtp.h).
    __builtin_memcpy(out->gtp4_dst, args, 4);

    out->qfi = DECODE_QFI(args[4]);
    out->rqi = DECODE_RQI(args[4]);

    __be32 teid_be;
    __builtin_memcpy(&teid_be, args + 5, 4);
    out->teid = bpf_ntohl(teid_be);

    if (aux->gtp4e.v4src_from_outer) {
        __u8 pos = aux->gtp4e.v4src_position;
        if (pos > 96)
            return -1;
        if ((void *)(ip6h + 1) > data_end)
            return -1;
        // Copy the SA to the stack first: the shifted reads below index it
        // with a map-derived offset, which the verifier rejects on packet
        // pointers but accepts on a stack buffer.
        __u8 sa[IPV6_ADDR_LEN + 1];
        __builtin_memcpy(sa, &ip6h->saddr, IPV6_ADDR_LEN);
        // Guard byte: pos <= 96 bounds b at 12, and the verifier's range for
        // b does not narrow to <= 11 inside the sh != 0 branch (where sa[b+4]
        // is read), so size the buffer for sa[16] even though pos = 96 always
        // takes the sh == 0 branch and never actually reads it.
        sa[IPV6_ADDR_LEN] = 0;
        __u8 b = pos >> 3;
        __u8 sh = pos & 0x07;
        if (sh == 0) {
            out->gtp4_src[0] = sa[b];
            out->gtp4_src[1] = sa[b + 1];
            out->gtp4_src[2] = sa[b + 2];
            out->gtp4_src[3] = sa[b + 3];
        } else {
            out->gtp4_src[0] = (sa[b] << sh) | (sa[b + 1] >> (8 - sh));
            out->gtp4_src[1] = (sa[b + 1] << sh) | (sa[b + 2] >> (8 - sh));
            out->gtp4_src[2] = (sa[b + 2] << sh) | (sa[b + 3] >> (8 - sh));
            out->gtp4_src[3] = (sa[b + 3] << sh) | (sa[b + 4] >> (8 - sh));
        }
    } else {
        __builtin_memcpy(out->gtp4_src, aux->gtp4e.gtp_v4_src_addr, IPV4_ADDR_LEN);
    }
    return 0;
}

// Build the outer GTP-U/IPv4 encap on top of the already-decapsulated packet
// ([Eth][Inner IP]) and send it to the GTP4 destination (gtp_e_fib_action),
// behind rx_macs, the received frame's addresses. The caller must have
// just finished the outer-IPv6 (+optional SRH) strip; this helper takes
// over from re-deriving data pointers through XDP_REDIRECT.
static __always_inline int gtp4e_build_and_redirect(
    struct xdp_md *ctx,
    const struct gtp4e_args *args,
    const __u8 *rx_macs)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_DROP;

    __u16 inner_len = (__u16)(data_end - (void *)(eth + 1));

    __u16 gtpu_hdr_len = gtpu_encap_hdr_len(args->qfi, args->rqi);
    int encap_overhead = (int)(sizeof(struct iphdr) + sizeof(struct udphdr) + gtpu_hdr_len);

    if (bpf_xdp_adjust_head(ctx, -encap_overhead))
        return XDP_DROP;

    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;

    if (data + sizeof(struct ethhdr) + GTP4E_OVERHEAD_WITH_PSC > data_end)
        return XDP_DROP;

    struct ethhdr *new_eth = data;
    struct iphdr *outer_iph = (struct iphdr *)(new_eth + 1);
    struct udphdr *udph = (struct udphdr *)((void *)outer_iph + sizeof(struct iphdr));
    void *gtpu_start = (void *)(udph + 1);

    // The received frame's addresses until the lookup gives the next hop's.
    __builtin_memcpy(new_eth, rx_macs, 2 * ETH_ALEN);
    new_eth->h_proto = bpf_htons(ETH_P_IP);

    // IPv4 header (no options).
    outer_iph->version = 4;
    outer_iph->ihl = 5;
    outer_iph->tos = 0;
    outer_iph->tot_len = bpf_htons(encap_overhead + inner_len);
    outer_iph->id = 0;
    outer_iph->frag_off = bpf_htons(0x4000);  // DF bit
    outer_iph->ttl = 64;
    outer_iph->protocol = IPPROTO_UDP;
    outer_iph->check = 0;
    __builtin_memcpy(&outer_iph->saddr, args->gtp4_src, 4);
    __builtin_memcpy(&outer_iph->daddr, args->gtp4_dst, 4);

    // IPv4 checksum (fixed 20-byte header, no options).
    {
        __u32 csum = 0;
        __u16 *hdr16 = (__u16 *)outer_iph;
        #pragma unroll
        for (int i = 0; i < 10; i++)
            csum += hdr16[i];
        csum = (csum >> 16) + (csum & 0xFFFF);
        csum += (csum >> 16);
        outer_iph->check = (__u16)~csum;
    }

    // UDP header (checksum optional for IPv4).
    udph->source = bpf_htons(GTPU_PORT);
    udph->dest = bpf_htons(GTPU_PORT);
    udph->len = bpf_htons(sizeof(struct udphdr) + gtpu_hdr_len + inner_len);
    udph->check = 0;

    if (gtpu_build_headers(gtpu_start, data_end, args->teid, args->qfi, args->rqi, inner_len) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    struct bpf_fib_lookup p = {};
    int ret = srv6_fib_lookup_v4_params(ctx, &p, outer_iph, ctx->ingress_ifindex);
    return gtp_e_fib_action(ctx, new_eth, ret, &p);
}

// SRH-present (RFC 9433 §6.2 nominal) variant.
static __always_inline int process_end_m_gtp4_e(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ipv6_sr_hdr *srh,
    struct sid_function_entry *entry,
    struct sid_aux_entry *aux,
    __u16 l3_offset)
{
    if (!aux) return XDP_DROP;

    // End.M.GTP4.E ends the segment list: RFC 9433 §6.6 S02-S03 discard a
    // packet with Segments Left != 0.
    if (srh->segments_left != 0)
        return xdp_drop_ctx(ctx, STATS_SRH_INVALID_DROP);

    struct gtp4e_args args;
    if (gtp4e_parse_args(ctx, ip6h, aux, &args) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);
    __u8 rx_macs[2 * ETH_ALEN];
    if (gtp_e_save_macs(ctx, rx_macs) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // Accept either IPIP or IPv6 inner.
    __u8 inner_nexthdr = srh->nexthdr;
    if (inner_nexthdr != IPPROTO_IPIP && inner_nexthdr != IPPROTO_IPV6)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // Strip outer L2+IPv6+SRH, then leave [Eth][Inner IP] for the builder.
    if (srv6_decap(ctx, srh, inner_nexthdr, l3_offset) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    return gtp4e_build_and_redirect(ctx, &args, rx_macs);
}

// Reduced-encap variant: outer IPv6 with no SRH (RFC 8986 §4.1.1 single-SID
// H.Encaps). The IPv6 nexthdr is the inner protocol directly; args are still
// embedded in the IPv6 DA at aux->gtp4e.args_offset. Used when a Sender does
// single-segment encap (e.g. VPP's `sr policy add ... next SID encap` for one
// SID).
//
// Strip is two-step like srv6_decap_nosrh() so the packet head ends up as
// [Eth][Inner IP] for gtp4e_build_and_redirect(): (1) drop outer L2 + IPv6
// (l3_offset + sizeof(ipv6hdr)), then (2) re-expand ETH_HLEN so an Ethernet
// frame fits in front of the inner IP. The new Ethernet header is left
// uninitialized: gtp4e_build_and_redirect() writes the whole header in front
// of the outer IPv4, with the received frame's addresses saved here.
static __always_inline int process_end_m_gtp4_e_nosrh(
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

    struct gtp4e_args args;
    if (gtp4e_parse_args(ctx, ip6h, aux, &args) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);
    __u8 rx_macs[2 * ETH_ALEN];
    if (gtp_e_save_macs(ctx, rx_macs) != 0)
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    // Two-step strip so the head ends at [Eth][Inner IP], matching what
    // gtp4e_build_and_redirect() expects (eth = data).
    int strip_len = (int)l3_offset + (int)sizeof(struct ipv6hdr);
    if (bpf_xdp_adjust_head(ctx, strip_len))
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);
    if (bpf_xdp_adjust_head(ctx, -(int)ETH_HLEN))
        return xdp_drop_ctx(ctx, STATS_GTP_DROP);

    return gtp4e_build_and_redirect(ctx, &args, rx_macs);
}

#endif // SRV6_GTP_ENCAP_H
