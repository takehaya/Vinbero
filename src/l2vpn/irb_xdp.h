#ifndef VINBERO_IRB_XDP_H
#define VINBERO_IRB_XDP_H

#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "core/xdp_prog.h"
#include "core/xdp_map.h"
#include "core/xdp_stats.h"
#include "core/srv6_fib.h"
#include "core/fdb.h"

#define L2_RESULT_NO_CIRCUIT (-1)
#define L2_RESULT_IRB_ROUTE  (-2)

// Decrement IPv4 TTL and update header checksum via RFC 1624 Eq. 3 in host order.
// Returns 0 when TTL <= 1 so the caller drops before encapsulation.
static __always_inline int irb_decrement_ttl_v4(struct iphdr *iph)
{
    __u8 old_ttl = iph->ttl;
    if (old_ttl <= 1)
        return 0;

    iph->ttl = old_ttl - 1;
    __u16 old_w = ((__u16)old_ttl << 8) | iph->protocol;
    __u16 new_w = ((__u16)(old_ttl - 1) << 8) | iph->protocol;
    __u32 sum = (~bpf_ntohs(iph->check) & 0xffff) + (~old_w & 0xffff) + new_w;
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    iph->check = bpf_htons((__u16)(~sum & 0xffff));
    return 1;
}

static __always_inline int irb_decrement_hoplimit_v6(struct ipv6hdr *ip6h)
{
    if (ip6h->hop_limit <= 1)
        return 0;
    ip6h->hop_limit--;
    return 1;
}

// Parse outer Ethernet (and single 802.1Q/802.1AD VLAN tag when vlan_id != 0)
// to locate the inner L3 header. Non-IP frames return 0 so the caller passes
// them unmodified to the kernel.
static __always_inline int irb_parse_l3_frame(
    struct xdp_md *ctx,
    __u16 vlan_id,
    __u16 *out_l3_offset,
    __be16 *out_inner_proto)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return 0;

    __be16 proto;
    __u16 l3_off;
    if (vlan_id != 0) {
        struct vlan_hdr *vhdr = (struct vlan_hdr *)(eth + 1);
        if ((void *)(vhdr + 1) > data_end)
            return 0;
        proto = vhdr->h_vlan_encapsulated_proto;
        l3_off = sizeof(struct ethhdr) + sizeof(struct vlan_hdr);
    } else {
        proto = eth->h_proto;
        l3_off = sizeof(struct ethhdr);
    }
    if (proto != bpf_htons(ETH_P_IP) && proto != bpf_htons(ETH_P_IPV6))
        return 0;

    *out_l3_offset = l3_off;
    *out_inner_proto = proto;
    return 1;
}

static __always_inline int irb_fib_lookup_v4(
    struct xdp_md *ctx,
    void *data,
    void *data_end,
    __u16 l3_offset,
    __u32 vrf_dev,
    struct bpf_fib_lookup *fib)
{
    struct iphdr *iph = (struct iphdr *)(data + l3_offset);
    if ((void *)(iph + 1) > data_end)
        return BPF_FIB_LKUP_RET_NOT_FWDED;
    if (iph->version != 4 || iph->ihl < 5)
        return BPF_FIB_LKUP_RET_NOT_FWDED;

    __u8 d0 = ((__u8 *)&iph->daddr)[0];
    if ((d0 & 0xf0) == 0xe0 || iph->daddr == 0xffffffff)
        return BPF_FIB_LKUP_RET_NOT_FWDED;

    fib->tot_len = bpf_ntohs(iph->tot_len);
    return srv6_fib_lookup_v4_params(ctx, fib, iph, vrf_dev);
}

static __always_inline int irb_fib_lookup_v6(
    struct xdp_md *ctx,
    void *data,
    void *data_end,
    __u16 l3_offset,
    __u32 vrf_dev,
    struct bpf_fib_lookup *fib)
{
    struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + l3_offset);
    if ((void *)(ip6h + 1) > data_end)
        return BPF_FIB_LKUP_RET_NOT_FWDED;
    if (ip6h->version != 6)
        return BPF_FIB_LKUP_RET_NOT_FWDED;

    __u8 d0 = ip6h->daddr.s6_addr[0];
    if (d0 == 0xff)
        return BPF_FIB_LKUP_RET_NOT_FWDED;
    if (d0 == 0xfe && (ip6h->daddr.s6_addr[1] & 0xc0) == 0x80)
        return BPF_FIB_LKUP_RET_NOT_FWDED;

    __u32 v6_len = (__u32)bpf_ntohs(ip6h->payload_len) + sizeof(*ip6h);
    fib->tot_len = v6_len > 0xffff ? 0xffff : (__u16)v6_len;
    srv6_fib_v6_params_set(fib, &ip6h->saddr, &ip6h->daddr, srv6_fib_dev(vrf_dev), 0);
    return bpf_fib_lookup(ctx, fib, sizeof(*fib),
                          srv6_fib_dev_flags(vrf_dev, AF_INET6, fib->ipv6_dst));
}

static __always_inline int irb_fib_lookup_vrf(
    struct xdp_md *ctx,
    __u16 l3_offset,
    __be16 inner_proto,
    __u32 l3_vrf_ifindex,
    struct bpf_fib_lookup *fib)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u32 vrf_dev = l3_vrf_ifindex | SRV6_FIB_VRF_DEV;

    if (inner_proto == bpf_htons(ETH_P_IP))
        return irb_fib_lookup_v4(ctx, data, data_end, l3_offset, vrf_dev, fib);
    return irb_fib_lookup_v6(ctx, data, data_end, l3_offset, vrf_dev, fib);
}

static __always_inline int irb_fib_ret_pass(int ret)
{
    return ret == BPF_FIB_LKUP_RET_NO_NEIGH ||
           ret == BPF_FIB_LKUP_RET_NOT_FWDED ||
           ret == BPF_FIB_LKUP_RET_FWD_DISABLED ||
           ret == BPF_FIB_LKUP_RET_FRAG_NEEDED ||
           ret == BPF_FIB_LKUP_RET_UNSUPP_LWT;
}

// On a remote PE, *out_dst_vlan is the VLAN ID of the destination BD's frames.
static __always_inline struct headend_entry *irb_lookup_remote_pe(
    const struct bpf_fib_lookup *fib,
    __u32 l3_vrf_id,
    int *out_action,
    __u32 *out_irb_vrf_id,
    __u16 *out_dst_vlan)
{
    __u32 egress_if = fib->ifindex;
    struct svi_to_bd_val *svi = bpf_map_lookup_elem(&svi_to_bd_map, &egress_if);
    if (!svi) {
        *out_irb_vrf_id = l3_vrf_id;
        *out_action = L2_RESULT_IRB_ROUTE;
        return NULL;
    }

    struct fdb_key fk = { .bd_id = svi->bd_id };
    __builtin_memcpy(fk.mac, fib->dmac, ETH_ALEN);
    struct fdb_entry *dst_fdb = bpf_map_lookup_elem(&fdb_map, &fk);
    if (!dst_fdb) {
        *out_action = XDP_PASS;
        return NULL;
    }

    union fdb_forward dst = fdb_read_forward(dst_fdb);
    if (!dst.is_remote) {
        *out_action = XDP_PASS;
        return NULL;
    }

    struct bd_peer_key pk = { .bd_id = svi->bd_id, .index = dst.peer_index };
    struct headend_entry *pe = bpf_map_lookup_elem(&bd_peer_map, &pk);
    if (!pe) {
        *out_action = XDP_PASS;
        return NULL;
    }
    *out_dst_vlan = svi->vlan_id;
    return pe;
}

// Decrement TTL/HopLimit in place once remote PE encap is confirmed.
// Returns 1 on success, 0 on drop (*out_action set to XDP_DROP).
static __always_inline int irb_decrement_l3_ttl(
    struct xdp_md *ctx,
    __u16 l3_offset,
    __be16 inner_proto,
    int *out_action)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    if (inner_proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *iph = (struct iphdr *)(data + l3_offset);
        if ((void *)(iph + 1) > data_end) {
            *out_action = xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
            return 0;
        }
        if (!irb_decrement_ttl_v4(iph)) {
            *out_action = xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);
            return 0;
        }
        return 1;
    }

    struct ipv6hdr *ip6h = (struct ipv6hdr *)(data + l3_offset);
    if ((void *)(ip6h + 1) > data_end) {
        *out_action = xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        return 0;
    }
    if (!irb_decrement_hoplimit_v6(ip6h)) {
        *out_action = xdp_drop_ctx(ctx, STATS_HOP_LIMIT_DROP);
        return 0;
    }
    return 1;
}

// Replace the ingress tag (vlan_id != 0) with the destination BD's 802.1Q
// tag (dst_vlan != 0, priority 0), each side optional, and rewrite Ethernet
// SMAC/DMAC from fib. Returns 1 on success, 0 on drop (*out_action set to
// XDP_DROP).
static __always_inline int irb_rewrite_l2_frame(
    struct xdp_md *ctx,
    __u16 vlan_id,
    __u16 dst_vlan,
    __be16 inner_proto,
    const struct bpf_fib_lookup *fib,
    int *out_action)
{
    int delta = (vlan_id != 0 ? (int)sizeof(struct vlan_hdr) : 0) -
                (dst_vlan != 0 ? (int)sizeof(struct vlan_hdr) : 0);
    if (delta != 0 && bpf_xdp_adjust_head(ctx, delta) < 0) {
        *out_action = xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        return 0;
    }

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        *out_action = xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        return 0;
    }

    __builtin_memcpy(eth->h_dest, fib->dmac, ETH_ALEN);
    __builtin_memcpy(eth->h_source, fib->smac, ETH_ALEN);
    if (dst_vlan == 0) {
        if (vlan_id != 0)
            eth->h_proto = inner_proto;
        return 1;
    }
    struct vlan_hdr *vhdr = (struct vlan_hdr *)(eth + 1);
    if ((void *)(vhdr + 1) > data_end) {
        *out_action = xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        return 0;
    }
    eth->h_proto = bpf_htons(ETH_P_8021Q);
    vhdr->h_vlan_TCI = bpf_htons(dst_vlan);
    vhdr->h_vlan_encapsulated_proto = inner_proto;
    return 1;
}

// Asymmetric EVPN IRB: perform VRF FIB lookup, resolve egress SVI -> destination
// BD -> remote FDB -> remote bd_peer BEFORE mutating any packet byte, then
// decrement TTL/HopLimit, swap the ingress tag for the destination BD's,
// rewrite L2 MACs, and return
// the remote PE headend_entry for the caller's single L2 tail-call site.
// Marked __noinline so the 64-byte bpf_fib_lookup stack frame and cold branches
// do not spill registers on try_l2_headend's non-IRB / non-GW-MAC fast paths.
static __noinline struct headend_entry *irb_asymmetric_resolve(
    struct xdp_md *ctx,
    const struct bd_irb_gw_val *gw,
    __u16 vlan_id,
    int *out_action,
    __u32 *out_irb_vrf_id)
{
    __u16 l3_offset = 0;
    __be16 inner_proto = 0;
    if (!irb_parse_l3_frame(ctx, vlan_id, &l3_offset, &inner_proto)) {
        *out_action = XDP_PASS;
        return NULL;
    }

    struct bpf_fib_lookup fib = {};
    int ret = irb_fib_lookup_vrf(ctx, l3_offset, inner_proto, gw->l3_vrf_ifindex, &fib);
    if (irb_fib_ret_pass(ret)) {
        *out_action = XDP_PASS;
        return NULL;
    }
    if (ret != BPF_FIB_LKUP_RET_SUCCESS) {
        *out_irb_vrf_id = gw->l3_vrf_id;
        *out_action = L2_RESULT_IRB_ROUTE;
        return NULL;
    }

    __u16 dst_vlan = 0;
    struct headend_entry *pe = irb_lookup_remote_pe(&fib, gw->l3_vrf_id, out_action, out_irb_vrf_id, &dst_vlan);
    if (!pe)
        return NULL;

    if (!irb_decrement_l3_ttl(ctx, l3_offset, inner_proto, out_action))
        return NULL;
    if (!irb_rewrite_l2_frame(ctx, vlan_id, dst_vlan, inner_proto, &fib, out_action))
        return NULL;

    return pe;
}

#endif // VINBERO_IRB_XDP_H
