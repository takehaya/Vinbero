#ifndef SRV6_FIB_H
#define SRV6_FIB_H

#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_helpers.h>

#include "core/xdp_prog.h"
#include "core/xdp_stats.h"
#include "core/xdp_redirect.h"
#include "core/ip_hop.h"

// FIB lookup result codes
#define FIB_RESULT_REDIRECT  0   // Success, redirect to ifindex
#define FIB_RESULT_DROP     -1   // Drop packet (blackhole/unreachable)
#define FIB_RESULT_PASS     -2   // Pass to kernel stack
// The route resolved but its neighbour is not (yet) known. Callers that
// treat every non-redirect as a failure must still hand this one to the
// kernel: XDP dropping it means nothing ever emits the Neighbor
// Solicitation, so the flow stays black-holed instead of recovering.
// Callers that lump it in with FIB_RESULT_PASS keep their old behaviour
// for free, because it stays a negative "not redirected" code.
#define FIB_RESULT_NO_NEIGH -3

#define SRV6_FIB_MAIN_TABLE 254 // RT_TABLE_MAIN

// Whether the kernel's bpf_fib_lookup accepts BPF_FIB_LOOKUP_TBID. The
// daemon sets it at load from bpf.ProbeFibLookupTBID (or the
// internal.bpf.fib_lookup_tbid override). Without it every lookup is the
// ingress-device one, and the daemon does not close the VRF tables.
const volatile __u8 fib_lookup_tbid = 1;

// internal.bpf.fib_lookup_global: 0 ("rules") runs every vrf 0 lookup as
// the full lookup (flags 0, ip rules included); 1 ("auto") lets the daemon
// switch each address family to a direct lookup (BPF_FIB_LOOKUP_DIRECT)
// while that gives the full lookup's answer (pkg/fibmode). Set at load.
const volatile __u8 fib_lookup_global_auto = 0;

// What the daemon decided for the vrf 0 lookups of each family: 1 runs them
// as a direct lookup, 0 as the full lookup. Zero (the state of a new map, and
// what the daemon writes whenever it cannot tell) is the full lookup.
struct fib_global_mode {
    __u8 v4;
    __u8 v6;
    __u8 pad[2];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct fib_global_mode);
    __uint(max_entries, 1);
} fib_global_mode_map SEC(".maps");

// The host routes of the kernel's local table (table 255), by family: the
// node's own addresses, broadcast and anycast addresses. A destination
// listed here takes the full lookup even in the direct mode, because the
// full lookup reads the local table first and stops at these routes, which a
// direct lookup in the main or VRF table would not see. The daemon keeps the
// maps in step with the table and turns the family's direct mode off when
// the table holds a route these maps cannot express.
#define FIB_LOCAL_MAX_ENTRIES 8192

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __be32);
    __type(value, __u8);
    __uint(max_entries, FIB_LOCAL_MAX_ENTRIES);
} fib_local_v4_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct in6_addr);
    __type(value, __u8);
    __uint(max_entries, FIB_LOCAL_MAX_ENTRIES);
} fib_local_v6_map SEC(".maps");

// The flags for a vrf 0 lookup of dst (params->ipv4_dst or ipv6_dst, on the
// stack): 0 for the full lookup, or BPF_FIB_LOOKUP_DIRECT. A direct lookup
// without a table ID reads one table: the VRF table when the lookup's device
// is a VRF device or a port enslaved to one, the main table otherwise. The
// daemon enables it for a family only while the ip rules of the namespace,
// the local table, the IPv4 default table and the VRF tables are such that
// the full lookup of any destination not in the local table ends in that
// same table with the same answer (docs/design/ja/vrf.md). The rest of the
// local table is checked here: 127.0.0.0/8 and ff00::/8, the prefixes the
// kernel itself puts there, and the host routes in fib_local_v4/v6_map.
static __always_inline __u32 srv6_fib_global_flags(__u8 family, const void *dst)
{
    if (!fib_lookup_global_auto)
        return 0;
    __u32 key = 0;
    struct fib_global_mode *mode = bpf_map_lookup_elem(&fib_global_mode_map, &key);
    if (!mode)
        return 0;
    if (family == AF_INET6) {
        if (!mode->v6 || *(const __u8 *)dst == 0xff)
            return 0;
        if (bpf_map_lookup_elem(&fib_local_v6_map, dst))
            return 0;
    } else {
        if (!mode->v4 || *(const __u8 *)dst == 127)
            return 0;
        if (bpf_map_lookup_elem(&fib_local_v4_map, dst))
            return 0;
    }
    return BPF_FIB_LOOKUP_DIRECT;
}

// A lookup device known to be a VRF device carries this bit (ifindexes are
// positive ints, so it never names a device). The control plane sets the
// aux entry's l3vrf.vrf_device for a SID it binds to a VRF device (End.T,
// End.DT4/DT6/DT46, uT, End.T(REPLACE)), and aux_vrf_or_ingress_ifindex
// adds the bit; a plugin's decapsulation grant always names a VRF device
// (resolve_decap_vrf). A tagged ifindex never equals ctx->ingress_ifindex,
// so the paths that tell a VRF-bound lookup from an ingress one by that
// comparison keep working.
#define SRV6_FIB_VRF_DEV 0x80000000u

// The device a lookup on ifindex runs on: ifindex without SRV6_FIB_VRF_DEV.
static __always_inline __u32 srv6_fib_dev(__u32 ifindex)
{
    return ifindex & ~SRV6_FIB_VRF_DEV;
}

// The flags for an XDP lookup of a forwarded or decapsulated packet on
// ifindex. On a VRF device (SRV6_FIB_VRF_DEV) the lookup reads the VRF's
// table and nothing else: BPF_FIB_LOOKUP_DIRECT without a table ID makes
// the kernel read the table of the device's l3mdev (l3mdev_fib_table_rcu in
// bpf_ipv4_fib_lookup and bpf_ipv6_fib_lookup) and walk no ip rule, so
// neither a missing l3mdev rule, nor a rule before it, nor an open VRF
// table takes the packet to another table. Every other lookup, on the
// ingress port or on a SID's device that is not a VRF device, keeps
// srv6_fib_global_flags.
static __always_inline __u32 srv6_fib_dev_flags(__u32 ifindex, __u8 family, const void *dst)
{
    if (ifindex & SRV6_FIB_VRF_DEV)
        return BPF_FIB_LOOKUP_DIRECT;
    return srv6_fib_global_flags(family, dst);
}

// Fill zeroed params for the IPv6 FIB lookup the data plane makes and return
// the flags to run it with. Family, the device the lookup runs on, source and
// destination are set; L4 stays 0, and so does flowinfo, which a caller that
// forwards a packet sets to the packet's flow label (ipv6_flow_label) so the
// kernel's multipath hash spreads the flows of one address pair: the transit
// lookups (srv6_fib_lookup_v6_core, the uSID shift), the encapsulations'
// outer lookups (srv6_fib_lookup_encap) and the decapsulated packet's lookup.
// IRB's VRF lookup (irb_fib_lookup_v6), which picks a bridge domain's SVI and
// host, still passes 0.
// A BUM copy's lookup and the control plane's uplink probe keep it 0, so they
// keep agreeing (srv6_fib_lookup_outer). vrf_id is the ingress VRF of
// the packet whose outer header is looked up, 0 for every lookup that is not
// an encapsulation's outer header.
//
// vrf_id 0 runs the lookup on the device as an ingress lookup, ip rules
// included, or as the direct lookup that gives the same answer
// (srv6_fib_global_flags). A non-zero vrf_id (a tenant AC's encapsulation) looks the outer
// header up in the main table directly (BPF_FIB_LOOKUP_DIRECT |
// BPF_FIB_LOOKUP_TBID): the outer header is underlay traffic, and on a port
// enslaved to a VRF device the l3mdev rule would take the lookup to the
// tenant's table, which ends in an unreachable default and may hold a tenant
// route that covers the SID. That lookup does not consult ip rules. On a
// kernel without BPF_FIB_LOOKUP_TBID (fib_lookup_tbid 0) a tenant packet takes
// the ingress-device lookup too, and the VRF tables are left open.
//
// Every IPv6 lookup of a next hop goes through here (the headend's check of
// an expiring packet, headend_expired, makes the kernel's own lookup
// instead): the XDP path (srv6_fib_lookup_v6_core,
// which takes its flags from srv6_fib_dev_flags, and srv6_fib_lookup_outer),
// the BUM copies of both paths and the control plane's uplink probe
// (bum_uplink_probe), so a change to the inputs reaches each of them. A BUM
// copy is an encapsulation too: it passes its source AC's vrf_id (the front
// door's, as the unicast encapsulations do), and the probe passes the one
// the control plane reads for the AC, so the two keep agreeing.
// End.X adjacency resolution does not: it looks up the configured next hop
// with the exposed inner source (endpoint_resolve_adjacency), and takes its
// flags from srv6_fib_global_flags itself.
static __always_inline __u32 srv6_fib_v6_params_set(
    struct bpf_fib_lookup *params,
    const void *src,
    const void *dst,
    __u32 ifindex,
    __u32 vrf_id)
{
    params->family = AF_INET6;
    params->ifindex = ifindex;
    __builtin_memcpy(params->ipv6_src, src, sizeof(params->ipv6_src));
    __builtin_memcpy(params->ipv6_dst, dst, sizeof(params->ipv6_dst));
    if (vrf_id == 0 || !fib_lookup_tbid)
        return srv6_fib_global_flags(AF_INET6, params->ipv6_dst);
    params->tbid = SRV6_FIB_MAIN_TABLE;
    return BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID;
}

// Run the IPv6 FIB lookup on params set by srv6_fib_v6_params_set.
static __always_inline int srv6_fib_lookup_v6_params(
    void *ctx,
    struct bpf_fib_lookup *params,
    const void *src,
    const void *dst,
    __u32 ifindex,
    __u32 vrf_id)
{
    __u32 flags = srv6_fib_v6_params_set(params, src, dst, ifindex, vrf_id);
    return bpf_fib_lookup(ctx, params, sizeof(*params), flags);
}

// Map an IPv6 bpf_fib_lookup return value to a FIB_RESULT_* code. On
// success the Ethernet addresses are rewritten and out_ifindex is set.
static __always_inline int srv6_fib_v6_result(
    int ret,
    struct bpf_fib_lookup *fib_params,
    struct ethhdr *eth,
    __u32 *out_ifindex)
{
    switch (ret) {
    case BPF_FIB_LKUP_RET_SUCCESS:
        __builtin_memcpy(eth->h_dest, fib_params->dmac, ETH_ALEN);
        __builtin_memcpy(eth->h_source, fib_params->smac, ETH_ALEN);
        *out_ifindex = fib_params->ifindex;
        return FIB_RESULT_REDIRECT;

    case BPF_FIB_LKUP_RET_BLACKHOLE:
    case BPF_FIB_LKUP_RET_UNREACHABLE:
    case BPF_FIB_LKUP_RET_PROHIBIT:
        return FIB_RESULT_DROP;

    case BPF_FIB_LKUP_RET_NO_NEIGH:
        return FIB_RESULT_NO_NEIGH;

    default:
        return FIB_RESULT_PASS;
    }
}

// Core IPv6 FIB lookup with explicit dst address, update Ethernet header
// dst: FIB lookup destination (ip6h->daddr for normal, nexthop for End.X)
// ifindex: L3 device index for lookup: ctx->ingress_ifindex or the SID's
// device, with SRV6_FIB_VRF_DEV when it is a VRF device (srv6_fib_dev_flags)
// Returns: FIB_RESULT_REDIRECT (success), FIB_RESULT_DROP, or FIB_RESULT_PASS
// On success, eth header is updated and out_ifindex is set
static __always_inline int srv6_fib_lookup_v6_core(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ethhdr *eth,
    __u32 *out_ifindex,
    void *dst,
    __u32 ifindex)
{
    struct bpf_fib_lookup fib_params = { .flowinfo = ipv6_flow_label(ip6h) };
    srv6_fib_v6_params_set(&fib_params, &ip6h->saddr, dst, srv6_fib_dev(ifindex), 0);
    int ret = bpf_fib_lookup(ctx, &fib_params, sizeof(fib_params),
                             srv6_fib_dev_flags(ifindex, AF_INET6, fib_params.ipv6_dst));
    return srv6_fib_v6_result(ret, &fib_params, eth, out_ifindex);
}

// Perform IPv6 FIB lookup using ip6h->daddr as destination
static __always_inline int srv6_fib_lookup_and_update(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ethhdr *eth,
    __u32 *out_ifindex,
    __u32 ifindex)
{
    return srv6_fib_lookup_v6_core(ctx, ip6h, eth, out_ifindex, &ip6h->daddr, ifindex);
}

// The lookup for an encapsulation's new outer header (ip6h->daddr) on
// ifindex, the device the packet came in on (the source AC for a BUM copy),
// with flowinfo for the multipath hash. vrf_id is the packet's ingress VRF:
// see srv6_fib_v6_params_set. ctx is an xdp_md or an __sk_buff.
static __always_inline int srv6_fib_lookup_outer_flow(
    void *ctx,
    struct ipv6hdr *ip6h,
    struct ethhdr *eth,
    __u32 *out_ifindex,
    __u32 ifindex,
    __u32 vrf_id,
    __be32 flowinfo)
{
    struct bpf_fib_lookup fib_params = { .flowinfo = flowinfo };
    int ret = srv6_fib_lookup_v6_params(ctx, &fib_params, &ip6h->saddr, &ip6h->daddr, ifindex, vrf_id);
    return srv6_fib_v6_result(ret, &fib_params, eth, out_ifindex);
}

// srv6_fib_lookup_outer_flow with flowinfo 0, for a BUM copy: the control
// plane's uplink probe (bum_uplink_probe) makes the same lookup without a
// flow label and must pick the same uplink.
static __always_inline int srv6_fib_lookup_outer(
    void *ctx,
    struct ipv6hdr *ip6h,
    struct ethhdr *eth,
    __u32 *out_ifindex,
    __u32 ifindex,
    __u32 vrf_id)
{
    return srv6_fib_lookup_outer_flow(ctx, ip6h, eth, out_ifindex, ifindex, vrf_id, 0);
}

// The lookup for a headend's new outer header on the ingress device, with
// the outer header's flow label (the inner flow's hash, or the packet's own
// label for an insertion). vrf_id is the packet's ingress VRF
// (tailcall_ctx.vrf_id, passed down by the caller).
static __always_inline int srv6_fib_lookup_encap(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ethhdr *eth,
    __u32 *out_ifindex,
    __u32 vrf_id)
{
    return srv6_fib_lookup_outer_flow(ctx, ip6h, eth, out_ifindex, ctx->ingress_ifindex, vrf_id,
                                      ipv6_flow_label(ip6h));
}

// Convert FIB lookup result to XDP action (redirect/drop/pass)
static __always_inline int fib_result_to_xdp_action(struct xdp_md *ctx, int fib_result, __u32 ifindex)
{
    switch (fib_result) {
    case FIB_RESULT_REDIRECT:
        return xdp_redirect_dev(ctx, ifindex);
    case FIB_RESULT_DROP:
        return XDP_DROP;
    default:
        return XDP_PASS;
    }
}

// Convenience wrapper that performs FIB lookup and returns XDP action
static __always_inline int srv6_fib_redirect(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ethhdr *eth,
    __u32 ifindex)
{
    __u32 out_ifindex;
    int result = srv6_fib_lookup_and_update(ctx, ip6h, eth, &out_ifindex, ifindex);
    return fib_result_to_xdp_action(ctx, result, out_ifindex);
}

#define FIB_ENCAP_STRICT_DROP          0
#define FIB_ENCAP_ALLOW_NO_NEIGH_PASS  1
// The encap's DA is a SID of this node, which the caller runs next
// (endpoint_local_redispatch): build the packet, skip the lookup and
// return ENCAP_BUILT, which is no XDP action.
#define FIB_ENCAP_BUILD_ONLY           2
#define ENCAP_BUILT                    0x40

static __always_inline int fib_encap_result_to_xdp_action(
    struct xdp_md *ctx,
    int fib_result,
    __u32 ifindex,
    int allow_pass)
{
    switch (fib_result) {
    case FIB_RESULT_REDIRECT:
        return xdp_redirect_dev(ctx, ifindex);
    case FIB_RESULT_DROP:
        return xdp_drop_ctx(ctx, STATS_ENCAP_FIB_DROP);
    case FIB_RESULT_NO_NEIGH:
        if (allow_pass == FIB_ENCAP_STRICT_DROP)
            return xdp_drop_ctx(ctx, STATS_ENCAP_FIB_DROP);
        STATS_INC(STATS_ENCAP_NO_NEIGH_PASS, ctx->data_end - ctx->data);
        return XDP_PASS;
    default:
        return allow_pass == FIB_ENCAP_ALLOW_NO_NEIGH_PASS
                   ? XDP_PASS
                   : xdp_drop_ctx(ctx, STATS_ENCAP_FIB_DROP);
    }
}

// fib_encap_result_to_xdp_action for a packet forwarded with the Ethernet
// header it arrived with, its L3 header at l3_off: a redirect pops the
// ingress VLAN tags first (xdp_redirect_dev_l3), while XDP_PASS keeps them.
static __always_inline int fib_encap_result_to_xdp_action_l3(
    struct xdp_md *ctx,
    int fib_result,
    __u32 ifindex,
    int allow_pass,
    __u16 l3_off)
{
    if (fib_result == FIB_RESULT_REDIRECT)
        return xdp_redirect_dev_l3(ctx, ifindex, l3_off);
    return fib_encap_result_to_xdp_action(ctx, fib_result, ifindex, allow_pass);
}

// srv6_fib_redirect for a headend's outer header.
static __always_inline int srv6_fib_redirect_encap(
    struct xdp_md *ctx,
    struct ipv6hdr *ip6h,
    struct ethhdr *eth,
    __u32 vrf_id)
{
    __u32 out_ifindex;
    int result = srv6_fib_lookup_encap(ctx, ip6h, eth, &out_ifindex, vrf_id);
    return fib_encap_result_to_xdp_action(ctx, result, out_ifindex, FIB_ENCAP_ALLOW_NO_NEIGH_PASS);
}

// ========================================================================
// IPv4 FIB Lookup Helpers
// ========================================================================

// Run the IPv4 FIB lookup of iph on the device ifindex into zeroed params
// and return bpf_fib_lookup's result. ifindex: ctx->ingress_ifindex or the
// SID's device, with SRV6_FIB_VRF_DEV when it is a VRF device
// (srv6_fib_dev_flags).
static __always_inline int srv6_fib_lookup_v4_params(
    struct xdp_md *ctx,
    struct bpf_fib_lookup *params,
    struct iphdr *iph,
    __u32 ifindex)
{
    params->family = AF_INET;
    params->ifindex = srv6_fib_dev(ifindex);
    params->ipv4_src = iph->saddr;
    params->ipv4_dst = iph->daddr;
    return bpf_fib_lookup(ctx, params, sizeof(*params),
                          srv6_fib_dev_flags(ifindex, AF_INET, &params->ipv4_dst));
}

// Perform IPv4 FIB lookup and update Ethernet header
// ifindex: L3 device index for lookup: ctx->ingress_ifindex or the SID's
// device, with SRV6_FIB_VRF_DEV when it is a VRF device (srv6_fib_dev_flags)
static __always_inline int srv6_fib_lookup_and_update_v4(
    struct xdp_md *ctx,
    struct iphdr *iph,
    struct ethhdr *eth,
    __u32 *out_ifindex,
    __u32 ifindex)
{
    struct bpf_fib_lookup fib_params = {};
    int ret = srv6_fib_lookup_v4_params(ctx, &fib_params, iph, ifindex);

    switch (ret) {
    case BPF_FIB_LKUP_RET_SUCCESS:
        __builtin_memcpy(eth->h_dest, fib_params.dmac, ETH_ALEN);
        __builtin_memcpy(eth->h_source, fib_params.smac, ETH_ALEN);
        *out_ifindex = fib_params.ifindex;
        return FIB_RESULT_REDIRECT;

    case BPF_FIB_LKUP_RET_BLACKHOLE:
    case BPF_FIB_LKUP_RET_UNREACHABLE:
    case BPF_FIB_LKUP_RET_PROHIBIT:
        return FIB_RESULT_DROP;

    default:
        // BPF_FIB_LKUP_RET_NOT_FWDED, etc.
        return FIB_RESULT_PASS;
    }
}

// Convenience wrapper for IPv4 that performs FIB lookup and returns XDP action
static __always_inline int srv6_fib_redirect_v4(
    struct xdp_md *ctx,
    struct iphdr *iph,
    struct ethhdr *eth,
    __u32 ifindex)
{
    __u32 out_ifindex;
    int result = srv6_fib_lookup_and_update_v4(ctx, iph, eth, &out_ifindex, ifindex);
    return fib_result_to_xdp_action(ctx, result, out_ifindex);
}


// A packet that Vinbero leaves as it arrived, offered to the kernel: XDP_PASS
// when the kernel would not forward it, and a drop counted as drop_stat when
// it would (a resolved route, an unresolved neighbour, or one too big for
// the path), for the caller cannot have meant it to leave as it is. The
// kernel keeps an address of this node, a route with a lightweight tunnel
// of its own (seg6local, seg6 encap: BPF_FIB_LKUP_RET_UNSUPP_LWT), a port
// that does not forward, and a destination it refuses (no route, a
// blackhole). The lookup is the one the kernel makes for the packet on its
// ingress port, ip rules and a VRF port's l3mdev table included. is_v4
// names the family of the header at l3_offset.
//
// __noinline keeps the lookup's parameters off the caller's stack; unused
// spares the SDK's plugins, which include this header, an unused-function
// error.
static __noinline __attribute__((unused)) int srv6_fib_kernel_verdict(struct xdp_md *ctx, __u32 l3_offset, __u32 is_v4,
                                              enum stats_counter drop_stat)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct bpf_fib_lookup p = {};
    __u32 flags;

    if (l3_offset > 22)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    if (is_v4) {
        struct iphdr *iph = data + l3_offset;
        if ((void *)(iph + 1) > data_end)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        p.family = AF_INET;
        p.ipv4_src = iph->saddr;
        p.ipv4_dst = iph->daddr;
        flags = srv6_fib_global_flags(AF_INET, &p.ipv4_dst);
    } else {
        struct ipv6hdr *ip6h = data + l3_offset;
        if ((void *)(ip6h + 1) > data_end)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        p.family = AF_INET6;
        __builtin_memcpy(p.ipv6_src, &ip6h->saddr, sizeof(p.ipv6_src));
        __builtin_memcpy(p.ipv6_dst, &ip6h->daddr, sizeof(p.ipv6_dst));
        flags = srv6_fib_global_flags(AF_INET6, p.ipv6_dst);
    }
    p.ifindex = ctx->ingress_ifindex;

    int ret = bpf_fib_lookup(ctx, &p, sizeof(p), flags);
    if (ret == BPF_FIB_LKUP_RET_SUCCESS || ret == BPF_FIB_LKUP_RET_NO_NEIGH ||
        ret == BPF_FIB_LKUP_RET_FRAG_NEEDED)
        return xdp_drop_ctx(ctx, drop_stat);
    return XDP_PASS;
}

// A packet that a SID of this node does not process and leaves as it
// arrived: a drop counted as drop_stat when it looks like a bounce, and
// XDP_PASS otherwise. It looks like a bounce when it is untagged, and the
// port's route sends it out of the port it came in on with its two MAC
// addresses swapped, back to the node whose route led here.
//
// The kernel gets every other one, since a lookup on the port cannot tell
// where it ends. The SID can be an address in the VRF of a VLAN device or of
// the bridge above the port, and the kernel then processes the packet; or
// the route leads to the node that owns the SID. A loop of tagged packets, or
// one through another interface, is therefore not stopped here: it ends with
// the Hop Limit.
//
// Two devices above the port do not show in the frame: a VLAN device whose
// tag the NIC removed before XDP, and a device with the port's own MAC
// address (ipvlan, macvlan in passthru mode). A SID that one of them owns in
// another VRF needs a port's route that does not lead back, for example a
// blackhole route for the locator.
//
// __noinline and unused: see srv6_fib_kernel_verdict.
static __noinline __attribute__((unused)) int srv6_fib_bounce_verdict(struct xdp_md *ctx,
                                              enum stats_counter drop_stat)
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
        return xdp_drop_ctx(ctx, drop_stat);
    return XDP_PASS;
}

#endif // SRV6_FIB_H
