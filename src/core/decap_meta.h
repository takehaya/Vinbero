#ifndef DECAP_META_H
#define DECAP_META_H

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "core/xdp_meta.h"

// The hand-over of a packet whose next hop has no neighbour entry, from the
// XDP program to the tc ingress program of the same port. Three lookups hand
// a packet over this way (the kind byte picks tc's counter; the GTP-U one
// shares the decap kind): the inner lookup after a decap into a VRF,
// described below; the lookup of a configured adjacency (uA, End.X(REP),
// End.X-family USD, End.DX4 and End.DX6 with a nexthop, and End.X too when
// the adjacency is link-local, which bpf_fib_lookup never resolves), which
// the kernel would not repeat either: given the packet, it routes by the
// destination address, not via the adjacency
// (endpoint/srv6_endpoint_core.h, endpoint_adj_hand_over); and the lookup of
// the GTP-U header End.M.GTP4.E and End.M.GTP6.E build towards the gNB, whose
// IPv4 packet the kernel would drop as a martian when its source is an
// address of this node (endpoint/srv6_gtp_encap.h, gtp_e_fib_action, kind
// DECAP).
//
// After End.DT4/DT6/DT46 (or a plugin's L3 decap) looked the inner packet up
// in a VRF and the lookup answered BPF_FIB_LKUP_RET_NO_NEIGH, the XDP program
// cannot send it: it has no MAC for the next hop. The kernel would resolve
// the neighbour if it saw the packet, but passing it up on the ingress port
// would route it in that port's table, not the VRF's. So the XDP program
// writes the lookup's own answer (egress device and next hop) as metadata and
// passes the packet; the tc ingress program hands it to bpf_redirect_neigh,
// which creates the neighbour if it is missing, queues the packet, solicits,
// and sends it once resolved. The packet never enters the port's own IP stack.
//
// The tc program acts on this metadata only because this XDP program
// replaces the metadata a frame arrives with by 4 bytes of its own,
// including a length generic XDP and a veth's skb path keep from the skb
// (vinbero_main, core/xdp_meta.h), and a plugin may not write any after that
// (bpf_xdp_adjust_meta is a forbidden helper). A frame
// another tc program redirects in with BPF_F_INGRESS keeps the metadata it has:
// only a privileged program can, and it could call bpf_redirect_neigh itself.
// The tc program clears the marker of a hand-over it takes before it sends
// the packet on (tc_clear_decap_meta): the metadata can stay with the skb,
// and the generic XDP program of a veth peer it lands on does not run on a
// packet tc redirected (the kernel skips a redirected skb), so that peer's
// tc program would take the hand-over again.

// "VNDH". At bytes 4-7, where the BUM metadata (bum_meta.h, 8 bytes, read as
// one __u64 whose upper half is its marker) keeps its own, so neither reader
// takes the other's metadata.
#define DECAP_META_MARKER 0x564E4448

// Which lookup wrote the hand-over. It only picks tc's counter: tc trusts
// the hand-over on the marker alone, as above.
#define DECAP_META_KIND_DECAP 1
#define DECAP_META_KIND_ADJ   2
// A redirect to a device that takes no XDP redirect (core/xdp_redirect.h):
// tc sends the frame, as it is, with bpf_redirect to ifindex; nh is unused.
#define DECAP_META_KIND_REDIRECT 3
// A flood after End.DT2M that must leave out the ports of some Ethernet
// Segments (l2vpn/es_filter.h): ifindex holds the bridge domain, nh.ipv6_nh
// the sending PE's address, tags the frame's own VLAN tags. tc sends one
// copy to each port of the BD the segments' verdicts leave in.
#define DECAP_META_KIND_ES_FLOOD 4

// The most VLAN tags of a frame that the hand-over of a redirect tells
// apart (core/xdp_redirect.h); a frame with more counts as this many.
#define DECAP_META_MAX_TAGS 4
// decap_meta.tags of a frame sent on as it arrived (an L2 frame of a known
// local unicast): tc keeps what is in skb->vlan_tci.
#define DECAP_META_TAGS_KEEP 0xff

struct decap_meta {
    __u32 ifindex;               // egress device the lookup chose
    __u32 marker;                // DECAP_META_MARKER
    struct bpf_redir_neigh nh;   // next hop the lookup chose
    __u8 kind;                   // DECAP_META_KIND_*
    __u8 tags;                   // KIND_REDIRECT: the frame's own VLAN tags, or DECAP_META_TAGS_KEEP
    __u8 pad[2];
};

// 32 bytes is the most metadata XDP allows (xdp_metalen_invalid).
_Static_assert(sizeof(struct decap_meta) == 32, "decap_meta must be 32 bytes");

// XDP: write the hand-over of kind (DECAP_META_KIND_*) for the lookup p,
// whose egress is p->ifindex and whose next hop is p->ipv4_dst or
// p->ipv6_dst (p->family: the kernel turns an IPv4 lookup into AF_INET6 for
// an IPv6 gateway). Returns whether it was written; a driver may give no
// room for metadata. tags is the frame's own VLAN tags (DECAP_META_KIND_REDIRECT;
// 0 for the others). Packet pointers are invalid afterwards.
static __always_inline bool xdp_write_decap_meta(struct xdp_md *ctx, const struct bpf_fib_lookup *p,
                                                 __u8 kind, __u8 tags)
{
    if (xdp_meta_set_len(ctx, (int)sizeof(struct decap_meta)) != 0)
        return false;
    void *data = (void *)(long)ctx->data;
    struct decap_meta *m = (void *)(long)ctx->data_meta;
    if ((void *)(m + 1) > data)
        return false;
    __builtin_memset(m, 0, sizeof(*m));
    m->ifindex = p->ifindex;
    m->marker = DECAP_META_MARKER;
    m->kind = kind;
    m->tags = tags;
    m->nh.nh_family = p->family;
    if (p->family == AF_INET6)
        __builtin_memcpy(m->nh.ipv6_nh, p->ipv6_dst, sizeof(m->nh.ipv6_nh));
    else
        m->nh.ipv4_nh = p->ipv4_dst;
    return true;
}

// tc: read the hand-over: metadata at least this long with the marker. The
// BUM metadata (8 bytes) is too short to be taken for it, and none comes from
// outside the XDP program.
static __always_inline bool tc_read_decap_meta(struct __sk_buff *skb, struct decap_meta *out)
{
    void *data = (void *)(long)skb->data;
    struct decap_meta *m = (void *)(long)skb->data_meta;
    if ((void *)(m + 1) > data)
        return false;
    if (m->marker != DECAP_META_MARKER)
        return false;
    __builtin_memcpy(out, m, sizeof(*out));
    return true;
}

// tc: clear the marker of the hand-over tc_read_decap_meta read, before the
// packet is sent on (see above). Packet pointers are valid afterwards.
static __always_inline void tc_clear_decap_meta(struct __sk_buff *skb)
{
    void *data = (void *)(long)skb->data;
    struct decap_meta *m = (void *)(long)skb->data_meta;
    if ((void *)(m + 1) > data)
        return;
    m->marker = 0;
}

#endif // DECAP_META_H
