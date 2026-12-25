#ifndef IP_HOP_H
#define IP_HOP_H

// The lifetime of an IP packet this node forwards: the IPv4 TTL and the IPv6
// Hop Limit. A packet that leaves by an XDP redirect, or by tc after a
// hand-over, never passes the kernel's forwarding path, so whatever this
// node owes the packet's lifetime it has to spend here, as a router does
// (RFC 791, RFC 8200, RFC 8986). A packet handed to the kernel with
// XDP_PASS is forwarded by the kernel, which spends the hop itself.

#include <linux/types.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_endian.h>

// Set the TTL of iph to ttl and update the header checksum incrementally
// (RFC 1624 Eq. 3), for a decrement as for a give-back.
static __always_inline void ipv4_ttl_set(struct iphdr *iph, __u8 ttl)
{
    __u16 old_w = ((__u16)iph->ttl << 8) | iph->protocol;
    __u16 new_w = ((__u16)ttl << 8) | iph->protocol;
    __u32 sum = (~bpf_ntohs(iph->check) & 0xffff) + (~old_w & 0xffff) + new_w;
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    iph->check = bpf_htons((__u16)(~sum & 0xffff));
    iph->ttl = ttl;
}

// Spend one hop of the lifetime of the IPv4 packet iph. Returns -1, leaving
// the packet alone, when the TTL is 1 or less: forwarding it would expire it.
static __always_inline int ipv4_spend_hop(struct iphdr *iph)
{
    __u8 ttl = iph->ttl;
    if (ttl <= 1)
        return -1;
    ipv4_ttl_set(iph, ttl - 1);
    return 0;
}

// As ipv4_spend_hop, for the IPv6 packet ip6h.
static __always_inline int ipv6_spend_hop(struct ipv6hdr *ip6h)
{
    if (ip6h->hop_limit <= 1)
        return -1;
    ip6h->hop_limit--;
    return 0;
}

#endif // IP_HOP_H
