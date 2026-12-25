#ifndef SRV6_HEADEND_UTILS_H
#define SRV6_HEADEND_UTILS_H

#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <linux/in6.h>
#include <bpf/bpf_endian.h>
#include "core/xdp_prog.h"

// ========================================================================
// IPv6 Header Builder
// ========================================================================

// Write a 20-bit flow label (host order) into an IPv6 header's flow_lbl
// bytes. Label 0 keeps the header's "no label" state. Note flow_lbl[0]'s
// high nibble is the low half of the Traffic Class, which this helper
// zeroes -- fine for freshly built outer headers (TC is 0 anyway), but do
// not call it on a header whose Traffic Class must survive.
static __always_inline void ipv6_set_flow_label(struct ipv6hdr *ip6h, __u32 label)
{
    ip6h->flow_lbl[0] = (label >> 16) & 0x0F;
    ip6h->flow_lbl[1] = (label >> 8) & 0xFF;
    ip6h->flow_lbl[2] = label & 0xFF;
}

// Build outer IPv6 header for SRv6 encapsulation/insertion.
// Sets version=6, traffic class=0, hop limit=64. flow_label carries the
// inner flow's hash (RFC 6437) so the underlay's ECMP can spread flows that
// share this PE pair's outer {src, dst}; 0 means unlabeled.
static __always_inline void build_outer_ipv6(
    struct ipv6hdr *ip6h,
    __u8 nexthdr,
    __u16 payload_len,
    const void *src_addr,
    const void *dst_addr,
    __u32 flow_label)
{
    ip6h->version = 6;
    ip6h->priority = 0;
    ipv6_set_flow_label(ip6h, flow_label);
    ip6h->payload_len = bpf_htons(payload_len);
    ip6h->nexthdr = nexthdr;
    ip6h->hop_limit = 64;
    __builtin_memcpy(&ip6h->saddr, src_addr, sizeof(struct in6_addr));
    __builtin_memcpy(&ip6h->daddr, dst_addr, sizeof(struct in6_addr));
}

// ========================================================================
// VLAN Tag Save/Restore Helpers
// ========================================================================

// Save VLAN tag(s) between Ethernet header and L3 header.
// saved_vlan must be __u32[2] (8 bytes for up to QinQ).
static __always_inline void save_vlan_tags(
    __u32 *saved_vlan,
    void *eth,
    void *data_end,
    __u16 l3_offset)
{
    saved_vlan[0] = 0;
    saved_vlan[1] = 0;
    if (l3_offset > ETH_HLEN) {
        // Prove l3_offset bytes from eth are accessible (covers VLAN area).
        // Using eth-based check so the verifier extends eth's range to l3_offset,
        // preventing "invalid access to packet" when compiler collapses vlan_ptr to eth+14.
        if (eth + l3_offset > data_end)
            return;
        void *vlan_ptr = eth + ETH_HLEN;
        __builtin_memcpy(&saved_vlan[0], vlan_ptr, 4);
        if (l3_offset > ETH_HLEN + 4)
            __builtin_memcpy(&saved_vlan[1], vlan_ptr + 4, 4);
    }
}

// Restore VLAN tag(s) after Ethernet header.
// Returns 0 on success, -1 on bounds failure.
static __always_inline int restore_vlan_tags(
    __u32 *saved_vlan,
    void *eth,
    void *data_end,
    __u16 l3_offset)
{
    if (l3_offset > ETH_HLEN) {
        if (eth + l3_offset > data_end) return -1;
        void *vlan_ptr = eth + ETH_HLEN;
        __builtin_memcpy(vlan_ptr, &saved_vlan[0], 4);
        if (l3_offset > ETH_HLEN + 4)
            __builtin_memcpy(vlan_ptr + 4, &saved_vlan[1], 4);
    }
    return 0;
}

// ========================================================================
// Segment Copy Utilities
// ========================================================================

// Bound idx, which the caller tested already, again in the register that
// indexes segments. clang may test one copy of idx and index with another it
// reloads from the stack, and the 6.6 verifier does not carry a bound from
// one copy to another (no scalar ID on spill; later kernels assign one).
// Never taken: the caller's test returned.
static __always_inline __u64 bound_segment_index(__u64 idx)
{
    asm volatile("if %[idx] < %[max] goto +1\n\t%[idx] = 0"
                 : [idx] "+r"(idx)
                 : [max] "i"(MAX_SEGMENTS));
    return idx;
}

// Copy segments to SRH in reverse order (RFC 8754)
// Input: [S1, S2, S3] -> SRH storage: [S3, S2, S1]
// Returns 0 on success, -1 on failure
static __always_inline int copy_segments_to_srh(
    void *srh_segments,
    void *data_end,
    __u8 segments[MAX_SEGMENTS][16],
    __u8 num_segments)
{
    // Validate segment count
    if (num_segments < 1 || num_segments > MAX_SEGMENTS)
        return -1;

    // Copy segments in reverse order using unrolled loop
    // Per-iteration bounds check required for BPF verifier
    #pragma unroll
    for (__u8 i = 0; i < MAX_SEGMENTS; i++) {
        if (i < num_segments) {
            void *dst = srh_segments + (i * 16);
            // BPF verifier requires per-iteration boundary check
            if (dst + 16 > data_end)
                return -1;
            __u64 idx = bound_segment_index(num_segments - 1 - i);
            __builtin_memcpy(dst, &segments[idx], 16);
        }
    }
    return 0;
}

// Copy segments to SRH in reverse order, omitting segments[0] (Reduced SRH)
// For H.Encaps.Red: segments[0] is already in IPv6 DA, copy segments[1..N-1] reversed
// Input: [S1, S2, S3] -> SRH storage: [S3, S2] (S1 omitted)
// num_segments must be >= 2 (caller ensures this)
static __always_inline int copy_segments_to_srh_reduced(
    void *srh_segments,
    void *data_end,
    __u8 segments[MAX_SEGMENTS][16],
    __u8 num_segments)
{
    if (num_segments < 2 || num_segments > MAX_SEGMENTS)
        return -1;

    __u8 reduced_count = num_segments - 1;

    #pragma unroll
    for (__u8 i = 0; i < MAX_SEGMENTS; i++) {
        if (i < reduced_count) {
            void *dst = srh_segments + (i * 16);
            if (dst + 16 > data_end)
                return -1;
            __u64 idx = num_segments - 1 - i;
            if (idx >= MAX_SEGMENTS)
                return -1;
            __builtin_memcpy(dst, &segments[bound_segment_index(idx)], 16);
        }
    }
    return 0;
}

// Copy a specific segment by index from SRH to destination
// Used by process_end to update DA with segments[new_sl]
// Returns 0 on success, -1 on failure
static __always_inline int copy_segment_by_index(
    void *dst,
    void *seg_base,
    void *data_end,
    __u8 index)
{
    // Validate index (0-9 for MAX_SEGMENTS=10)
    if (index >= MAX_SEGMENTS)
        return -1;

    // Boundary check: need to access seg_base + (index+1)*16
    if (seg_base + ((index + 1) * 16) > data_end)
        return -1;

    // Copy the segment at the specified index
    __builtin_memcpy(dst, seg_base + (index * 16), 16);
    return 0;
}

#endif // SRV6_HEADEND_UTILS_H
