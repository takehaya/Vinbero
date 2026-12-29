#ifndef SRV6_ENCAPS_H
#define SRV6_ENCAPS_H

#include <linux/types.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "core/xdp_prog.h"
#include "core/xdp_map.h" // sr_policy_map, used by resolve_sr_policy (explicit, not include-order dependent)
#include "core/srv6_ecmp.h" // ecmp_flow_label (outer flow-label entropy)
#include "core/srv6.h"
#include "headend/srv6_headend_utils.h"
#include <linux/ip.h>
#include "core/srv6_fib.h"

// Mask the first bytes of a network-order 64-bit word.
static __always_inline __u64 fold_prefix_mask(__u64 len, int from)
{
    if (len <= from)
        return 0;
    if (len >= from + 8)
        return ~0ULL;
    return bpf_cpu_to_be64(~0ULL << ((from + 8 - len) * 8));
}

static __always_inline bool fold_same_block(const __u8 *a, const __u8 *b, __u64 block)
{
    #pragma unroll
    for (int i = 0; i < IPV6_ADDR_LEN; i += 8) {
        __u64 x, y;
        __builtin_memcpy(&x, a + i, 8);
        __builtin_memcpy(&y, b + i, 8);
        if ((x ^ y) & fold_prefix_mask(block, i))
            return false;
    }
    return true;
}

// This first comparison only rules out work. After the prepend we must
// check the block again in the copy, since the map element can be reused.
static __always_inline bool can_fold_service(const struct headend_entry *entry,
                                             const struct sr_policy_value *pol,
                                             __u8 n, __u8 off, __u8 kind, __u8 info)
{
    if (entry->num_segments != 1 || !entry->fold_slots || !off ||
        kind != entry->fold_csid_len || (info & 15) != entry->fold_slots >> 4)
        return false;
    if (!(kind & 0x80) && off + (entry->fold_slots & 15) * kind > IPV6_ADDR_LEN)
        return false;
    __u64 base = ((kind & 0x80 ? info >> 4 : n) - 1) & 255;
    // Keep the bound on the actual register used for the map access.
    barrier_var(base);
    if (base >= MAX_SEGMENTS - 1)
        return false;
    return fold_same_block(__builtin_assume_aligned(pol->segs[base], 4),
                           entry->segments[0], info & 15);
}

// REPLACE leaves the prefix free. NEXT and the argument of a full
// REPLACE SID leave the suffix free.
static __always_inline bool fold_space_free(const __u8 *addr, __u64 off, bool prefix)
{
    #pragma unroll
    for (int i = 0; i < IPV6_ADDR_LEN; i += 8) {
        __u64 word;
        __builtin_memcpy(&word, addr + i, 8);
        __u64 mask = fold_prefix_mask(off, i);
        if (word & (prefix ? mask : ~mask))
            return false;
    }
    return true;
}

// A stale boundary can leave a zero gap even when all the destination
// bytes are free. The packer never leaves an empty slot between hops.
static __always_inline bool fold_adjacent(const __u8 *last, __u64 off,
                                         __u64 width, bool replace)
{
    if (replace && off == IPV6_ADDR_LEN)
        return true; // the entire terminator is free
    __u64 prev = replace ? off : off - width;
    if (prev > IPV6_ADDR_LEN - 2)
        return false;
    if (last[prev] || last[prev + 1])
        return true;
    return width == 4 && prev <= IPV6_ADDR_LEN - 4 &&
           (last[prev + 2] || last[prev + 3]);
}

// The dispatcher has already selected the ECMP member. Both the
// transport and the service now live in this packet's private copy,
// including the full SID that supplies a REPLACE sequence's block.
// Never check for space in the hash and then copy from it again: a
// preallocated element can be recycled while we hold its address.
// A global subprogram lets the verifier check the fold just once across
// the VLAN branches and the different lengths of the unrolled copy.
__noinline int fold_service_sid(struct headend_entry *entry, __u64 idx,
                                __u64 off, __u64 kind, __u64 block_info)
{
    if (!entry || idx >= MAX_SEGMENTS - 1 || off > IPV6_ADDR_LEN ||
        entry->fold_csid_len != kind)
        return 0;
    __u64 width = kind & 0x7f;
    __u64 block = block_info & 15;
    __u64 slots = entry->fold_slots & 15;
    if ((width != 2 && width != 4) || !block || block != entry->fold_slots >> 4 || !slots)
        return 0;

    __u8 *service = entry->segments[idx + 1];
    __u8 *last = entry->segments[idx];
    __u8 *base = last;
    __u64 size = slots * width;
    bool replace = kind & 0x80;
    if (replace) {
        __u64 start = (block_info >> 4) - 1;
        if (start >= MAX_SEGMENTS - 1 || start >= idx || slots != 1 || off < width || off % width)
            return 0;
        base = entry->segments[start];
        if (block + width >= IPV6_ADDR_LEN || !fold_space_free(base, block + width, false))
            return 0;
    } else if (off < block + width || off + size > IPV6_ADDR_LEN ||
               (off - block) % width) {
        return 0;
    }
    if (!fold_same_block(base, service, block) || !fold_adjacent(last, off, width, replace))
        return 0;
    if (!fold_space_free(last, off, replace))
        return 0;

    // REPLACE fills from K-1 down (off=16 for an empty terminator).
    // NEXT appends the entire suffix including any advertised argument.
    __u64 dst = replace ? off - width : off;

    // The bounds above keep both offsets inside the address. Mask the
    // indexes too so 6.1 can see the bound after variable arithmetic.
    // Compare the slot count, not a byte count: the verifier knows that
    // slots * 4 is a multiple of 4, but still follows 4 < size < 7, where
    // no value is left. Linux 6.17 logs that as a "verifier bug" warning.
    // NEXT starts at byte 3 or later, which leaves room for six slots.
    #pragma unroll
    for (int s = 0; s < 6; s++) {
        if (s < slots) {
            __u64 at = s * width;
            last[(dst + at) & 15] = service[(block + at) & 15];
            last[(dst + at + 1) & 15] = service[(block + at + 1) & 15];
            if (width == 4) {
                last[(dst + at + 2) & 15] = service[(block + at + 2) & 15];
                last[(dst + at + 3) & 15] = service[(block + at + 3) & 15];
            }
        }
    }
    return 1;
}

// Private to the built-in headend. The SDK continues to declare only
// the original hash, whose reserved last slot holds the marker.
struct sr_policy_key {
    __u32 prefixlen;
    __u32 id;
};

#define SR_POLICY_LISTS 16
struct sr_policy_lists {
    struct sr_policy_value lists[SR_POLICY_LISTS];
    __u32 cutoff[SR_POLICY_LISTS - 1];
    __u32 count;
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct sr_policy_key);
    __type(value, struct sr_policy_lists);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_RDONLY_PROG | BPF_F_NO_PREALLOC);
} sr_policy_lists_map SEC(".maps");

// Use the high and low bits together, independently of the VPN group's
// hash modulo. Count crossed boundaries without branching at every list.
// The writer pads unused boundaries with UINT32_MAX.
static __always_inline const struct sr_policy_value *policy_list(const struct sr_policy_lists *set)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read();
    __u64 hash = tctx ? tctx->flow_hash : 0;
    __u32 idx = 0;
    #pragma unroll
    for (int i = 0; i < SR_POLICY_LISTS - 1; i++) {
        __u64 diff = (__u64)set->cutoff[i] - hash;
        barrier_var(diff); // keep clang from emitting 15 conditional jumps
        idx += diff >> 63;
    }
    barrier_var(idx);
    return &set->lists[idx & (SR_POLICY_LISTS - 1)];
}

// The last slot is outside the transport list. Its serial is aligned
// at map offset 152. Read it once, even though the struct is packed.
static __always_inline __u64 policy_serial(const struct sr_policy_value *pol)
{
    return *(const volatile __u64 *)&pol->segs[MAX_SEGMENTS - 1][4];
}

static __always_inline void prepend_transport(struct headend_entry *entry,
                                               const struct sr_policy_value *pol,
                                               __u8 tlen, __u16 total)
{
    // Move the service SIDs up by tlen, highest index first, so each source
    // is read before a lower destination overwrites it; then write the
    // transport below them. Destination index k is constant per unrolled
    // iteration; the source index is a bounded variable (same idiom as
    // copy_segments_to_srh).
    #pragma unroll
    for (int k = MAX_SEGMENTS - 1; k >= 0; k--) {
        if (k >= tlen && k < total) {
            __u8 sidx = k - tlen;
            if (sidx < MAX_SEGMENTS)
                __builtin_memcpy(entry->segments[k], entry->segments[sidx], IPV6_ADDR_LEN);
        }
    }
    #pragma unroll
    for (__u8 k = 0; k < MAX_SEGMENTS; k++) {
        if (k < tlen)
            __builtin_memcpy(entry->segments[k], pol->segs[k], IPV6_ADDR_LEN);
    }
}

static __always_inline int compose_policy_list(struct xdp_md *ctx, struct headend_entry *entry,
                                                const struct sr_policy_value *list)
{
    // Trie nodes retire through RCU. Selection, transport and fold
    // metadata come from the same immutable publication.
    __u8 n = list->len;
    __u16 count = (__u16)n + entry->num_segments;
    if (!n || count > MAX_SEGMENTS)
        return 0;
    __u8 off = list->fold_off, kind = list->fold_kind_csid, info = list->fold_block_len;
    bool candidate = can_fold_service(entry, list, n, off, kind, info);
    prepend_transport(entry, list, n, count);
    if (candidate && fold_service_sid(entry, n - 1, off, kind, info))
        count = n;
    if (enable_stats && candidate)
        STATS_INC(count == n ? STATS_CSID_FOLD : STATS_CSID_FOLD_FALLBACK,
                  ctx->data_end - ctx->data);
    entry->num_segments = (__u8)count;
    entry->policy_id = 0;
    return 1;
}

// compose_sr_policy applies color-based SR Policy steering (RFC 9252 §8).
// When entry->policy_id is set and sr_policy_map has a transport list for
// it, it rewrites *entry in place into the effective entry whose segment
// list is the transport followed by the service, sharing a final container
// when possible. With no steering, a missing policy or too many segments it
// leaves entry unchanged so the route encaps to its bare service SID -- the
// fallback path. The transport is shared per policy in the map, so a policy
// change never rewrites this route's entry.
//
// entry is the per-CPU tail-call context's copy (&tctx->headend), which the
// dispatcher writes for every packet and nothing reads after this program,
// so composing there needs no full copy on the stack. A 208-byte copy made
// the deepest call chain of the H.Encaps programs 480 bytes, and kernels
// before 6.1.191 and 6.6.14 count a variable-offset read of that copy below
// its real offset (by the fixed part of the pointer alone), which pushed the
// chain past the verifier's 512-byte limit.
// This global subprogram verifies once across all three VLAN offsets.
// Return a scalar (1 for composition) as required by the 6.1 verifier.
__noinline int compose_sr_policy(struct xdp_md *ctx, struct headend_entry *entry)
{
    if (!entry)
        return 0;
    // A malformed service SID list (num_segments out of range) must not be
    // composed: with num_segments==0 the transport alone would form a valid
    // composed entry whose service SID is missing, and that bypasses the
    // caller's num_segments check. Leave the entry unchanged so
    // do_h_encaps_* validates the original count and DROPs it.
    if (entry->num_segments < 1 || entry->num_segments > MAX_SEGMENTS)
        return 0;
    __u32 pid = entry->policy_id;
    struct sr_policy_value *pol = bpf_map_lookup_elem(&sr_policy_map, &pid);
    if (!pol)
        return 0; // policy absent/withdrawn -> bare service SID
    if (pol->segs[MAX_SEGMENTS - 1][0]) {
        struct sr_policy_key key = { .prefixlen = 32, .id = pid };
        const struct sr_policy_lists *set = bpf_map_lookup_elem(&sr_policy_lists_map, &key);
        if (set)
            return compose_policy_list(ctx, entry, policy_list(set));
    }
    __u8 tlen = pol->len;
    __u16 total = (__u16)tlen + entry->num_segments;
    if (!tlen || total > MAX_SEGMENTS)
        return 0;

    // A classic End can have exactly the block and free bytes of a NEXT
    // container. Never apply an earlier publication's flavor to that SID.
    // Only candidates pay for checking the publication around the copy.
    __u64 serial = 0;
    bool candidate = can_fold_service(entry, pol, tlen, pol->fold_off,
                                      pol->fold_kind_csid, pol->fold_block_len);
    if (candidate) {
        serial = policy_serial(pol);
        if (serial) {
            struct sr_policy_value *src = bpf_map_lookup_elem(&sr_policy_map, &pid);
            if (src && policy_serial(src) == serial && src->len == tlen)
                pol = src;
            else
                serial = 0;
        }
    }
    __u8 off = pol->fold_off, kind = pol->fold_kind_csid, info = pol->fold_block_len;
    prepend_transport(entry, pol, tlen, total);
    if (serial) {
        const struct sr_policy_value *check = bpf_map_lookup_elem(&sr_policy_map, &pid);
        if (check && policy_serial(check) == serial &&
            fold_service_sid(entry, tlen - 1, off, kind, info))
            total = tlen;
    }
    if (enable_stats && candidate)
        STATS_INC(total == tlen ? STATS_CSID_FOLD : STATS_CSID_FOLD_FALLBACK,
                  ctx->data_end - ctx->data);
    entry->num_segments = (__u8)total;
    entry->policy_id = 0; // composed entry is terminal; never re-resolve
    return 1;
}

static __always_inline void resolve_sr_policy(struct xdp_md *ctx, struct headend_entry *entry)
{
    if (entry->policy_id)
        compose_sr_policy(ctx, entry);
}

// Unified H.Encaps / H.Encaps.Red core implementation (RFC 8986 Section 5.1)
//
// When reduced=false (H.Encaps):
//   Full SRH with N segments. segments_left = N-1, first_segment = N-1.
//
// When reduced=true (H.Encaps.Red):
//   N=1: No SRH, outer IPv6 nexthdr = inner_proto directly.
//   N>=2: Reduced SRH with N-1 entries (S1 omitted).
//         segments_left = N-1, first_segment = N-2.
//
// Returns: XDP action (XDP_REDIRECT, XDP_DROP, or XDP_PASS), or ENCAP_BUILT
// for allow_pass FIB_ENCAP_BUILD_ONLY
static __always_inline int do_h_encaps_impl(
    struct xdp_md *ctx,
    struct ethhdr *saved_eth,
    struct headend_entry *entry,
    __u8 inner_proto,
    __u16 inner_total_len,
    __u16 l3_offset,
    bool reduced,
    __u32 vrf_id,
    int allow_pass)
{
    bool no_srh = reduced && (entry->num_segments == 1);
    int srh_entries = 0;
    int srh_len = 0;

    if (!no_srh) {
        srh_entries = reduced ? entry->num_segments - 1 : entry->num_segments;
        if (srh_entries < 1 || srh_entries > MAX_SEGMENTS)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
        srh_len = 8 + (16 * srh_entries);
    }

    int new_headers_len = (int)sizeof(struct ipv6hdr) + srh_len;

    // Make room for new headers, reclaiming VLAN tag space
    int vlan_len = l3_offset - ETH_HLEN;
    if (bpf_xdp_adjust_head(ctx, -(new_headers_len - vlan_len)))
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *new_eth = data;
    CHECK_BOUND(new_eth, data_end, sizeof(*new_eth));

    struct ipv6hdr *outer_ip6h = (struct ipv6hdr *)(new_eth + 1);
    CHECK_BOUND(outer_ip6h, data_end, sizeof(*outer_ip6h));

    // Build outer IPv6 header. The flow label carries the dispatcher's
    // inner flow hash (0 for End.B6.Encaps, whose dispatch does not hash).
    build_outer_ipv6(outer_ip6h,
                     no_srh ? inner_proto : IPPROTO_ROUTING,
                     srh_len + inner_total_len,
                     entry->src_addr, &entry->segments[0],
                     headend_ctx_flow_label(0));

    // Build SRH (if present)
    if (!no_srh) {
        struct ipv6_sr_hdr *srh = (struct ipv6_sr_hdr *)(outer_ip6h + 1);
        CHECK_BOUND(srh, data_end, 8);
        CHECK_BOUND(srh, data_end, srh_len);

        srh->nexthdr = inner_proto;
        srh->hdrlen = (srh_len >> 3) - 1;
        srh->type = IPV6_SRCRT_TYPE_4;
        srh->segments_left = reduced ? srh_entries : srh_entries - 1;
        srh->first_segment = srh_entries - 1;
        srh->flags = 0;
        srh->tag = 0;

        void *srh_segments = (void *)srh + 8;
        int ret;
        if (reduced)
            ret = copy_segments_to_srh_reduced(srh_segments, data_end,
                                               entry->segments, entry->num_segments);
        else
            ret = copy_segments_to_srh(srh_segments, data_end,
                                       entry->segments, entry->num_segments);
        if (ret != 0)
            return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);
    }

    // Restore Ethernet header
    __builtin_memcpy(new_eth, saved_eth, sizeof(struct ethhdr));
    new_eth->h_proto = bpf_htons(ETH_P_IPV6);

    if (allow_pass == FIB_ENCAP_BUILD_ONLY)
        return ENCAP_BUILT;

    // FIB lookup and redirect
    __u32 ifindex;
    int fib_result = srv6_fib_lookup_encap(ctx, outer_ip6h, new_eth, &ifindex, vrf_id);
    return fib_encap_result_to_xdp_action(ctx, fib_result, ifindex, allow_pass);
}

// Args struct for noinline subprogram (BPF functions support max 5 register args)
struct h_encaps_args {
    __u8 inner_proto;
    bool reduced;
    __u8 allow_pass;
    __u8 _pad;
    __u16 inner_total_len;
    __u16 l3_offset;
    __u32 vrf_id;    // ingress VRF, for the outer lookup (srv6_fib_v6_params_set)
};

// Noinline subprogram to limit verifier scope.
// End.B6.Encaps once called both core and red_core; inlining both into the same
// tail call target exceeds the verifier's state tracking on kernel 6.1.
static __noinline int __do_h_encaps_subprog(
    struct xdp_md *ctx, struct ethhdr *saved_eth, struct headend_entry *entry,
    struct h_encaps_args *args)
{
    return do_h_encaps_impl(ctx, saved_eth, entry, args->inner_proto,
                            args->inner_total_len, args->l3_offset, args->reduced,
                            args->vrf_id, args->allow_pass);
}

// Inline wrappers. vrf_id is the packet's ingress VRF (0 for End.B6.Encaps,
// which only runs for the global VRF).
static __always_inline int do_h_encaps_core(
    struct xdp_md *ctx, struct ethhdr *saved_eth, struct headend_entry *entry,
    __u8 inner_proto, __u16 inner_total_len, __u32 vrf_id, __u16 l3_offset)
{
    struct h_encaps_args args = { inner_proto, false, FIB_ENCAP_ALLOW_NO_NEIGH_PASS, 0, inner_total_len, l3_offset, vrf_id };
    return __do_h_encaps_subprog(ctx, saved_eth, entry, &args);
}

// H.Encaps or H.Encaps.Red with the FIB_ENCAP_* mode the caller chooses:
// FIB_ENCAP_BUILD_ONLY when the first segment is a SID of this node, which
// the caller runs next (End.AS return, End.B6.Encaps).
static __always_inline int do_h_encaps_mode_core(
    struct xdp_md *ctx, struct ethhdr *saved_eth, struct headend_entry *entry,
    __u8 inner_proto, __u16 inner_total_len, __u32 vrf_id, bool reduced,
    __u8 mode, __u16 l3_offset)
{
    struct h_encaps_args args = { inner_proto, reduced, mode, 0, inner_total_len, l3_offset, vrf_id };
    return __do_h_encaps_subprog(ctx, saved_eth, entry, &args);
}

static __always_inline int do_h_encaps_red_core(
    struct xdp_md *ctx, struct ethhdr *saved_eth, struct headend_entry *entry,
    __u8 inner_proto, __u16 inner_total_len, __u32 vrf_id, __u16 l3_offset)
{
    struct h_encaps_args args = { inner_proto, true, FIB_ENCAP_ALLOW_NO_NEIGH_PASS, 0, inner_total_len, l3_offset, vrf_id };
    return __do_h_encaps_subprog(ctx, saved_eth, entry, &args);
}

// ========================================================================
// IPv4/IPv6 Wrapper Functions
// ========================================================================

// H.Encaps for IPv4 (RFC 8986 Section 5.1)
static __always_inline int do_h_encaps_v4(
    struct xdp_md *ctx, struct ethhdr *eth, struct iphdr *iph,
    struct headend_entry *entry, __u32 vrf_id, __u16 l3_offset)
{
    resolve_sr_policy(ctx, entry);
    if (entry->num_segments < 1 || entry->num_segments > MAX_SEGMENTS)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    struct ethhdr saved_eth;
    __builtin_memcpy(&saved_eth, eth, sizeof(struct ethhdr));
    return do_h_encaps_core(ctx, &saved_eth, entry, IPPROTO_IPIP,
                            bpf_ntohs(iph->tot_len), vrf_id, l3_offset);
}

// H.Encaps for IPv6 (RFC 8986 Section 5.1)
static __always_inline int do_h_encaps_v6(
    struct xdp_md *ctx, struct ethhdr *eth, struct ipv6hdr *inner_ip6h,
    struct headend_entry *entry, __u32 vrf_id, __u16 l3_offset)
{
    resolve_sr_policy(ctx, entry);
    if (entry->num_segments < 1 || entry->num_segments > MAX_SEGMENTS)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    struct ethhdr saved_eth;
    __builtin_memcpy(&saved_eth, eth, sizeof(struct ethhdr));
    return do_h_encaps_core(ctx, &saved_eth, entry, IPPROTO_IPV6,
                            40 + bpf_ntohs(inner_ip6h->payload_len), vrf_id, l3_offset);
}

// H.Encaps.Red for IPv4 (RFC 8986 Section 5.1.1)
static __always_inline int do_h_encaps_red_v4(
    struct xdp_md *ctx, struct ethhdr *eth, struct iphdr *iph,
    struct headend_entry *entry, __u32 vrf_id, __u16 l3_offset)
{
    resolve_sr_policy(ctx, entry);
    if (entry->num_segments < 1 || entry->num_segments > MAX_SEGMENTS)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    struct ethhdr saved_eth;
    __builtin_memcpy(&saved_eth, eth, sizeof(struct ethhdr));
    return do_h_encaps_red_core(ctx, &saved_eth, entry, IPPROTO_IPIP,
                                bpf_ntohs(iph->tot_len), vrf_id, l3_offset);
}

// H.Encaps.Red for IPv6 (RFC 8986 Section 5.1.1)
static __always_inline int do_h_encaps_red_v6(
    struct xdp_md *ctx, struct ethhdr *eth, struct ipv6hdr *inner_ip6h,
    struct headend_entry *entry, __u32 vrf_id, __u16 l3_offset)
{
    resolve_sr_policy(ctx, entry);
    if (entry->num_segments < 1 || entry->num_segments > MAX_SEGMENTS)
        return xdp_drop_ctx(ctx, STATS_PKT_PARSE_DROP);

    struct ethhdr saved_eth;
    __builtin_memcpy(&saved_eth, eth, sizeof(struct ethhdr));
    return do_h_encaps_red_core(ctx, &saved_eth, entry, IPPROTO_IPV6,
                                40 + bpf_ntohs(inner_ip6h->payload_len), vrf_id, l3_offset);
}

#endif // SRV6_ENCAPS_H
