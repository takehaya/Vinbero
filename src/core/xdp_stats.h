#ifndef XDP_STATS_H
#define XDP_STATS_H

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// Runtime configurable: set to 1 to enable statistics (default: 0 for max performance)
// Can be controlled via Go config
const volatile __u8 enable_stats = 0;

// Statistics counter indices (global per-action). Per-target invocation
// counts live in slot_stats_* maps below.
enum stats_counter {
    STATS_RX_PACKETS         = 0,   // Total received packets
    STATS_PASS               = 1,   // XDP_PASS count
    STATS_DROP               = 2,   // XDP_DROP count
    STATS_REDIRECT           = 3,   // XDP_REDIRECT count
    STATS_ABORTED            = 4,   // XDP_ABORTED count (BPF program error path)
    STATS_SPLIT_HORIZON_TX   = 5,   // BUM clones skipped by send-side split-horizon
    STATS_SPLIT_HORIZON_RX   = 6,   // DT2M receives dropped by recv-side split-horizon
    STATS_NON_DF_DROP        = 7,   // DT2M BUM dropped on a non-DF PE
    STATS_BUM_XDP_FLOOD      = 8,   // xdp mode: AC-ingress BUM broadcast through the BD devmap
    STATS_BUM_XDP_LOCAL_FLOOD = 9,  // xdp mode: post-decap flood to the local ACs
    STATS_BUM_XDP_FALLBACK   = 10,  // xdp mode BD on the tc/bridge path (no devmap, or xdp mode unavailable)
    STATS_BUM_EGRESS_TX      = 11,  // xdp mode: remote copies encapsulated by the devmap egress program
    STATS_BUM_EGRESS_DROP    = 12,  // xdp mode: remote copy dropped (no AC/peer, encap or FIB failure)
    STATS_BUM_UPLINK_MISMATCH = 13, // xdp mode: FIB egress differs from the slot's devmap uplink
    STATS_BUM_PLAN_STALE     = 14,  // xdp mode: remote copy whose replication plan is not its frame's
    STATS_BUM_PLAN_SURPLUS   = 15,  // xdp mode: remote copy beyond its uplink's planned slots
    STATS_BUM_SHARED_BUFFER  = 16,  // xdp mode: remote copy dropped, its buffer is shared with another
    STATS_BUM_EGRESS_NO_NEIGH = 17, // xdp mode: remote copy dropped, the uplink next hop's neighbour is unresolved
    STATS_BUM_XDP_META_FAIL  = 18,  // native xdp mode: BUM sent the tc way, the driver gave no room for XDP metadata
    // Decapsulated L3 packets (End.DT4/DT6/DT46, End.DX4/DX6, plugin L3 decap), by the inner lookup's result.
    STATS_DECAP_REDIRECT     = 19,  // redirected: route and neighbour resolved
    STATS_DECAP_FIB_DROP     = 20,  // dropped on purpose: blackhole, unreachable or prohibit route
    STATS_DECAP_KERNEL       = 21,  // handed to the kernel: XDP_PASS on the lookup's own port, or NO_NEIGH through tc
    STATS_DECAP_NOT_HANDED   = 22,  // dropped: a VRF lookup the kernel would still handle (not forwarded, forwarding off, lwt route), or a lookup error
    STATS_DECAP_META_FAIL    = 23,  // dropped: NO_NEIGH in a VRF, the driver gave no room for XDP metadata
    STATS_DECAP_TC_NEIGH     = 24,  // tc: a handed-over decapsulated packet sent with bpf_redirect_neigh
    // Forwarding over a configured adjacency (uA, End.X(REP), End.X-family USD), by the adjacency lookup's result.
    // Classic End.X is not counted here: it gives every unresolved result to the kernel.
    STATS_ADJ_HANDED         = 25,  // the adjacency's neighbour is unresolved: handed to tc with the lookup's answer
    STATS_ADJ_DROP           = 26,  // dropped: any other unresolved result (no route, local, blackhole, ...)
    STATS_ADJ_META_FAIL      = 27,  // dropped: neighbour unresolved, the driver gave no room for XDP metadata
    STATS_ADJ_TC_NEIGH       = 28,  // tc: a handed-over adjacency packet sent with bpf_redirect_neigh
    STATS_VRF_DENY_DROP      = 29,  // dropped: unmapped ingress AC rejected by VRF default_deny
    STATS_VLAN_UNMAPPED_DROP = 30,  // dropped: unknown VLAN tag on a tenant port or End.DX2V VLAN lookup miss
    STATS_PKT_PARSE_DROP     = 31,  // dropped: truncated/malformed header, missing aux or dispatch context, or adjust_head failure
    STATS_SRH_INVALID_DROP   = 32,  // dropped: invalid SRH length, SL/Last Entry bounds, or SRH strip failure
    STATS_HOP_LIMIT_DROP     = 33,  // dropped: outer IPv6 hop limit <= 1 (or inner TTL/hop limit <= 1)
    STATS_ENCAP_FIB_DROP     = 34,  // dropped: headend outer IPv6 FIB unreachable/blackhole/prohibit (or L2/proxy unresolved)
    STATS_ENCAP_NO_NEIGH_PASS = 35, // passed to kernel: headend outer IPv6 FIB NO_NEIGH (triggers NDP); End.M.GTP4.E/GTP6.E: handed to tc
    STATS_ECMP_DEAD_DROP     = 36,  // dropped: ECMP group has zero live paths
    STATS_DECAP_PROTO_DROP   = 37,  // dropped: unsupported inner protocol on decap (End.DT46, USD, L2 decap)
    STATS_USID_DROP          = 38,  // dropped: uSID (uN/uA/uT) invalid aux, FIB drop, or re-dispatch failure
    STATS_REPLACE_CSID_DROP  = 39,  // dropped: REPLACE-CSID invalid aux, SRH bounds, or FIB drop
    STATS_GTP_DROP           = 40,  // dropped: GTP-U / MUP validation, args offset, or encap/decap failure
    STATS_SERVICE_PROXY_DROP = 41,  // dropped: service proxy (End.AS/AD/AM) forward or return-circuit failure
    STATS_L2_HAIRPIN_DROP    = 42,  // dropped: L2 unicast same-port hairpin
    // Redirects to a device that takes no XDP redirect (core/xdp_redirect.h, xdp_redirect_dev).
    STATS_REDIRECT_TC_HANDED = 43,  // handed to tc: the device takes no XDP redirect (a bridge, a VLAN device, ...)
    STATS_REDIRECT_TC_META_FAIL = 44, // redirected in XDP anyway: the driver gave no room for XDP metadata
    STATS_REDIRECT_TC_TX     = 45,  // tc: a handed-over redirect sent with bpf_redirect
    // End.DT2M floods that must leave out the ports of some Ethernet Segments, not all ports (l2vpn/es_filter.h).
    STATS_ES_FLOOD_HANDED    = 46,  // handed to tc, which sends a copy to each port left in
    STATS_ES_FLOOD_META_FAIL = 47,  // not handed: no room for XDP metadata; the BD's segment decides for all its ports
    STATS_ES_FLOOD_TC_TX     = 48,  // tc: copies sent to the ports left in
    // Packets the entry they matched cannot serve
    STATS_SLOT_EMPTY_DROP    = 49,  // dropped: empty initial SID or headend slot (including L2 and IRB) with no kernel fallback
    STATS_SEGMENTS_LEFT_DROP = 50,  // dropped: Segments Left != 0 at a SID that ends the segment list (decap, cross-connect), or that End.M.GTP6.D/GTP6.D.Di does not convert and the kernel would send back where it came from
    STATS_L2_NO_FLOOD_DROP   = 51,  // dropped: End.DT2/DT2M flood in a BD with neither a bridge nor an xdp-mode port map
    // A next segment that is a SID of this node (endpoint_local_redispatch).
    STATS_LOCAL_HANDOFF_DROP = 52,  // dropped: that SID is held for removal, or the hand-off to its slot failed (tail-call limit, empty slot)
    // tc-mode BUM copies that are lost (l2vpn/tc_bum.h)
    STATS_BUM_TC_COPY_DROP   = 53,  // tc: a copy dropped: a BD or slot out of range, a peer the flood leaves out, too many tags, no room for the headers, no route or neighbour for the outer header, or a copy not taken (l2vpn/tc_prog.c)
    STATS_BUM_TC_CLONE_FAIL  = 54,  // tc: a copy bpf_clone_redirect did not make or deliver (copy device gone, or the CPU's backlog full)
    STATS_HOP_LIMIT_KERNEL   = 55,  // passed to kernel: a VLAN-tagged packet an L3 headend would let expire (headend_expired)
    // C-SID events, once per packet even across endpoint tail calls.
    STATS_CSID_END           = 56,  // NEXT argument zero, use the base behavior
    STATS_CSID_FOLD          = 57,  // service SID packed into the final transport container
    STATS_CSID_FOLD_FALLBACK = 58,  // candidate failed the publication or copy checks
    STATS_HOP_LIMIT_PASS     = 59,  // expired transit C-SID handed to the kernel after the advance
    STATS_MAX,
};

// Per-CPU array values are aligned. Packing this pair makes clang update
// each counter one byte at a time instead of using 64-bit loads and stores.
struct stats_entry {
    __u64 packets;
    __u64 bytes;
};

_Static_assert(sizeof(struct stats_entry) == 16 &&
               __builtin_offsetof(struct stats_entry, packets) == 0 &&
               __builtin_offsetof(struct stats_entry, bytes) == 8,
               "stats_entry must match the two u64 fields read by Go");
_Static_assert(_Alignof(struct stats_entry) == 8, "stats_entry must stay aligned");

// Per-CPU statistics map (always defined, usage is conditional)
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct stats_entry);
    __uint(max_entries, STATS_MAX);
} stats_map SEC(".maps");

// Increment statistics counter
// When enable_stats is 0, the verifier optimizes this away
static __always_inline void stats_inc(enum stats_counter counter, __u64 bytes)
{
    if (!enable_stats)
        return;

    __u32 key = counter;
    struct stats_entry *stats = bpf_map_lookup_elem(&stats_map, &key);
    if (stats) {
        stats->packets++;
        stats->bytes += bytes;
    }
}

// Helper macro for cleaner code
#define STATS_INC(counter, bytes) stats_inc(counter, bytes)

static __noinline int xdp_drop_stat_slow(__u32 key, __u64 bytes)
{
    struct stats_entry *stats = bpf_map_lookup_elem(&stats_map, &key);
    if (stats) {
        stats->packets++;
        stats->bytes += bytes;
    }
    return XDP_DROP;
}

static __always_inline int xdp_drop_stat(enum stats_counter counter, __u64 bytes)
{
    if (enable_stats)
        return xdp_drop_stat_slow((__u32)counter, bytes);
    return XDP_DROP;
}

static __noinline int xdp_drop_ctx_slow(struct xdp_md *ctx, __u32 key)
{
    struct stats_entry *stats = bpf_map_lookup_elem(&stats_map, &key);
    if (stats) {
        stats->packets++;
        stats->bytes += ctx->data_end - ctx->data;
    }
    return XDP_DROP;
}

static __always_inline int xdp_drop_ctx(struct xdp_md *ctx, enum stats_counter counter)
{
    if (enable_stats)
        return xdp_drop_ctx_slow(ctx, (__u32)counter);
    return XDP_DROP;
}

// XDP_HAND_TO_TC is an action of this program's own, never returned to the
// kernel: a redirect that xdp_redirect_dev handed to the tc ingress program
// (core/xdp_redirect.h). It leaves the XDP program as XDP_PASS, but to the
// code between, like XDP_REDIRECT, it means the packet is gone: it is not
// to be processed any further or given to the kernel's forwarding. Every
// return to the kernel turns it into XDP_PASS (xdp_final_action).
#define XDP_HAND_TO_TC 5

static __always_inline int xdp_final_action(int action)
{
    return action == XDP_HAND_TO_TC ? XDP_PASS : action;
}

// stats_action_inc maps an XDP action to its per-action counter. Shared
// by tailcall_epilogue and vinbero_main's out: label so both paths stay
// in sync when the enum grows.
static __always_inline void stats_action_inc(int action, __u64 pkt_len)
{
    switch (action) {
    case XDP_PASS:
    case XDP_HAND_TO_TC:
        STATS_INC(STATS_PASS, pkt_len);
        break;
    case XDP_DROP:     STATS_INC(STATS_DROP, pkt_len); break;
    case XDP_REDIRECT: STATS_INC(STATS_REDIRECT, pkt_len); break;
    case XDP_ABORTED:  STATS_INC(STATS_ABORTED, pkt_len); break;
    default: break;
    }
}

// ========== Per-slot invocation counters ==========
// Indexed by tail-call target slot number. One map per PROG_ARRAY so key
// spaces don't collide and each `stats slot reset --type X` resets cleanly.

#define SLOT_STATS_ENDPOINT_MAX 64   // ENDPOINT_PROG_MAX
#define SLOT_STATS_HEADEND_MAX  32   // HEADEND_PROG_MAX
#define SLOT_STATS_SVC_RETURN_MAX 8  // SERVICE_RETURN_PROG_MAX

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct stats_entry);
    __uint(max_entries, SLOT_STATS_ENDPOINT_MAX);
} slot_stats_endpoint SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct stats_entry);
    __uint(max_entries, SLOT_STATS_HEADEND_MAX);
} slot_stats_headend_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct stats_entry);
    __uint(max_entries, SLOT_STATS_HEADEND_MAX);
} slot_stats_headend_v6 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct stats_entry);
    __uint(max_entries, SLOT_STATS_HEADEND_MAX);
} slot_stats_headend_l2 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct stats_entry);
    __uint(max_entries, SLOT_STATS_SVC_RETURN_MAX);
} slot_stats_service_return SEC(".maps");

// slot_stats_inc: gated by enable_stats like stats_inc. `map` must be one
// of slot_stats_endpoint / slot_stats_headend_v4 / slot_stats_headend_v6
// / slot_stats_headend_l2 / slot_stats_service_return, and `slot` must be
// already masked to the map's range by the caller.
static __always_inline void slot_stats_inc(void *map, __u32 slot, __u64 bytes)
{
    if (!enable_stats)
        return;

    struct stats_entry *s = bpf_map_lookup_elem(map, &slot);
    if (s) {
        s->packets++;
        s->bytes += bytes;
    }
}

#endif // XDP_STATS_H
