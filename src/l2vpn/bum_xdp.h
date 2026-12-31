#ifndef BUM_XDP_H
#define BUM_XDP_H

// XDP-only BUM replication (settings.l2.bum_mode: xdp).
//
// In tc mode (the default) the XDP program marks a BUM frame with the VNBU
// meta and passes it up: tc_bum.h clones it once per remote PE and the kernel
// bridge floods it to the local ports. In xdp mode the frame never leaves XDP:
// it is broadcast through a per-BD devmap whose members are the local ACs and
// one entry per remote flood slot, the entry's ifindex being the uplink that
// slot's peer is routed through. Every remote entry carries the same devmap
// egress program (bum_egress.c).
//
// The copies of one frame arrive at that program indistinguishable: same
// data, same egress device for every peer behind one uplink. So before the
// broadcast the ingress program writes a plan for the frame into a per-CPU
// ring (bum_plan_ring): per uplink, which slots get a copy, with
// HEADEND_FLAG_FLOOD_EXCLUDE and split horizon already applied. Each copy then takes the
// next slot of its uplink's list and encapsulates for that peer.
//
// Kept out of core/ on purpose: plugins include core/xdp_map.h, and these
// maps hold program references, per-CPU replication state and a ring buffer
// that a plugin must not instantiate on its own.

#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>

#include "core/xdp_prog.h"
#include "core/xdp_map.h"
#include "core/xdp_stats.h"
#include "core/esi.h"
#include "core/xdp_redirect.h"
#include "l2vpn/bum_meta.h"

// Per-BD BUM replication mode (bd_config_map). INHERIT takes bum_mode_default.
#define BUM_MODE_INHERIT 0
#define BUM_MODE_TC      1
#define BUM_MODE_XDP     2
// An xdp-mode BD on a host that cannot run xdp mode (the control plane's
// startup check): the tc path, each BUM frame counted as BUM_XDP_FALLBACK.
#define BUM_MODE_TC_FALLBACK 4

struct bd_config {
    __u8 bum_mode;            // BUM_MODE_*
    __u8 _pad[3];
};

_Static_assert(sizeof(struct bd_config) == 4, "bd_config layout");

// Devmap key of remote flood slot i in the devmaps of build gen (struct
// bum_slots). Local ACs are keyed by their ifindex, which never has the top
// bit set.
#define BUM_SLOT_KEY_BASE 0x80000000u
#define BUM_SLOT_GEN_MASK 0x7fffffu
#define BUM_SLOT_KEY(gen, i) (BUM_SLOT_KEY_BASE | (((gen) & BUM_SLOT_GEN_MASK) << 8) | (i))
// The inner devmap template. The control plane sizes each BD's devmaps to
// what they hold (bum_devmap.go): a broadcast walks every bucket of a
// DEVMAP_HASH, so a small BD keeps a small one.
#define BUM_DEVMAP_MAX_ENTRIES 32
#define BUM_MAX_BDS 4096

// Loader-set: the BD mode used when bd_config_map has no override, and
// whether any BD can be in xdp mode at all. With bum_xdp_enabled == 0 the
// verifier prunes every xdp-mode branch, so a tc-only deployment runs the
// same instructions as before this mode existed.
const volatile __u8 bum_mode_default = BUM_MODE_TC;
const volatile __u8 bum_xdp_enabled = 0;

// Per-BD override of bum_mode_default. Only read when bum_xdp_enabled.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct bd_config);
    __uint(max_entries, BUM_MAX_BDS);
} bd_config_map SEC(".maps");

struct bum_devmap {
    __uint(type, BPF_MAP_TYPE_DEVMAP_HASH);
    __uint(max_entries, BUM_DEVMAP_MAX_ENTRIES);
    __type(key, __u32);
    __uint(value_size, sizeof(struct bpf_devmap_val));
};

// bd_id -> local ACs + remote flood slots (BUM that entered on an AC)
struct {
    __uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
    __uint(max_entries, BUM_MAX_BDS);
    __type(key, __u32);
    __array(values, struct bum_devmap);
} bum_flood_map SEC(".maps");

// bd_id -> local ACs only (End.DT2 / End.DT2M flood after decap)
struct {
    __uint(type, BPF_MAP_TYPE_HASH_OF_MAPS);
    __uint(max_entries, BUM_MAX_BDS);
    __type(key, __u32);
    __array(values, struct bum_devmap);
} bum_local_map SEC(".maps");

// bd_id -> which flood slots the BD's flood devmap holds an entry for, and
// the build number its slot keys carry. Written by the control plane before
// it installs the devmaps of that build. The plan probes only these slots
// (bum_xdp_broadcast), so a BD with few peers does not pay for the empty
// ones, and a slot key that misses tells the plan it holds another build's
// devmap.
//
// The control plane rewrites the value in place, so a frame planned while
// it does may read gen and mask of different builds. That costs copies,
// never sends one wrong: probes under a gen the devmap does not carry miss
// (tc path), and slot entries a smaller mask leaves out have no plan item,
// whose copies the egress program drops unless the device is a local AC of
// the BD (bum_egress.c).
struct bum_slots {
    __u32 gen;                // BUM_SLOT_KEY's gen of the devmaps' slot keys
    __u32 mask;               // bit i = slot i has an entry in the flood devmap
};

_Static_assert(MAX_BUM_NEXTHOPS <= 32, "bum_slots.mask is a 32-bit slot set");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1 << 16);
    __type(key, __u32);
    __type(value, struct bum_slots);
} bum_slots_map SEC(".maps");

// Local MAC learned (or moved) by the XDP learner in an xdp-mode BD. The
// kernel bridge never sees those frames, so this replaces its FDB netlink
// events as the input of EVPN RT2 auto-advertise.
#define FDB_EVENT_ADD  1
#define FDB_EVENT_MOVE 2
// A frame from a local port whose source MAC has a remote entry the learner
// may not replace: a route's, or one learned from the core. The host may
// have moved here (RFC 7432 section 15): the control plane decides whether
// the MAC becomes local (pkg/netlinkwatch).
#define FDB_EVENT_REMOTE_HELD 3
// The bridge can silently refresh the same port in tc mode. The watcher
// checks that the bridge could learn this source before claiming an RT2.
#define FDB_EVENT_TC_HELD 4
// Keep a queued segment return tied to the core learn it saw. It
// cannot claim an RT2 that took the learn's place before delivery.
#define FDB_EVENT_SEGMENT (1U << 13)
#define FDB_EVENT_CORE_HELD (1U << 14)
#define FDB_EVENT_8021AD (1U << 15)
_Static_assert(BD_PEER_UNICAST_BASE + BD_PEER_UNICAST_COUNT <= 256,
               "a held peer index must fit in fdb_event");

struct fdb_event {
    __u16 bd_id;
    __u8 mac[ETH_ALEN];
    __u32 oif;
    __u8 kind;                // FDB_EVENT_*
    __u8 peer_index;          // tc and core reports
    __u16 vlan_id;            // AC VID and FDB_EVENT_* flags
} __attribute__((packed));

_Static_assert(sizeof(struct fdb_event) == 16, "fdb_event ABI must remain 16 bytes");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} fdb_event_rb SEC(".maps");

// When a held event was last sent for a MAC of a BD: every frame
// of a host that moved here meets its entry, and one event per
// FDB_HELD_EVENT_INTERVAL_NS is enough for the control plane, which takes
// the MAC over or lets the entry stand. An evicted MAC is reported again
// with its next frame.
#define FDB_HELD_EVENT_INTERVAL_NS 1000000000ULL

// A reader can fall behind by more than one interval. Keep the circuit
// with the timestamp so a later report cannot validate a different AC.
struct fdb_held_report {
    __u64 at;
    __u32 ifindex;
    __u16 vlan_id;
    __u8 peer_index;
    __u8 kind;
    __u8 esi[ESI_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct fdb_key);
    __type(value, struct fdb_held_report);
    __uint(max_entries, 4096);
} fdb_held_event_map SEC(".maps");

// Held reports a CPU sends per FDB_HELD_EVENT_INTERVAL_NS at most: with more
// held MACs than fdb_held_event_map holds, each would be new with every
// frame. The ones left out are reported with a later frame.
#define FDB_HELD_EVENTS_PER_CPU 64

struct fdb_held_budget {
    __u64 start;              // bpf_ktime_get_ns of the interval's start
    __u32 sent;
    __u32 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct fdb_held_budget);
} fdb_held_budget_map SEC(".maps");

// FDB_EVENT_MOVE reports a CPU sends per FDB_HELD_EVENT_INTERVAL_NS at most,
// in a budget of their own so that a MAC flapping between two ports (a loop,
// a duplicated MAC) neither fills fdb_event_rb, which would hold back the
// adds of every BD, nor silences the held reports. The entry moves all the
// same. If the move changes the advertised ESI, reconciliation corrects
// the RT2 even when the event was suppressed.
#define FDB_MOVE_EVENTS_PER_CPU 64

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct fdb_held_budget);
} fdb_move_budget_map SEC(".maps");

// Per-BD cap on the dynamic entries of fdb_map, opt-in
// (settings.l2.bridge_domains[].max_learned_macs). fdb_map is one hash for
// every BD, so without a cap one circuit sending from many source MACs can
// fill it for all of them. Only a BD with a cap has an entry. count is the
// BD's dynamic entries: a learner adds one for each entry it inserts, the
// control plane takes off each one it removes, and recounts them every 30
// seconds. A cap is soft: CPUs that learn at the same moment, and additions
// made while the control plane writes count, may take a BD some entries
// over until the recount.
struct fdb_learn_cap {
    __u32 limit;
    __u32 count;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);
    __type(value, struct fdb_learn_cap);
    __uint(max_entries, BUM_MAX_BDS);
} fdb_learn_cap_map SEC(".maps");

// Whether bd_id has reached its cap, so a learner must not insert a new
// entry. Asked only before an insert, never for an entry that exists.
static __always_inline bool fdb_learn_full(__u16 bd_id)
{
    __u32 k = bd_id;
    struct fdb_learn_cap *c = bpf_map_lookup_elem(&fdb_learn_cap_map, &k);
    return c && c->count >= c->limit;
}

// Count an entry a learner inserted into bd_id against its cap.
static __always_inline void fdb_learn_counted(__u16 bd_id)
{
    __u32 k = bd_id;
    struct fdb_learn_cap *c = bpf_map_lookup_elem(&fdb_learn_cap_map, &k);
    if (c)
        __sync_fetch_and_add(&c->count, 1);
}

// ===== Per-frame replication plan =====
//
// bum_seq numbers the AC-side BUM frames of each CPU, and in generic XDP
// the floods after decap too (bum_plan_decap_flood); frame seq's plan is
// bum_plan_ring[seq % BUM_PLAN_RING_SIZE] of the same CPU. How the egress
// program learns the seq of a copy depends on the XDP mode:
//
// - generic: the devmap programs of a broadcast run synchronously, on the
//   CPU and right after the ingress program that issued it
//   (dev_map_redirect_multi -> dev_map_generic_redirect), so the copy is
//   from that CPU's latest seq. Generic XDP does not pass metadata to
//   devmap programs.
// - native (bum_xdp_native): the copies wait in per-CPU bulk queues until
//   the end of the NAPI poll, when later frames may have been planned. The
//   ingress program puts the seq in the frame's metadata (struct
//   bum_xdp_meta), which every copy carries. The flush runs on the same
//   CPU within the same poll, well inside the ring.
#define BUM_PLAN_RING_SIZE 1024
// Distinct uplinks one plan holds. A BD whose flood peers leave through
// more takes the tc path (bum_devmap.go).
#define BUM_PLAN_MAX_UPLINKS 8

_Static_assert((BUM_PLAN_RING_SIZE & (BUM_PLAN_RING_SIZE - 1)) == 0, "ring size must be a power of two");
_Static_assert(MAX_BUM_NEXTHOPS <= 32, "bum_plan_uplink.slots is a 32-bit slot set");
_Static_assert(BUM_PLAN_MAX_UPLINKS <= MAX_BUM_NEXTHOPS, "an uplink item holds at least one slot");

struct bum_plan_uplink {
    __u32 ifindex;            // uplink (devmap entry ifindex)
    __u32 slots;              // flood slots to send through it, bit i = slot i
    __u8 n;                   // number of bits set in slots
    __u8 next_idx;            // copies handed out so far (egress)
    __u8 local;               // also a local AC of the BD: one copy leaves as is
};

struct bum_plan {
    __u64 seq;                // the frame's bum_seq number; checked by egress
    __u64 data;               // ingress ctx->data: detects copies sharing one buffer
    __u32 src_ifindex;        // source AC
    __u16 bd_id;
    __u16 len;                // frame length as broadcast
    __u8 n_uplinks;
    __u8 shared;              // remote copies seen on the ingress buffer
    __u8 decap;               // generic XDP: a flood after decap, whose copies leave as they are
    __u8 _pad;
    __u32 vrf_id;             // the source AC's ingress VRF (the front door's):
                              // the copies' outer lookup (srv6_fib_lookup_outer)
    struct bum_plan_uplink up[BUM_PLAN_MAX_UPLINKS];
};

_Static_assert(sizeof(struct bum_plan) == 32 + 12 * BUM_PLAN_MAX_UPLINKS, "bum_plan layout");

// Native XDP: the metadata the ingress program puts in front of a BUM frame
// before the broadcast. The egress program strips it.
#define BUM_XDP_META_MARKER 0x564E4258 // "VNBX"

struct bum_xdp_meta {
    __u32 marker;             // BUM_XDP_META_MARKER
    __u32 src_ifindex;        // source AC
    __u64 seq;                // the frame's bum_seq number
};

_Static_assert(sizeof(struct bum_xdp_meta) % 4 == 0 && sizeof(struct bum_xdp_meta) <= 32,
               "XDP metadata is 4-byte aligned and at most 32 bytes");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} bum_seq SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, BUM_PLAN_RING_SIZE);
    __type(key, __u32);
    __type(value, struct bum_plan);
} bum_plan_ring SEC(".maps");

// Copies the egress program dropped because the FIB no longer answers what
// the devmap was built from: the uplink differs (BUM_UPLINK_MISMATCH) or
// the next hop's neighbour is unresolved (BUM_EGRESS_NO_NEIGH). Unlike those
// stats counters it is always counted, enable_stats or not: the control
// plane polls it and rebuilds the BD devmaps, for the routing changes that
// send no netlink event (bum_devmap.go).
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} bum_uplink_resync SEC(".maps");

static __always_inline void bum_note_uplink_resync(void)
{
    __u32 zero = 0;
    __u64 *n = bpf_map_lookup_elem(&bum_uplink_resync, &zero);
    if (n)
        (*n)++;
}

static __always_inline __u8 bum_bd_mode(__u16 bd_id)
{
    if (!bum_xdp_enabled)
        return BUM_MODE_TC;
    __u32 k = bd_id;
    struct bd_config *c = bpf_map_lookup_elem(&bd_config_map, &k);
    if (!c || c->bum_mode == BUM_MODE_INHERIT)
        return bum_mode_default;
    return c->bum_mode;
}

static __always_inline void bum_fdb_event_emit(__u16 bd_id, const __u8 *mac, __u32 oif,
                                               __u8 kind, __u8 peer, __u16 vlan_id)
{
    if (mac[0] & 0x01)
        return; // only unicast sources are advertised
    struct fdb_event ev = { .bd_id = bd_id, .oif = oif, .kind = kind,
                            .peer_index = peer, .vlan_id = vlan_id };
    __builtin_memcpy(ev.mac, mac, ETH_ALEN);
    bpf_ringbuf_output(&fdb_event_rb, &ev, sizeof(ev), 0);
}

// Native XDP: hand the frame's seq and source AC to the copies.
// It replaces the 4 bytes vinbero_main left (core/xdp_meta.h).
static __always_inline int bum_xdp_meta_write(struct xdp_md *ctx, __u64 seq, __u32 src_if)
{
    if (xdp_meta_set_len(ctx, (int)sizeof(struct bum_xdp_meta)))
        return -1;
    struct bum_xdp_meta *m = (void *)(long)ctx->data_meta;
    if ((void *)(m + 1) > (void *)(long)ctx->data)
        return -1;
    m->marker = BUM_XDP_META_MARKER;
    m->src_ifindex = src_if;
    m->seq = seq;
    return 0;
}

// Return values of bum_xdp_broadcast other than an XDP action: the frame
// takes the tc path instead. NO_META: native XDP could not put the frame's
// metadata in front of it (a driver without XDP metadata support).
#define BUM_BCAST_NO_DEVMAP (-1)
#define BUM_BCAST_NO_META   (-2)

// The plan item of uplink: its index in [0, plan->n_uplinks), or
// plan->n_uplinks when the plan has none yet, or BUM_PLAN_MAX_UPLINKS when
// it has none and no room for one. A global function on purpose: the
// verifier checks the search once, and the caller gets one bounded index
// instead of a path per item.
__noinline int bum_plan_uplink_item(const struct bum_plan *plan, __u32 uplink)
{
    if (!plan)
        return BUM_PLAN_MAX_UPLINKS;
    __u32 n = plan->n_uplinks;
    for (__u32 u = 0; u < BUM_PLAN_MAX_UPLINKS; u++) {
        if (u >= n || plan->up[u].ifindex == uplink)
            return (int)u;
    }
    return BUM_PLAN_MAX_UPLINKS;
}

// Add flood slot index to plan item u unless its peer is missing,
// HEADEND_FLAG_FLOOD_EXCLUDE, or on the source AC's Ethernet Segment (src_ext, NULL when
// the AC has none): the tc path's per-peer checks. Inline on purpose: a global function would halve
// what vinbero_main costs the verifier but add a call per peer to every
// frame, and inline it stays well inside the limit on every kernel.
static __always_inline void bum_plan_add_slot(struct bum_plan *plan, __u64 u, __u32 bd_id, __u32 index,
                                              const struct headend_l2_ext_val *src_ext, __u64 pkt_len)
{
    if (!plan || u >= BUM_PLAN_MAX_UPLINKS || index >= MAX_BUM_NEXTHOPS)
        return;
    struct bd_peer_key pk = { .bd_id = (__u16)bd_id, .index = (__u16)index };
    struct headend_entry *peer = bpf_map_lookup_elem(&bd_peer_map, &pk);
    if (!peer || (peer->flags & HEADEND_FLAG_FLOOD_EXCLUDE))
        return;
    // RFC 9252 split horizon, same rule as tc_bum_clone_slot.
    if (src_ext) {
        struct bd_peer_l2_ext_key ek = { .bd_id = (__u16)bd_id, .index = (__u16)index };
        struct bd_peer_l2_ext_val *pe = bpf_map_lookup_elem(&bd_peer_l2_ext_map, &ek);
        if (pe && esi_equal(pe->esi, src_ext->esi)) {
            STATS_INC(STATS_SPLIT_HORIZON_TX, pkt_len);
            return;
        }
    }
    plan->up[u].slots |= 1u << index;
    plan->up[u].n++;
}

static __always_inline int bum_resolve_slot_uplink(
    struct bum_plan *plan,
    void *flood,
    __u32 uplink,
    __u32 src_if,
    __u32 *prev_uplink,
    __u64 *prev_u,
    __u64 *out_u)
{
    __u64 u = *prev_u;
    if (u < BUM_PLAN_MAX_UPLINKS && uplink == *prev_uplink) {
        *out_u = u;
        return 0;
    }
    // 64 bits and opaque, so the bound checked below is the
    // register the item accesses use, not a fresh zero extension.
    u = (__u32)bum_plan_uplink_item(plan, uplink);
    asm volatile("" : "+r"(u));
    if (u >= BUM_PLAN_MAX_UPLINKS)
        return -1; // the control plane keeps a BD within the items
    if (u >= plan->n_uplinks) {
        plan->up[u].ifindex = uplink;
        plan->up[u].slots = 0;
        plan->up[u].n = 0;
        plan->up[u].next_idx = 0;
        // Local ACs are keyed by their ifindex.
        plan->up[u].local = uplink != src_if && bpf_map_lookup_elem(flood, &uplink) != NULL;
        plan->n_uplinks = (__u8)(u + 1);
    }
    *prev_uplink = uplink;
    *prev_u = u;
    *out_u = u;
    return 0;
}

// Plan the frame's remote copies and broadcast it through the BD's flood
// devmap. Plan and broadcast use the one devmap this function looked up, so
// a concurrent rebuild of the BD cannot give them different member lists.
//
// The slots probed are those bum_slots_map lists for the BD, under the slot
// keys of that build. Every one of them must be in the devmap: a miss means
// the devmap is another build's (a rebuild between the two lookups, or an
// entry the kernel removed with its device), whose slot entries the plan may
// not cover, so the frame takes the tc path instead. With no slots listed,
// the frame goes out through the BD's local devmap, which holds no slot
// entry of any build.
//
// A probed slot is planned when it passes the tc path's per-peer checks: a
// bd_peer exists, is not HEADEND_FLAG_FLOOD_EXCLUDE, and is not on the source AC's
// Ethernet Segment. Every uplink of a slot entry gets a plan item, planned
// slots or not, so the egress program can tell a device's surplus copies
// from the copy of a local AC on the same device (item.local).
//
// The broadcast includes the ingress device, and the egress program, on
// every entry, drops the copy back to the source AC (bum_remote_egress).
// BPF_F_EXCLUDE_INGRESS would leave out the upper devices of the ingress
// device too: a VLAN device on the port that is another AC of the BD, or
// an uplink, and with more than 8 of them the kernel refuses the whole
// broadcast (get_upper_ifindexes).
//
// Returns the XDP action, BUM_BCAST_NO_DEVMAP when the BD has no devmap or
// a slot key misses, or BUM_BCAST_NO_META.
// A global function on purpose: the verifier checks it once, not once per
// path of vinbero_main that reaches the flood.
__noinline int bum_xdp_broadcast(struct xdp_md *ctx, __u32 bd_id, __u32 vlan_id)
{
    if (!ctx)
        return BUM_BCAST_NO_DEVMAP;
    __u32 bd_key = bd_id;
    void *flood = bpf_map_lookup_elem(&bum_flood_map, &bd_key);
    if (!flood)
        return BUM_BCAST_NO_DEVMAP;
    struct bum_slots *bs = bpf_map_lookup_elem(&bum_slots_map, &bd_key);
    if (!bs)
        return BUM_BCAST_NO_DEVMAP;
    __u32 gen = bs->gen;
    __u32 mask = bs->mask;
    void *local = NULL;
    if (!mask) {
        local = bpf_map_lookup_elem(&bum_local_map, &bd_key);
        if (!local)
            return BUM_BCAST_NO_DEVMAP;
    }
    __u32 zero = 0;
    __u64 *seqp = bpf_map_lookup_elem(&bum_seq, &zero);
    if (!seqp)
        return BUM_BCAST_NO_DEVMAP;
    __u64 seq = (*seqp)++;
    __u32 k = seq & (BUM_PLAN_RING_SIZE - 1);
    struct bum_plan *plan = bpf_map_lookup_elem(&bum_plan_ring, &k);
    if (!plan)
        return BUM_BCAST_NO_DEVMAP;

    __u32 src_if = ctx->ingress_ifindex;
    __u64 pkt_len = (__u64)((long)ctx->data_end - (long)ctx->data);
    plan->seq = seq;
    plan->data = (__u64)(long)ctx->data;
    plan->src_ifindex = src_if;
    plan->bd_id = (__u16)bd_id;
    plan->len = (__u16)pkt_len;
    plan->n_uplinks = 0;
    plan->shared = 0;
    plan->decap = 0;
    __u32 vrf_id;
    ingress_vrf_lookup(src_if, (__u16)vlan_id, &vrf_id);
    plan->vrf_id = vrf_id;

    struct headend_l2_key src_key = { .ifindex = src_if, .vlan_id = (__u16)vlan_id };
    struct headend_l2_ext_val *src_ext = bpf_map_lookup_elem(&headend_l2_ext_map, &src_key);
    bool src_esi_set = src_ext && !esi_is_zero(src_ext->esi);

    // The item of the previous slot's uplink: peers behind one uplink
    // need no search.
    __u32 prev_uplink = 0;
    __u64 prev_u = BUM_PLAN_MAX_UPLINKS;
    for (__u32 i = 0; i < MAX_BUM_NEXTHOPS; i++) {
        if (!(mask >> i))
            break;
        if (!(mask & (1u << i)))
            continue;
        __u32 dk = BUM_SLOT_KEY(gen, i);
        struct bpf_devmap_val *dv = bpf_map_lookup_elem(flood, &dk);
        if (!dv)
            return BUM_BCAST_NO_DEVMAP;
        __u32 uplink = dv->ifindex;
        __u64 u = 0;
        if (bum_resolve_slot_uplink(plan, flood, uplink, src_if, &prev_uplink, &prev_u, &u) != 0)
            return BUM_BCAST_NO_DEVMAP;
        bum_plan_add_slot(plan, u, bd_id, i, src_esi_set ? src_ext : NULL, pkt_len);
    }

    if (bum_xdp_native && bum_xdp_meta_write(ctx, seq, src_if) != 0)
        return BUM_BCAST_NO_META;
    STATS_INC(STATS_BUM_XDP_FLOOD, pkt_len);
    if (local)
        return bpf_redirect_map(local, 0, BPF_F_BROADCAST);
    return bpf_redirect_map(flood, 0, BPF_F_BROADCAST);
}

// Whether the control plane serves the BD in xdp mode: it has a devmap. A
// BD it cannot serve (BumDevmapSync) has none and keeps the tc path and the
// bridge for its BUM and its local unicast alike.
static __always_inline bool bum_xdp_served(__u16 bd_id)
{
    __u32 key = bd_id;
    return bpf_map_lookup_elem(&bum_flood_map, &key) != NULL;
}

// Hand a BUM frame that entered on a local AC to the tc path: the VNBU marker
// makes TC clone it to the remote PEs, and the bridge floods it locally.
// TC counts an xdp-mode BD's frames as BUM_XDP_FALLBACK, once per ingress
// frame (tc_dispatch_bum_clones); XDP cannot, because the clones TC makes
// pass through generic XDP again. A frame that cannot carry the marker never
// reaches that code, so it is counted here.
static __always_inline int bum_mark_for_tc(struct xdp_md *ctx, __u8 bum_mode, __u16 vlan_id)
{
    __u64 pkt_len = (__u64)((long)ctx->data_end - (long)ctx->data);
    if (!xdp_write_bum_meta(ctx, vlan_id) && bum_mode != BUM_MODE_TC)
        STATS_INC(STATS_BUM_XDP_FALLBACK, pkt_len);
    return XDP_PASS;
}

// BUM that entered on a local AC of an xdp-mode BD: plan the remote copies,
// then broadcast to the members of the BD's devmap.
// Without a devmap (not built yet, or a BD the control plane cannot serve
// in xdp mode) the frame takes the tc path instead, exactly as a tc-mode BD
// would.
static __always_inline int bum_xdp_flood_from_ac(struct xdp_md *ctx, __u16 bd_id, __u16 vlan_id)
{
    __u64 pkt_len = (__u64)((long)ctx->data_end - (long)ctx->data);
    int act = bum_xdp_broadcast(ctx, bd_id, vlan_id);
    if (act >= 0)
        return act;
    // The tc path needs metadata too (VNBU), so on a driver without it
    // only the bridge's local flood remains, as in tc mode.
    if (act == BUM_BCAST_NO_META)
        STATS_INC(STATS_BUM_XDP_META_FAIL, pkt_len);
    return bum_mark_for_tc(ctx, BUM_MODE_XDP, vlan_id);
}

// Generic XDP: write a plan that names the broadcast of a flood after
// decap, so the egress program on the local devmap's entries sends its
// copies as they are. Generic XDP runs the devmap programs of a broadcast
// before the CPU takes another frame, so the CPU's latest plan is the
// broadcast's (bum_egress_frame). Returns -1 when it cannot be written.
static __always_inline int bum_plan_decap_flood(__u16 bd_id, __u64 pkt_len)
{
    __u32 zero = 0;
    __u64 *seqp = bpf_map_lookup_elem(&bum_seq, &zero);
    if (!seqp)
        return -1;
    __u64 seq = (*seqp)++;
    __u32 k = seq & (BUM_PLAN_RING_SIZE - 1);
    struct bum_plan *plan = bpf_map_lookup_elem(&bum_plan_ring, &k);
    if (!plan)
        return -1;
    plan->seq = seq;
    plan->src_ifindex = 0;
    plan->bd_id = bd_id;
    plan->len = (__u16)pkt_len;
    plan->n_uplinks = 0;
    plan->decap = 1;
    return 0;
}

// Flood after decap in an xdp-mode BD: local ACs only. Returns -1 when the
// BD is not in xdp mode or has no devmap, so the caller keeps its bridge path.
static __always_inline int bum_xdp_flood_from_tunnel(struct xdp_md *ctx, __u16 bd_id)
{
    if (bd_id == 0)
        return -1;
    __u8 mode = bum_bd_mode(bd_id);
    __u64 pkt_len = (__u64)((long)ctx->data_end - (long)ctx->data);
    if (mode == BUM_MODE_TC_FALLBACK)
        STATS_INC(STATS_BUM_XDP_FALLBACK, pkt_len);
    if (mode != BUM_MODE_XDP)
        return -1;
    __u32 key = bd_id;
    void *inner = bpf_map_lookup_elem(&bum_local_map, &key);
    if (!inner) {
        STATS_INC(STATS_BUM_XDP_FALLBACK, pkt_len);
        return -1;
    }
    if (!bum_xdp_native && bum_plan_decap_flood(bd_id, pkt_len) != 0) {
        STATS_INC(STATS_BUM_XDP_FALLBACK, pkt_len);
        return -1;
    }
    STATS_INC(STATS_BUM_XDP_LOCAL_FLOOD, pkt_len);
    return bpf_redirect_map(inner, 0, BPF_F_BROADCAST);
}

#endif // BUM_XDP_H
