#ifndef XDP_PROG_H
#define XDP_PROG_H
#include <linux/types.h>

#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>
#include <linux/in.h>

#ifdef VINBERO_DEBUG
#define DEBUG_PRINT(fmt, ...) bpf_printk(fmt, ##__VA_ARGS__)
#else
#define DEBUG_PRINT(fmt, ...) (void)0
#endif

// AF_INET/AF_INET6 are not available in BPF programs, define it manually
#ifndef AF_INET
#define AF_INET 2
#endif

#ifndef AF_INET6
#define AF_INET6 10
#endif

// Protocol numbers for encapsulation
#ifndef IPPROTO_IPIP
#define IPPROTO_IPIP 4   // IPv4 in IPv6
#endif

#ifndef IPPROTO_IPV6
#define IPPROTO_IPV6 41  // IPv6 in IPv6
#endif

// Boundary check macro
#define CHECK_BOUND(ptr, end, size) \
    if ((void *)(ptr) + (size) > (void *)(end)) return XDP_PASS

// Advance pointer with boundary check
#define ADVANCE_PTR(ptr, end, size, ret) \
    do { \
        if ((void *)(ptr) + (size) > (void *)(end)) return ret; \
        ptr = (void *)(ptr) + (size); \
    } while (0)

// Re-derive Ethernet + IPv6 header pointers after bpf_xdp_adjust_head.
// All packet pointers are invalidated after adjust_head; this macro
// re-fetches ctx->data/data_end, casts and bounds-checks both headers.
// Returns XDP_PASS if bounds checks fail.
#define REDERIVE_ETH_IP6(ctx, l3_off, eth, ip6h)              \
    do {                                                        \
        void *_data = (void *)(long)(ctx)->data;                \
        void *_data_end = (void *)(long)(ctx)->data_end;        \
        (eth) = (struct ethhdr *)_data;                         \
        if ((void *)((eth) + 1) > _data_end) return XDP_PASS;  \
        (ip6h) = (struct ipv6hdr *)(_data + (l3_off));          \
        if ((void *)((ip6h) + 1) > _data_end) return XDP_PASS; \
    } while (0)

// Same as REDERIVE_ETH_IP6 but for IPv4 header.
#define REDERIVE_ETH_IP4(ctx, l3_off, eth, iph)                \
    do {                                                        \
        void *_data = (void *)(long)(ctx)->data;                \
        void *_data_end = (void *)(long)(ctx)->data_end;        \
        (eth) = (struct ethhdr *)_data;                         \
        if ((void *)((eth) + 1) > _data_end) return XDP_PASS;  \
        (iph) = (struct iphdr *)(_data + (l3_off));             \
        if ((void *)((iph) + 1) > _data_end) return XDP_PASS;  \
    } while (0)

#define MAX_SEGMENTS 10
#define IPV4_ADDR_LEN 4
#define IPV6_ADDR_LEN 16

#ifndef ETH_ALEN
#define ETH_ALEN 6
#endif

// VLAN header structure (802.1Q)
struct vlan_hdr {
    __be16 h_vlan_TCI;
    __be16 h_vlan_encapsulated_proto;
};

#ifndef IPPROTO_ETHERNET
#define IPPROTO_ETHERNET 143  // Ethernet in SRv6 (RFC 8986)
#endif

// LPM key for IPv6 prefix matching (sid_function_map)
struct lpm_key_v6 {
    __u32 prefixlen;              // Prefix length (0-128)
    __u8 addr[IPV6_ADDR_LEN];     // IPv6 address (16 bytes)
} __attribute__((packed));

// Keys of headend_v4_map / headend_v6_map and their owner maps: a trigger
// prefix inside one VRF. instance comes first in the matched data, so the
// VRF always matches in full before the address prefix is compared:
// prefixlen = HEADEND_KEY_VRF_BITS + the prefix length of the address.
#define HEADEND_KEY_VRF_BITS 32

struct headend_v4_key {
    __u32 prefixlen;              // 32 + IPv4 prefix length (32-64)
    __u8 instance[4];             // vrf_id, big-endian (0 = global VRF)
    __u8 addr[IPV4_ADDR_LEN];
} __attribute__((packed));

struct headend_v6_key {
    __u32 prefixlen;              // 32 + IPv6 prefix length (32-160)
    __u8 instance[4];             // vrf_id, big-endian (0 = global VRF)
    __u8 addr[IPV6_ADDR_LEN];
} __attribute__((packed));

// Key for L2 headend map (port + VLAN)
struct headend_l2_key {
    __u32 ifindex;                // Ingress port ifindex
    __u16 vlan_id;                // VLAN ID (0 = untagged)
    __u8 _pad[2];
} __attribute__((packed));

// Key for the ingress VRF front door: {port, VLAN} -> vrf_id. First-class
// ingress classification context, distinct from headend_l2_key (which resolves
// straight to an L2 encap entry). vrf_id 0 is the global/default VRF (underlay).
struct ingress_ac_key {
    __u32 ifindex;                // Ingress port ifindex
    __u16 vlan_id;                // VLAN ID (0 = untagged)
    __u8 _pad[2];
} __attribute__((packed));

// Global ingress policy (single entry, index 0). enabled gates the front-door
// lookup so the common unconfigured path skips the hash lookup. default_deny
// makes an unmapped AC handled per deny_action instead of falling into vrf 0.
#define INGRESS_DENY_DROP 0
#define INGRESS_DENY_PASS 1
struct ingress_policy {
    __u8 enabled;       // 1 = front door active (>=1 entry or default_deny set)
    __u8 default_deny;  // 1 = unmapped AC is denied instead of falling to vrf 0
    __u8 deny_action;   // INGRESS_DENY_DROP / INGRESS_DENY_PASS
    __u8 _pad;
} __attribute__((packed));

// Key for VLAN cross-connect table (End.DX2V)
struct dx2v_key {
    __u16 table_id;    // VLAN table ID (user-configured scope)
    __u16 vlan_id;     // Inner VLAN ID from decapsulated L2 frame
} __attribute__((packed));

// Value for VLAN cross-connect table (End.DX2V)
struct dx2v_entry {
    __u32 oif;         // Output interface index
} __attribute__((packed));

// Headend entry (for H.Encaps, H.Insert, etc.)
// The dispatcher copies the selected entry into tailcall_ctx before the tail call.
// Its other two containers keep their packed layouts but need the same
// alignment: End.AS and End.B6 pass pointers to the embedded entries.
struct headend_entry {
    __u8 mode;                              // srv6_headend_behavior enum
    __u8 num_segments;                      // Number of segments (1-10)
    // Zero-initialize the entire entry. These former padding bytes keep
    // policy_id aligned. Zero disables service SID folding (SDK through v7).
    __u8 fold_csid_len;                     // C-SID bytes, bit 7 for REPLACE
    __u8 fold_slots;                        // block bytes in high nibble, slot count in low
    __u32 policy_id;                        // SR Policy steering ref (0 = none)
    __u8 src_addr[IPV6_ADDR_LEN];           // Outer IPv6 source address
    __u8 dst_addr[IPV6_ADDR_LEN];           // Unused for H.Encaps (reserved)
    __u8 segments[MAX_SEGMENTS][IPV6_ADDR_LEN]; // SID list; with policy_id != 0 holds only the per-route service SID(s)
    __u16 bd_id;                            // Bridge Domain ID (for H.Encaps.L2)
    __u8 args_offset;                       // Args byte offset within SID (RFC 9433 Args.Mob.Session)
    __u8 flags;                             // HEADEND_FLAG_* bits; 0 = none
    // ECMP group escape (0 = single-path entry, exactly the pre-ECMP
    // behavior). When set, the dispatcher hashes the inner flow and swaps
    // this entry for ecmp_path_map[{group_id, selected}] before the tail
    // call; this entry's own segments then serve as the fallback path when
    // the group is momentarily unresolvable (update skew). Placed last at
    // offset 204 so the field is 4-byte aligned
    // and every existing zero-initialized entry stays single-path.
    __u32 group_id;
};

_Static_assert(sizeof(struct headend_entry) == 208 && _Alignof(struct headend_entry) == 4,
               "headend_entry must stay 208 bytes and 4-byte aligned");
_Static_assert(__builtin_offsetof(struct headend_entry, mode) == 0 &&
               __builtin_offsetof(struct headend_entry, num_segments) == 1 &&
               __builtin_offsetof(struct headend_entry, fold_csid_len) == 2 &&
               __builtin_offsetof(struct headend_entry, fold_slots) == 3 &&
               __builtin_offsetof(struct headend_entry, policy_id) == 4 &&
               __builtin_offsetof(struct headend_entry, src_addr) == 8 &&
               __builtin_offsetof(struct headend_entry, dst_addr) == 24 &&
               __builtin_offsetof(struct headend_entry, segments) == 40 &&
               __builtin_offsetof(struct headend_entry, bd_id) == 200 &&
               __builtin_offsetof(struct headend_entry, args_offset) == 202 &&
               __builtin_offsetof(struct headend_entry, flags) == 203 &&
               __builtin_offsetof(struct headend_entry, group_id) == 204,
               "headend_entry offsets must match the SDK");

// Bits of headend_entry.flags. Each has a meaning in one kind of entry only,
// and every reader tests its own bit.
//
// HEADEND_FLAG_FLOOD_EXCLUDE (bd_peer_map entries): skip this peer in the BUM
// flood. RT2 sets it on its unicast End.DT2U peer; manual bd_peer entries and
// the RT3 End.DT2M peer leave it clear and are flooded.
#define HEADEND_FLAG_FLOOD_EXCLUDE 0x01
// HEADEND_FLAG_YIELDS_LOCAL (headend_v4_map / headend_v6_map entries): on the
// same prefix as a local prefix (local_prefix_v4_map / v6_map), the local
// prefix wins and the packet goes to the kernel. The BGP import sets it on the
// routes it writes; an entry without it (an operator's, a plugin's, a MUP
// gate, or one written by an earlier build) wins that tie.
#define HEADEND_FLAG_YIELDS_LOCAL  0x02
// The entry may cover a local prefix, including an exact match. Cleared
// only when the headend writer replaces the entry.
#define HEADEND_FLAG_COVERS_LOCAL  0x04

// Sentinel for headend_entry.args_offset meaning "do not patch Args.Mob.Session".
// Used by the F-TEID uplink behavior (H.M.GTP4.D_TEID): when the resolved
// mup_uplink_v4_map entry targets a plain direct segment (End.DT4), the TEID is
// only the lookup key and must not be written into the outgoing SID. A real
// offset (0..7) re-enables patching for the End.M.GTP4.E-to-UPF variant.
#define MUP_ARGS_OFFSET_NONE 0xFF

// Key for mup_uplink_v4_map (BGP MUP T2ST / F-TEID uplink lookup, draft-mpmz-bess-mup-safi).
// LPM_TRIE key: prefixlen counts MSB-first across instance (32 bits), endpoint
// (32 bits), then the TEID bits, so instance and endpoint are always fully
// matched and the TEID is matched as a *prefix*. BGP MUP T2ST carries the TEID
// as a variable-length prefix (EndpointAddressLength = 32 + TEID-bits for
// IPv4), so a single route can aggregate a TEID range. prefixlen ranges 64
// (instance + endpoint only / any TEID) .. 96 (exact TEID). The instance is the
// vrf_id resolved from the ingress AC (ingress_vrf_map, carried in
// tailcall_ctx.vrf_id; 0 = global VRF), so two VRFs can install the same
// {endpoint, TEID} without colliding. instance, endpoint and teid bytes are
// network byte order so the on-wire MSB aligns to the start of the matched prefix.
struct mup_uplink_v4_key {
    __u32 prefixlen;                // 64..96 (instance 32 + endpoint 32 + TEID prefix bits)
    __u8  instance[4];              // vrf_id, big-endian, always fully matched (0 = global VRF)
    __u8  endpoint[IPV4_ADDR_LEN];  // outer GTP-U destination (N3 / UPF endpoint), full /32
    __u8  teid[4];                  // GTP-U TEID, network byte order, MSB-aligned prefix
} __attribute__((packed));

// Key for mup_uplink_v6_map (BGP MUP T2ST / F-TEID uplink lookup over GTP6).
// IPv6 counterpart of mup_uplink_v4_key: the endpoint is the full /128 GTP-U/IPv6
// outer destination and prefixlen ranges 160 (instance + endpoint only / any
// TEID) .. 192 (exact TEID). instance, endpoint and teid bytes are network byte order so the
// on-wire MSB aligns to the start of the matched prefix.
struct mup_uplink_v6_key {
    __u32 prefixlen;                // 160..192 (instance 32 + endpoint 128 + TEID prefix bits)
    __u8  instance[4];              // vrf_id, big-endian, always fully matched (0 = global VRF)
    __u8  endpoint[IPV6_ADDR_LEN];  // outer GTP-U/IPv6 destination (N3 / UPF endpoint), full /128
    __u8  teid[4];                  // GTP-U TEID, network byte order, MSB-aligned prefix
} __attribute__((packed));

// SR Policy transport segment list, shared by every route that steers onto
// this policy (keyed by headend_entry.policy_id). The XDP headend prepends
// these transport SIDs to the route's own service SID (RFC 9252 §8); a
// lookup miss means the policy is absent/withdrawn, so the route falls back
// to its bare service SID. Written by the BGP applier, one entry per policy.
struct sr_policy_value {
    __u8 len;                                  // transport SID count (1..MAX_SEGMENTS-1)
    __u8 fold_off;                             // end of NEXT prefix / start of REPLACE suffix
    __u8 fold_kind_csid;                       // same encoding as fold_csid_len
    __u8 fold_block_len;                       // high nibble: 1-based REPLACE run start
    // Transport SIDs. The last slot is never sent. Bytes 4..11 of it
    // hold the native-endian publication serial (0 for old writers).
    __u8 segs[MAX_SEGMENTS][IPV6_ADDR_LEN];
} __attribute__((packed));

// ========== Service programming (draft-ietf-spring-srv6-service-programming) ==========
//
// SR-unaware service proxies (End.AS / End.AD / End.AM) split each proxy
// segment into two directions: the forward direction rides the ordinary
// sid_endpoint_progs dispatch, while the return direction (service ->
// SRv6) enters through service_ingress_map keyed on the IFACE-IN
// attachment circuit. The return-side tail call uses a dedicated
// service_return_progs PROG_ARRAY indexed by the constants below, so the
// endpoint slot space and its plugin partition stay untouched.

#define SVC_RET_AS 0   // End.AS return: re-encap from the static entry below
#define SVC_RET_AD 1   // End.AD return: re-encap from ad_cache_map
#define SVC_RET_AM 2   // End.AM return: de-masquerade from the in-packet SRH
#define SERVICE_RETURN_PROG_MAX 8

// inner_type_mask bits (which payloads the IFACE-IN may carry)
#define SVC_INNER_IPV4     (1 << 0)
#define SVC_INNER_IPV6     (1 << 1)
#define SVC_INNER_ETHERNET (1 << 2)

// sid_aux_entry.service.flags bits (forward direction)
#define SVC_AUX_F_STATIC_MAC (1 << 0)  // dmac/smac pre-resolved; else FIB on inner DA

// Key for service_ingress_map: the IFACE-IN attachment circuit. Same shape
// as headend_l2_key / ingress_ac_key but a distinct type: a proxy IFACE-IN
// is a dedicated point-to-point circuit owned by exactly one proxy segment.
struct service_ingress_key {
    __u32 ifindex;                // IFACE-IN ifindex
    __u16 vlan_id;                // VLAN ID (0 = untagged)
    __u8 _pad[2];
} __attribute__((packed));

// Value for service_ingress_map. behavior selects the service_return_progs
// slot; inner_type_mask gates which ethertypes the circuit accepts (a
// mismatch is a drop -- the IFACE-IN is a dedicated circuit, not a trunk).
// encap holds the End.AS static CACHE (outer src + segment list) embedded
// directly so the return path resolves everything in one lookup and can
// hand &entry->encap straight to tailcall_ctx_write_headend; End.AD / AM
// leave it zeroed. sid records the owning proxy SID for control-plane
// cleanup and List/Get display consistency.
struct service_ingress_entry {
    __u8  behavior;               // SVC_RET_AS / SVC_RET_AD / SVC_RET_AM
    __u8  inner_type_mask;        // SVC_INNER_* bits
    __u16 _pad;
    __u8  sid[IPV6_ADDR_LEN];     // owning proxy SID
    struct headend_entry encap;   // End.AS static CACHE (offset 20, 4-byte aligned)
} __attribute__((packed, aligned(4)));

_Static_assert(sizeof(struct service_ingress_entry) == 228 && _Alignof(struct service_ingress_entry) == 4,
               "service_ingress_entry must stay 228 bytes and 4-byte aligned");
_Static_assert(__builtin_offsetof(struct service_ingress_entry, behavior) == 0 &&
               __builtin_offsetof(struct service_ingress_entry, inner_type_mask) == 1 &&
               __builtin_offsetof(struct service_ingress_entry, _pad) == 2 &&
               __builtin_offsetof(struct service_ingress_entry, sid) == 4 &&
               __builtin_offsetof(struct service_ingress_entry, encap) == 20,
               "service_ingress_entry offsets must match the SDK");

// End.AD dynamic cache: the forward direction stores the outer IPv6 + SRH
// here (already SL-decremented and DA-updated, i.e. ready to prepend
// verbatim) and the return direction restores it. Keyed by the IFACE-IN
// circuit per the draft: the cache tracks the chain position of the one
// proxy segment bound to that circuit, not per-flow state.
#define AD_CACHE_HDR_MAX (40 + 8 + MAX_SEGMENTS * 16)  // outer IPv6 + max SRH = 208
struct ad_cache_val {
    __u64 seq;                    // seqlock: odd = a writer is mid-update.
                                  // 64-bit because the BPF v1 ISA only has
                                  // 64-bit atomic compare-and-swap.
                                  // The forward (writer) and return (reader)
                                  // directions of one circuit can run on
                                  // different CPUs, and the 208-byte hdr copy
                                  // is not atomic; a reader that observes an
                                  // even seq, copies, then re-reads the same
                                  // seq saw a consistent row, otherwise it
                                  // drops the packet instead of replaying a
                                  // torn (but still well-formed, hence
                                  // mis-delivered) header.
    __u16 hdr_len;                // valid bytes in hdr (48..AD_CACHE_HDR_MAX)
    __u8  hop_limit;              // outer hop limit at cache time (update-margin check)
    __u8  valid;                  // 0 until the first forward packet seeds the cache
    __u8  hdr[AD_CACHE_HDR_MAX];  // outer IPv6 header + SRH, flow label zeroed
    // Deliberately NOT packed: seq must be naturally aligned for the
    // atomic compare-and-swap in svc_ad_cache_seed. The field order
    // (u32, u16, u8, u8, then the byte array) already packs to 8 bytes of
    // header with no padding, so dropping packed does not change the
    // layout — it only lets the compiler see seq as 4-byte aligned.
};

// ========== ECMP path groups ==========
//
// A headend_entry whose group_id is non-zero resolves to one of up to
// ECMP_MAX_PATHS alternative paths. The group definition is split across
// three maps so each writer touches its own value atomically:
//   ecmp_group_map: group_id -> ecmp_group_info (path count + weights)
//   ecmp_path_map:  {group_id, path_index} -> headend_entry (one full path)
//   ecmp_live_map:  group_id -> __u64 liveness bitmap (prober owned)
// The dispatcher hashes the inner flow, picks a live path by weighted
// hash-modulo (UCMP-capable), and feeds the chosen entry into the ordinary
// tail-call path. A liveness flip is a single 8-byte value replace, so the
// prober reroutes flows without rewriting the group.

#define ECMP_MAX_PATHS 8
#define ECMP_GROUP_NONE 0          // headend_entry.group_id sentinel

// Group definition (control-plane owned). weight[i] == 0 marks an unused
// slot; equal weights degenerate to plain ECMP. Updates replace the whole
// value (HASH map), so num_paths and weights always change together.
struct ecmp_group_info {
    __u8  num_paths;               // 1..ECMP_MAX_PATHS
    __u8  flags;                   // bit 0: drop when all paths are dead
    __u8  primary;                 // primary path bitmap, zero for ordinary ECMP
    __u8  _pad;
    __u16 weight[ECMP_MAX_PATHS];  // per-path UCMP weight
} __attribute__((packed));

// Per-path key, same {id, index} idiom as bd_peer_key.
struct ecmp_path_key {
    __u32 group_id;
    __u32 path_index;              // 0..ECMP_MAX_PATHS-1
} __attribute__((packed));

// Capacity of the plugin_raw variant in sid_aux_entry, and the pinned size
// of the whole union. Chosen larger than every behavior variant (the
// biggest is b6_csid, 212 bytes) so plugin_raw is the
// layout anchor: the union stays a fixed 256 bytes and behavior variants
// can grow (up to this cap) without rippling the map value size or the
// plugin ABI. A _Static_assert below guards the invariant. Mirrored on the
// Go side as bpf.SidAuxPluginRawMax. Bumping this is a plugin ABI change
// (plugins must be recompiled).
#define SID_AUX_PLUGIN_RAW_MAX 256

// Slot 11 also serves compressed binding SIDs. Mark them in the high
// flavor bit so dispatch and the locator index need no second map read.
// The aux holds the kind and geometry. Classic entries have this bit clear.
#define B6_CSID_FLAG 0x80

// SID Function entry – generic fields (LPM trie value, kept small).
// aux_index == 0 is the sentinel for "no aux data"; action-specific fields
// (including VRF ifindex for End.T/DT*) live in sid_aux_entry variants.
struct sid_function_entry {
    __u8 action;                  // srv6_local_action enum
    __u8 flavor;                  // srv6_local_flavor enum (PSP, USP, USD), or B6_CSID_FLAG
    __u16 aux_index;              // Index into sid_aux_map (0 = no aux)
} __attribute__((packed));

// sid_entry_is_held: the entry is the held marker (action 0, flavor 0xFF,
// no aux) the control plane leaves at a removed SID's address while it is
// held. It is not a SID: its packets are dropped.
static __always_inline int sid_entry_is_held(const struct sid_function_entry *e)
{
    return e->action == 0 && e->flavor == 0xFF && e->aux_index == 0;
}

// SID Auxiliary entry – action-specific fields (ARRAY map value)
// Discriminated by sid_function_entry.action. Size is pinned at
// SID_AUX_PLUGIN_RAW_MAX by the plugin_raw variant (see below), so adding
// or growing a behavior variant does not change the map value size as long
// as it stays within the cap.
struct sid_aux_entry {
    union {
        // End.X, End.DX6, End.DX2, End.DX4: nexthop address (DX2 stores OIF
        // and DX4 its IPv4 nexthop in the first 4 bytes).
        // oif is the egress device of a link-local End.X or End.DX6 nexthop, 0 for a
        // nexthop the FIB resolves; it sits at the offset of usid.oif so
        // uA's classic End.X fall-through reads either view (SID_AUX_ADJ_OIF_OFF).
        struct {
            __u8 nexthop[IPV6_ADDR_LEN];
            __u8 _pad[24];
            __u32 oif;
        } nexthop;                                         // 44 bytes

        // End.DT2: L2 bridge domain parameters
        struct {
            __u16 bd_id;
            __u16 _pad;
            __u32 bridge_ifindex;
        } l2;                                              // 8 bytes

        // End.DX2V: VLAN cross-connect table parameters
        struct {
            __u16 table_id;
            __u16 _pad;
        } dx2v;                                            // 4 bytes

        // End.M.GTP4.E: GTP-U to IPv4
        struct {
            __u8 args_offset;
            __u8 gtp_v4_src_addr[IPV4_ADDR_LEN];
            __u8 v4src_from_outer; // 1 = extract the GTP-U IPv4 source from the
                                   // outer IPv6 SA at v4src_position (RFC 9433
                                   // §6.6); 0 = use gtp_v4_src_addr. A separate
                                   // flag (not a zero sentinel) so position 0
                                   // stays expressible.
            __u8 v4src_position;   // bit offset 0..96 into the outer IPv6 SA
            __u8 _pad;
        } gtp4e;                                           // 8 bytes

        // End.M.GTP6.D: GTP-U IPv6 decode. num_segments, src_addr and
        // segments are SR Policy B and source S bound to the SID (RFC 9433
        // §6.3), which a GTP-U/IPv6 packet without an SRH to the SID is
        // encapsulated into; num_segments 0 binds none, the layout entries
        // written before the policy existed have.
        struct {
            __u8 args_offset;
            __u8 num_segments;
            __u8 _pad[6];
            __u8 src_addr[IPV6_ADDR_LEN];
            __u8 segments[MAX_SEGMENTS][IPV6_ADDR_LEN];
        } gtp6d;                                           // 184 bytes

        // End.M.GTP6.E: GTP-U to IPv6
        struct {
            __u8 args_offset;
            __u8 _pad[7];
            __u8 src_addr[IPV6_ADDR_LEN];
            __u8 dst_addr[IPV6_ADDR_LEN];
        } gtp6e;                                           // 40 bytes

        // End.B6/End.B6.Encaps: policy headend configuration
        // Replaces the former end_b6_policy_map (LPM trie).
        struct headend_entry b6_policy;                    // 208 bytes
        struct {
            struct headend_entry policy;
            __u8 kind;
            __u8 block_len_bytes;
            __u8 csid_len_bytes;
        } b6_csid;

        // End.T/DT4/DT6/DT46: VRF-aware FIB lookup target. uT and
        // End.T(REPLACE) alias it through their leading bytes (usid).
        // vrf_device is 1 when the control plane bound the SID to a VRF
        // device: the lookup then reads that VRF's table only
        // (SRV6_FIB_VRF_DEV in core/srv6_fib.h).
        struct {
            __u32 vrf_ifindex;
            __u8 vrf_device;
        } l3vrf;                                           // 5 bytes

        // End.AS/AD forward direction (service programming proxy).
        // inner_type is a single SVC_INNER_* bit: the one payload type the
        // proxy segment carries (the draft's INNER-TYPE, not a mask).
        // With SVC_AUX_F_STATIC_MAC the control plane pre-resolved the
        // service MAC (draft NH-ADDR) and the IFACE-OUT source MAC, so the
        // forward path rewrites both and redirects; without it the inner
        // DA is resolved through the FIB (the operator routes it via
        // IFACE-OUT). iface_in mirrors the paired return circuit for
        // cleanup and display only — the forward path never reads it.
        struct {
            __u32 iface_out;         // OIF towards the service
            __u32 iface_in;          // paired IFACE-IN (control plane only)
            __u16 vlan_in;           // paired IFACE-IN VLAN (control plane only)
            __u8  inner_type;        // SVC_INNER_IPV4 / _IPV6 / _ETHERNET
            __u8  flags;             // SVC_AUX_F_*
            __u8  dmac[ETH_ALEN];    // service MAC, valid with STATIC_MAC
            __u8  smac[ETH_ALEN];    // IFACE-OUT source MAC, valid with STATIC_MAC
            __u8  hop_limit_margin;  // End.AD cache update margin (AS: unused)
            __u8  _pad;
        } service;                                         // 26 bytes

        // End.AN: NF-catalog metadata for the SR-aware service behind
        // this SID. The data plane never reads it (End.AN forwards
        // exactly like End); it exists so SidFunctionList doubles as the
        // service registration point for NF discovery.
        struct {
            char service_name[64];   // null-terminated ASCII
        } an_meta;                                         // 64 bytes

        // uN / uA / uT (NEXT-C-SID) and End/End.X with REPLACE-CSID
        // (RFC 9800): shift/replace parameters. nexthop
        // sits at offset 0 with the same layout as the nexthop variant so
        // uA's classic End.X fall-through reads either view. uT reuses the
        // same aliasing the other way: it has no nexthop, so the control
        // plane writes the VRF ifindex into the leading 4 bytes and the
        // data plane reads it through the l3vrf view (uN leaves them zero,
        // block_len_bytes is the locator block length in bytes (LBL/8; F3216 => 4,
        // F4816 => 6). csid_len_bytes is the C-SID length in bytes (2 or 4 for
        // NEXT-C-SID F3216/F4816/F3232 and REPLACE-C-SID; 0 with block=4 stays
        // F3216 for legacy pinned maps).
        // target_block/target_block_len_bytes express End.LBS/End.XLBS
        // (RFC 9800 Sec.7): when target_block_len_bytes is non-zero the
        // advance composes the new DA on that block instead of in place.
        // The bits beyond the target block length are zero.
        struct {
            __u8 nexthop[IPV6_ADDR_LEN];
            __u8 block_len_bytes;
            __u8 csid_len_bytes;
            __u8 _pad[2];
            __u8 target_block[IPV6_ADDR_LEN];
            __u8 target_block_len_bytes;
            __u8 _pad2[3];
            __u32 oif;  // uA, End.X(REP): egress of a link-local nexthop, as nexthop.oif
        } usid;                                            // 44 bytes

        // Plugin-defined raw payload. Sized larger than every behavior
        // variant so it is the union's layout anchor (pins the union size).
        // Plugin code interprets this via VINBERO_PLUGIN_AUX_CAST after
        // verifying sizeof(target_type) <= sizeof(plugin_raw) at compile time.
        __u8 plugin_raw[SID_AUX_PLUGIN_RAW_MAX];
    };
} __attribute__((packed, aligned(4)));

_Static_assert(_Alignof(struct sid_aux_entry) == 4, "End.B6 needs an aligned headend entry");
#define SID_AUX_OFFSET(field, offset) \
    _Static_assert(__builtin_offsetof(struct sid_aux_entry, field) == offset, \
                   "sid_aux_entry." #field " must match the SDK")
SID_AUX_OFFSET(nexthop.nexthop, 0);
SID_AUX_OFFSET(l2.bd_id, 0);
SID_AUX_OFFSET(l2.bridge_ifindex, 4);
SID_AUX_OFFSET(dx2v.table_id, 0);
SID_AUX_OFFSET(gtp4e.args_offset, 0);
SID_AUX_OFFSET(gtp4e.gtp_v4_src_addr, 1);
SID_AUX_OFFSET(gtp4e.v4src_from_outer, 5);
SID_AUX_OFFSET(gtp4e.v4src_position, 6);
SID_AUX_OFFSET(gtp6d.args_offset, 0);
SID_AUX_OFFSET(gtp6d.num_segments, 1);
SID_AUX_OFFSET(gtp6d.src_addr, 8);
SID_AUX_OFFSET(gtp6d.segments, 24);
SID_AUX_OFFSET(gtp6e.args_offset, 0);
SID_AUX_OFFSET(gtp6e.src_addr, 8);
SID_AUX_OFFSET(gtp6e.dst_addr, 24);
SID_AUX_OFFSET(b6_policy, 0);
SID_AUX_OFFSET(b6_csid.kind, 208);
SID_AUX_OFFSET(b6_csid.block_len_bytes, 209);
SID_AUX_OFFSET(b6_csid.csid_len_bytes, 210);
SID_AUX_OFFSET(l3vrf.vrf_ifindex, 0);
SID_AUX_OFFSET(l3vrf.vrf_device, 4);
SID_AUX_OFFSET(service.iface_out, 0);
SID_AUX_OFFSET(service.iface_in, 4);
SID_AUX_OFFSET(service.vlan_in, 8);
SID_AUX_OFFSET(service.inner_type, 10);
SID_AUX_OFFSET(service.flags, 11);
SID_AUX_OFFSET(service.dmac, 12);
SID_AUX_OFFSET(service.smac, 18);
SID_AUX_OFFSET(service.hop_limit_margin, 24);
SID_AUX_OFFSET(an_meta.service_name, 0);
SID_AUX_OFFSET(usid.nexthop, 0);
SID_AUX_OFFSET(usid.block_len_bytes, 16);
SID_AUX_OFFSET(usid.csid_len_bytes, 17);
SID_AUX_OFFSET(usid.target_block, 20);
SID_AUX_OFFSET(usid.target_block_len_bytes, 36);
SID_AUX_OFFSET(plugin_raw, 0);
#undef SID_AUX_OFFSET

// plugin_raw must remain the largest variant so the union size is pinned;
// if a behavior variant ever outgrows the cap, bump SID_AUX_PLUGIN_RAW_MAX.
_Static_assert(sizeof(struct headend_entry) <= SID_AUX_PLUGIN_RAW_MAX,
               "headend_entry must fit the sid_aux plugin_raw anchor");
// The union size is plugin ABI: adding a variant must not grow it.
_Static_assert(sizeof(struct sid_aux_entry) == SID_AUX_PLUGIN_RAW_MAX,
               "sid_aux_entry union must stay pinned at the plugin_raw size");
// An End.X-family adjacency is its nexthop at offset 0 and its egress at
// this offset, in the nexthop view (End.X) and the usid view (uA,
// End.X(REP)) alike: the adjacency helpers read it through the nexthop
// view whichever behaviour wrote it. Mirrored on the Go side as
// bpf.SidAuxAdjOifOffset.
#define SID_AUX_ADJ_OIF_OFF 40
_Static_assert(__builtin_offsetof(struct sid_aux_entry, nexthop.oif) == SID_AUX_ADJ_OIF_OFF &&
               __builtin_offsetof(struct sid_aux_entry, usid.oif) == SID_AUX_ADJ_OIF_OFF,
               "an adjacency's oif must sit at the same offset in the nexthop and usid views");

// Key for FDB map: Bridge Domain ID + MAC address
struct fdb_key {
    __u16 bd_id;                   // Bridge Domain ID
    __u8 mac[ETH_ALEN];            // 6 bytes
} __attribute__((packed));         // 8 bytes total

// RFC 7432 Ethernet Segment Identifier length (Type 0-5).
#define ESI_LEN 10

// Value for FDB map: supports local and remote entries
struct fdb_entry {
    __u32 oif;                     // Local: output interface index, Remote: 0
    __u8 is_remote;                // 0=local, 1=remote (use bd_peer_map)
    __u8 is_static;                // 1=static (never aged out), 0=dynamic (BPF-learned)
    __u16 peer_index;              // Remote: bd_peer_map index. Local: VLAN of the MAC's circuit (0 = none)
    __u16 bd_id;                   // Legacy copy; forwarding uses fdb_key.bd_id
    __u8 _pad[2];
    __u64 last_seen;               // Best-effort aging timestamp, not part of the forwarding identity
    __u8 esi[ESI_LEN];             // Remote only: ES this MAC was learned from (all-zero = single-homing)
    __u8 _pad_esi[2];
} __attribute__((packed));         // 32 bytes total

// Sentinel value for "peer index not found" (find_peer_index_by_src)
#define BD_PEER_INDEX_INVALID 0xFFFF

// bd_peer index layout of one Bridge Domain (mirrored in pkg/bpf/maps.go):
//   [0, MAX_BUM_NEXTHOPS)            flood slots: RT3 (End.DT2M), operator
//                                    and plugin flood peers, the targets of
//                                    the BUM loops.
//   [BD_PEER_ES_BASE, +ES_COUNT)     synthetic Ethernet Segment peers of
//                                    EVPN aliasing. An FDB entry pointing
//                                    here is a control-plane pointer that
//                                    MAC learning leaves alone.
//   [BD_PEER_UNICAST_BASE, +COUNT)   known-unicast peers: RT2 (End.DT2U) and
//                                    plugin unicast-only peers. Never
//                                    flooded to.
#define MAX_BUM_NEXTHOPS 32
#define BD_PEER_ES_BASE 32
#define BD_PEER_ES_COUNT 32
#define BD_PEER_UNICAST_BASE (BD_PEER_ES_BASE + BD_PEER_ES_COUNT)
#define BD_PEER_UNICAST_COUNT 64

_Static_assert(BD_PEER_ES_BASE >= MAX_BUM_NEXTHOPS &&
                   BD_PEER_UNICAST_BASE >= BD_PEER_ES_BASE + BD_PEER_ES_COUNT,
               "bd_peer index ranges must not overlap");
_Static_assert(BD_PEER_UNICAST_BASE + BD_PEER_UNICAST_COUNT <= BD_PEER_INDEX_INVALID,
               "bd_peer indices must stay below BD_PEER_INDEX_INVALID");

// Key for bd_peer_map: Bridge Domain ID + peer index
struct bd_peer_key {
    __u16 bd_id;
    __u16 index;                   // see the index layout above
} __attribute__((packed));

// Value: headend_entry (reuses existing struct for segments, src_addr, etc.)

// Reverse-lookup key for bd_peer_reverse_map: {bd_id, src_addr} → peer_index
// Used by End.DT2 to resolve peer_index in O(1) instead of iterating bd_peer_map.
struct bd_peer_reverse_key {
    __u16 bd_id;
    __u8 src_addr[IPV6_ADDR_LEN];    // Remote PE source address
    __u8 _pad[2];
} __attribute__((packed));

// Reverse-lookup value: peer index + ESI the peer attaches to (all-zero = single-homing).
// Co-locating ESI here lets the receiving side do split-horizon filtering in a
// single hash lookup.
struct bd_peer_reverse_val {
    __u16 index;
    __u8 esi[ESI_LEN];
    __u8 _pad[4];
} __attribute__((packed));

// RFC 7432 Ethernet Segment master table key.
struct esi_key {
    __u8 esi[ESI_LEN];
    __u8 _pad[6];
} __attribute__((packed));

// RT4 membership is independent of the RT2/RT3 per-BD forwarding peers.
struct esi_peer_key {
    __u8 esi[ESI_LEN];
    __u8 _pad[6];
    __u8 src_addr[IPV6_ADDR_LEN];
} __attribute__((packed));

_Static_assert(sizeof(struct esi_peer_key) == 32, "ESI peer key must be 32 bytes");

// RFC 7432 Ethernet Segment master table value.
// local_pe_src_addr is captured on EsCreate (not hard-coded via const volatile)
// so one BPF image can serve any number of SIDs without a reload.
#define ESI_AUTO_ROUTES 0
struct esi_entry {
    __u8 local_attached;           // 1 if this PE attaches to the ES
    __u8 redundancy_mode;          // enum esi_redundancy_mode
    __u8 df_mode;                 // 0 legacy, 1 RFC 7432
    __u8 df_ready;
    __u8 df_count;
    __u8 df_rank;
    __u8 _pad[2];                 // _pad[ESI_AUTO_ROUTES] mirrors EsiEntry.AutoESIRoutes
    __u8 df_pe_src_addr[IPV6_ADDR_LEN];    // current DF (all-zero = not configured)
    __u8 local_pe_src_addr[IPV6_ADDR_LEN]; // this PE's H.Encaps.L2 source for this ES
} __attribute__((packed));

_Static_assert(sizeof(struct esi_entry) == 40, "pinned ESI value layout");

// The V for this segment and BD comes from its local circuits.
static __always_inline int esi_rfc_df(const struct esi_entry *e, __u32 v)
{
    __u32 n = e->df_count;
    return e->df_mode == 1 && e->df_ready == 1 && v && n && n <= 33 && v % n == e->df_rank;
}

enum esi_redundancy_mode {
    ESI_REDUNDANCY_MODE_UNSPECIFIED   = 0,
    ESI_REDUNDANCY_MODE_SINGLE_HOMING = 1,
    ESI_REDUNDANCY_MODE_ALL_ACTIVE    = 2,
    ESI_REDUNDANCY_MODE_SINGLE_ACTIVE = 3,
};

// Side table: (bd_id, peer index) → peer's ESI. Keeps ESI out of
// bd_peer_map's HeadendEntry value so that struct stays shared with L3
// headend maps.
struct bd_peer_l2_ext_key {
    __u16 bd_id;
    __u16 index;
} __attribute__((packed));

struct bd_peer_l2_ext_val {
    __u8 esi[ESI_LEN];
    __u8 _pad[6];
} __attribute__((packed));

// Side table: (ifindex, vlan_id) → local AC's source ESI.
// Reuses headend_l2_key so Go-side updates parallel headend_l2_map.
struct headend_l2_ext_val {
    __u8 esi[ESI_LEN];
    __u16 bd_id;                  // circuit domain, rebuilt with the unpinned extension
    __u32 df_id;                  // configured override, zero for automatic
} __attribute__((packed));

// BD → local ES lookup for split horizon and DF judgement. Populated from
// the HeadendL2 side-table whenever an HeadendL2 carries an ESI: esi is the
// ESI of the BD's AC with the lowest {ifindex, vlan_id} among those on a
// segment. With all of the BD's ACs on that segment, the DT2M RX path takes
// its verdict for the whole frame. flags has BD_LOCAL_ESI_MIXED when other
// ACs (single-homed ones, or another segment's) share the BD: the verdict
// is then per port (l2vpn/es_filter.h).
struct bd_local_esi_val {
    __u8 esi[ESI_LEN];
    __u8 flags;               // BD_LOCAL_ESI_*
    __u8 _pad;
    __u32 df_id;                 // effective V of the first segment
} __attribute__((packed));

#define BD_LOCAL_ESI_MIXED 0x01

// Global IRB policy (single entry, index 0). enabled gates the IRB gateway
// lookup so bridge domains without IRB bypass the hash lookup.
struct irb_policy {
    __u8 enabled;
    __u8 _pad[3];
} __attribute__((packed));

_Static_assert(sizeof(struct irb_policy) == 4, "irb_policy must be 4 bytes");

// Key for bd_irb_gw_map: Bridge Domain ID + Anycast Gateway MAC.
struct bd_irb_gw_key {
    __u16 bd_id;
    __u8 mac[ETH_ALEN];
} __attribute__((packed));

_Static_assert(sizeof(struct bd_irb_gw_key) == 8, "bd_irb_gw_key must be 8 bytes");

// Value for bd_irb_gw_map: target L3 VRF ID, SVI (bridge) ifindex, kernel L3
// VRF device ifindex (for Asymmetric IRB bpf_fib_lookup), and mode flag.
struct bd_irb_gw_val {
    __u32 l3_vrf_id;
    __u32 svi_ifindex;
    __u32 l3_vrf_ifindex; // Kernel VRF device ifindex for bpf_fib_lookup (SRV6_FIB_VRF_DEV)
    __u8  asymmetric;     // 0 = Symmetric IRB, 1 = Asymmetric IRB
    __u8  _pad[3];
} __attribute__((packed));

_Static_assert(sizeof(struct bd_irb_gw_val) == 16, "bd_irb_gw_val must be 16 bytes");

// Value for svi_to_bd_map: egress SVI (bridge) ifindex -> Bridge Domain ID.
struct svi_to_bd_val {
    __u16 bd_id;
    __u16 _pad;
} __attribute__((packed));

_Static_assert(sizeof(struct svi_to_bd_val) == 4, "svi_to_bd_val must be 4 bytes");

#endif // XDP_PROG_H
