#ifndef XDP_TAILCALL_H
#define XDP_TAILCALL_H

#include <linux/types.h>
#include <bpf/bpf_helpers.h>

#include "core/xdp_prog.h"

// ========== Tail Call Constants ==========

// Plugin slot base indices (built-in behaviors use their enum value directly)
#define ENDPOINT_PLUGIN_BASE  32
#define HEADEND_PLUGIN_BASE   16

// PROG_ARRAY sizes: enum max + reserved + plugin slots
#define ENDPOINT_PROG_MAX     64   // enum(23) + reserved(9) + plugin(32)
#define HEADEND_PROG_MAX      32   // enum(8) + reserved(8) + plugin(16)

// Per-CPU context key (single-element array)
#define TAILCALL_CTX_KEY 0

// Dispatch type constants. HEADEND is split into V4/V6/L2 so
// tailcall_epilogue can pick the right slot_stats_* map without
// inspecting packet headers. The L2 dispatch reuses the headend variant
// of tailcall_ctx because struct headend_entry already carries bd_id
// and the SRH that h_encaps_l2 needs.
#define DISPATCH_LOCALSID    0   // SRH present (via process_srv6_localsid)
#define DISPATCH_NOSRH       1   // No SRH (via process_srv6_decap_nosrh)
#define DISPATCH_HEADEND_V4  2   // Headend IPv4 encapsulation
#define DISPATCH_HEADEND_V6  3   // Headend IPv6 encapsulation
#define DISPATCH_HEADEND_L2  4   // Headend L2 (H.Encaps.L2 / H.Encaps.L2.Red)
#define DISPATCH_SERVICE_RETURN 5 // Service-proxy return path (via try_service_return);
                                  // reuses the headend variant of tailcall_ctx (End.AS
                                  // carries its static CACHE as a headend_entry).
                                  // l3_offset contract: L3-typed circuits carry the
                                  // real L3 offset; Ethernet-typed circuits carry 0
                                  // (the whole frame is the payload to re-encapsulate)
// Not a dispatch: endpoint_handoff sets it when its tail call failed, so that
// the epilogue counts no slot for the SID that did not run.
#define DISPATCH_HANDOFF_FAILED 0xff

// ========== Tail Call Context ==========

// Context passed from dispatcher to tail call target via per-CPU map.
// Dispatcher writes before bpf_tail_call; target reads on entry.
struct tailcall_ctx {
    __u16 l3_offset;        // Distance from packet start to L3 header (14/18/22).
                            // Unused for DISPATCH_HEADEND_L2 (set to 0 by dispatcher).
    __u8  dispatch_type;    // DISPATCH_LOCALSID / DISPATCH_NOSRH / DISPATCH_HEADEND_V{4,6} / DISPATCH_HEADEND_L2
    __u8  inner_proto;      // For DISPATCH_NOSRH: nexthdr (IPPROTO_IPIP/IPV6/ETHERNET; UDP for End.M.GTP6.D)
    __u8  slot;             // Tail-call target slot. Physical type is u8 (0-255);
                            // logically bounded to slot_stats_* map size (64/32)
                            // and masked on read in tailcall_epilogue. Denormalized
                            // from sid_entry.action / headend.mode so the epilogue
                            // doesn't need to switch on dispatch_type for union access.
    __u8  irb_routed;       // 0 = normal, 1 = Symmetric IRB routed handoff; preserves 4-byte alignment for vrf_id
    __u16 svc_vlan_id;      // DISPATCH_SERVICE_RETURN only: the circuit VLAN the
                            // front door matched (needed by the End.AD return
                            // target to key ad_cache_map; the Ethernet-circuit
                            // l3_offset=0 contract erases it from the offsets).
                            // Set by tailcall_ctx_set_svc_vlan on every service
                            // dispatch; stale for other dispatch types.
    __u32 vrf_id;           // Ingress VRF (front door), set once at the XDP entry
                            // (xdp_main) before dispatch. Lives outside the union
                            // so the dispatcher's union memcpy preserves it; read
                            // by downstream handlers (e.g. the MUP uplink gate).
    __u32 flow_hash;        // Inner 5-tuple flow hash (0 for L2/endpoint dispatch).
                            // Written by the headend dispatchers, and re-derived by
                            // the End.AS service-return target, which reaches the
                            // same headend encap path. Feeds the outer IPv6 flow
                            // label for underlay ECMP entropy and later per-policy
                            // weighted segment-list selection.
    union {
        // Endpoint (localsid/nosrh). Aux is re-looked up by target.
        struct sid_function_entry sid_entry;
        struct {
            struct sid_function_entry entry;
            __u32 handoff_bytes; // nonzero for the receiving slot to count
            __u8 seen; // stats bits carried between local SIDs of one packet
        } csid;
        // Headend (the union's size anchor). Copied because LPM trie
        // re-lookup is expensive.
        struct headend_entry headend;
    };
} __attribute__((packed));

// Keep struct tailcall_ctx pinned to the SDK v6 ABI size.
_Static_assert(sizeof(struct tailcall_ctx) == 224,
               "tailcall_ctx size must stay 224 bytes");

#endif // XDP_TAILCALL_H
