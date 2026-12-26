#ifndef XDP_TAILCALL_HELPERS_H
#define XDP_TAILCALL_HELPERS_H

// This file must be included AFTER xdp_map.h (needs map declarations).
// xdp_tailcall.h defines the struct/constants; this file provides the helpers.

#include <stdbool.h>
#include <linux/ipv6.h>
#include <bpf/bpf_endian.h>

#include "core/xdp_tailcall.h"
#include "core/xdp_stats.h"

// ========== Context Helpers ==========

// Write the context of an endpoint. `slot` is the tail-call index
// (= entry->action). `first_endpoint` is false when another endpoint has
// already run on this packet (endpoint_handoff).
static __always_inline int tailcall_ctx_write_sid_step(
    struct sid_function_entry *entry,
    __u16 l3_offset,
    __u8 dispatch_type,
    __u8 inner_proto,
    __u8 slot,
    bool first_endpoint)
{
    __u32 key = TAILCALL_CTX_KEY;
    struct tailcall_ctx *tctx = bpf_map_lookup_elem(&tailcall_ctx_map, &key);
    if (!tctx) return -1;
    if (enable_stats && first_endpoint)
        tctx->csid_end_seen = 0;
    tctx->l3_offset = l3_offset;
    tctx->dispatch_type = dispatch_type;
    tctx->inner_proto = inner_proto;
    tctx->slot = slot;
    tctx->flow_hash = 0; // never carry a previous packet's hash into an endpoint
    __builtin_memcpy(&tctx->sid_entry, entry, sizeof(*entry));
    return 0;
}

// The same for the first endpoint of a packet (the localsid and nosrh
// dispatchers).
static __always_inline int tailcall_ctx_write_sid(
    struct sid_function_entry *entry,
    __u16 l3_offset,
    __u8 dispatch_type,
    __u8 inner_proto,
    __u8 slot)
{
    return tailcall_ctx_write_sid_step(entry, l3_offset, dispatch_type, inner_proto, slot, true);
}

// Whether a packet without an SRH (DISPATCH_NOSRH) whose IPv6 Next Header
// is nh runs the behavior `action`. NEXT-C-SID and REPLACE-CSID process any
// upper-layer protocol without an SRH. In slot 11 this applies only to
// compressed bindings. Classic B6 must still reach the headend lookup
// or pass directly to the kernel after a local shift. Every other
// behavior only a tunnel payload, which the behavior decapsulates or drops.
// A packet this refuses carries the SID's upper-layer header and is not the
// SID's to process.
static __always_inline int nosrh_dispatchable(const struct sid_function_entry *entry, __u8 nh)
{
    __u8 action = entry->action;
    return (action == SRV6_LOCAL_ACTION_END_B6_ENCAPS && (entry->flavor & B6_CSID_FLAG)) ||
           action == SRV6_LOCAL_ACTION_END_UN ||
           action == SRV6_LOCAL_ACTION_END_UA ||
           action == SRV6_LOCAL_ACTION_END_UT ||
           action == SRV6_LOCAL_ACTION_END_REPLACE ||
           action == SRV6_LOCAL_ACTION_END_X_REPLACE ||
           nh == IPPROTO_IPIP || nh == IPPROTO_IPV6 || nh == IPPROTO_ETHERNET;
}

// Whether a packet without an SRH runs the End.M.GTP6.D of entry: a UDP
// packet to the GTP-U port (2152), and only when the SID has an SR policy
// bound, which it encapsulates the packet into (RFC 9433 §6.3). At the front
// door any other packet goes on to the headend stage, where a covering entry
// may take it; after a local SID's advance it goes to the kernel. ip6h is
// checked against data_end by the caller (the no-SRH dispatcher, re-dispatch).
static __always_inline int nosrh_gtp6_d_bound(
    struct xdp_md *ctx, const struct sid_function_entry *entry, struct ipv6hdr *ip6h)
{
    if (entry->action != SRV6_LOCAL_ACTION_END_M_GTP6_D || ip6h->nexthdr != IPPROTO_UDP || !entry->aux_index)
        return 0;
    __be16 *dport = (__be16 *)((void *)(ip6h + 1) + 2); // udphdr.dest
    if ((void *)(dport + 1) > (void *)(long)ctx->data_end || *dport != bpf_htons(2152))
        return 0;
    __u32 idx = entry->aux_index;
    struct sid_aux_entry *aux = bpf_map_lookup_elem(&sid_aux_map, &idx);
    return aux && aux->gtp6d.num_segments != 0;
}

// Write headend context. Caller must pass DISPATCH_HEADEND_V4/V6/L2 so the
// epilogue can select the right stats map. `slot` is the tail-call index
// (= entry->mode). `flow_hash` is the inner flow hash for outer flow-label
// entropy (0 when the dispatcher does not hash, e.g. endpoint dispatch).
static __always_inline int tailcall_ctx_write_headend(
    struct headend_entry *entry,
    __u16 l3_offset,
    __u8 dispatch_type,
    __u8 slot,
    __u32 flow_hash)
{
    __u32 key = TAILCALL_CTX_KEY;
    struct tailcall_ctx *tctx = bpf_map_lookup_elem(&tailcall_ctx_map, &key);
    if (!tctx) return -1;
    tctx->l3_offset = l3_offset;
    tctx->dispatch_type = dispatch_type;
    tctx->slot = slot;
    tctx->flow_hash = flow_hash;
    __builtin_memcpy(&tctx->headend, entry, sizeof(*entry));
    return 0;
}

// Set the ingress VRF on the per-CPU context and clear irb_routed so a
// previous IRB-routed packet on this CPU never leaks into a normal packet.
static __always_inline void tailcall_ctx_set_vrf(__u32 vrf_id)
{
    __u32 key = TAILCALL_CTX_KEY;
    struct tailcall_ctx *tctx = bpf_map_lookup_elem(&tailcall_ctx_map, &key);
    if (tctx) {
        tctx->vrf_id = vrf_id;
        tctx->irb_routed = 0;
    }
}

static __always_inline void tailcall_ctx_set_irb_vrf(__u32 vrf_id)
{
    __u32 key = TAILCALL_CTX_KEY;
    struct tailcall_ctx *tctx = bpf_map_lookup_elem(&tailcall_ctx_map, &key);
    if (tctx) {
        tctx->vrf_id = vrf_id;
        tctx->irb_routed = 1;
    }
}

static __always_inline int tailcall_ctx_is_irb_routed(void)
{
    __u32 key = TAILCALL_CTX_KEY;
    struct tailcall_ctx *tctx = bpf_map_lookup_elem(&tailcall_ctx_map, &key);
    return tctx && tctx->irb_routed != 0;
}

// Set the service-return circuit VLAN. Called by try_service_return before
// the tail call; only DISPATCH_SERVICE_RETURN targets read it.
static __always_inline void tailcall_ctx_set_svc_vlan(__u16 vlan_id)
{
    __u32 key = TAILCALL_CTX_KEY;
    struct tailcall_ctx *tctx = bpf_map_lookup_elem(&tailcall_ctx_map, &key);
    if (tctx)
        tctx->svc_vlan_id = vlan_id;
}

// Read context (called by tail call targets)
static __always_inline struct tailcall_ctx *tailcall_ctx_read(void)
{
    __u32 key = TAILCALL_CTX_KEY;
    return bpf_map_lookup_elem(&tailcall_ctx_map, &key);
}

// Read context in a built-in endpoint program (sid_endpoint_progs). Local
// SIDs serve only the global VRF, and the dispatchers never tail-call an
// endpoint for a tenant packet. A plugin can still bpf_tail_call a built-in
// slot from any context, a headend plugin running for a tenant packet for
// example, so the endpoint checks the ingress VRF itself: a non-zero vrf_id
// reads as no context, and every caller drops on that.
//
// The same goes for a context no endpoint dispatcher wrote. The union then
// holds a headend_entry, and its mode (16 to 31 for a plugin) would read as a
// built-in SID action, for which a decap needs no VRF grant.
static __always_inline struct tailcall_ctx *tailcall_ctx_read_endpoint(void)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read();
    if (!tctx || tctx->vrf_id != 0)
        return NULL;
    if (tctx->dispatch_type != DISPATCH_LOCALSID &&
        tctx->dispatch_type != DISPATCH_NOSRH)
        return NULL;
    return tctx;
}

// Read context in a built-in headend program (headend_v4/v6/l2_progs). An
// endpoint dispatch writes only the 4 bytes of sid_entry into the union, so the
// rest of headend is what the last headend packet on this CPU left there, the
// segment list of another tenant included. Such a context reads as none, and
// every caller drops on that.
static __always_inline struct tailcall_ctx *tailcall_ctx_read_headend(void)
{
    struct tailcall_ctx *tctx = tailcall_ctx_read();
    if (!tctx)
        return NULL;
    if (tctx->dispatch_type != DISPATCH_HEADEND_V4 &&
        tctx->dispatch_type != DISPATCH_HEADEND_V6 &&
        tctx->dispatch_type != DISPATCH_HEADEND_L2)
        return NULL;
    return tctx;
}

// Count an invocation of the slot tctx describes, in the map of its dispatch
// type. Gated inside slot_stats_inc (same enable_stats pattern as stats_inc).
// Masks bound slot to each map's range so the verifier can prove the lookup
// key is in-range.
static __always_inline void tailcall_count_slot(const struct tailcall_ctx *tctx, __u64 pkt_len)
{
    __u32 slot = tctx->slot;
    switch (tctx->dispatch_type) {
    case DISPATCH_LOCALSID:
    case DISPATCH_NOSRH:
        slot_stats_inc(&slot_stats_endpoint, slot & (SLOT_STATS_ENDPOINT_MAX - 1), pkt_len);
        break;
    case DISPATCH_HEADEND_V4:
        slot_stats_inc(&slot_stats_headend_v4, slot & (SLOT_STATS_HEADEND_MAX - 1), pkt_len);
        break;
    case DISPATCH_HEADEND_V6:
        slot_stats_inc(&slot_stats_headend_v6, slot & (SLOT_STATS_HEADEND_MAX - 1), pkt_len);
        break;
    case DISPATCH_HEADEND_L2:
        slot_stats_inc(&slot_stats_headend_l2, slot & (SLOT_STATS_HEADEND_MAX - 1), pkt_len);
        break;
    case DISPATCH_SERVICE_RETURN:
        slot_stats_inc(&slot_stats_service_return, slot & (SLOT_STATS_SVC_RETURN_MAX - 1), pkt_len);
        break;
    default:
        break;
    }
}

// ========== Tail Call Epilogue ==========
//
// A tail call replaces the current BPF frame. Dispatchers must inline
// into vinbero_main: a target called from a subprogram could return to
// vinbero_main and count the action twice. The target alone records the
// final action here. This helper is __noinline so BPF_CALL instructions
// referencing it are visible to the plugin validator (~2-5ns overhead).
//
// warn_unused_result catches `tailcall_epilogue(ctx, XDP_DROP);` (call
// without return) at compile time — a common plugin-author mistake that
// the static validator cannot detect.
static __noinline __attribute__((warn_unused_result))
int tailcall_epilogue(struct xdp_md *ctx, int action)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    __u64 pkt_len = data_end - data;

    stats_action_inc(action, pkt_len);

    // Per-slot invocation counter.
    struct tailcall_ctx *tctx = tailcall_ctx_read();
    if (tctx)
        tailcall_count_slot(tctx, pkt_len);

    return xdp_final_action(action);
}

#define TAILCALL_RETURN(ctx, action) return tailcall_epilogue(ctx, action)

#endif // XDP_TAILCALL_HELPERS_H
