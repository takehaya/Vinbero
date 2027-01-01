#ifndef ES_FILTER_H
#define ES_FILTER_H

// Split horizon and DF filtering of End.DT2M, port by port.
//
// A BUM frame from a remote PE must not reach the local ports of an
// Ethernet Segment that the sending PE also attaches to (split horizon,
// RFC 7432 section 8.3, here by the sender's address: local bias), nor
// those of a segment this PE is not the Designated Forwarder of (RFC 7432
// section 8.5). Every other port of the bridge domain gets the frame: a
// single-homed host on a PE that is non-DF for some segment, or that
// shares one with the sender, still receives the broadcasts of the bridge
// domain.
//
// A BD whose ports are all on one segment needs no more than one verdict
// for the whole frame (bd_local_esi_map, End.DT2M in
// endpoint/srv6_endpoint_l2.h). A BD that mixes ports of a segment with
// other ports (single-homed ones, or another segment's) has
// BD_LOCAL_ESI_MIXED set and its ports in bd_es_port_map. When the
// verdicts leave out some of its ports but not all, End.DT2M delivers a
// known unicast itself unless its port is left out, and hands a flood to
// vinbero_tc_ingress (core/decap_meta.h, DECAP_META_KIND_ES_FLOOD), which
// sends one copy to each port that is not.
//
// Kept out of core/ on purpose: plugins include core/xdp_map.h.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "core/xdp_prog.h"
#include "core/xdp_map.h"
#include "core/esi.h"

// Bounds of one BD's table. The control plane leaves BD_LOCAL_ESI_MIXED
// clear for a BD beyond them, which then keeps the verdict of its first
// segment for the whole frame (pkg/bpf/es_ports.go).
#define BD_ES_MAX_PORTS 32
#define BD_ES_MAX_ESIS  8
// bd_es_port.es of a port on no segment.
#define BD_ES_PORT_PLAIN 0xff

_Static_assert(BD_ES_MAX_ESIS <= 32, "the verdict masks are 32-bit sets of segments");

struct bd_es_esi {
    __u8 esi[ESI_LEN];
    __u8 _pad[2];
    __u32 df_id;
};

struct bd_es_port {
    __u32 ifindex;            // the AC's device, where a flood copy is sent
    __u8 es;                  // index into bd_es_ports.esi, or BD_ES_PORT_PLAIN
    __u8 _pad[3];
};

struct bd_es_ports {
    __u8 nports;              // ports in port[], one per device
    __u8 nesis;               // segments in esi[], each with at least one port
    __u8 nplain;              // ports on no segment
    __u8 _pad;
    struct bd_es_esi esi[BD_ES_MAX_ESIS];
    struct bd_es_port port[BD_ES_MAX_PORTS];
};

_Static_assert(sizeof(struct bd_es_ports) == 4 + 16 * BD_ES_MAX_ESIS + 8 * BD_ES_MAX_PORTS, "bd_es_ports layout");

// bd_id -> the BD's ports by segment, only for a BD with BD_LOCAL_ESI_MIXED.
// The control plane writes the table before it sets the flag and clears the
// flag before it deletes the table; a frame that finds the flag but no
// table keeps the verdict of the whole BD.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32 /* bd_id */);
    __type(value, struct bd_es_ports);
    __uint(max_entries, 512);
    // Not BPF_F_RDONLY_PROG: the verifier reads a pointer argument of a
    // global function (bd_es_masks) as one it may write through.
    __uint(map_flags, BPF_F_NO_PREALLOC);
} bd_es_port_map SEC(".maps");

// Verdicts. bd_es_masks takes SPLIT_HORIZON and NON_DF apart as bits 0 and 1.
#define ES_RX_FORWARD       0
#define ES_RX_SPLIT_HORIZON 1
#define ES_RX_NON_DF        2
// bd_es_port_verdict: the device is not a port of the table.
#define ES_RX_NOT_A_PORT    3
_Static_assert(ES_RX_SPLIT_HORIZON == 1 && ES_RX_NON_DF == 2, "bd_es_masks reads the verdict as bits");

static __always_inline struct bd_peer_reverse_val *es_rx_reverse(__u16 bd_id, const __u8 sender[IPV6_ADDR_LEN])
{
    struct bd_peer_reverse_key rk = { .bd_id = bd_id };
    __builtin_memcpy(rk.src_addr, sender, IPV6_ADDR_LEN);
    return bpf_map_lookup_elem(&bd_peer_reverse_map, &rk);
}

// Whether the sender's reverse entry in BD bd_id names a segment this PE
// attaches (es_rx_verdict).
static __always_inline bool es_rx_shares(__u16 bd_id, const __u8 sender[IPV6_ADDR_LEN])
{
    struct bd_peer_reverse_val *rv = es_rx_reverse(bd_id, sender);
    return rv && !esi_is_zero(rv->esi) && esi_is_local_attached(rv->esi);
}

// es_rx_shares for the per-port verdicts, unless RT4 lists the sender on
// the segment its reverse entry names: RT4 is then in use for the sender
// and decides each segment by itself (esi_peer_map), where the reverse
// entry cannot tell which other segments the PE shares.
static __always_inline bool es_rx_shares_unless_rt4(__u16 bd_id, const __u8 sender[IPV6_ADDR_LEN])
{
    struct bd_peer_reverse_val *rv = es_rx_reverse(bd_id, sender);
    if (!rv || esi_is_zero(rv->esi) || !esi_is_local_attached(rv->esi))
        return false;
    struct esi_peer_key pk = {};
    __builtin_memcpy(pk.esi, rv->esi, ESI_LEN);
    __builtin_memcpy(pk.src_addr, sender, IPV6_ADDR_LEN);
    __u8 *present = bpf_map_lookup_elem(&esi_peer_map, &pk);
    return !(present && *present);
}

// The sending PE's address, copied out of the packet: what the global
// functions below take.
struct es_sender {
    __u8 addr[IPV6_ADDR_LEN];
};

// What a frame from sender may do to the local ports on segment esi. The
// sender shares the segment when RT4 says so (esi_peer_map), for a segment
// this PE attaches (es create --local-attached), or, whatever the segment,
// when rv_shares: its reverse entry in the frame's BD names a segment this
// PE attaches (es_rx_shares). That entry holds one ESI per PE, the lowest of
// the RT2s it advertised in the BD (or an operator's peer), so it cannot
// tell which of several shared segments the frame came from. Otherwise on a
// segment this PE attaches only the DF forwards; only legacy fails open with no DF set.
// rv_shares < 0: not looked up yet, which is done only when RT4 does not
// decide (in bd_id).
static __always_inline int es_rx_verdict(const __u8 esi[ESI_LEN], int rv_shares, __u16 bd_id, __u32 df_id,
                                         const __u8 sender[IPV6_ADDR_LEN])
{
    // Allow a wide copy when the ESI starts at an aligned map value.
    struct esi_key ek __attribute__((aligned(8))) = {};
    __builtin_memcpy(ek.esi, esi, ESI_LEN);
    struct esi_entry *e = bpf_map_lookup_elem(&esi_map, &ek);
    bool attached = e && e->local_attached;
    if (attached) {
        struct esi_peer_key pk = {};
        __builtin_memcpy(pk.esi, esi, ESI_LEN);
        __builtin_memcpy(pk.src_addr, sender, IPV6_ADDR_LEN);
        __u8 *present = bpf_map_lookup_elem(&esi_peer_map, &pk);
        if (present && *present)
            return ES_RX_SPLIT_HORIZON;
    }
    if (rv_shares < 0)
        rv_shares = es_rx_shares(bd_id, sender);
    if (rv_shares)
        return ES_RX_SPLIT_HORIZON;
    if (!attached)
        return ES_RX_FORWARD;
    if (e->df_mode)
        return esi_rfc_df(e, df_id) ? ES_RX_FORWARD : ES_RX_NON_DF;
    if (!ipv6_is_zero(e->df_pe_src_addr) && !ipv6_equal(e->df_pe_src_addr, e->local_pe_src_addr))
        return ES_RX_NON_DF;
    return ES_RX_FORWARD;
}

// The sender as es_rx_segment_verdict takes it, on the stack.
struct es_from {
    __u8 addr[IPV6_ADDR_LEN];
    __u8 rv_shares;           // es_rx_shares_unless_rt4
    __u8 _pad[7];
};

// es_rx_verdict of one segment of a table. A global function on purpose: in
// the walk of bd_es_masks its verdict is a value the verifier does not
// know, so each step is one path. Inline, every step forks on the verdict
// and the masks built so far differ on each path, 3^8 of them for 8
// segments, which exceeds what the verifier of kernel 6.1 explores.
__noinline int es_rx_segment_verdict(const struct bd_es_esi *esi, const struct es_from *from)
{
    if (!esi || !from)
        return ES_RX_FORWARD;
    return es_rx_verdict(esi->esi, from->rv_shares, 0, esi->df_id, from->addr);
}

// The segments of table t whose ports a frame from sender must not reach,
// as two sets of t->esi[] indexes: split horizon in the low 32 bits, non-DF
// in the high 32 (ES_MASK_SH, ES_MASK_NDF). A global function on purpose:
// the verifier checks the walk once, not on every path that reaches it.
// The masks are built without a branch on the verdict (see
// es_rx_segment_verdict).
__noinline __u64 bd_es_masks(const struct bd_es_ports *t, __u32 bd_id, const struct es_sender *sender)
{
    if (!t || !sender)
        return 0;
    struct es_from from = {};
    __builtin_memcpy(from.addr, sender->addr, IPV6_ADDR_LEN);
    from.rv_shares = es_rx_shares_unless_rt4((__u16)bd_id, sender->addr);
    __u32 n = t->nesis;
    __u32 sh = 0, ndf = 0;
    for (__u32 i = 0; i < BD_ES_MAX_ESIS; i++) {
        if (i >= n)
            break;
        __u32 v = (__u32)es_rx_segment_verdict(&t->esi[i], &from);
        sh |= (v & ES_RX_SPLIT_HORIZON) << i;
        ndf |= ((v & ES_RX_NON_DF) >> 1) << i;
    }
    return (__u64)ndf << 32 | sh;
}

#define ES_MASK_SH(m)  ((__u32)(m))
#define ES_MASK_NDF(m) ((__u32)((m) >> 32))

// The verdict for the whole BD of its segment esi (bd_local_esi_map), when
// a frame that leaves out some ports cannot be handed to tc: what End.DT2M
// did before per-port verdicts. A global function, so the fallback costs
// the verifier one check, not one per caller.
__noinline int es_rx_bd_verdict(const struct bd_es_esi *esi, __u32 bd_id, const struct es_sender *sender)
{
    if (!esi || !sender)
        return ES_RX_FORWARD;
    return es_rx_verdict(esi->esi, -1, (__u16)bd_id, esi->df_id, sender->addr);
}

// Whether masks m leave out every port of t: it has no port off the
// segments, and each of its segments is left out.
static __always_inline bool bd_es_all_left_out(const struct bd_es_ports *t, __u64 m)
{
    __u32 n = t->nesis;
    if (t->nplain || n == 0 || n > BD_ES_MAX_ESIS)
        return false;
    __u32 all = (1u << n) - 1;
    return ((ES_MASK_SH(m) | ES_MASK_NDF(m)) & all) == all;
}

// The verdict masks m give the port on device ifindex: ES_RX_FORWARD for a
// port on no segment, ES_RX_NOT_A_PORT for a device that is not in t (such
// as a VLAN device on a port that the bridge reports a MAC on). A global
// function, as bd_es_masks.
__noinline int bd_es_port_verdict(const struct bd_es_ports *t, __u32 ifindex, __u64 m)
{
    if (!t)
        return ES_RX_NOT_A_PORT;
    __u32 n = t->nports;
    for (__u32 i = 0; i < BD_ES_MAX_PORTS; i++) {
        if (i >= n)
            break;
        if (t->port[i].ifindex != ifindex)
            continue;
        __u32 es = t->port[i].es;
        if (es >= BD_ES_MAX_ESIS)
            return ES_RX_FORWARD;
        if ((ES_MASK_SH(m) >> es) & 1)
            return ES_RX_SPLIT_HORIZON;
        if ((ES_MASK_NDF(m) >> es) & 1)
            return ES_RX_NON_DF;
        return ES_RX_FORWARD;
    }
    return ES_RX_NOT_A_PORT;
}

#endif // ES_FILTER_H
