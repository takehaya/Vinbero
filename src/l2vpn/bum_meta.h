#ifndef BUM_META_H
#define BUM_META_H

#include <linux/types.h>
#include <bpf/bpf_helpers.h>

#include "core/xdp_meta.h"

// BUM metadata marker (upper 32 bits of __u64)
// "VNBU" in ASCII
#define BUM_META_MARKER 0x564E4255

// GRO compares XDP metadata before merging frames. Give successive tc
// floods on this CPU different metadata so each reaches tc with its own
// Ethernet header. Bits 16..31 are ignored by the tc reader.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u16);
} bum_tc_seq SEC(".maps");

// XDP: Write BUM metadata before XDP_PASS
// Signals to TC ingress that this packet needs SRv6 encap + clone to remote PE.
// On failure, XDP_PASS still proceeds (local bridge flood works, remote forwarding skipped).
// Returns whether the marker was written.
static __always_inline bool xdp_write_bum_meta(struct xdp_md *ctx, __u16 vlan_id)
{
    if (xdp_meta_set_len(ctx, (int)sizeof(__u64)) != 0)
        return false;
    void *data = (void *)(long)ctx->data;
    __u64 *meta = (void *)(long)ctx->data_meta;
    if ((void *)(meta + 1) > data)
        return false;
    __u32 zero = 0;
    __u16 *seq = bpf_map_lookup_elem(&bum_tc_seq, &zero);
    __u16 id = seq ? (*seq)++ : 0;
    *meta = ((__u64)BUM_META_MARKER << 32) | ((__u64)id << 16) | vlan_id;
    return true;
}

// TC: Read BUM metadata from skb->data_meta
// Returns true if BUM marker is present, with vlan_id extracted.
static __always_inline bool tc_read_bum_meta(struct __sk_buff *skb, __u16 *vlan_id)
{
    void *data_meta = (void *)(long)skb->data_meta;
    void *data = (void *)(long)skb->data;
    if (data_meta + sizeof(__u64) > data)
        return false;
    __u64 meta = *(__u64 *)data_meta;
    if ((meta >> 32) != BUM_META_MARKER)
        return false;
    *vlan_id = (__u16)(meta & 0xFFFF);
    return true;
}

#endif // BUM_META_H
