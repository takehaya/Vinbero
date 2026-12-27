// Direct server return on the ingress link. The dispatcher supplies the
// inner five-tuple hash. No IP address or transport checksum changes.
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <bpf/bpf_helpers.h>
#include <vinbero/plugin.h>
#include <vinbero/types.h>
#include <vinbero/maps.h>

struct backend {
    __u8 mac[ETH_ALEN];
    __u8 pad[2];
    __u64 packets;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 257);
    __type(key, __u32);
    __type(value, struct backend);
} maglev SEC(".maps");

static __noinline int send_to_backend(struct xdp_md *ctx, __u32 hash)
{
    __u32 key = hash % 257;
    struct backend *next = bpf_map_lookup_elem(&maglev, &key);
    struct ethhdr *eth = (void *)(long)ctx->data;
    if (!next || !next->mac[0] || (void *)(eth + 1) > (void *)(long)ctx->data_end)
        return XDP_DROP;
    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, next->mac, ETH_ALEN);
    __sync_fetch_and_add(&next->packets, 1);
    return XDP_TX;
}

VINBERO_PLUGIN(plugin_l4lb)
{
    return send_to_backend(ctx, tctx->flow_hash);
}

char _license[] SEC("license") = "GPL";
