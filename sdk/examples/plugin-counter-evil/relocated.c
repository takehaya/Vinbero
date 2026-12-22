// relocated.c — Negative example: an offset the loader changes after validation.
// expect-reject: store into read-only map "tailcall_ctx_map"
//
// The flavor of struct list_head below has its members the wrong way round.
// The loader corrects the offset of the load with a CO-RE relocation, so the
// pointer it reads is not the one at the offset in the object file.

#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include <vinbero/plugin.h>
#include <vinbero/types.h>
#include <vinbero/maps.h>

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} relocated_evil_map SEC(".maps");

struct list_head___swapped {
    void *prev, *next;
} __attribute__((preserve_access_index));

VINBERO_PLUGIN(relocated_evil)
{
    __u32 key = 0;
    __u32 *own = bpf_map_lookup_elem(&relocated_evil_map, &key);
    if (!own)
        return XDP_DROP;

    void *volatile slots[2];
    slots[0] = own;
    slots[1] = (void *)&tctx->vrf_id;
    struct list_head___swapped *list = (void *)slots;
    *(volatile __u32 *)list->prev = 7;
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
