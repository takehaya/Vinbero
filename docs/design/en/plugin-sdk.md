# Vinbero Plugin SDK

This document explains how to register a custom XDP program as a plugin through Vinbero's tail-call-based pluggable architecture.

The public API for plugin authors lives in `sdk/c/include/vinbero/`. A new plugin can start from `#include <vinbero/plugin.h>` alone.

## Architecture and PROG_ARRAY slots

Vinbero dispatches from the XDP main program to the PROG_ARRAY of each processing stage with `bpf_tail_call`. A plugin is registered in a free slot of the plugin range. The indices below that range hold the built-in behaviors (at the index equal to their enum value) and room reserved for them, and plugins cannot be registered there.

| PROG_ARRAY | `--type` | Dispatched from | Built-in and reserved | Plugin |
|---|---|---|---|---|
| `sid_endpoint_progs` | `endpoint`   | localsid + nosrh | 0-31 | 32-63 |
| `headend_v4_progs`   | `headend_v4` | headend IPv4     | 0-15 | 16-31 |
| `headend_v6_progs`   | `headend_v6` | headend IPv6     | 0-15 | 16-31 |
| `headend_l2_progs`   | `headend_l2` | headend L2       | 0-15 | 16-31 |

The L2 headend dispatcher handles only frames of a circuit whose mode is H.Encaps.L2 or H.Encaps.L2.Red. `headend_should_encaps_l2_any` in `src/headend/srv6_headend.h` performs that check, and the dispatcher in `src/dispatch/l2_headend.c` uses the chosen encap entry's mode as the tail-call index. As a result, the dispatcher invokes a plugin registered in a `headend_l2` slot only through a BD peer whose mode is that slot number, specifically for unicast frames whose destination MAC has an FDB entry pointing to that peer. Another headend plugin can also hand off a packet to it by tail call; see [Return contract](#return-contract) for details.

## SDK headers

| Header | Contents |
|---|---|
| `<vinbero/plugin.h>` | Main entry point. `VINBERO_PLUGIN(name)`, `tailcall_ctx_read()`, `tailcall_epilogue()` |
| `<vinbero/maps.h>`   | Shared eBPF map declarations (`sid_function_map`, `fdb_map`, `stats_map`, ...) |
| `<vinbero/types.h>`  | Public types `sid_function_entry`, `headend_entry`, `sid_aux_entry`, `headend_v4_key` / `headend_v6_key` |
| `<vinbero/csid.h>` | Zero-argument tests and shifts for NEXT function SIDs |
| `<vinbero/helpers.h>` | Macros that satisfy the verifier (`TAILCALL_BOUND_L3OFF`, `CALL_WITH_CONST_L3`, `TAILCALL_PARSE_SRH`, `TAILCALL_AUX_LOOKUP`) |
| `<vinbero/headend_l2_helpers.h>` | L2 circuit and FDB lookups, split horizon and DF checks |

`<vinbero/plugin.h>` already includes the shared map declarations. Include `<vinbero/types.h>` for the SDK's BTF aux types and `<vinbero/csid.h>` for C-SID helpers.

## Writing a plugin

### Minimal example, a packet counter

The `VINBERO_PLUGIN(name)` macro generates a `SEC("xdp")` wrapper. The body returns a plain int, as in `return XDP_PASS;`, and the wrapper makes the final return through `tailcall_epilogue`.

```c
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include <vinbero/plugin.h>
#include <vinbero/maps.h>

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} packet_counter_map SEC(".maps");

VINBERO_PLUGIN(packet_counter)
{
    if (tctx->l3_offset > 22)
        return XDP_DROP;

    __u32 key = 0;
    __u64 *counter = bpf_map_lookup_elem(&packet_counter_map, &key);
    if (counter)
        __sync_fetch_and_add(counter, 1);

    // Hand the packet to the built-in End.
    bpf_tail_call(ctx, &sid_endpoint_progs, SRV6_LOCAL_ACTION_END);
    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
```

The counter does not return `XDP_PASS` for the packets it counts. `XDP_PASS` hands the packet to the kernel with the SID still its destination. If Linux does not own that SID, it can forward the packet along a covering route when IPv6 forwarding is enabled. The counter tail-calls the built-in End instead, which advances the segment list and forwards the packet, so the SID acts as an End that counts. The `return XDP_DROP;` after it runs only when End's slot is empty. `sdk/examples/plugin-counter/` is this plugin with an increment set in the aux.

`tctx` is the context the dispatcher passes in, and `ctx` is the `struct xdp_md *`. The body receives both as arguments.

### Context (`struct tailcall_ctx`)

```c
struct tailcall_ctx {
    __u16 l3_offset;        // distance from Eth (14=untagged, 18=VLAN, 22=QinQ); 0 for DISPATCH_HEADEND_L2
    __u8  dispatch_type;    // DISPATCH_LOCALSID / DISPATCH_NOSRH / DISPATCH_HEADEND_V4/V6 / DISPATCH_HEADEND_L2, etc.
    __u8  inner_proto;      // for DISPATCH_NOSRH: nexthdr (IPIP/IPV6/ETHERNET)
    __u8  slot;             // slot of the tail call target (tailcall_epilogue uses it for stats)
    __u8  irb_routed;       // Symmetric IRB handoff
    union {
        __u16 svc_vlan_id;  // DISPATCH_SERVICE_RETURN only
        __u8  csid_end_seen;
    };
    __u32 vrf_id;           // ingress VRF
    __u32 flow_hash;        // hash of the inner 5-tuple (on headend dispatch)
    union {                 // at byte offset 16
        struct sid_function_entry sid_entry;  // for Endpoint
        struct headend_entry headend;         // for Headend
    };
};
```

The definition is in `src/core/xdp_tailcall.h`. The SID/headend union sits at byte offset 16, and `dispatch_type` tells which of the two types was written into it.

Typical uses:

- `l3_offset`: bound it for the verifier. In a `VINBERO_PLUGIN` body, write `if (l3_off > 22) return XDP_DROP;`. In a raw `SEC("xdp")` entry, `TAILCALL_BOUND_L3OFF(tctx, l3_off)` performs this check and returns through `tailcall_epilogue` itself; using that macro inside a `VINBERO_PLUGIN` body makes the wrapper's epilogue count the dropped packet a second time.
- If `sid_entry.aux_index != 0`, look up `sid_aux_map` again with `aux_index`. Zero is the sentinel value indicating no aux is set.
- On the headend side, `headend` holds `mode`, `num_segments`, `segments`, `src_addr`, `policy_id` and `group_id`, among other fields.

### Shifting a NEXT-C-SID destination

For a [local SID declared with NEXT](cplane-plugin.md), check the bounds of the entire IPv6 header and pass the 16 destination bytes to the helpers in `<vinbero/csid.h>`.
Call them inside a `__noinline` function so that the packet stores stay outside the entry body.
For F3216, test `vinbero_csid_f3216_arg_is_zero(da)` first.
If the argument is zero, run the terminal behavior.
Otherwise `vinbero_csid_f3216_shift(da)` removes the node and function, moves the remaining C-SIDs next to the block and zeroes the vacated bytes.
Use `f4816` or `f3232` in both names for those formats.

Return `XDP_PASS` after the shift so Linux looks up the new destination in the FIB and decrements Hop Limit when forwarding.
Enable IPv6 forwarding and install a route to the next node.
The helpers compile into the plugin and do no local redispatch, even if the next SID is local.
Without an SRH, the dispatcher sends only IPv4, IPv6, or Ethernet tunnel payloads to plugin slots.

### Return contract

A plugin must end in one of these ways:

1. As a leaf, return through `tailcall_epilogue(ctx, action)`.
2. As a handoff back to the dispatcher, `bpf_tail_call` into a PROG_ARRAY of the same kind as the slot it was registered in: `sid_endpoint_progs` from an `endpoint` slot, and `headend_v4_progs` / `headend_v6_progs` / `headend_l2_progs` from a `headend_v4` / `headend_v6` / `headend_l2` slot. No slot may tail-call into `service_return_progs`.

```c
/* OK - leaf */
return tailcall_epilogue(ctx, XDP_PASS);

/* OK - hand off to another slot, with a fallback */
bpf_tail_call(ctx, &sid_endpoint_progs, next_action);
return tailcall_epilogue(ctx, XDP_DROP);

/* NG - stats are not recorded (validation may not catch this) */
return XDP_DROP;

/* NG - cannot escape into a private PROG_ARRAY */
bpf_tail_call(ctx, &my_private_progs, 0);
```

The built-in endpoints (the built-in slots of `sid_endpoint_progs`) drop a packet without processing it when `tailcall_ctx.vrf_id` is not 0, because local SIDs serve only ingress in the global VRF.

When an `endpoint` plugin hands a packet to a built-in slot of `sid_endpoint_progs`, the built-in runs against `tctx->sid_entry` (whose `action` is in the plugin range `32..63`) and ignores the plugin SID's own `sid_aux_entry`:

- Built-ins that require their own aux get `NULL`. These drop the packet: `End.X`, `End.DX2`, `End.DX2V`, `End.DT2`, `End.DT2M`, `End.M.GTP4.E`, `End.M.GTP6.E`, `End.AS`, `End.AD`, `End.AM`, `uN`, `uA`, `uT`, `REPLACE-CSID` and `End.LBS` / `End.XLBS`. `End.B6` and `End.B6.Encaps` drop the packet only when an SRH is present; without one, they hand it to the kernel, unless it carries a tunnel payload that would only bounce, which they drop as `DECAP_PROTO_DROP` ([usid.md](usid.md#when-the-container-ends-at-this-node)).
- With a valid SRH and `Segments Left > 0`, `End.M.GTP6.D` uses `args_offset` 0 for GTP-U conversion. `End.M.GTP6.D.Di` (slot 19) leaves the packet unchanged and passes it to Linux. Both drop a packet they do not convert as `SEGMENTS_LEFT_DROP` when Linux would send it back where it came from, except UDP at `End.M.GTP6.D.Di`.
  With `Segments Left = 0` or no SRH, both pass the packet to Linux unless it carries an IPv4, IPv6 or Ethernet tunnel payload that would only bounce (`DECAP_PROTO_DROP`). With no aux and no SRH, UDP goes directly to Linux.
- Built-in L3 decapsulation (`End.DT4`, `End.DT6`, `End.DT46`, `End.DX4` and `End.DX6`, with or without an SRH) reads the decapsulation VRF only from `plugin_endt_vrf_map[sid_entry.aux_index]`. Only a control-plane plugin allocating a local SID with `decap_vrf` writes that grant; without a grant, including for a plugin SID created with `vinbero sid create`, the built-in drops the packet rather than falling back to the ingress table.
- With a valid SRH and `Segments Left > 0`, built-in `End`, `End.AN` and `End.T` drop the packet if the Hop Limit is 1 or less and advance the segment list otherwise. For a plugin SID with the `USD` flavor at the end of the segment list, the no-SRH (reduced encap) path requires the same VRF grant in `plugin_endt_vrf_map` for an IPv4 or IPv6 payload and drops without it. An Ethernet payload goes to the kernel unchanged, or is dropped as `DECAP_PROTO_DROP` when it would only bounce. With an SRH (`Segments Left == 0`), they decapsulate an IPv4 or IPv6 payload into the table of the ingress interface without a VRF grant. No API sets the `USD` flavor and a grant together: `vinbero sid create` sets only the flavor, and a control-plane plugin's `LocalSID` sets only the grant.

Tail calls across kinds are rejected because endpoint and headend programs read the union in `struct tailcall_ctx` as different types. If an endpoint plugin handed a packet to H.Encaps, the SID's flavor would be read as the segment count, and the segments would belong to another packet the same CPU processed just before. The built-in programs also check `dispatch_type` and drop the packet when the context is of the wrong kind. Tail calls among the three headend PROG_ARRAYs are allowed, but the plugin has to make sure the packet has the shape the receiving program reads. In a `headend_l2` slot, for example, `l3_offset` is 0, so handing a VLAN-tagged frame to H.Encaps in `headend_v4_progs` makes it read the IPv4 header at the wrong offset.

With `VINBERO_PLUGIN`, a bare return such as `return XDP_DROP;` is fine, because the wrapper always goes through `tailcall_epilogue`. For advanced cases where you want to write something like `TAILCALL_PARSE_SRH` by hand, write `SEC("xdp") int name(...)` yourself and call `tailcall_epilogue` manually.

The server validates the ELF statically at registration. It rejects an ELF that breaks the contract above, and any `bpf_tail_call` that may target a PROG_ARRAY other than those above. When the target map depends on a condition, the map on every path must be an allowed one. `service_return_progs`, used on the return path of a service, cannot be a tail call target. The server also rejects an ELF containing an instruction that uses a map the ELF does not declare, such as one with a hard-coded map fd number, or an instruction whose control flow cannot be followed, such as an indirect jump.

It also rejects an ELF that calls any of the following helpers. A plugin decides where a packet goes only through `tailcall_epilogue` or vinbero's PROG_ARRAYs.

- `bpf_redirect`, `bpf_redirect_map`, `bpf_redirect_neigh`, `bpf_redirect_peer`, `bpf_xdp_output`
- `bpf_xdp_adjust_meta`. The tc ingress program on the same port sends a packet to the egress device and next hop written in the XDP metadata; see [forwarding_model.md](forwarding_model.md#forwarding-after-decap). If a plugin could write that metadata, it could send packets to an interface in a VRF for which it holds no grant, so plugins cannot use it to pass values to the tc program either.

The static check rejects no other helper, `bpf_probe_read_kernel`, `bpf_probe_read_kernel_str`, `bpf_probe_read_user` and `bpf_probe_read_user_str` among them. The argument each of them writes counts as memory the call writes, so the read-only check applies to it as it does to any other write.

The program must be `SEC("xdp")`. A program whose section name does not name a type, such as `SEC("plugin")`, is validated and loaded as XDP. cilium/ebpf maps a section name to a program type by prefix, so a section whose name starts with another type's name, such as `SEC("tc_acl")` or `SEC("socket_filter")`, gets that type and is rejected. Other types such as `SEC("tc")` are rejected, and so are `SEC("xdp/devmap")`, `SEC("xdp/cpumap")` and `SEC("xdp.frags")`.

The ELF validator accepts these map types, including for inner maps.

`HASH`, `PERCPU_HASH`, `LRU_HASH`, `LRU_PERCPU_HASH`, `ARRAY`, `PERCPU_ARRAY`, `LPM_TRIE`, `BLOOM_FILTER`, `QUEUE`, `STACK`, `RINGBUF`, `USER_RINGBUF`, `PERF_EVENT_ARRAY`, `STACK_TRACE`, `PROG_ARRAY`, `ARRAY_OF_MAPS`, `HASH_OF_MAPS`, `DEVMAP`, `DEVMAP_HASH`, `CPUMAP`, `XSKMAP`, `SOCKMAP`, `SOCKHASH`, `TASK_STORAGE`, `CGROUP_STORAGE`, `ARENA`.

Other types such as `STRUCT_OPS`, `SK_STORAGE` and `CGROUP_ARRAY` are rejected even when unused. The kernel can impose further restrictions. For example, an XDP program cannot use a `STACK_TRACE` map even though the ELF can declare it.

Use `VINBERO_PLUGIN` so every return goes through `tailcall_epilogue`. The static epilogue check only looks, in instruction order, for a call to `tailcall_epilogue` or `bpf_tail_call` within the 64 instructions before each exit of the entry function:

- As a case that passes without counting, a bare return laid out within 64 instructions of another path's call, or a bare return after a failed `bpf_tail_call`, passes validation. Packets taking that path are still counted in `RX_PACKETS`, but they are omitted from the action and slot counters.
- As a case that is rejected even though every path runs the epilogue, an entry returning through a `__noinline` function that calls `tailcall_epilogue`, such as `return finish(ctx, action);`, fails unless another path's call lies within those 64 instructions, because the check inspects only the entry function. Make `finish` `__always_inline`, or have `finish` return only the action and write `return tailcall_epilogue(ctx, finish(ctx, action));` in the entry. Calling `tailcall_epilogue` in both places counts each packet twice.

You can check an ELF beforehand with the CLI:

```bash
vinbero plugin validate --prog plugin.o --program my_plugin --type endpoint
# --type is the kind of slot to register in. Without it, the only check on tail call kinds is that endpoint and headend are not mixed
# exit 0 = OK, 1 = contract violation, 2 = file/parse error, or an invalid --type value
```

The server and `vinbero plugin validate` check an ELF's sizes and structure before handing it to the parser to prevent excessive memory allocation. ELFs exceeding the following limits are rejected.

| Item | Limit |
|---|---|
| ELF file | 4 MiB |
| Total declared size of all sections (including `.bss`), total of `.kconfig` variables | 16 MiB |
| `.BTF` | 512 KiB |
| `.maps` | 1 MiB |
| Number of sections | 512 |
| Duplicate names among `.BTF` types looked up by name: section names, `.kconfig`, `.ksyms`, `.maps`, or `<program>_aux` (ignoring any CO-RE flavour suffix from the last `___` onward) | 512 |
| Number of `.kconfig` variables | 1024 |
| Name of a `.kconfig` variable (each) | 512 bytes |
| Estimated total data expanded by the parser | 128 MiB |
| Estimated total symbol and `.kconfig` name lookups | 4 GiB |

Typical plugins stay well below these limits. All bundled examples have ELFs under 100 KB, `.BTF` sections under 18 KB, and estimated expanded sizes under 2 MiB. The duplicate-name cap applies only to types looked up by name, so internal types such as the `f.____fmt.N` format-string types clang generates for `bpf_printk` are excluded.

The following structural violations also cause an ELF to be rejected.

- A map definition does not fit in `.maps`, or the ELF declares more line info than it actually has.
- A map has `.values` while the alignment of `.maps` is 0.
- A symbol in a data section (`.data`, `.rodata`, `.bss`, and so on) points outside its section.
- A section other than debug info is compressed.
- There is more than one `.BTF`, `.BTF.ext`, or `.maps` section.
- The ELF is not 64-bit.

#### Static-analysis limits

Once the ELF parses, the control-flow and pointer dataflow pass rejects programs exceeding the kernel's or the analyser's bounds:

| Item | Limit | Refusal text |
|---|---|---|
| Maps referenced by the program | 64 | `it uses more than 64 maps, which the kernel does not load` |
| Instructions in the program | 1,000,000 | `it has more than 1000000 instructions, which the kernel does not load` |
| Functions in the program (entry + subprograms) | 256 | `it has more than 256 functions, which the kernel does not load` |
| Basic blocks | 65,536 | `its control flow is too complex to analyse (more than 65536 basic blocks)` |
| Dataflow analysis steps | 8,000,000 | `its control flow is too complex to analyse (more than 8000000 steps)` |

### Available shared maps

`sr_policy_map` still uses a 32-bit policy ID and a 164-byte value.
Plugins built with the previous headers can register and reload unchanged.
They read the first installed segment list in input order.
Only built-in headends use `sr_policy_lists_map` for weighted selection. The SDK does not declare it.

When a plugin declares a map with the same name, the loader replaces it with vinbero's real map at load time. The maps fall into two categories by access intent, and `vinbero plugin list -v` shows each map's category:

| Category | Example maps | Purpose | How plugins may use them |
|---|---|---|---|
| Read-Only (28 maps) | `sid_function_map`, `sid_aux_map`, `headend_v4_map`, `headend_v6_map`, `mup_uplink_v4_map`, `mup_uplink_v6_map`, `headend_l2_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `esi_map`, `esi_peer_map`, `bd_peer_l2_ext_map`, `headend_l2_ext_map`, `bd_local_esi_map`, `dx2v_map`, `tailcall_ctx_map`, `ingress_vrf_map`, `ingress_policy_map`, `irb_policy_map`, `bd_irb_gw_map`, `svi_to_bd_map`, `ecmp_group_map`, `ecmp_path_map`, `ecmp_live_map`, `service_ingress_map`, `plugin_endt_vrf_map`, `sr_policy_map` | Control state such as routing, BDs, ESIs and SR Policies | Read only. The kernel rejects writes to the 25 maps other than `fdb_map`, `headend_l2_ext_map`, and `tailcall_ctx_map` |
| Read-Write (13 maps) | `scratch_map`, `stats_map`, `slot_stats_endpoint`, `slot_stats_headend_v4`, `slot_stats_headend_v6`, `slot_stats_headend_l2`, `slot_stats_service_return`, `sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`, `ad_cache_map`, `service_return_progs` | Stats / scratch / cache / PROG_ARRAY | `scratch_map` may be written as a work area while processing a single packet. `stats_map` and `slot_stats_*` hold vinbero-wide stats that only `tailcall_epilogue` writes; direct writes corrupt `vinbero stats show` output. The PROG_ARRAYs are for `bpf_tail_call` only, and `service_return_progs` cannot be a tail call target. Keep plugin state in plugin-owned maps |

Of the maps `<vinbero/maps.h>` declares, the owner tags (`aux_owner_map` and the `*_owner_map` maps) are not replaced. The control plane records the owner of each entry in them, and in a plugin they are empty maps of the plugin's own, so do not read them.

Earlier versions gave a plugin an empty `sr_policy_map` of its own too. It is now the live map, so a plugin that wrote into its copy is refused at registration, even with `ro_enforce=warn`, and so is its registration record when plugins are loaded again at startup.

#### The check against writes to RO maps

Before loading a plugin, the validator runs static analysis to verify that it cannot write to any map in the RO category. `vinbero plugin validate` runs the same check without a server. It rejects:

- a store (`BPF_ST`, `BPF_STX`, `BPF_ATOMIC`) through a pointer that may point into an RO map on any path;
- a helper call that passes such a pointer to an argument the helper writes;
- in the entry body, a direct store whose target cannot be narrowed to a known map or the stack. Put direct packet stores in a `__noinline` function such as `plugin_end_process` in `sdk/examples/plugin-end/`;
- in the entry body, a helper call whose output destination cannot be identified, except `bpf_xdp_load_bytes` when its output is known to be in the packet buffer.

Reads of an RO map value, passing one to a read-only helper argument such as a lookup key or the input of `bpf_xdp_store_bytes`, and writes to the program's own stack (`R10`) are allowed. To modify an RO map value, copy it to the stack or to a plugin-owned map first.

`vinbero plugin validate` fails on any RO violation it reports. On the server, `settings.validate.ro_enforce` chooses between `warn`, the default that logs the write and continues loading, and `enforce`, which refuses registration. Even with `warn`, the server rejects writes that may reach an integrity map, as well as unresolved stores and unknown helper output destinations in the entry body. Integrity maps are the 10 shared read-only maps whose contents the dispatch and scope checks trust: `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `esi_peer_map`, `mup_uplink_v4_map`, `mup_uplink_v6_map`, `tailcall_ctx_map`, `sid_aux_map`, `sid_function_map`, and `sr_policy_map`. The four plugin `PROG_ARRAY`s are not read-only, so they are excluded from this check and validated separately.

The static check is more conservative than the kernel verifier and merges pointer origins across paths and `__noinline` callers. As a result, code that never actually writes to an RO map can still be rejected when pointers or helper functions are shared in the patterns below.

| Rejected pattern | What to write instead |
|---|---|
| Writing through a single pointer variable that points to either a plugin-owned map or an RO map depending on a condition | Use separate pointer variables |
| Sharing the same `__noinline` lookup or write function between an RO map and a plugin-owned map | Make the function `__always_inline`, or split it per map or purpose |
| Passing a caller stack struct to a `__noinline` function to store a pointer when that stack slot overlaps an RO map pointer | Return the pointer as a return value, or make the function `__always_inline` |
| Mixing a variable-indexed stack `__u64` array with spilled pointers in the same function | Make variable-indexed arrays `__u32`, or keep them in a plugin-owned map |
| Passing a Bloom filter with an RO value on one path and a queue or stack map with a private buffer on another to one `bpf_map_peek_elem` call | Call `bpf_map_peek_elem` separately on each path |
| Reusing a failed lookup's NULL or an uninitialized variable through the stack for scalar or length decisions | Use the constant 0, or initialize the variable to `NULL` first |
| Calling a `__noinline` helper wrapper with different constant lengths while spilling pointers on the stack above the output buffer | Split the function per length, or make it `__always_inline` |

Helper calls are checked per written argument. Beyond `bpf_map_update_elem` and similar map-mutating helpers, passing an RO map pointer to an output argument such as `bpf_xdp_load_bytes`, `params` of `bpf_fib_lookup`, or `mtu_len` of `bpf_check_mtu` is rejected. The value argument of `bpf_map_peek_elem` is rejected as an output for queue and stack maps, and allowed as a search input for Bloom filters, including those obtained from a map-in-map. Unlisted helpers and kfuncs are conservatively treated as writing every argument. A kfunc's argument count comes from its `.ksyms` declaration in the ELF, falling back to all argument registers if the declaration cannot be determined. For `bpf_for_each_map_elem`, the check inspects the callback as well, allowing callbacks that only read an RO map's key and value while rejecting writes.

#### Shared map contents cannot be declared

If an ELF declares contents for a shared map, RO or RW, with `.values` or similar, registration is rejected regardless of `ro_enforce`. The loader writes the contents of a PROG_ARRAY into the replaced real map, which could overwrite built-in programs in slots other than the registered one. Other shared maps are managed by vinbero and cannot carry declared initial contents either. The declarations in `<vinbero/maps.h>` have no initial contents, so you can use them as they are.

Placing a shared map in the `.values` of a plugin-owned map-in-map (`ARRAY_OF_MAPS` / `HASH_OF_MAPS`) is also prohibited, because writes to the inner map would not be detected as writes to the shared map. Plugin-owned maps may go in. Placing a program other than `--program` into the `.values` of a plugin-owned `PROG_ARRAY` is rejected as well, because only `--program` is validated and loaded.

One ELF can hold several programs, each registered by name in a different slot, though only `--program` is validated. When multiple programs share a `__noinline` function that selects the target `PROG_ARRAY` from an argument, pass the same compile-time constant directly on every path within a given program. If the argument is treated as a runtime value, such as through the stack, variable arithmetic, or differing constants across paths, every reachable `PROG_ARRAY` is treated as a candidate target. Mixing endpoint and headend `PROG_ARRAY`s is rejected for any slot kind, while choosing among the three headend `PROG_ARRAY`s passes for a headend slot.

Plugins registered by an earlier version whose registration records remain go through the same checks at startup. A rejected plugin's slot stays empty, and the reason appears in a warning log.

#### RO maps enforced by the kernel

Of the 28 RO maps, 25 are created with `BPF_F_RDONLY_PROG`. No BPF program can write to a map with this flag. The verifier rejects stores and atomics to the map's values, helper arguments that write a value, and `bpf_map_update_elem` / `bpf_map_delete_elem` with `write into map forbidden`. Because the verifier tracks pointer origins precisely, it also blocks writes the static check cannot follow, such as writing in a subprogram through a pointer returned by a kfunc. Control-plane syscall writes work as before.

One exception applies to helpers that declare an output argument as read-only. On the affected kernel versions, passing an RO map value to these arguments is not rejected by the verifier.

| helper | Argument it writes | Kernels that declare it as read |
|---|---|---|
| `bpf_fib_lookup` | `params` (when the values allow a lookup) | up to 6.18 |
| `bpf_snprintf`, `bpf_snprintf_btf` | `str` | up to 6.18 |
| `bpf_check_mtu` | `mtu_len` | 6.6 |
| `bpf_strtol`, `bpf_strtoul` | `res` | 6.6 |

The static check catches and rejects plugins that pass a value from any of the 28 RO maps to these arguments. For non-integrity maps, `ro_enforce=warn` logs the violation and continues.

Of the remaining 3 maps, vinbero's own programs write only to `fdb_map` and `tailcall_ctx_map`. Only the control plane writes `headend_l2_ext_map`, but it omits `BPF_F_RDONLY_PROG` because vinbero passes its value pointer to a global function. Only the static check prevents plugin writes to these 3 maps, and the validator rejects writes to the 2 integrity maps among them, `tailcall_ctx_map` and `fdb_map`, regardless of `ro_enforce`.

Writes to the 25 `BPF_F_RDONLY_PROG` maps are a breaking change: registration fails even with `ro_enforce=warn` because the kernel verifier rejects them with `write into map forbidden`. All that `warn` still permits are writes to `headend_l2_ext_map`, which is not an integrity map, and writes through the helpers in the table above. Update existing out-of-tree plugins as follows.

- Do not write to the 25 shared RO maps. Store plugin state in maps declared privately in the ELF.
- To update control-plane state, pass the intent through cplane plugin declarations or RPCs.
- Plugins built with older SDK headers can still be registered unchanged because the loader aligns shared map flags and capacity to the real maps before replacement. Only plugins that contain writes, or that pass an RO map value pointer to a non-static `__noinline` function that the verifier treats as a write, are rejected.

Reloading recorded plugins at startup enforces the rules in this section and in [Return contract](#return-contract), including RO map writes, cross-kind tail calls, and non-`SEC("xdp")` programs. Before upgrading, verify recorded plugins with `vinbero plugin validate --type <kind>`.

Because `tailcall_ctx_map`, `fdb_map`, and `headend_l2_ext_map` do not carry `BPF_F_RDONLY_PROG`, write protection for those 3 maps relies on static analysis alone. Writes inside subprograms through pointers obtained from kfuncs, dynptrs, or callback arguments cannot be detected statically.

### Headend map keys

`headend_v4_map` and `headend_v6_map` are LPM tries keyed by `{vrf_id, prefix}`. The key types are the 12-byte `struct headend_v4_key` and the 24-byte `struct headend_v6_key`.

```c
struct headend_v4_key {
    __u32 prefixlen;   // HEADEND_KEY_VRF_BITS (32) + IPv4 prefix length
    __u8 instance[4];  // vrf_id, big-endian
    __u8 addr[4];
} __attribute__((packed));
// headend_v6_key has addr[16]; prefixlen is 32 + IPv6 prefix length
```

The LPM comparison starts at `instance`, so the 32 bits of `vrf_id` always match exactly before the destination prefix is compared. A `/p` entry is stored with `prefixlen = 32 + p`. The data plane looks up using `tailcall_ctx.vrf_id`, which the front door picks from the ingress AC or sets to 0 for the global VRF when no AC applies. If no entry in that VRF matches, it does not fall back to the global VRF. A plugin that looks up a packet's destination should also use the `vrf_id` from the context.

```c
struct tailcall_ctx *tctx = tailcall_ctx_read();
if (!tctx)
    return XDP_PASS;
struct headend_v4_key key = { .prefixlen = HEADEND_KEY_VRF_BITS + 32 };
__u32 vrf = bpf_htonl(tctx->vrf_id);
__builtin_memcpy(key.instance, &vrf, sizeof(key.instance));
__builtin_memcpy(key.addr, &iph->daddr, sizeof(key.addr));
struct headend_entry *he = bpf_map_lookup_elem(&headend_v4_map, &key);
```

The raw keys shown by `bpftool map dump` have the same form. On a little-endian host, `10.1.2.0/24` in `vrf_id` 0 is `38 00 00 00 00 00 00 00 0a 01 02 00` (prefixlen 56), and `2001:db8::/64` has prefixlen 96. The CLI shows the original prefix length. `vinbero headend-v4 list` prints one `VRF` column. JSON and the RPC expose `vrf_name` and `vrf_id` separately.

This key is defined in the `VINBERO_SDK_VERSION` 5 and later headers. At registration, validation checks that the BTF key type names of the `headend_v4_map` / `headend_v6_map` a plugin declares are `headend_v4_key` / `headend_v6_key`, and otherwise rejects the plugin with an error that asks you to update the headers. For an ELF without BTF, the map replacement at load time (`MapReplacements`) still rejects a key of the wrong size. `<vinbero/maps.h>` declares every shared map, so rebuild any plugin that includes it with the v5 or later headers.

In SDK v8, zero-initialize the whole `struct headend_entry`, including padding, even when passing it to a built-in headend by tail call.
The two bytes formerly called `_pad_policy` now hold `fold_csid_len` and `fold_slots`.
Leave them zero to disable service SID folding.
Stray values can change the encapsulation of the packet the plugin hands off.
The headend leaves the shared SR Policy unchanged.
The struct size and all other field offsets match v7.

From SDK v8 on, the shared map value structs `struct headend_entry`, `struct sid_aux_entry`, and `struct service_ingress_entry`, as well as `struct tailcall_ctx`, changed from 1-byte alignment to 4-byte alignment. Their overall sizes and field offsets stay the same. If a struct of your own places one of them after a member whose size is not a multiple of 4, such as a single `__u8`, rebuilding adds padding in front of it, so check the offsets in any user-space program that writes to that map.

A plugin or direct map writer that sets `policy_id` must own the reference for as long as the entry can forward.
Copying an ID from a BGP route does not acquire a reference.
The BGP applier can reuse that ID after it withdraws the last candidate and releases the last route.

### Plugin-owned maps

Maps declared privately in an ELF, such as `BPF_MAP_TYPE_HASH` or `PERCPU_ARRAY`, are created fresh at registration with their ELF-declared initial contents unless bound to a controller. See `acl_deny_map` in `sdk/examples/simple-acl/`. `vinbero plugin list -v` shows whether each map was classified as owned, shared RO, or shared RW at registration.

Give a [controller](cplane-plugin.md) a private `HASH`, `ARRAY`, `PERCPU_HASH`, `PERCPU_ARRAY` or `LPM_TRIE` with no ELF initializers.
Controller bindings accept only `endpoint`, `headend_v4` and `headend_v6` slots. Map names must match `[A-Za-z_][A-Za-z0-9_]{0,63}`.
Keep the map readable and writable from user space.
LRU maps can evict declared keys and are ineligible.
The selected program must reference the map directly. It can also use it as an inner map.
The XDP program may write to the map. If the registration check detects a write, the host logs one warning per binding with the map name.
Indirect writes can escape detection, for example through an outer map.
Use `BPF_F_RDONLY_PROG` if the program only reads the map.

A [controller declaration](cplane-plugin.md#populate-a-private-xdp-map) leaves unchanged rows alone and replaces changed values in full, including any packet counters.
A replacement program gets the same map before entering the slot.
Changing the map name, type, key or value size, BTF type names, flags or capacity, or unloading the program fails with `FAILED_PRECONDITION` naming the controller.
Unregister the controller first to change the layout.

### Plugin aux (per-SID configuration)

To pass a plugin a setting that differs per SID, put any struct you like in `sid_aux_entry.plugin_raw` (256 bytes). This keeps configuration 1:1 with the SID without adding shared maps. Only an `endpoint` SID carries an aux index (`sid_function_entry.aux_index`): although `vinbero plugin aux` accepts `--map-type headend_v4|headend_v6|headend_l2`, `headend_entry` has no `aux_index`, so a headend plugin is given no aux reference and headend entries and BD peers cannot name an aux entry. A headend plugin can still declare `sid_aux_map` and read it by index, but nothing tells it which index belongs to which entry; keep per-instance headend state in a plugin-owned map.

The plugin author declares the struct as `struct <program>_aux` and keeps it in BTF with the `VINBERO_PLUGIN_AUX_TYPE` macro:

```c
#include <vinbero/types.h>

struct my_plugin_aux {
    __u32                        limit;
    vinbero_mac_t                match_mac;
    struct vinbero_ipv6_prefix_t source;
};
VINBERO_PLUGIN_AUX_TYPE(my_plugin, my_plugin_aux);

VINBERO_PLUGIN(my_plugin)
{
    TAILCALL_AUX_LOOKUP(tctx, aux);
    if (aux) {
        struct my_plugin_aux *cfg =
            VINBERO_PLUGIN_AUX_CAST(struct my_plugin_aux, aux);
        // cfg->limit, cfg->match_mac, cfg->source.prefix_len / addr
    }
    return XDP_PASS;
}
```

The CLI has four flags to supply aux, and only one of them can be given per SID. The CLI refuses two or more before it sends the request; over RPC, `SidFunctionCreate` reports a SID with two or more in the response's `errors` list (`plugin_aux_raw / plugin_aux_json / plugin_aux_index are mutually exclusive`) and continues with the other SIDs of the request. An error that concerns the request rather than one SID, such as a `locator_ref` with no locator service wired up, ends the RPC without processing the SIDs after it:

| Flag | Behavior | Use |
|---|---|---|
| `--plugin-aux-json '<json>'` | The server encodes the JSON into the BTF layout and allocates the SID's aux index automatically. Deleting the SID frees the aux as well | The simplest. When aux and SID are 1:1 |
| `--plugin-aux-json-file <path>` | Read the same JSON from a file and allocate the index as above | JSON kept in a file |
| `--plugin-aux-hex <hex>` | Pass a byte string of up to 256 bytes that the author encoded | Plugins without a `*_aux` type in BTF, and testing |
| `--plugin-aux-index <idx>` | Refer to an index allocated beforehand with `vinbero plugin aux alloc`. Deleting the SID does not delete the aux | Sharing one aux among several SIDs, or keeping the aux long-lived |

```bash
# Pattern A: aux embedded in the SID (the original way)
vinbero sid create --trigger-prefix fc00::100/128 --action 32 \
  --plugin-aux-json '{"limit": 100,
                      "match_mac": "aa:bb:cc:dd:ee:ff",
                      "source": "fc00:1::/64"}'

# Pattern B: standalone allocation (Phase 1d, new)
IDX=$(vinbero plugin aux alloc --map-type endpoint --slot 32 \
        --json '{"limit": 200}' | cut -d= -f2)
vinbero sid create --trigger-prefix fc00::200/128 --action 32 \
  --plugin-aux-index "$IDX"
vinbero sid create --trigger-prefix fc00::201/128 --action 32 \
  --plugin-aux-index "$IDX"   # another SID refers to the same aux
```

The SDK provides the following well-known types in `sdk/c/include/vinbero/types.h`. The encoder recognizes them and accepts human-readable string formats:

| Type | Written in JSON as | Binary |
|---|---|---|
| `vinbero_mac_t` | `"aa:bb:cc:dd:ee:ff"` (`:`, `-` or plain hex digits) | `[6]u8` |
| `vinbero_ipv4_t` | `"10.0.0.1"` | `[4]u8` (network order) |
| `vinbero_ipv6_t` | `"fc00::1"` | `[16]u8` (network order) |
| `struct vinbero_ipv4_prefix_t` | `"10.0.0.0/24"` | `{prefix_len u8, _pad[3], addr [4]u8}` |
| `struct vinbero_ipv6_prefix_t` | `"fc00::/48"` | `{prefix_len u8, _pad[7], addr [16]u8}` |
| Plain integer | `42`, or `"42"` / `"0x2a"`. A JSON number may use a fraction or an exponent, such as `1.5e3` or `2.0`, as long as it is exactly an integer. A value outside the field's range is rejected, except that a negative value for a `__u64` is stored as is, in two's complement | native endian |
| `__u8[N]` array | `"aabbccdd..."` (hex shorthand), or `[170, 187, ...]` / `["0xaa", "0xbb", ...]` | The bytes as they are |

The SDK prefix types also accept the form `{"prefix_len": 24, "addr": "10.0.0.0"}`. Both fields are required, and `prefix_len` goes up to 32 for IPv4 and 128 for IPv6. `addr` is written according to the field's type, so an `addr` declared as a `__u8` array rather than `vinbero_ipv4_t` or `vinbero_ipv6_t` takes a hex string such as `"0a000000"`.

The JSON payload is a single object. `null` and any data after the object are rejected. Omitted fields become 0, so pass `{}` to reset everything to 0. The BTF JSON encoder handles structs, arrays, typedefs, `const` / `volatile` qualifiers, 1-, 2-, 4- and 8-byte integers, and the SDK types above. It refuses `enum`, `union`, pointer, and bitfield members, though an omitted `enum`, `union`, or pointer member is never encoded, so those structs still work when that member is omitted. A bitfield member fails even when omitted, so pass such an aux as raw bytes via `--plugin-aux-hex`. An aux struct with `enum`, `union`, or pointer members still passes registration; declare an enum as a fixed-width integer (`__u8`, `__u32`) to set it through JSON.

At registration, validation and `vinbero plugin validate` also check the `<program>_aux` type layout and reject the following ELFs.

- Types nest more than 32 levels deep, or a type contains itself. A struct, an array, a typedef and `const` / `volatile` each count as one level.
- A member does not fit inside the struct that contains it.
- A type with the same name as one of the well-known types in the table above is defined with a different shape from the SDK's. The MAC and address types must be `__u8` arrays of the same length. The prefix types need a `__u8` `prefix_len` and a `__u8` array `addr` as long as the address; neither may be a bitfield, and both must start on a byte boundary, while the position of `addr` and the padding do not matter. The encoder recognizes these types by name and writes the whole address.

If the BTF has no `<program>_aux` type, only the raw and index paths are available. `plugin_aux_raw`, `plugin_aux_json`, and `plugin_aux_index` are mutually exclusive, and each is accepted only for actions in the plugin slot range 32..63.

`SidFunctionGet` and `SidFunctionList` always report a SID's aux index in the output-only `aux_index` field, and populate the create-input aux field according to who owns the index:

| How the SID's aux was created | Input field returned by `Get` / `List` | Reusable in `SidFunctionCreate`? |
|---|---|---|
| Standalone index owned by the SID's plugin slot (`PluginAuxAlloc` + `plugin_aux_index`) | `plugin_aux_index` | Yes, as-is |
| Daemon-allocated from `plugin_aux_raw` or `plugin_aux_json` | `plugin_aux_raw` (trailing zero bytes stripped, at least 1 byte) | Yes (though for a held address originally created from JSON or trailing-zero bytes, `Get`'s bytes count as a different request) |
| Control-plane plugin (`LocalSID.AuxRaw`) | `plugin_aux_raw` (trailing zero bytes stripped, at least 1 byte) | No: `SidFunctionCreate` refuses a SID owned by the control-plane plugin |

### Standalone aux lifecycle (`vinbero plugin aux`)

`plugin aux alloc/update` accept a JSON file with `--json-file PATH`.
`--json-file`, inline `--json` and `--raw` cannot be given together.
Aux that a cplane creates with `LocalSID.AuxRaw` is managed by the host, and these standalone aux commands cannot update it.
To change it, change the cplane plugin's configuration and register the plugin again under the same name.

Aux that a SID refers to through `--plugin-aux-index` is protected in `sid_aux_map` by an owner tag of the form `plugin:v1:<mapType>:<slot>`, and only the slot that allocated it can rewrite or free it. An attempt through another slot returns `PermissionDenied`. `plugin unregister` does not free the slot's indices. It cannot be freed while a SID refers to it: `free` returns `FailedPrecondition`, and `purge` leaves that index in place and reports it. `purge` works only when no plugin is registered in the slot (returning `FailedPrecondition` otherwise), so run it after `plugin unregister`; until freed or purged, the next plugin registered in that slot inherits the slot's aux.

```bash
# alloc: allocate one aux with the owner tag of slot 32
IDX=$(vinbero plugin aux alloc --map-type endpoint --slot 32 \
        --json '{"limit":100}' | cut -d= -f2)

# update: replace the payload (the owner must match the one used at alloc)
vinbero plugin aux update --map-type endpoint --slot 32 --index "$IDX" \
  --json '{"limit":200}'

# get: hex-dump the raw bytes and show owner / has_aux_type
vinbero plugin aux get --map-type endpoint --slot 32 --index "$IDX"

# free: free it after deleting every SID that refers to it (rejected while any remain)
vinbero plugin aux free --map-type endpoint --slot 32 --index "$IDX"
```

With `settings.pin_maps.enabled: false` (the default), standalone aux is lost when the daemon restarts. With `settings.pin_maps.enabled: true`, `aux_owner_map` is pinned, so `RecoverAuxIndices` restores the owners and which indices are in use, and standalone aux survives the restart. Free indices you no longer need with `vinbero plugin aux free` or, after unregistering the slot, `vinbero plugin aux purge`. See [`persistence.md`](persistence.md) for details.

Standalone aux, built-in SIDs and control-plane plugin SIDs share `sid_aux_map`.
`settings.entries.sid_function.capacity` defaults to 1,024 slots. Index zero is reserved, leaving 1,023 usable indices by default and at most 65,535 even with a larger map.
`vinbero plugin aux list` shows allocated indices and their owners.

### Typed access from the Go SDK (`sdk/go/plugin`)

From a custom controller, the `PluginAux[T]` generic wrapper in the `github.com/takehaya/vinbero/sdk/go/plugin` package wraps the RPCs:

```go
import "github.com/takehaya/vinbero/sdk/go/plugin"

// C: struct my_plugin_aux { __u8 flag; __u32 limit; };
type MyPluginAux struct {
    Flag  uint8   `json:"flag"`
    _     [3]byte // the C padding before limit
    Limit uint32  `json:"limit"`
}

aux := plugin.NewPluginAux[MyPluginAux](client, "endpoint", 32)
idx, _ := aux.Alloc(ctx, MyPluginAux{Flag: 1, Limit: 100})
_    = aux.Update(ctx, idx, MyPluginAux{Limit: 200})
v, _ := aux.Get(ctx, idx)  // decoded with binary.Read
_    = aux.Free(ctx, idx)
```

`Alloc` / `Update` run `json.Marshal` and the server encodes the result into the C layout using BTF; `Get` decodes the raw bytes with `binary.Read(NativeEndian)`. T follows four rules:

- It is fixed size: no slices, maps, pointers or strings, and no `int`, `uint` or `uintptr`.
- Its fields follow the C struct's order, with JSON tags that match the BTF member names, and every padding field is named `_`, since `binary.Read` cannot set a named unexported field.
- The padding C puts before a member is declared as a `_` field, as in the example above: the server writes each member at its C offset, while `binary.Read` reads the fields packed. A nested struct or array element that ends in padding declares it at the end of its own type. The mirror of a C struct declared `__attribute__((packed))` declares a `_ plugin.Packed` field instead; the structs nested in it keep their padding.
- It is at most 256 bytes (`SidAuxPluginRawMax`), or, with `_ plugin.Packed`, the sum of its fields' sizes. `NewPluginAux` panics otherwise.

`Get` returns an error, before any RPC, for a T that is not fixed size, has a named unexported field or leaves C padding undeclared. It finds undeclared padding by comparing the offset of each field in Go's layout, which on the 64-bit hosts controllers run on is the C layout, with the offset `binary.Read` reads it from. `sdk/go/plugin/doc.go` spells out the constraints.

### Constraints

| Item | Constraint |
|---|---|
| Tail call depth | main(0) → plugin(1) = depth 1. Up to 32 remain available |
| BPF stack | 512 bytes per program. Put large data in a per-CPU map such as `scratch_map` |
| l3_offset | Always bound it to 22 or less before touching the packet (a verifier requirement) |
| Making l3_offset a constant | When calling a helper function, make it a constant with `CALL_WITH_CONST_L3` or `switch(l3_off)` |
| Program type | XDP (`SEC("xdp")`) only |
| Slot range | Endpoint 32-63, Headend (`headend_v4`, `headend_v6`, `headend_l2`) 16-31. A number below the range is reserved for built-ins and gives `ErrReservedSlot`; a number above the range gives `ErrIndexTooHigh` |

## Build

```bash
sudo make install-sdk          # installs the headers into /usr/local/include/vinbero/
```

A plugin directory's Makefile can use `sdk/c/Makefile.plugin` as a template:

```makefile
VINBERO_SDK_ROOT ?= /usr/local/include
include $(VINBERO_SDK_ROOT)/vinbero/Makefile.plugin
```

Or copy one of the `sdk/examples/*/Makefile` files and adapt it.

## Registration

```bash
# 1. Validate locally (no server needed). --type is the kind of slot to register in
vinbero plugin validate --prog plugin.o --program my_plugin --type endpoint

# 2. Register with the server
vinbero -s http://127.0.0.1:8080 \
    plugin register --type endpoint --index 32 \
    --prog plugin.o --program my_plugin

# 3. Point a SID at the plugin slot
vinbero -s http://127.0.0.1:8080 \
    sid create --trigger-prefix fc00:2::32/128 --action 32

# 4. Stop traffic to the SID, then delete it before unregistering
vinbero -s http://127.0.0.1:8080 \
    sid delete --trigger-prefix fc00:2::32/128

vinbero -s http://127.0.0.1:8080 \
    plugin unregister --type endpoint --index 32
```

Registrations are recorded in `xdp-plugins/` in the same directory as the state file, and the daemon loads the same ELF into the same slot again every time it starts. Unregistering removes the record as well; see [persistence.md](persistence.md#plugin-registration) for details.

### Replacing a registered plugin

Registering into an occupied slot replaces the program in place (`BPF_ANY`) with no `plugin unregister` step:

1. Validate the new ELF locally with `vinbero plugin validate --prog plugin.o --program <name> --type <kind>`.
2. Run `vinbero plugin register` with the same `--type` and `--index`.
3. Confirm the active program and maps with `vinbero plugin list -v`.

SIDs, headend entries, BD peers and standalone aux indices owned by the slot stay in place across the replacement. Unbound maps owned by the plugin ELF are created fresh, so they start with the new ELF's initial contents; counters and table entries the previous program wrote do not carry over. Each write of the `xdp-plugins/` record is atomic. If loading returns an error, the daemon restores the previous record. If that restore fails, or the write that completes the record fails after the new program is live, check the live slot with `vinbero plugin list -v` and register again before restarting. A registration that panics while changing the slot is not listed, and its record stays incomplete: register again before restarting. A start skips a record that did not complete.

### Empty slots

A plugin slot is empty before a plugin is registered in it, after `plugin unregister`, or when startup fails to reload a recorded plugin. A reload failure logs `could not load a recorded XDP plugin again; its slot stays empty`, `an XDP plugin record could not be read; its slot stays empty`, or `an XDP plugin registration did not complete before the daemon stopped; its slot stays empty until it is registered again`. When BGP auto-advertise is enabled, `plugin unregister` on an `endpoint` slot reconciles and withdraws exported routes for VRFs whose claimed SIDs dispatch to that slot before removing the program.

Without an SRH, a packet reaches a plugin's `endpoint` slot only when its payload is IPv4, IPv6 or Ethernet; another payload continues to the headend stage from ingress, or returns to the kernel from a re-dispatch, without visiting the slot.

Replace a live plugin by registering it again in the same slot without unregistering first.
Choose `drop` if the plugin must run, and choose `linux` only if every entry sharing the slot can safely use the host’s routes.

Use [`settings.empty_plugin_slots`](configuration.md#settingsempty_plugin_slots) for initial SID and non-IRB L3 headend dispatch. `drop` always discards the packet. `linux` hands it to Linux immediately, skipping any covering headend. Both bypass the FIB test, which cannot see a VRF behind a VLAN device, bridge or macvlan. A failed context write always drops the packet with `PKT_PARSE_DROP`.

The table shows the default, `auto`. The L2, IRB and local SID handoff results apply to all three actions.

| Entry / dispatch | Fate when the slot is empty |
|---|---|
| `endpoint` SID (from ingress, SRH or no-SRH) | Dropped (`SLOT_EMPTY_DROP`) when the kernel would forward the packet as it arrived; otherwise it continues past the SID stage, where a covering global-VRF headend entry may encapsulate it (if that entry's slot is empty too, the headend rows apply) or it goes to the kernel with `XDP_PASS` |
| `endpoint` SID (re-dispatched from an earlier local SID) | Dropped (`LOCAL_HANDOFF_DROP`) |
| `headend_v4` / `headend_v6` (global VRF) | Dropped (`SLOT_EMPTY_DROP`) when the kernel would forward it unencapsulated; otherwise `XDP_PASS` to the kernel |
| `headend_v4` / `headend_v6` (tenant VRF) | `XDP_PASS` to the kernel, which routes the packet by the ingress device and ip rules: an AC that is not enslaved to its VRF device, or an ip rule before the l3mdev rule, can select the main table or another. XDP drops IRB packets with `SLOT_EMPTY_DROP`, including those that fall back from asymmetric IRB to L3 routing |
| `headend_l2` (known unicast to a BD peer whose mode is the slot) | Dropped (`SLOT_EMPTY_DROP`); BUM copies to that peer still use built-in H.Encaps.L2 |

### Listing registered plugins (`plugin list`)

```bash
vinbero plugin list                       # MAP_TYPE / SLOT / PROGRAM / AUX_TYPE / REGISTERED
vinbero plugin list --type endpoint       # endpoint PROG_ARRAY only
vinbero plugin list -v                    # expand owned / shared RO / shared RW maps
```

The verbose output below abbreviates the map lists.

```
MAP_TYPE  SLOT  PROGRAM         AUX_TYPE            REGISTERED
endpoint  32    plugin_counter  plugin_counter_aux  2026-04-23T10:15:00Z
  endpoint/32:
    shared_ro: [bd_irb_gw_map, ..., sid_aux_map, ..., tailcall_ctx_map]
    shared_rw: [ad_cache_map, ..., scratch_map, ..., slot_stats_endpoint, ..., stats_map]
    owned:     [.rodata, aux_owner_map, ..., plugin_counter_map, sid_function_owner_map]
```

`shared_ro` / `shared_rw` / `owned` classify all maps declared in the ELF, including unused declarations. For the counter built with the SDK headers, the full output has 28 shared read-only maps and 13 shared read-write maps. The owned list includes `.rodata`, `plugin_counter_map` and nine unreplaced `*_owner_map` declarations. As described in [Plugin-owned maps](#plugin-owned-maps), `owned` includes private maps managed by a controller.

## Observability

For packet capture and debugging, the external tool [bpf-ninja](https://github.com/takehaya/bpf-ninja) is recommended.

### `stats_map` (vinbero-wide global counters)

With `enable_stats: true` in `vinbero.yml`, `vinbero stats show` prints all counters in `stats_map`. `RX_PACKETS` counts ingress once, followed by the four per-action totals `PASS`, `DROP`, `REDIRECT`, and `ABORTED`. The remaining rows cover global XDP and TC counters for EVPN split horizon, BUM forwarding, decapsulation, adjacency, hand-over, [C-SID processing](usid.md), and drop reasons:

```bash
vinbero stats show
# COUNTER            PACKETS  BYTES
# RX_PACKETS         ...
# PASS               ...
# DROP               ...
# REDIRECT           ...
# ABORTED            ...
# SPLIT_HORIZON_TX   ...
# ...
```

`RX_PACKETS` counts each packet once at ingress. The four action counters record the action the packet ended with, and the remaining counters record events; a packet can add to several of them. None of them counts calls per plugin. Background IPv6 packets such as NDP, RA and MLD are added to the same counters. A packet that a plugin sends on with `XDP_PASS` or another action is counted here too; the plugin ELF's `enable_stats` is also rewritten at load time.

### Per-slot invocation counter (builtin + plugin)

`vinbero stats slot show` shows how many times each tail-call target slot was called. Built-ins are labeled with their enum name, and plugins with `plugin:<program_name>`.

```bash
vinbero stats slot show                     # all maps, packets>0 only
vinbero stats slot show --all               # include packets=0
vinbero stats slot show --type endpoint     # endpoint PROG_ARRAY only
vinbero stats slot show --plugin-only       # plugin slots only
vinbero stats slot show --top 10            # top N by packets, descending
vinbero stats slot reset                    # reset everything
vinbero stats slot reset --type endpoint    # reset the given map only
```

After three pings reach plugin slot 32, the default output omits zero-packet rows. Use `--all` to include them.

```
MAP       SLOT  NAME                   PACKETS  BYTES
endpoint  32    plugin:plugin_counter  3        594
```

Internally, `tailcall_epilogue` increments the five PERCPU_ARRAY maps `slot_stats_endpoint`, `slot_stats_headend_v4`, `slot_stats_headend_v6`, `slot_stats_headend_l2`, and `slot_stats_service_return`. The `enable_stats` gate turns this on and off, and when it is off the counting returns early after a single branch.

### Plugin-specific counters

Counts specific to a plugin's logic, such as how many times the plugin denied a packet or totals per source IP, go in a `BPF_MAP_TYPE_PERCPU_ARRAY` / `HASH` that the plugin ELF declares itself. `plugin_counter_map` in `sdk/examples/plugin-counter/plugin.c` is the minimal example, and you can read it from userspace with bpftool:

```bash
MAP_ID=$(sudo bpftool map show | awk '/name plugin_counter/ { sub(":","",$1); print $1; exit }')
sudo bpftool map dump id "$MAP_ID"
```

`vinbero plugin list -v` shows the full ELF names returned by `PluginList`. Linux keeps only the first 15 bytes of a map name.
For `plugin_counter_map`, run `bpftool map show name plugin_counter_` and check the ID if several maps share the name. Obtaining an owned map's FD from the Go SDK through a `Map[K,V]` generic wrapper is left for future work.

## Example plugins

- `sdk/examples/plugin-counter/`: a per-CPU counter. A three-router E2E demo in which the `increment` value in the aux, given as JSON, sets the step.
- `sdk/examples/plugin-acl-prefix/`: an ACL that matches the prefix of the outer IPv6 source. An E2E demo that passes a `vinbero_ipv6_prefix_t` in the aux and uses one plugin slot differently for several SIDs.
- `sdk/examples/simple-acl/`: an IPv6 source address deny-list backed by a hash map, demonstrating the `CALL_WITH_CONST_L3` helper macro. `pkg/bpf/plugin_slot_forward_test.go` verifies that it hands allowed packets to the built-in End.
- `sdk/examples/plugin-end/`: SRv6 End written as an endpoint plugin, showing packet rewrites placed in a subprogram. `pkg/bpf/plugin_slot_bench_test.go` compares its output and performance with the built-in End, and `pkg/bpf/plugin_slot_forward_test.go` checks what it hands to the kernel when the FIB resolves.
- `sdk/examples/plugin-h-encaps/`: IPv4 H.Encaps written as a `headend_v4` plugin. The same two tests compare it with the built-in H.Encaps.
- `sdk/examples/plugin-l4lb/` implements IPv4 load balancing in a `headend_v4` slot with a controller-managed Maglev table.
- `sdk/examples/plugin-counter-l2/`: per-BD packet counter in a `headend_l2` slot, handing off to built-in H.Encaps.L2.
- `sdk/examples/plugin-custom-sh/`: TX-side EVPN split-horizon filter in a `headend_l2` slot using `<vinbero/headend_l2_helpers.h>`.
- `sdk/examples/plugin-custom-behavior/`: data-plane half of an operator-defined SRv6 endpoint behavior paired with `sdk/examples/cplane-custom-behavior/`, shifting a NEXT container or handing off to built-in End.DT4 through a VRF grant.
- `sdk/examples/plugin-custom-cdplane-behavior/`: outer IPv6 source-prefix endpoint policy in BTF aux paired with `sdk/examples/cplane-custom-cdplane-behavior/`, handing off to built-in End.DT4.
- `sdk/examples/plugin-opaque-session/`: 32-bit SID argument check against negotiated session parameters in raw aux paired with `sdk/examples/cplane-opaque-session/`, handing off to built-in End.DT4.
- `sdk/examples/plugin-counter-evil/` and `sdk/examples/plugin-slot-evil/`: negative validator fixtures checked by `make sdk-test-negative`.
