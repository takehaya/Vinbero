# Vinbero Plugin SDK

This document explains how to register a custom XDP program as a plugin through Vinbero's tail-call-based pluggable architecture.

The public API for plugin authors lives in `sdk/c/include/vinbero/`. A new plugin can start from `#include <vinbero/plugin.h>` alone.

## Architecture and PROG_ARRAY slots

Vinbero dispatches from the XDP main program to the PROG_ARRAY of each processing stage with `bpf_tail_call`. A plugin is registered in a free slot of the plugin range. The indices below that range hold the built-in behaviors (at the index equal to their enum value) and room reserved for them, and plugins cannot be registered there.

| PROG_ARRAY | `--type` | Dispatched from | Built-in and reserved | Plugin |
|---|---|---|---|---|
| `sid_endpoint_progs` | `endpoint`   | localsid + nosrh | 0-31 | **32-63** |
| `headend_v4_progs`   | `headend_v4` | headend IPv4     | 0-15 | **16-31** |
| `headend_v6_progs`   | `headend_v6` | headend IPv6     | 0-15 | **16-31** |
| `headend_l2_progs`   | `headend_l2` | headend L2       | 0-15 | **16-31** |

The L2 headend dispatcher handles only frames of a circuit whose mode is H.Encaps.L2 or H.Encaps.L2.Red (`headend_should_encaps_l2_any` in `src/headend/srv6_headend.h`). It tail-calls at the mode of the entry it chose as the encap target (`src/dispatch/l2_headend.c`). The dispatcher therefore calls a plugin registered in a `headend_l2` slot only through a BD peer whose mode is that slot number: it runs for a unicast frame whose destination MAC has an FDB entry pointing at that peer. A headend plugin can also hand a packet to it by tail call (see "Return contract").

## SDK headers

| Header | Contents |
|---|---|
| `<vinbero/plugin.h>` | Main entry point. `VINBERO_PLUGIN(name)`, `tailcall_ctx_read()`, `tailcall_epilogue()` |
| `<vinbero/maps.h>`   | Shared eBPF map declarations (`sid_function_map`, `fdb_map`, `stats_map`, ...) |
| `<vinbero/types.h>`  | Public types `sid_function_entry`, `headend_entry`, `sid_aux_entry`, `headend_v4_key` / `headend_v6_key` |
| `<vinbero/helpers.h>` | Macros that satisfy the verifier (`TAILCALL_BOUND_L3OFF`, `CALL_WITH_CONST_L3`, `TAILCALL_PARSE_SRH`, `TAILCALL_AUX_LOOKUP`) |

`<vinbero/plugin.h>` includes the other headers it needs, so `<vinbero/plugin.h>` and `<vinbero/maps.h>` are usually enough.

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

The counter does not return `XDP_PASS` for the packets it counts. `XDP_PASS` hands the packet to the kernel with the SID still its destination, and the kernel, which does not own the SID, does not process it. The counter tail-calls the built-in End instead, which advances the segment list and forwards the packet, so the SID acts as an End that counts. The `return XDP_DROP;` after it runs only when End's slot is empty. `sdk/examples/plugin-counter/` is this plugin with an increment set in the aux.

`tctx` is the context the dispatcher passes in, and `ctx` is the `struct xdp_md *`. The body receives both as arguments.

### Context (`struct tailcall_ctx`)

```c
struct tailcall_ctx {
    __u16 l3_offset;        // distance from Eth (14=untagged, 18=VLAN, 22=QinQ); 0 for DISPATCH_HEADEND_L2
    __u8  dispatch_type;    // DISPATCH_LOCALSID / DISPATCH_NOSRH / DISPATCH_HEADEND_V4/V6 / DISPATCH_HEADEND_L2, etc.
    __u8  inner_proto;      // for DISPATCH_NOSRH: nexthdr (IPIP/IPV6/ETHERNET)
    __u8  slot;             // slot of the tail call target (tailcall_epilogue uses it for stats)
    __u8  _pad;
    __u16 svc_vlan_id;      // DISPATCH_SERVICE_RETURN only
    __u32 vrf_id;           // ingress VRF
    __u32 flow_hash;        // hash of the inner 5-tuple (on headend dispatch)
    union {                 // at byte offset 16
        struct sid_function_entry sid_entry;  // for Endpoint
        struct headend_entry headend;         // for Headend
    };
};
```

The definition is in `src/core/xdp_tailcall.h`. The union sits at byte offset 16, and `dispatch_type` tells which of the two types was written into it.

Typical uses:

- `l3_offset`: bound it for the verifier. In a `VINBERO_PLUGIN` body, write `if (l3_off > 22) return XDP_DROP;`. In a raw `SEC("xdp")` entry, `TAILCALL_BOUND_L3OFF(tctx, l3_off)` does it and returns through `tailcall_epilogue` itself; in a `VINBERO_PLUGIN` body the wrapper's epilogue would count that dropped packet a second time
- If `sid_entry.aux_index != 0`, look up `sid_aux_map` again with `aux_index` (0 is the "no aux" sentinel)
- On the headend side, `headend` holds the segments, the flavor and so on

### Return contract

A plugin must end in one of these ways:

1. As a leaf, return through `tailcall_epilogue(ctx, action)`.
2. As a handoff back to the dispatcher, `bpf_tail_call` into a PROG_ARRAY of the same kind as the slot it was registered in: `sid_endpoint_progs` from an `endpoint` slot, and `headend_v4_progs` / `headend_v6_progs` / `headend_l2_progs` from a `headend_v4` / `headend_v6` / `headend_l2` slot. No slot may tail-call into `service_return_progs`.

```c
/* OK — leaf */
return tailcall_epilogue(ctx, XDP_PASS);

/* OK — hand off to another slot, with a fallback */
bpf_tail_call(ctx, &sid_endpoint_progs, next_action);
return tailcall_epilogue(ctx, XDP_DROP);

/* NG — stats are not recorded (validation may not catch this) */
return XDP_DROP;

/* NG — cannot escape into a private PROG_ARRAY */
bpf_tail_call(ctx, &my_private_progs, 0);
```

The built-in endpoints (the built-in slots of `sid_endpoint_progs`) drop a packet without processing it when `tailcall_ctx.vrf_id` is not 0, because local SIDs serve only ingress in the global VRF.

When an `endpoint` plugin hands a packet to a built-in slot of `sid_endpoint_progs`, the built-in runs against `tctx->sid_entry` (whose `action` is in the plugin range `32..63`) and ignores the plugin SID's own `sid_aux_entry`:

- Built-ins that require their own aux (`End.X`, `End.DX2`, `End.DX2V`, `End.DT2`, `End.DT2M`, `End.B6`, `End.B6.Encaps`, `End.M.GTP6.D`, `End.M.GTP4.E`, `End.M.GTP6.E`, `End.AS`, `End.AD`, `End.AM`, `uN`, `uA`, `uT`, `REPLACE-CSID` and `End.LBS` / `End.XLBS`) receive `NULL` and drop the packet.
- Built-in L3 decapsulation (`End.DT4`, `End.DT6`, `End.DT46`, `End.DX4` and `End.DX6`, with or without an SRH) reads the decapsulation VRF only from `plugin_endt_vrf_map[sid_entry.aux_index]`. Only a control-plane plugin allocating a local SID with `decap_vrf` writes that grant; without it — including every SID created with `vinbero sid create` — the built-in drops the packet rather than falling back to the ingress table.
- Built-in `End`, `End.AN` and `End.T` advance the segment list when `Segments Left > 0`. For a plugin SID with the `USD` flavor at the end of the segment list, the no-SRH (reduced encap) path requires the same VRF grant in `plugin_endt_vrf_map` and drops without it, whereas with an SRH (`Segments Left == 0`) `End`, `End.AN` and `End.T` decapsulate an IPv4 or IPv6 payload into the table of the ingress interface without a VRF grant.

Tail calls across kinds are rejected because endpoint and headend programs read the union in `struct tailcall_ctx` as different types. If an endpoint plugin handed a packet to H.Encaps, the SID's flavor would be read as the segment count, and the segments would belong to another packet the same CPU processed just before. The built-in programs also check `dispatch_type` and drop the packet when the context is of the wrong kind. Tail calls among the three headend PROG_ARRAYs are allowed, but the plugin has to make sure the packet has the shape the receiving program reads. In a `headend_l2` slot, for example, `l3_offset` is 0, so handing a VLAN-tagged frame to H.Encaps in `headend_v4_progs` makes it read the IPv4 header at the wrong offset.

With `VINBERO_PLUGIN`, a bare return such as `return XDP_DROP;` is fine, because the wrapper always goes through `tailcall_epilogue`. For advanced cases where you want to write something like `TAILCALL_PARSE_SRH` by hand, write `SEC("xdp") int name(...)` yourself and call `tailcall_epilogue` manually.

The server validates the ELF statically at registration. It rejects an ELF that breaks the contract above, and any `bpf_tail_call` that may target a PROG_ARRAY other than those above. When the target map depends on a condition, the map on every path must be an allowed one. `service_return_progs`, used on the return path of a service, cannot be a tail call target. The server also rejects an ELF containing an instruction that uses a map the ELF does not declare, such as one with a hard-coded map fd number, or an instruction whose control flow cannot be followed, such as an indirect jump.

It also rejects an ELF that calls any of the following helpers. A plugin decides where a packet goes only through `tailcall_epilogue` or vinbero's PROG_ARRAYs.

- `bpf_redirect`, `bpf_redirect_map`, `bpf_redirect_neigh`, `bpf_redirect_peer`, `bpf_xdp_output`
- `bpf_xdp_adjust_meta`. The tc ingress program on the same port sends a packet to the egress device and next hop written in the XDP metadata ([forwarding_model.md](forwarding_model.md#forwarding-after-decap)). If a plugin could write the metadata, it could send packets to an interface in a VRF it has no grant for. A plugin cannot use it to pass values to the tc program either

The program must be `SEC("xdp")`. A program whose section name does not name a type, such as `SEC("plugin")`, is validated and loaded as XDP. cilium/ebpf maps a section name to a program type by prefix, so a section whose name starts with another type's name, such as `SEC("tc_acl")` or `SEC("socket_filter")`, gets that type and is rejected. Other types such as `SEC("tc")` are rejected, and so are `SEC("xdp/devmap")`, `SEC("xdp/cpumap")` and `SEC("xdp.frags")`. The map types an ELF declares are limited too: the ones an XDP program can use (`HASH`, `ARRAY`, `LPM_TRIE`, `RINGBUF` and the like, their per-CPU and LRU variants, and map-in-map), plus `STACK_TRACE`, which can be created but not used from an XDP program. `STRUCT_OPS`, `SK_STORAGE`, `CGROUP_ARRAY` and others are rejected even when unused. The same applies to the inner maps of a map-in-map.

Use `VINBERO_PLUGIN` so every return goes through `tailcall_epilogue`. The static epilogue check only looks, in instruction order, for a call to `tailcall_epilogue` or `bpf_tail_call` within the 64 instructions before each exit of the entry function:

- **Passes without counting**: a bare return laid out within 64 instructions of another path's call, or a bare return after a failed `bpf_tail_call`, passes validation, and packets taking that exit are missing from the stats.
- **Rejected although every path runs the epilogue**: an entry that returns through a `__noinline` function calling `tailcall_epilogue` (`return finish(ctx, action);`) is rejected unless another path's call lies within those 64 instructions, because the check inspects only the entry function. Make `finish` `__always_inline`, or have it return the action without calling `tailcall_epilogue` and write `return tailcall_epilogue(ctx, finish(ctx, action));` in the entry (calling the epilogue in both counts each packet twice).

You can check an ELF beforehand with the CLI:

```bash
vinbero plugin validate --prog plugin.o --program my_plugin --type endpoint
# --type is the kind of slot to register in. Without it, the only check on tail call kinds is that endpoint and headend are not mixed
# exit 0 = OK, 1 = contract violation, 2 = file/parse error, or an invalid --type value
```

The server and `plugin validate` check the sizes in an ELF before handing it to the parser (`pkg/bpf/plugin_elf.go::LoadPluginCollectionSpec`). The parser allocates memory as large as the section headers and BTF declare, so an ELF of a few KB could otherwise make the daemon exit out of memory. ELFs over the following limits are rejected.

| Item | Limit |
|---|---|
| ELF file | 4 MiB |
| Total declared size of all sections (including `.bss`), total of `.kconfig` variables | 16 MiB |
| `.BTF` | 512 KiB |
| `.maps` | 1 MiB |
| Number of sections | 512 |
| Types in `.BTF` that share a name looked up by name: a section's, `.kconfig`, `.ksyms`, `.maps`, or `<program>_aux` (a CO-RE flavour suffix from the last `___` on is ignored) | 512 |
| Number of `.kconfig` variables | 1024 |
| Name of a `.kconfig` variable (each one, same as a kernel symbol name) | 512 bytes |
| Total of what the parser copies on each reference (expanded size) | 128 MiB |
| Total of symbol and `.kconfig` variable names the parser looks up by name ((relocations plus instructions) × longest symbol name, relocations × total length of `.kconfig` variable names) | 4 GiB |

The parser copies section, symbol and type names, the section name in each `.BTF.ext` header, CO-RE access strings, the code of each program, and the type of each global variable. `static` and hidden variables, which the parser does not turn into variables, are not counted. The estimate takes the longest name for section and symbol names, the length of the referenced string for type names, `.BTF.ext` section names and CO-RE access strings, the total size of the executable sections for code, and the size of `.BTF` once expanded for types, computed from the numbers of types, members and parameters. Source lines in line info are copied only once, so they are not counted. The parser looks up a table by symbol name for each relocation and for each function call inside a section (it looks up the callee's name without a relocation), and for an instruction that reads an undefined symbol it compares that name with the names of all `.kconfig` variables. An ELF that combines long names with many relocations can stall the parser for tens of seconds to minutes, so the product is limited, and so is the length of `.kconfig` variable names. The number of relocations is the size of the `SHT_REL` sections divided by 16 bytes, and the number of instructions is the size of the executable sections divided by 8 bytes. As a result, the larger an ELF's BTF, the fewer global variables it can hold: with an 18 KB `.BTF`, each one counts for about 60 KB. The parser looks up the BTF type of each data section by name, and each lookup goes over every type of that name and drops the other flavours one at a time, so tens of thousands of flavours of one name hold it for more than a tenth of a second per lookup. The BTF of a whole Linux 7.0 kernel has at most 272 types of one name. Names that nothing looks up are not limited: clang names the format string of each `bpf_printk` in a function `f` `f.____fmt.N`, which all count as `f._`.

The following ELFs are also rejected.

- A map definition does not fit in `.maps`, or the ELF declares more line info than it actually has.
- A map has `.values` while the alignment of `.maps` is 0 (the parser divides the length of `.values` by this value).
- A symbol in a data section (`.data`, `.rodata`, `.bss` and so on), global or local, points outside its section.
- A section other than debug info is compressed.
- There is more than one `.BTF`, `.BTF.ext` or `.maps`.
- The ELF is not 64-bit.

The bundled examples have ELFs under 100 KB, a `.BTF` under 18 KB, and copies totalling under 2 MiB. ELFs built to be as heavy as the limits allow, with deep type chains or with 16 MiB of relocations, each used about 250 MB of memory to parse. Copies of up to 128 MiB, the limit, come on top of that. An ELF that combines all of these has not been measured. The server processes registrations one at a time.

### Available shared maps

When a plugin declares a map with the same name, the loader replaces it with vinbero's real map at load time. The maps fall into two categories by access intent, and `vinbero plugin list -v` shows each map's category:

| Category | Example maps | Purpose | How plugins may use them |
|---|---|---|---|
| **Read-Only** (28 maps) | `sid_function_map`, `sid_aux_map`, `headend_v4_map`, `headend_v6_map`, `mup_uplink_v4_map`, `mup_uplink_v6_map`, `headend_l2_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `esi_map`, `esi_peer_map`, `bd_peer_l2_ext_map`, `headend_l2_ext_map`, `bd_local_esi_map`, `dx2v_map`, `tailcall_ctx_map`, `ingress_vrf_map`, `ingress_policy_map`, `irb_policy_map`, `bd_irb_gw_map`, `svi_to_bd_map`, `ecmp_group_map`, `ecmp_path_map`, `ecmp_live_map`, `service_ingress_map`, `plugin_endt_vrf_map`, `sr_policy_map` | Control state such as routing, BDs, ESIs and SR Policies | Read only. The kernel rejects writes to the 24 maps other than `fdb_map`, `headend_l2_ext_map`, `tailcall_ctx_map` and `sr_policy_map` (see below) |
| **Read-Write** (13 maps) | `scratch_map`, `stats_map`, `slot_stats_endpoint`, `slot_stats_headend_v4`, `slot_stats_headend_v6`, `slot_stats_headend_l2`, `slot_stats_service_return`, `sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`, `ad_cache_map`, `service_return_progs` | Stats / scratch / cache / PROG_ARRAY | `scratch_map` may be written as a work area while one packet is processed. `stats_map` and `slot_stats_*` hold vinbero-wide stats that only `tailcall_epilogue` writes (validation lets a direct write through, but it corrupts what `vinbero stats show` reports). The PROG_ARRAYs are for `bpf_tail_call` only, and `service_return_progs` cannot be a tail call target. Keep plugin state in the plugin's own maps |

Of the maps `<vinbero/maps.h>` declares, the owner tags (`aux_owner_map` and the `*_owner_map` maps) are not replaced. The control plane records the owner of each entry in them, and in a plugin they are empty maps of the plugin's own, so do not read them.

Earlier versions gave a plugin an empty `sr_policy_map` of its own too. It is now the live map, so a plugin that wrote into its copy is refused at registration, even with `ro_enforce=warn`, and so is its registration record when plugins are loaded again at startup.

If a plugin ELF contains a write instruction (`BPF_ST` / `BPF_STX` / `BPF_ATOMIC`) to a map in the RO category, or a call to a helper that writes to a map, the Phase 2 asm-level static validation (`pkg/bpf/plugin_validate.go::checkROWrites`) detects it before load. The check works out, along the control flow, which maps a pointer may point to (`pkg/bpf/plugin_dataflow.go`). It follows the return value of `bpf_map_lookup_elem`, moves and additions or subtractions between registers, spills to the stack, and the arguments and return values of BPF-to-BPF functions, and where branches join it merges the maps of both paths. A write through a pointer that may point to an RO map on any one path is rejected. Stack reads and writes whose offsets the loader rewrites through CO-RE relocations are treated as touching an unknown position. Constants are tracked as values, and a branch that compares constants is followed only on the side that is taken. A 64-bit immediate is a constant too unless it carries a symbol or a CO-RE relocation, and arithmetic, shifts and logical operations between constants give constants; a sign-extending `mov` and signed division are not tracked. A constant spilled to the stack in a unit shorter than 8 bytes, and a value where different constants from different paths have merged, are not tracked as constants. On a branch that compares the result of `bpf_map_lookup_elem` with 0, a copy of the same value spilled to the stack is also resolved as 0 or as a pointer. A store through a pointer that can point to only one stack position replaces that position's previous value, as a store from `R10` does. Writing to part of a position that holds a pointer, such as a `__u32` store into half of it, makes that position a scalar, as in the kernel. The difference of two pointers, an integer `__kconfig` variable, the return value of a kfunc whose `.ksyms` declaration returns an integer, the return value of a helper other than those that return a pointer (lookup, `bpf_ringbuf_reserve`, the ones that return sockets or storage, and so on), and an 8-byte read from a map whose values hold no kptr are scalars. A pointer after the result of `bpf_map_lookup_elem` has been compared with 0, and pointers to the stack or to functions, are not 0, so even after being passed to a `__noinline` function, a branch that compares them with 0 is followed only on the non-zero side. Apart from the helpers that take a callback (`bpf_loop`, `bpf_for_each_map_elem`, `bpf_timer_set_callback`, `bpf_find_vma`, `bpf_user_ringbuf_drain`), a function whose address is left in an argument register is treated as not being called. The results of operations the kernel turns into scalars (operations other than addition, subtraction and `mov`, 32-bit operations, and byte-order conversions) are scalars as well, and a pointer minus a scalar of unknown value is a pointer into the original map. A byte-order conversion turns a constant into another constant. When its length argument is a constant, a helper writes to the stack up to that length. Fixed-size outputs (`mtu_len` of `bpf_check_mtu`, the result of `bpf_strtol`, a dynptr) are written up to their size. `bpf_map_peek_elem` / `bpf_map_pop_elem` on a queue or stack map write up to the map's value size; for a map-in-map, the inner map's value size, and if the size is unknown, every spilled pointer becomes unresolved. A value read from a stack position that has never been written is a scalar, as in the kernel. This lets through the pattern of passing `&p` to a `__noinline` function so that it stores a pointer there. A value read from a map or the stack in a unit shorter than 8 bytes is a scalar. A scalar written to an unknown stack position only means that every value read from the stack may also be that scalar; it does not make spilled pointers unresolved. This applies to values read before that store, too. Values read from the context, and bytes a helper wrote to the stack, are treated as possibly being pointers, so writing them to an unknown position makes spilled pointers unresolved. For that reason, in a program with such a store, constants spilled to the stack and read back are not tracked as constants. What `bpf_ringbuf_reserve` returns is memory inside the ring buffer passed to it. For callbacks, the check works out per function which functions may be passed to which calls. It does this only for the first 63 functions, in instruction order, whose addresses the program takes. Any later function is treated as possibly being any callback. So if you use the 64th or a later function as a callback and pass it a pointer to the caller's stack, the callback might be the caller itself, and the check may reject the caller as a function that calls itself with a pointer to its own stack.

The following patterns are rejected because the check cannot tell them apart from real writes, even if they never write to an RO map. If the pointer may point to an integrity map, the plugin cannot be registered even with `ro_enforce=warn`. For an RO map that is not an integrity map, `warn` logs the write and goes on to load. The error says that the pointer may also point to other memory, depending on the path or the caller.

| Rejected pattern | What to write instead |
|---|---|
| Writing through one pointer variable that points to your own map or to an RO map depending on a condition | Use separate variables |
| Using a `__noinline` function that takes a map as an argument and returns the lookup result for both an RO map and your own map, then writing to the returned pointer (a function's arguments and return value are merged over all its callers) | Make the function `__always_inline`, or split it per map |
| Passing a `__noinline` function an RO map value in one call and your own buffer in another call, in the same argument, and having the function write through that argument (relations between arguments, and flags passed along with an argument, are not tracked) | Split the function by purpose, or make it `__always_inline` |
| Passing a function a struct on the stack for it to write a pointer into, when clang places that struct at the same position as another struct that holds an RO map pointer (a value a function writes to its caller's stack is treated as added to the previous value) | Return the pointer as the return value, or make the function `__always_inline` |
| Reading a stack `__u64` array with a variable index, adding the value to an offset into your own map and writing there (the value is treated as possibly any pointer spilled on the stack) | Make arrays with a variable index `__u32`, or keep them in your own map |
| Passing one `bpf_map_peek_elem` call a Bloom filter and an RO map value on one path, and a queue or stack map and your own buffer on another (map and value pairs are not told apart per path) | On each path, call `bpf_map_peek_elem` with that path's map |
| Spilling the NULL of a failed lookup to the stack, reading it back and using it as a scalar. The comparison with 0 does not reach the spilled copy when the spill happens after a lookup result has merged with NULL or another lookup result where paths join, when a lower stack address is passed as a helper's output with a length that reaches the spill slot or is not constant, or when the spill slot is passed to a `__noinline` function that compares it and reads it back inside | Use the constant 0 instead of NULL |
| In a program that writes to a stack array with a variable index, spilling a helper's length to the stack and reading it back, and spilling a pointer just above that helper's output (a store to an unknown position is treated as reaching reads before it, too) | Keep the length a constant, or pass it while it is still in a register |
| Calling a `__noinline` function that wraps a helper with different constant lengths, and spilling pointers or constants to the stack above the output (a function's arguments are merged over all calls, so the length is no longer constant) | Split the function per length, or make it `__always_inline` |
| Writing a context field, or a value a helper wrote to the stack, into a stack `__u64` array with a variable index, then reading a spilled pointer back and writing through it | Make that array `__u32` (stores shorter than 8 bytes are scalars), or keep it in your own map |
| Passing an uninitialized `p` to a `__noinline` function as `&p` to have it store a pointer, then, after checking for NULL, passing `p` to another function that compares it with 0 to decide a helper's length (the value of the unwritten position remains as a scalar and the NULL check does not remove it) | Initialize `p` to `NULL` first |
| A `__noinline` function reads a pointer from its caller's stack and writes through it, then writes an RO map pointer to the same position (a value a function writes to its caller's stack is treated as reaching every read inside the function) | Return the new pointer as the return value, or make the function `__always_inline` |

When the target of a write cannot be resolved in the entry body (a pointer returned by a kfunc, for example), the check conservatively rejects it, but unresolved writes inside a subprogram are not checked. A write to the packet is also an unresolvable write in the entry body, so put code that rewrites the packet in a `__noinline` subprogram (`plugin_end_process` in `sdk/examples/plugin-end/`). The CLI (`vinbero plugin validate`) always runs in enforce mode. On the server, `settings.validate.ro_enforce` switches between `warn` (audit log only, the default) and `enforce` (reject the RPC) for a staged rollout. Writes to the BPF stack (`R10` = frame pointer) are excluded, since they are for local variables and are not map writes.

Helper calls are checked for each argument the helper writes to (the list in `pkg/bpf/plugin_validate_helpers.go`). This covers more than the maps that `bpf_map_update_elem` and similar helpers change: passing a pointer to an RO map value as a memory argument such as the output of `bpf_xdp_load_bytes`, `params` of `bpf_fib_lookup` or `mtu_len` of `bpf_check_mtu` is rejected. Such a pointer may be passed to arguments that are only read, such as a lookup key or the input of `bpf_xdp_store_bytes`. The value argument of `bpf_map_peek_elem` is rejected when the map is a queue or a stack, because the value it retrieves is written there, and allowed when the map is a Bloom filter, including one looked up from a map-in-map of Bloom filters, because the argument is the value to search for and is only read. Helpers and kfuncs that are not on the list are treated as writing to every argument. The number of a kfunc's arguments comes from its declaration in the ELF's `.ksyms`, which the loader checks against the kernel's; a kfunc declared there twice, or a call to a name not declared there, is treated as writing to every argument. The arguments of a `__noinline` function are merged over all calls. If one function is used both for a call that reads an RO map value and for a call that has `bpf_xdp_load_bytes` write into your own buffer, with the pointer in the same argument, it is treated as a write to an RO map and rejected. Split the function by purpose or make it `__always_inline`. To pass an RO map value to an argument that is written to, copy it to a stack variable or to the plugin's own map first. The callback of `bpf_for_each_map_elem` receives pointers to the key and value of the map passed in. The check follows the callback too, and lets through a callback that only reads the RO map value while rejecting one that writes to it.

In the entry body, a register whose write target cannot be resolved on some path (a pointer returned by a kfunc, for example) is rejected as an unresolvable write, even if it points to a map on other paths. A write that may point to an integrity map among the RO maps is treated as a write that cannot be registered with `ro_enforce=warn`, even if it points to another RO map on other paths.

#### Shared map contents cannot be declared

If an ELF declares contents for a shared map, RO or RW, with `.values` or similar, registration is rejected whatever `ro_enforce` says. The contents of a PROG_ARRAY are written into the replaced real map by the loader, not by the program, so built-in programs in slots other than the registered one would be replaced too. Other shared maps cannot have declared contents either, because vinbero manages what they hold. The declarations in `<vinbero/maps.h>` have no contents, so you can use them as they are.

An ELF that puts a shared map into the `.values` of the plugin's own map-in-map (`ARRAY_OF_MAPS` / `HASH_OF_MAPS`) is rejected the same way. The static check treats a write to an inner map as a write to the outer map, so it would miss a write to the shared map. The plugin's own maps may go in.

One ELF can hold several programs, each registered by name in a different slot. Only the program named by `--program` is loaded into the kernel, and the validation runs on that program. When programs share a `__noinline` function that picks the PROG_ARRAY to tail-call into from an argument, and the argument is a constant, the check looks only at the side each program picks. If the choice depends on a value known only at run time, such as packet data, the function is treated as possibly tail-calling into either PROG_ARRAY. If the choices span endpoint and headend PROG_ARRAYs, the program is rejected in every kind of slot. A function that chooses among the three headend PROG_ARRAYs passes in a headend slot. The following count as values known only at run time: a constant held in a stack variable shorter than 8 bytes (such as `volatile __u32`); a constant that another `__noinline` function wrote to its caller's stack through a pointer (such as `set_kind(&slot, 1)`; a value a function writes to its caller's stack is treated as added to the previous value); a constant read from a position that function writes in some call (even when that call comes after the read, a position a function writes is treated as possibly written by any call to that function); a value that combines a constant with a run-time value (such as `kind & x`); a constant spilled to the stack in a program that writes a scalar to a stack position decided at run time, such as a stack array with a variable index (the position is unknown, so every value read from the stack may also be that scalar); a constant spilled above the output of a helper whose length is not constant (calling a `__noinline` function that wraps a helper with different constant lengths makes the length non-constant, because arguments are merged over all calls, and everything from the output up to the top of the frame is treated as possibly overwritten); and a constant that differs by path within one program (such as `if (x) return pick(ctx, 1); return pick(ctx, 2);` when clang merges it into a single call). Within one program, pass the same constant directly as the argument itself on every path, and choose by that argument inside the function. An ELF that puts a program other than the specified one into the plugin's own PROG_ARRAY with `.values` is rejected, because that program is not loaded.

Plugins registered by an earlier version, whose registration records remain, go through the same checks at startup. A rejected plugin's slot stays empty, and the reason appears in a warn-level log.

#### RO maps enforced by the kernel

Of the 28 RO maps, 24 are created with `BPF_F_RDONLY_PROG`. No BPF program can write to a map with this flag. The verifier rejects stores and atomics to the map's values, helper arguments that write a value, and `bpf_map_update_elem` / `bpf_map_delete_elem` (`write into map forbidden`). The verifier tracks the origin of a pointer precisely, so this also stops the patterns the static check above cannot resolve, such as writing in a subprogram through a pointer a kfunc returned. Writes from control plane syscalls work as before.

There is one exception: helpers that declare an argument they write their result into as a read argument. The kernel does not reject a value of a map with the flag above for such an argument, and the helper writes into the map value.

| helper | Argument it writes | Kernels that declare it as read |
|---|---|---|
| `bpf_fib_lookup` | `params` (when the values allow a lookup) | up to 6.18 |
| `bpf_snprintf`, `bpf_snprintf_btf` | `str` | up to 6.18 |
| `bpf_check_mtu` | `mtu_len` | 6.6 |
| `bpf_strtol`, `bpf_strtoul` | `res` | 6.6 |

The static check above is what stops this: it rejects a plugin that passes a value of any of the 28 RO maps to these arguments. For maps that are not integrity maps, `ro_enforce=warn` only logs it, as with other writes.

Of the remaining 4 maps, `fdb_map`, `headend_l2_ext_map` and `tailcall_ctx_map` are written by vinbero's own programs, so they cannot carry the flag. No program writes `sr_policy_map`, but its definition in the data plane does not carry the flag yet. For all 4, only the static check stops plugin writes, and the validator refuses every write it finds to the 3 integrity maps among them, `tailcall_ctx_map`, `fdb_map` and `sr_policy_map`, whatever `ro_enforce` says.

This is a breaking change. Writes to the 24 maps fail registration even with `ro_enforce=warn`, because the kernel verifier rejects them with `write into map forbidden`. All that `warn` still lets through are writes to `headend_l2_ext_map`, the one of the remaining 4 that is not an integrity map, and writes by the helpers in the table above. Fix an out-of-tree plugin as follows.

- Do not write to the 24 maps. Keep the plugin's own state in maps the ELF declares itself, which are created fresh at registration.
- If you want the control plane to change some state, pass it to the control plane through cplane plugin declarations or RPCs.
- A plugin built with the headers of an older SDK can still be registered as it is, because the loader matches the flags and capacity of the shared map declarations to the real maps before replacing them. Only plugins that contain writes are rejected.

When plugins are loaded again from their registration records at startup, the rules of this section and of "Return contract" are checked too: writes to RO maps, tail calls across kinds, programs other than `SEC("xdp")` and so on. Before upgrading, check the recorded plugins with `vinbero plugin validate --type <kind>`.

A known gap remains. Writes to `tailcall_ctx_map` (which holds the SID's action, read to tell which aux applies), `fdb_map`, `headend_l2_ext_map` and `sr_policy_map` rely on the static check alone. The static check lets unresolved writes inside subprograms through, so writes through pointers obtained from kfuncs or dynptrs, and through the arguments of callbacks passed to kfuncs, are not stopped. For `sr_policy_map`, which no program writes, giving its definition `BPF_F_RDONLY_PROG` closes the gap. For the others it needs a structural change, for example making the built-ins that run after a plugin returns distrust the action in `tailcall_ctx_map` and look up `sid_function_map` again. That is handled as a separate issue.

### Headend map keys

`headend_v4_map` / `headend_v6_map` are LPM tries keyed by `{vrf_id, prefix}`. The key types are `struct headend_v4_key` (12 bytes) and `struct headend_v6_key` (24 bytes).

```c
struct headend_v4_key {
    __u32 prefixlen;   // HEADEND_KEY_VRF_BITS (32) + IPv4 prefix length
    __u8 instance[4];  // vrf_id, big-endian
    __u8 addr[4];
} __attribute__((packed));
// headend_v6_key has addr[16]; prefixlen is 32 + IPv6 prefix length
```

The LPM comparison starts at `instance`, so the 32 bits of vrf_id always have to match exactly before the destination prefix is compared. A `/p` entry is stored with `prefixlen = 32 + p`. The data plane looks up with the vrf_id the front door picked from the ingress AC (`tailcall_ctx.vrf_id`, 0 = global VRF for an ingress with no AC). If no entry in that VRF matches, it does not look in the global VRF again. A plugin that looks up a packet's destination should also use the vrf_id from the context.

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

The raw keys that `bpftool map dump` shows have the same form. On a little-endian host, `10.1.2.0/24` in vrf_id 0 is `38 00 00 00 00 00 00 00 0a 01 02 00` (prefixlen 56), and `2001:db8::/64` has prefixlen 96. APIs such as `vinbero headend-v4 list` show the prefix length as it is (`/24`, `/64`) and show the VRF in separate columns (`vrf_name` and `vrf_id`).

This key is defined in the `VINBERO_SDK_VERSION` 5 and later headers. At registration, validation checks that the BTF key type names of the `headend_v4_map` / `headend_v6_map` a plugin declares are `headend_v4_key` / `headend_v6_key`, and otherwise rejects the plugin with an error that asks you to update the headers. For an ELF without BTF, the map replacement at load time (`MapReplacements`) still rejects a key of the wrong size. `<vinbero/maps.h>` declares every shared map, so rebuild any plugin that includes it with the v5 or later headers.

### Plugin-owned maps

Maps that an ELF declares on its own, such as `BPF_MAP_TYPE_HASH` / `PERCPU_ARRAY`, are created fresh at registration. See `acl_deny_map` in `sdk/examples/simple-acl/`. `vinbero plugin list -v` shows how each map was classified at registration (owned / shared RO / shared RW).

### Plugin aux (per-SID configuration)

To pass a plugin a setting that differs per SID, put any struct you like in `sid_aux_entry.plugin_raw` (256 bytes). This keeps configuration 1:1 with the SID without adding shared maps.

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

The CLI has three ways to supply aux, and only one of them can be given per SID. They are 3-way mutually exclusive, and giving two or more returns `InvalidArgument`:

| Flag | Behavior | Use |
|---|---|---|
| `--plugin-aux-json '<json>'` | The server encodes the JSON into the BTF layout and allocates the SID's aux index automatically. Deleting the SID frees the aux as well | The simplest. When aux and SID are 1:1 |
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

The SDK provides the following well-known typedefs and structs. The encoder recognizes them and accepts string formats that people can read and write easily (`sdk/c/include/vinbero/types.h`):

| Type | Written in JSON as | Binary |
|---|---|---|
| `vinbero_mac_t` | `"aa:bb:cc:dd:ee:ff"` (`:`, `-` or plain hex digits) | `[6]u8` |
| `vinbero_ipv4_t` | `"10.0.0.1"` | `[4]u8` (network order) |
| `vinbero_ipv6_t` | `"fc00::1"` | `[16]u8` (network order) |
| `struct vinbero_ipv4_prefix_t` | `"10.0.0.0/24"` | `{prefix_len u8, _pad[3], addr [4]u8}` |
| `struct vinbero_ipv6_prefix_t` | `"fc00::/48"` | `{prefix_len u8, _pad[7], addr [16]u8}` |
| Plain integer | `42`, or `"42"` / `"0x2a"`. A JSON number may use a fraction or an exponent, such as `1.5e3` or `2.0`, as long as it is exactly an integer. A value outside the field's range is rejected, except that a negative value for a `__u64` is stored as is, in two's complement | native endian |
| `__u8[N]` array | `"aabbccdd..."` (hex shorthand), or `[170, 187, ...]` / `["0xaa", "0xbb", ...]` | The bytes as they are |

The SDK prefix types also accept the form `{"prefix_len": 24, "addr": "10.0.0.0"}`. Both fields are required, and `prefix_len` goes up to 32 for IPv4 and 128 for IPv6. `addr` is written according to the field's type, so an `addr` declared as a `__u8` array rather than as `vinbero_ipv4_t` / `vinbero_ipv6_t` is written in hex (`"0a000000"`).

The JSON payload is a single object. `null` and any data after the object are rejected. Omitted fields become 0, so pass `{}` to reset everything to 0.

At registration, validation also walks the `<program>_aux` type and rejects the following ELFs (`pkg/bpf/plugin_aux_layout.go`). `plugin validate` checks them as well.

- Types nest more than 32 levels deep, or a type contains itself. A struct, an array, a typedef and `const` / `volatile` each count as one level.
- A member does not fit inside the struct that contains it.
- A type with the same name as one of the well-known types in the table above is defined with a different shape from the SDK's. The MAC and address types must be `__u8` arrays of the same length. The prefix types need a `__u8` `prefix_len` and a `__u8` array `addr` as long as the address; neither may be a bitfield, and both must start on a byte boundary, while the position of `addr` and the padding do not matter. The encoder recognizes these types by name and writes the whole address.

If the BTF has no `<program>_aux` type, only the raw and index paths are available. `plugin_aux_raw` / `plugin_aux_json` / `plugin_aux_index` are 3-way mutually exclusive, and each is accepted only for an action in a plugin slot (32..63).

`SidFunctionGet` and `SidFunctionList` return the index of a SID's aux in the output-only `aux_index`, whoever owns it. They return `plugin_aux_index` only when the index is owned by the plugin slot of that SID, that is, an index `PluginAuxAlloc` returned. For aux the daemon allocated from `plugin_aux_raw` / `plugin_aux_json`, passing the index to a create would fail the owner check, so they return the contents in `plugin_aux_raw` instead. Aux given as JSON also comes back as bytes, and since the original length is not recorded, trailing zero bytes are left out, with at least 1 byte returned. Either way, for a SID created through this API, the Get result can be passed to a create as it is; SIDs owned by a control-plane plugin are still rejected by the owner check. For a pending address, when the original create used JSON, or bytes ending in zero bytes, the Get result is treated as a different request.

### Standalone aux lifecycle (`vinbero plugin aux`)

`plugin aux alloc/update` accept a JSON file with `--json-file PATH`.
`--json-file`, inline `--json` and `--raw` cannot be given together.
Aux that a cplane creates with `LocalSID.AuxRaw` is managed by the host, and these standalone aux commands cannot update it.
To change it, change the cplane plugin's configuration and register the plugin again under the same name.

Aux that a SID refers to through `--plugin-aux-index` is protected in `sid_aux_map` by an owner tag of the form `plugin:v1:<mapType>:<slot>`, and only the slot that allocated it can rewrite or free it. An attempt through another slot returns `PermissionDenied`. It cannot be freed while a SID refers to it: `free` returns `FailedPrecondition`, and `purge` leaves that index in place and reports it.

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

With `pin_maps: false`, standalone aux is lost when the daemon restarts. With `pin_maps: true`, `aux_owner_map` is pinned, so `RecoverAuxIndices` restores the owners and which indices are in use, and standalone aux survives the restart. Free indices you no longer need with `vinbero plugin aux free` or `plugin aux purge`. See [`persistence.md`](persistence.md) for details.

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

# 4. Unregister
vinbero -s http://127.0.0.1:8080 \
    plugin unregister --type endpoint --index 32
```

Registrations are recorded in `xdp-plugins/` in the same directory as the state file, and the daemon loads the same ELF into the same slot again every time it starts. Unregistering removes the record too ([persistence.md](persistence.md#plugin-registration)).

### Listing registered plugins (`plugin list`)

```bash
vinbero plugin list                       # MAP_TYPE / SLOT / PROGRAM / AUX_TYPE / REGISTERED
vinbero plugin list --type endpoint       # endpoint PROG_ARRAY only
vinbero plugin list -v                    # expand owned / shared RO / shared RW maps
```

Example verbose output:

```
MAP_TYPE  SLOT  PROGRAM         AUX_TYPE            REGISTERED
endpoint  32    plugin_counter  plugin_counter_aux  2026-04-23T10:15:00Z
  endpoint/32:
    shared_ro: [sid_aux_map, tailcall_ctx_map]
    shared_rw: [stats_map, slot_stats_endpoint, scratch_map]
    owned:     [plugin_counter_map]
```

`shared_ro` / `shared_rw` / `owned` classify the maps the plugin ELF refers to. As the "Plugin-owned maps" section explains, the `owned` maps were created fresh at registration and are outside vinbero's management.

## Observability

For packet capture and debugging, the external tool [xdp-ninja](https://github.com/takehaya/xdp-ninja) is recommended.

### `stats_map` (vinbero-wide per-action totals)

With `enable_stats: true` in `vinbero.yml`, per-action stats (`RX_PACKETS` / `PASS` / `DROP` / `REDIRECT` / `ABORTED`) accumulate in `stats_map`. View them with `vinbero stats show`:

```bash
vinbero stats show
# COUNTER     PACKETS  BYTES
# RX_PACKETS  ...
# PASS        ...
# DROP        ...
# REDIRECT    ...
# ABORTED     ...
```

These are per-action totals over every packet that passed the XDP entry, not the number of calls per plugin. Background IPv6 packets such as NDP, RA and MLD are added to the same counters. A packet that a plugin sends on with `XDP_PASS` or another action is counted here too; the plugin ELF's `enable_stats` is also rewritten at load time.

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

Example output, after `ping -c 3` reached plugin slot 32:

```
MAP       SLOT  NAME                   PACKETS  BYTES
endpoint  1     End                    0        0
endpoint  32    plugin:plugin_counter  3        594
```

Internally, `tailcall_epilogue` increments five PERCPU_ARRAYs (`slot_stats_endpoint` / `slot_stats_headend_v4` / `slot_stats_headend_v6` / `slot_stats_headend_l2` / `slot_stats_service_return`). The `enable_stats` gate turns this on and off, and when it is off the counting returns early after a single branch.

### Plugin-specific counters

Counts specific to a plugin's logic, such as how many times the plugin denied a packet or totals per source IP, go in a `BPF_MAP_TYPE_PERCPU_ARRAY` / `HASH` that the plugin ELF declares itself. `plugin_counter_map` in `sdk/examples/plugin-counter/plugin.c` is the minimal example, and you can read it from userspace with bpftool:

```bash
MAP_ID=$(sudo bpftool map show | awk '/name plugin_counter/ { sub(":","",$1); print $1; exit }')
sudo bpftool map dump id "$MAP_ID"
```

Since Phase 1c, the `PluginList` RPC returns the names of the owned maps declared in the plugin ELF, so you can take a name from `vinbero plugin list -v` and read the map directly with `bpftool map show name <owned>`. Getting the FD of an owned map from the Go SDK (bringing back the Map[K,V] generic wrapper) is left for Phase 2.

## Example plugins

- `sdk/examples/plugin-counter/`: a per-CPU counter. A three-router E2E demo in which the `increment` value in the aux, given as JSON, sets the step
- `sdk/examples/plugin-acl-prefix/`: an ACL that matches the prefix of the outer IPv6 src. An E2E demo that passes a `vinbero_ipv6_prefix_t` in the aux and uses one plugin slot differently for several SIDs
- `sdk/examples/simple-acl/`: an IPv6 source address deny-list (hash map). Shows the `CALL_WITH_CONST_L3` helper macro. `pkg/bpf/plugin_slot_forward_test.go` checks that it hands what it allows to the built-in End
- `sdk/examples/plugin-end/`: SRv6 End written as an endpoint plugin, an example of putting the packet rewrite in a subprogram. `pkg/bpf/plugin_slot_bench_test.go` compares its output with the built-in End and times it, and `pkg/bpf/plugin_slot_forward_test.go` checks what it hands the kernel when the FIB resolves
- `sdk/examples/plugin-h-encaps/`: IPv4 H.Encaps written as a headend_v4 plugin. The same two tests compare it with the built-in H.Encaps
