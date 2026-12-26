#ifndef VINBERO_SDK_PLUGIN_H
#define VINBERO_SDK_PLUGIN_H

/*
 * Vinbero Plugin SDK: entry-point header.
 *
 * A plugin is a SEC("xdp") BPF program registered into one of vinbero's
 * PROG_ARRAY slots (endpoint 32..63, headend_v4/v6/l2 16..31) via the
 * PluginService API. Include this header to get:
 *
 *   - struct tailcall_ctx definition (per-CPU context handed in by the
 *     dispatcher before bpf_tail_call)
 *   - tailcall_ctx_read() helper to fetch it
 *   - tailcall_epilogue() which the plugin MUST call before returning so
 *     that per-action stats are recorded
 *   - verifier-friendly macros (TAILCALL_BOUND_L3OFF, CALL_WITH_CONST_L3,
 *     TAILCALL_PARSE_SRH, TAILCALL_AUX_LOOKUP)
 *
 * Return contract: write `return tailcall_epilogue(ctx, action);` at every
 * exit of the plugin program. The server-side validator only checks this
 * roughly: the program must call tailcall_epilogue or bpf_tail_call, and each
 * exit must come within 64 instructions after such a call in the object file.
 * A direct `return XDP_DROP;` near another path's call passes, and the packets
 * that take it are missing from the action and slot counters (RX_PACKETS
 * still counts them). VINBERO_PLUGIN(name) below is the
 * way to have every packet counted.
 */

/* xdp_map.h must come before xdp_tailcall_helpers.h: the helpers call
 * bpf_map_lookup_elem on maps (tailcall_ctx_map, sid_aux_map, ...) that
 * xdp_map.h declares.
 */
#include "core/xdp_map.h"
#include "core/xdp_tailcall.h"
#include "core/xdp_tailcall_helpers.h"
#include "core/xdp_tailcall_macros.h"

/*
 * VINBERO_SDK_VERSION: monotonic integer bumped whenever the SDK grows a
 * new feature plugin authors can condition on.
 *
 *   v1: initial SDK (Phase 1b) — tailcall_ctx_read, tailcall_epilogue,
 *       verifier-helper macros, shared map declarations.
 *   v2: adds VINBERO_PLUGIN(name) entry macro; tailcall_epilogue gains
 *       warn_unused_result.
 *   v3: opens headend_l2 plugin slot. headend_l2_progs is now a valid
 *       bpf_tail_call target (ValidTailCallMaps) and --type=headend_l2
 *       is accepted by the CLI / PluginService. Adds
 *       vinbero/headend_l2_helpers.h with VLAN / ESI / DF observation
 *       helpers; tctx->headend carries the chosen encap target for L2
 *       dispatch (existing union variant, re-used).
 *   v4: ECMP path groups. struct headend_entry gains group_id (204 ->
 *       208 bytes) and struct tailcall_ctx gains flow_hash before the
 *       union (216 -> 224 bytes), so the value sizes of the shared
 *       headend_v4/v6/l2_map, bd_peer_map, mup_uplink_* and
 *       tailcall_ctx_map change. BREAKING: plugin ELFs compiled against
 *       v3 or older headers declare the old value sizes and fail the
 *       MapReplacements compatibility check at PluginRegister —
 *       recompile against the v4 headers. Adds the shared
 *       ecmp_group_map / ecmp_path_map / ecmp_live_map declarations
 *       (all read-only for plugins; ecmp_live_map is written by the
 *       userspace prober only).
 *   v5: headend_v4_map / headend_v6_map are keyed by {vrf_id, prefix}:
 *       struct headend_v4_key (12 bytes) and struct headend_v6_key
 *       (24 bytes) replace struct lpm_key_v4 / lpm_key_v6 there. The
 *       key is {prefixlen = 32 + prefix length, instance = vrf_id
 *       big-endian, addr}. The data plane matches a packet in its
 *       ingress VRF (tailcall_ctx.vrf_id), so a full-address lookup
 *       sets prefixlen 64 (v4) or 160 (v6) and instance to that vrf_id.
 *       struct lpm_key_v4 is gone; lpm_key_v6 stays the sid_function_map
 *       key. BREAKING: plugin ELFs compiled against v4 or older headers
 *       declare the old key sizes and fail PluginRegister (BTF key type
 *       check, and the MapReplacements compatibility check) — recompile
 *       against the v5 headers.
 *   v6: 24 of the 28 shared read-only maps are declared with
 *       BPF_F_RDONLY_PROG, so the kernel verifier refuses any plugin
 *       store into them, under either ro_enforce setting. Only fdb_map
 *       and tailcall_ctx_map (which vinbero's programs write),
 *       headend_l2_ext_map (no vinbero program writes it; its value pointer
 *       goes to the global tc_bum_clone_slot) and sr_policy_map
 *       (linked without the flag until v8) are left to the
 *       load-time validator.
 *       BREAKING for plugins that write one of the 24 maps:
 *       they fail PluginRegister with "write into map forbidden". Plugin
 *       ELFs built against v5 headers that do not write them still load:
 *       the loader gives their shared-map declarations the live flags.
 *       PluginRegister also refuses, whatever headers the ELF was built
 *       against (BREAKING for plugins that do one of these):
 *       bpf_xdp_adjust_meta; a helper output into a read-only
 *       map; a write or tail call that reaches a map plugins may not use
 *       on any path; a map loaded by file descriptor; a tail call from an
 *       endpoint slot into headend_*_progs or the other way round; a
 *       program of another type than XDP (a section name that says
 *       nothing about the type is loaded as XDP, but cilium/ebpf matches
 *       names by prefix, so SEC("tc_acl") is a tc program: use
 *       SEC("xdp")); and map types an XDP program cannot use, except
 *       BPF_MAP_TYPE_STACK_TRACE, which the loader only creates.
 *   v7: struct headend_entry holds a flags byte where flood_exclude was:
 *       test entry->flags & HEADEND_FLAG_FLOOD_EXCLUDE. The bit and the
 *       layout are the same, so plugin ELFs compiled against v6 headers
 *       still load and read it; a source that names flood_exclude has to
 *       be changed.
 *   v8: zero-initialize struct headend_entry. The two bytes formerly
 *       named _pad_policy now describe service SID folding. Zero keeps
 *       the old behavior. The size and all other offsets are unchanged.
 *       struct headend_entry, sid_aux_entry, service_ingress_entry and
 *       tailcall_ctx are aligned to 4 bytes instead of 1. A struct of
 *       your own that holds one of them behind a member whose size is
 *       not a multiple of 4 gains padding when it is built again.
 *       sr_policy_map is declared with BPF_F_RDONLY_PROG too, so the
 *       kernel verifier refuses a plugin store into it as into the other
 *       read-only maps. ELFs built against older headers still load: the
 *       loader gives their declaration the live flags. The verifier can
 *       count a value pointer passed to a global (non-static __noinline)
 *       function as a write, so an ELF that passes one of sr_policy_map to
 *       such a function of its own can be refused now.
 *
 * Version bumps are additive unless a bump note above says BREAKING.
 * Plugins compiled against an older SDK remain valid across additive
 * bumps only.
 */
#define VINBERO_SDK_VERSION 8

/*
 * VINBERO_PLUGIN(name) — recommended entry macro for plugin authors.
 *
 * Generates a SEC("xdp") wrapper that always returns through
 * tailcall_epilogue. Plugin bodies focus on packet processing:
 *
 *     VINBERO_PLUGIN(my_plugin)
 *     {
 *         if (err) return XDP_DROP;
 *         return XDP_PASS;
 *     }
 *
 * Behaviour and body signature:
 *   - The wrapper reads tailcall_ctx once. When the per-CPU slot is
 *     unexpectedly missing (should not happen in normal operation; the
 *     dispatcher always populates it before bpf_tail_call), the wrapper
 *     skips the body and returns XDP_DROP via epilogue. Plugin authors
 *     debugging a never-executed body should check the dispatcher path.
 *   - The body receives `(ctx, tctx)` where ctx is the same xdp_md
 *     pointer that entered the wrapper. tctx is non-NULL.
 *   - Every exit from the body flows through a single tailcall_epilogue
 *     call, so path coverage is structural, not validator-dependent.
 *
 * Plugins that need to bpf_tail_call into a vinbero PROG_ARRAY can do
 * so from inside the body, into the kind of array they are registered in:
 * sid_endpoint_progs from an endpoint slot, headend_*_progs from a headend
 * slot. On success the tail call does not return, so
 * the wrapper's epilogue is unreachable; on failure the body falls
 * through to `return XDP_DROP;` and the wrapper records that.
 *
 * Authors that need direct control over the wrapper (e.g. advanced SRH
 * parsing macros that expand to TAILCALL_RETURN internally) can write a
 * raw `SEC("xdp") int name(struct xdp_md *ctx)` and call
 * tailcall_epilogue manually, in that function: the check looks for the
 * call within the 64 instructions before each exit of the entry function,
 * and does not look into a __noinline function that calls it.
 */
#define VINBERO_PLUGIN(name)                                                   \
    static __always_inline int __vinbero_body_##name(                          \
        struct xdp_md *ctx, struct tailcall_ctx *tctx);                        \
    SEC("xdp")                                                                  \
    int name(struct xdp_md *ctx)                                               \
    {                                                                           \
        struct tailcall_ctx *_tctx = tailcall_ctx_read();                      \
        int _action = _tctx ? __vinbero_body_##name(ctx, _tctx) : XDP_DROP;    \
        return tailcall_epilogue(ctx, _action);                                \
    }                                                                           \
    static __always_inline int __vinbero_body_##name(                          \
        struct xdp_md *ctx, struct tailcall_ctx *tctx)

/*
 * VINBERO_PLUGIN_AUX_TYPE(program, aux_struct_name) — keep aux struct in BTF.
 *
 * Plant a dummy rodata variable of type `struct <aux_struct_name>` so clang
 * preserves the BTF for that type even if the plugin body only accesses aux
 * through a cast. The server-side JSON encoder finds the type by name
 * (convention: `<program>_aux`) and uses its BTF layout to convert JSON
 * into the byte layout plugin_raw expects.
 *
 *   struct plugin_foo_aux { __u32 flags; vinbero_mac_t src_mac; };
 *   VINBERO_PLUGIN_AUX_TYPE(plugin_foo, plugin_foo_aux);
 *
 *   VINBERO_PLUGIN(plugin_foo)
 *   {
 *       struct sid_aux_entry *aux = ...;
 *       struct plugin_foo_aux *x =
 *           VINBERO_PLUGIN_AUX_CAST(struct plugin_foo_aux, aux);
 *       ...
 *   }
 */
#define VINBERO_PLUGIN_AUX_TYPE(program, aux_struct_name)                      \
    static volatile const struct aux_struct_name                               \
        __vinbero_aux_anchor_##program                                         \
        __attribute__((used, section(".rodata"))) = {0}

#endif /* VINBERO_SDK_PLUGIN_H */
