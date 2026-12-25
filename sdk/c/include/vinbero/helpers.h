#ifndef VINBERO_SDK_HELPERS_H
#define VINBERO_SDK_HELPERS_H

/*
 * Verifier-friendly helper macros for plugin authors.
 *
 * TAILCALL_BOUND_L3OFF and TAILCALL_PARSE_SRH (and TAILCALL_PARSE_SRH_OR,
 * which takes the action to return) leave the calling function with
 * `return tailcall_epilogue(ctx, action)` when a check fails
 * (TAILCALL_BOUND_L3OFF uses the `ctx` of that function). Use them only in
 * a raw `SEC("xdp")` entry that calls tailcall_epilogue itself
 * (sdk/examples/plugin-end), never in a VINBERO_PLUGIN body: the wrapper
 * runs tailcall_epilogue again on the returned action, so the action's
 * stats and the slot counter count the packet twice. The same holds for
 * TAILCALL_RETURN and for a tailcall_epilogue call in the body.
 * In a VINBERO_PLUGIN body, write the check out and return the action
 * (`if (l3_off > 22) return XDP_DROP;`).
 * CALL_WITH_CONST_L3 and TAILCALL_AUX_LOOKUP do not return.
 *
 *   - TAILCALL_BOUND_L3OFF(tctx, l3_off)
 *       Declare `__u16 l3_off` from tctx->l3_offset and drop the packet
 *       when it is above 22 (Ethernet 14 + QinQ 8), so the verifier can
 *       track packet pointers. Returns, see above.
 *
 *   - CALL_WITH_CONST_L3(l3_off, fn, ...)
 *       Switch over the bounded l3_offset so fn(...) receives it as a
 *       compile-time constant. Required when fn dereferences packet data.
 *
 *   - TAILCALL_PARSE_SRH(ctx, l3_off, eth, ip6h, srh)
 *       Parse Ethernet + IPv6 + SRH with per-step bounds checks. Drops a
 *       packet whose IPv6 Next Header is not a Routing header of type 4
 *       (an SRH), e.g. one the no-SRH dispatcher delivered (dispatch_type
 *       DISPATCH_NOSRH): branch on the dispatch type first to handle those.
 *       Returns, see above.
 *
 *   - TAILCALL_AUX_LOOKUP(tctx, aux)
 *       Fetch sid_aux_map entry when sid_entry.aux_index != 0 (0 is the
 *       reserved "no aux" sentinel). Leaves aux = NULL otherwise.
 */

#include "core/xdp_tailcall_macros.h"

#endif /* VINBERO_SDK_HELPERS_H */
