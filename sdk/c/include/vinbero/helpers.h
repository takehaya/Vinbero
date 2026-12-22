#ifndef VINBERO_SDK_HELPERS_H
#define VINBERO_SDK_HELPERS_H

/*
 * Verifier-friendly helper macros for plugin authors.
 *
 *   - TAILCALL_BOUND_L3OFF(tctx, l3_off)
 *       Clamp l3_offset to [0, 22] so the verifier can track packet pointers.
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
 *
 *   - TAILCALL_AUX_LOOKUP(tctx, aux)
 *       Fetch sid_aux_map entry when sid_entry.aux_index != 0 (0 is the
 *       reserved "no aux" sentinel). Leaves aux = NULL otherwise.
 */

#include "core/xdp_tailcall_macros.h"

#endif /* VINBERO_SDK_HELPERS_H */
