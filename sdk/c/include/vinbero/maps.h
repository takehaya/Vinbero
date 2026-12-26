#ifndef VINBERO_SDK_MAPS_H
#define VINBERO_SDK_MAPS_H

/*
 * Vinbero shared eBPF maps for plugins.
 *
 * These maps are created and populated by vinbero itself. Plugins declare
 * matching definitions in their ELF and vinbero replaces them at load
 * time (see MapReplacements). Treat vinbero-owned lookup state
 * (sid_function_map / sid_aux_map / fdb_map / headend_*_map /
 * sr_policy_map / stats_map) as read-only; writing corrupts the data plane
 * or stats observed by user space. scratch_map is per-CPU and safe for
 * transient buffering. sr_policy_map and headend_l2_ext_map do not carry
 * BPF_F_RDONLY_PROG: no vinbero program writes either, so the kernel does
 * not stop a plugin store into them. The load-time validator refuses one
 * into sr_policy_map whatever ro_enforce says, and into headend_l2_ext_map
 * under plugin validate and ro_enforce=enforce; a warn server logs a store
 * into headend_l2_ext_map and goes on to load the plugin, which the kernel
 * can still refuse. It cannot follow every pointer either (plugin-sdk.md,
 * "known gap"). Earlier vinbero versions gave a plugin an empty
 * sr_policy_map of its own; a plugin that wrote into that copy is now
 * refused at registration.
 *
 * Exception: the owner tags (aux_owner_map and the *_owner_map maps) are
 * vinbero's own bookkeeping and are not replaced: in a plugin they are
 * empty maps of its own, so do not read them.
 *
 * For custom counters and any other state, declare a plugin-private map
 * (such as a PERCPU_ARRAY) in the plugin ELF; vinbero creates it fresh at registration.
 */

#include "core/xdp_map.h"

#endif /* VINBERO_SDK_MAPS_H */
