# plugin-counter-l2

A minimal L2 headend plugin. The `headend_l2` slot was added in Vinbero SDK v3; build the plugin against the current headers (v5 or later, `VINBERO_SDK_VERSION` 8), because older headers declare shared maps with superseded key and value sizes that registration refuses.
It is registered in one of the `headend_l2_progs` plugin slots, 16-31, which by convention is slot 16.
The dispatcher calls it right after BD forwarding decides to encapsulate towards a remote peer whose mode is this slot.

## What it does

- Increments a counter in a per-CPU map keyed by `tctx->headend.bd_id`.
- Then calls `bpf_tail_call(ctx, &headend_l2_progs, SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)` to hand dispatch back to the built-in `do_h_encaps_l2` (slot 3), so the packet continues on the normal encap path.

## Usage

```bash
# Build
make

# Register (slot 16 = HEADEND_PLUGIN_BASE)
vinbero plugin register --type headend_l2 --index 16 \
    --prog plugin.o --program plugin_counter_l2
```

### Binding the plugin slot to a BD peer

The L2 headend dispatcher in `src/dispatch/l2_headend.c` uses the `mode` of the entry it chose as the encap target as the tail-call index into `headend_l2_progs`.
The plugin runs from the mode of the BD peer that BD forwarding chose as the unicast destination.
When you create the peer, pass the slot number as its mode; here that is 16, the index given above.

```bash
vinbero bd-peer create --bd-id 100 --src-addr fc00:1::1 \
    --segments fc00:3::3 --mode 16
```

Only frames whose destination MAC has an FDB entry pointing at this peer go through the plugin.
That entry is learned when the outer source of a frame received by End.DT2 matches the peer's `--src-addr`.
Until the sources match, the frames go out as unknown unicast through BUM replication, and the plugin is not called.
If you create several peers with the same `--src-addr` in one BD, entries learned afterwards point at the peer created last, while entries learned earlier keep pointing at the earlier peer.
Do not give the peer that should go through the plugin a `--src-addr` that another peer in the same BD also uses.

The mode of an HL2 circuit (`hl2 create`) accepts only `H_ENCAPS_L2` or `H_ENCAPS_L2_RED` and refuses a slot value.
This is because the dispatcher treats a circuit with any other mode as no circuit.
Its frames are not encapsulated for that circuit but go on to the L3 path, or are dropped on a VLAN that only circuits use, and no BUM copy goes out.
The plugin is not called for a circuit whose `bd_id` is 0, which is encap without a BD.

### Observing

PluginRegister does not pin owned maps to bpffs.
Look up the map ID with `bpftool map show`, then dump the map.

```bash
MAP_ID=$(sudo bpftool map show \
    | awk '/name plugin_counter_l2/ { sub(":","",$1); print $1; exit }')
# PERCPU_HASH, so bpftool sums the per-CPU values automatically
sudo bpftool map dump id "$MAP_ID"
```

## SDK helper examples

This example reads only `bd_id`, but `vinbero/headend_l2_helpers.h` also provides the helpers below.
The `plugin-custom-sh` example shows them in use.

- `vinbero_l2_vlan_id(ctx)` reads the VLAN ID from the packet header.
- `vinbero_l2_frame_len(ctx)` returns the length of the inner L2 frame before encap.
- `vinbero_l2_lookup_esi(ifindex, vlan_id, out_esi)` looks up the source ESI of the local AC.
- `vinbero_l2_dst_peer_esi(ctx, bd_id, out_esi)` looks up the ESI of the destination peer, going from the FDB to bd_peer_l2_ext_map.
- `vinbero_l2_is_df(bd_id)` tells whether the local PE is the DF of the BD's local ES (RFC 7432 §8.5).
  Rebuild the plugin before switching to `rfc7432` so the helper checks the first segment’s rank and the BD’s election ID.

## Notes

- The plugin sits at post-BD-forwarding (HOOK BETA). It is not called on the BUM or dst==LOCAL path. vinbero encapsulates BUM copies to a peer whose mode is a slot with H.Encaps.L2.
- aux (PluginAux) is not supported in Phase 2. To keep per-instance configuration, use a plugin-owned map, the same way this example keeps its counter.
- `tctx->headend` is the same union variant as for L3 plugins. `tctx->l3_offset` is not used on L2; the dispatcher writes 0 to it.
