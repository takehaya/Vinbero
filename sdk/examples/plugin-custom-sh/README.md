# plugin-custom-sh

This EVPN multi-homing reference implements a custom Split-Horizon filter on the TX side.
A headend L2 plugin (`headend_l2` slot, added in SDK v3; build with v5 or later headers, `VINBERO_SDK_VERSION` 8) compares the ESI of the source AC with the ESI of the destination peer, and drops the frame when both carry the same non-zero ESI.
It applies a stricter rule on the TX side, on top of the built-in RFC 7432 §8.3 split-horizon, which runs on the RX side in the `NON_DF_DROP` path.

## Using the SDK helpers

The plugin uses the helpers in `vinbero/headend_l2_helpers.h` for a two-stage lookup.

```c
__u8 src_esi[ESI_LEN], dst_esi[ESI_LEN];
vinbero_l2_lookup_esi(ifindex, vlan_id, src_esi);   // ESI of the local AC
vinbero_l2_dst_peer_esi(ctx, bd_id, dst_esi);       // ESI of the dst peer (FDB → bd_peer_l2_ext_map)
```

If both are non-zero and equal, the plugin drops the frame.
Otherwise it returns to the built-in encap with `bpf_tail_call(ctx, &headend_l2_progs, SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)`.

## Build and register

```bash
make
vinbero plugin register --type headend_l2 --index 17 \
    --prog plugin.o --program plugin_custom_sh
```

## Observability

Plugin-owned maps are not pinned in bpffs, so get the map ID with `bpftool map show` and dump the map by ID.

```bash
# Per-BD count of frames the plugin dropped (PERCPU_HASH)
MAP_ID=$(sudo bpftool map show \
    | awk '/name plugin_custom_sh_drops/ { sub(":","",$1); print $1; exit }')
sudo bpftool map dump id "$MAP_ID"

# Compare with Vinbero's built-in NON_DF_DROP counter
vinbero stats show
```

## Limitations

- The plugin runs only at HOOK BETA (post-BD-forwarding). It is not called on the `dst==LOCAL` or BUM paths, which wait for HOOK ALPHA in Phase 3+.
- `vinbero_l2_dst_peer_esi` answers per peer, not per MAC. The dispatcher reaches the plugin only for a peer whose mode is its slot, which BGP never sets (an operator sets it with `bd-peer create --mode`), so it gets the ESI given to that peer with `bd-peer create --esi`. That ESI declares that all of the peer's ports in the BD are on that segment.
  The plugin therefore drops known unicast from an AC on that segment to every MAC behind the peer, by the same rule by which the built-in BUM path copies nothing to the peer. Give a peer an ESI only when all of its ports in the BD are on the segment.
- `vinbero_l2_dst_peer_esi` assumes that the inner Ethernet header and an FDB entry exist.
  On an FDB miss, that is, for a flow not yet learned, dst_esi comes back all zero and the filter passes the frame.
- Overriding the DF election logic is out of scope for this sample; that needs Phase 3 HOOK ALPHA and a control plane plugin.

## Related design

- The five SDK helpers in `sdk/c/include/vinbero/headend_l2_helpers.h`
