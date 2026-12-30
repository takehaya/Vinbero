# Opaque-session SID argument endpoint

`plugin_opaque_session` validates a 32-bit SRv6 SID argument (`LOC:FUNC:ARG::`) in the outer IPv6 destination address against cooperatively negotiated session parameters stored in `aux->plugin_raw`, then hands allowed packets to built-in `End.DT4` (`SRV6_LOCAL_ACTION_END_DT4`).
Only the host-owned VRF grant selects the decapsulation VRF.
One parameterized Local SID serves every local session, so the aux entry lists every session argument that this endpoint accepts.
Missing or invalid aux data, a failed version agreement, an unexpected L3 offset or header, an unlisted SID argument, a missing VRF grant, or an unavailable tail-call target results in `XDP_DROP`.

Build and validate from the repository root:

```sh
make -C sdk/examples/plugin-opaque-session BPF_CLANG=clang-18 plugin.o
out/bin/vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-opaque-session/plugin.o --program plugin_opaque_session
```

Register the program in an endpoint plugin slot (`32` to `63`) matching `slot` in the control-plane plugin configuration:

```sh
vinbero plugin register --type endpoint --index 32 \
  --prog sdk/examples/plugin-opaque-session/plugin.o --program plugin_opaque_session
```

The paired control-plane plugin [cplane-opaque-session](../cplane-opaque-session/README.md) negotiates `agreed_ver`, writes the binary aux payload into `LocalSID.AuxRaw`, and requests the host-owned VRF grant via `decap_vrf`.
For a runnable two-PE topology covering cold startup, live argument rotation, and fail-closed version mismatch, see the [custom BGP opaque example](../../../examples/custom-bgp-opaque/README.md).

## Packet checks and tail call

For each packet dispatched to this endpoint slot, `plugin_opaque_session` runs the following checks in order:

1. Look up the SID's aux entry with `TAILCALL_AUX_LOOKUP` and cast `aux->plugin_raw` to `struct plugin_opaque_session_aux` using `VINBERO_PLUGIN_AUX_CAST`. If no aux entry is attached, reject the packet.
2. Verify `cfg->schema_version == 2` (`OPAQUE_SESSION_AUX_SCHEMA`) and `cfg->arg_count <= 63` (`OPAQUE_SESSION_MAX_ARGS`).
3. Verify `cfg->agreed_ver != 0` and `cfg->agreed_ver >= cfg->min_ver`. When peers advertise non-overlapping version ranges, `cplane-opaque-session` sets `agreed_ver` to `0` so the endpoint fails closed.
4. Check `tctx->l3_offset`: only `14` (untagged Ethernet), `18` (single 802.1Q tag), and `22` (double VLAN tag) are accepted.
5. Bounds-check `struct ipv6hdr` against `ctx->data_end`, confirm `ip6h->version == 6`, and read the 32-bit big-endian SID argument from `ip6h->daddr.in6_u.u6_addr32[2]` (bytes `8..11`, bits `64..95`, corresponding to a classic `32/16/16/32` locator/node/function/argument layout).
6. Compare the extracted argument against `cfg->args[0 .. cfg->arg_count - 1]` (at most `63` entries). If none matches, reject the packet.
7. Increment index `0` in `opaque_session_stats` and tail-call built-in `SRV6_LOCAL_ACTION_END_DT4` via `bpf_tail_call(ctx, &sid_endpoint_progs, SRV6_LOCAL_ACTION_END_DT4)`. Built-in `End.DT4` decapsulates into the VRF recorded in the host-owned VRF grant. If the tail call fails, return `XDP_DROP`.

Any failed check jumps to `denied`, increments index `1` in `opaque_session_stats`, and returns `XDP_DROP`.

## Aux layout and byte order

The BTF-declared `struct plugin_opaque_session_aux` (registered via `VINBERO_PLUGIN_AUX_TYPE`) occupies up to 256 bytes (`4 + 4 * 63`), filling `sid_aux_entry.plugin_raw`:

| Offset | Size | Type | Field | Meaning |
| --- | --- | --- | --- | --- |
| `0` | `1` | `__u8` | `schema_version` | Aux schema version; must be `2` (`OPAQUE_SESSION_AUX_SCHEMA`) |
| `1` | `1` | `__u8` | `min_ver` | Locally supported minimum policy version |
| `2` | `1` | `__u8` | `agreed_ver` | Negotiated policy version (`0` fails closed; must be `>= min_ver`) |
| `3` | `1` | `__u8` | `arg_count` | Number of active entries in `args` (`0` to `63`) |
| `4` | `252` | `__be32[63]` | `args` | Accepted 32-bit SID arguments in network byte order (big-endian) |

Note the byte-order difference between the control-plane plugin and BTF JSON encoding:

- `cplane-opaque-session` writes `plugin_opaque_session_aux` directly as raw binary bytes in `LocalSID.AuxRaw`, storing every element of `args` in network byte order (big-endian) exactly as it appears in `ip6h->daddr.in6_u.u6_addr32[2]`.
- `plugin_aux_json` (used by `vinbero plugin aux alloc --json` / `--json-file` and `vinbero sid create --plugin-aux-json`) encodes BTF integer fields in host byte order (little-endian on x86_64 and arm64). Supplying integer `args` through `plugin_aux_json` will therefore store host-order values that do not match the network-order destination word read in XDP unless byte-swapped.

Standalone aux allocation and manual `vinbero sid create --plugin-aux-index` also do not create the host-owned VRF grant required by built-in `End.DT4`.
Use `cplane-opaque-session` so the host manages the Local SID, raw `AuxRaw`, and `decap_vrf` grant together.
Both `plugin-opaque-session` and `cplane-opaque-session` enforce `schema_version == 2`; rebuild both components if you change the aux layout.

## Counters

The private per-CPU array map `opaque_session_stats` (`BPF_MAP_TYPE_PERCPU_ARRAY`, `__u32` key, `__u64` value) has two entries:

- Index `0` counts allowed packets that passed the aux validation, version check, and SID argument match before tail-calling `End.DT4`.
- Index `1` counts rejected packets, including missing or invalid aux data, failed version agreement, unsupported L3 offsets, non-IPv6 or truncated headers, and mismatched SID arguments.

An increment on index `0` records that the plugin allowed the packet into `End.DT4`, not that final delivery succeeded.
Built-in `End.DT4` can still drop the packet if the host-owned VRF grant is absent or VRF forwarding fails.
