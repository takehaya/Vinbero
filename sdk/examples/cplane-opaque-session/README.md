# Bidirectional opaque BGP session controller

`cplane-opaque-session` is a WASM control-plane plugin that exchanges custom MP-BGP opaque routes between peers, negotiates a shared policy version (`agreed_ver`) against `min_ver`, declares a parameterized Local SID bound to the [plugin-opaque-session](../plugin-opaque-session/README.md) endpoint slot with raw binary aux data and `decap_vrf`, and installs IPv4 headend paths pointing at each peer's parameterized SID.

For a runnable two-PE topology demonstrating cold bidirectional agreement, live argument updates, and fail-closed version mismatch, follow the [custom BGP opaque example](../../../examples/custom-bgp-opaque/README.md).

## Protocol and reconciliation

### Custom opaque NLRI

Each entry in `local_sessions` is encoded into a fixed 12-byte wire payload (`OpaqueSessionNLRI` in `controller.go`) and advertised over the configured opaque BGP family alongside the allocated Local SID, optional endpoint behavior codepoint, and `next_hop`:

| Bytes | Size | Field | Meaning |
| --- | --- | --- | --- |
| `0..3` | `4` | `prefix` | Masked IPv4 network address |
| `4` | `1` | `prefix_len` | IPv4 prefix length (`0` to `32`). Bytes `0..4` form the route key when `key_bytes: 5` |
| `5` | `1` | `min_ver` | Sender's minimum supported policy version |
| `6` | `1` | `max_ver` | Sender's maximum supported policy version |
| `7..10` | `4` | `session_arg` | 32-bit unsigned big-endian SRv6 SID argument |
| `11` | `1` | `flags` | Reserved flags byte |

### Version negotiation and Local SID aux

For every received route matching `family`, optional nonzero `behavior`, and `receive_prefixes`, `NegotiateVersion` computes `agreed = min(local.max_ver, peer.max_ver)` in one BGP exchange without oscillation.
Agreement succeeds only when `agreed != 0`, `agreed >= local.min_ver`, and `agreed >= peer.min_ver`; non-overlapping version ranges fail closed with `(0, false)`.
Across all matched peer routes in `OpaqueRouteView`, the controller selects the highest negotiated `agreed_ver`, or `0` when no compatible peer route is present.

When the registration grants `local_sid` and both `locator` and `slot` are configured, the controller declares one parameterized Local SID (`ArgumentLen: 32`) carrying `decap_vrf` (for the host-owned `End.DT4` VRF grant) and raw binary `AuxRaw` built by `EncodeAux`.
`AuxRaw` starts with the 4-byte header `[schema_version=2, min_ver, agreed_ver, arg_count]` followed by up to `63` distinct 32-bit arguments in network byte order (big-endian), collected from `local_sessions` in configuration order and then nonzero `prev_session_arg`.
Any distinct arguments beyond `63` are omitted with a warning naming up to eight omitted values and counting the rest.
When `initial_agreed_ver` is set, the controller keeps that initial version until peer routes arrive (graceful startup); once peer routes have been seen (or when `initial_agreed_ver` is `0`), version mismatch or withdrawal lowers `agreed_ver` to `0` so the endpoint fails closed.

When `EventLocalSID` reports the allocated SID and its `SIDStructure`, the controller computes each local session's destination with `cplane.WithSIDArgument` and verifies that the 32-bit word at bit `64` (bytes `8..11`, which [plugin-opaque-session](../plugin-opaque-session/README.md) reads) appears in `AuxRaw`.
Sessions whose word the endpoint would reject are omitted with a warning, and the remaining sessions are advertised via `ApplyAdvertise`.

### Headend installation and retries

For each compatible peer route, the controller embeds the peer's 32-bit `session_arg` into the peer's `SRv6SID` using `cplane.WithSIDArgument` and checks `cplane.IsSRv6NodeAddr`.
A route whose resulting SID cannot name a node still counts toward `agreed_ver`, but generates no headend entry so one unusable peer SID does not make the host reject the whole headend set.

Without an input policy, received sessions are committed as a full IPv4 headend set via `ApplyHeadendV4`.
When registered with `--input-policy`, `NewFromConfigure` unwraps the input-policy envelope (leading tag byte `0x08`) and commits per-prefix groups under `input_context` using `ApplyGroups` and `CompleteGroups` (in batches of up to 256 groups).

Receive and advertise directions are checked independently at configure time.
If one direction fails validation, the controller logs a warning and keeps the other direction running; registration fails only when neither direction can run.
Refused declarations (the Local SID with its `AuxRaw`, advertisements, and non-policy headend sets) are retried on `Tick` until applied, except when `Begin` itself is refused (for example, a capability not granted by the registration).
Register the controller with `--tick-ms` so retries run automatically.

## Configuration

Pass JSON through `vinbero plugin cplane register --config PATH`.
The following example matches `examples/custom-bgp-opaque/pe1.json`:

```json
{
  "schema_version": 1,
  "family": "slice_session",
  "behavior": 32770,
  "locator": "LOC1",
  "slot": 32,
  "local_sid_name": "opaque-session",
  "decap_vrf": "vrf-cust",
  "headend_vrf": "vrf-cust",
  "headend_src": "fd00:100::",
  "next_hop": "2001:db8:ff::1",
  "min_ver": 1,
  "max_ver": 2,
  "local_sessions": [
    {
      "prefix": "10.1.0.0/24",
      "session_arg": 4097
    }
  ],
  "receive_prefixes": [
    "10.2.0.0/24"
  ]
}
```

The JSON fields defined in `Config` and `SessionSpec` (`controller.go`) are:

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | `int` | Required; must be `1` |
| `family` | `string` | Required; name of the custom opaque BGP family configured on `vinberod` (for example `slice_session`) |
| `behavior` | `uint32` | Optional endpoint behavior codepoint (for example `32770`, `0x8002`); `0` disables behavior filtering on receive. Any nonzero advertised behavior must be claimed with `--behavior` |
| `locator` | `string` | Locator name for the parameterized Local SID; required with `slot` and the `local_sid` capability to allocate a Local SID |
| `slot` | `uint32` | Endpoint plugin slot (`32` to `63`) where `plugin-opaque-session` is registered; required with `locator` to allocate a Local SID |
| `local_sid_name` | `string` | Optional logical name for the declared Local SID; defaults to `opaque-session` |
| `decap_vrf` | `string` | VRF name passed on the Local SID to request the host-owned `End.DT4` VRF grant (must be granted with `--vrf`) |
| `headend_vrf` | `string` | Optional VRF for installed IPv4 headend entries; empty or `global` selects the global VRF, and any tenant VRF must be granted with `--vrf` |
| `headend_src` | `string` | Optional without an input policy (empty uses the daemon's encap source); required under an input policy. Must be a global unicast IPv6 address (no zone, not IPv4-mapped) when receiving |
| `next_hop` | `string` | Required when advertising `local_sessions`; IP address used as the BGP next hop |
| `min_ver` | `uint8` | Required; minimum supported policy version (`>= 1`) |
| `max_ver` | `uint8` | Required; maximum supported policy version (`>= min_ver`) |
| `initial_agreed_ver` | `uint8` | Optional; initial `agreed_ver` written to `AuxRaw` before peer routes arrive (`0` or within `[min_ver, max_ver]`; defaults to `0`) |
| `prev_session_arg` | `uint32` | Optional; previous 32-bit `session_arg` retained in `AuxRaw` after `local_sessions` entries for hitless argument rotation (`0` means none) |
| `input_context` | `string` | Optional; context name defined by `--input-policy` for incremental `ApplyGroups` commits. Required (along with `headend_src`) when receiving under an input policy, and must be omitted without one |
| `local_sessions` | `[]object` | Local IPv4 sessions to advertise and accept at the endpoint. Each entry specifies `prefix` (IPv4 CIDR) and `session_arg` (`uint32`) |
| `receive_prefixes` | `[]string` | Optional IPv4 CIDRs restricting installed peer headends; defaults to the IPv4 prefixes granted with `--headend-prefix`, and wider entries are clipped to those grants with a warning |

Unknown JSON keys and invalid IPv4 prefixes are logged as warnings; valid sessions and receive prefixes still run when at least one direction remains usable.
When multiple `local_sessions` share the same masked IPv4 prefix, the controller logs a warning and submits all of them; a family configured with `key_bytes: 5` keys routes only by prefix and prefix length, so the host rejects duplicate routes in the same advertisement set.

## Build, test, and register

From the repository root, build `out/cplane-opaque-session.wasm` and run the controller unit tests (this example has its own `go.mod`, so `go test` runs inside its directory):

```sh
make cplane-opaque-session
(cd sdk/examples/cplane-opaque-session && go test -race ./...)
```

Register the XDP endpoint [plugin-opaque-session](../plugin-opaque-session/README.md) in the matching slot (`--index 32`) first, then register the WASM controller:

```sh
vinbero plugin cplane register \
  --name opaque-session \
  --wasm out/cplane-opaque-session.wasm \
  --config examples/custom-bgp-opaque/pe1.json \
  --behavior 0x8002 \
  --family slice_session \
  --opaque-family slice_session \
  --tick-ms 1000 \
  --capability local_sid \
  --capability advertise \
  --capability headend \
  --locator LOC1 \
  --endpoint-slot 32 \
  --vrf vrf-cust \
  --headend-prefix 10.2.0.0/24
```

Unregister the controller with `vinbero plugin cplane unregister --name opaque-session` and confirm withdrawal before removing the XDP endpoint plugin.
Both `cplane-opaque-session` and `plugin-opaque-session` share `struct plugin_opaque_session_aux` with schema version `2` and must be rebuilt together if the aux layout changes.
