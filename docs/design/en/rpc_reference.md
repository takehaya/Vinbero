# Connect RPC, gRPC, and Protobuf reference

`vinberod` exposes 21 services and 143 RPC methods (142 unary RPCs and 1 server-streaming RPC) in the `vinbero.v1` Protobuf package on a single HTTP listener. All service and message schemas live in `proto/vinbero/v1/*.proto`, and handler registration and HTTP server setup live in `pkg/server/server.go`.

For end-to-end call ordering by scenario, see [api_sequence.md](api_sequence.md). For interactive `vinbero` CLI commands, see [cli.md](cli.md). For YAML settings and Prometheus metrics, see [configuration.md](configuration.md). For XDP and control-plane plugin development, see [plugin-sdk.md](plugin-sdk.md) and [cplane-plugin.md](cplane-plugin.md).

## Wire protocols and endpoints

The `vinberod` RPC server listens on `internal.server.bind` (default `0.0.0.0:8080`, falling back to `:http` when empty) and serves plaintext HTTP/1.1 and unencrypted HTTP/2 (`h2c`, prior knowledge) on the same port. Because handlers are built with Connect Go, clients speaking Connect JSON, Connect Protobuf binary, gRPC over `h2c`, and gRPC-Web all call the same URL paths.

Every RPC uses the URL path pattern `POST /vinbero.v1.<Service>/<Method>`.

| Endpoint / protocol | HTTP method and path | `Content-Type` | Notes |
|---|---|---|---|
| Connect JSON (unary) | `POST /vinbero.v1.<Service>/<Method>` | `application/json` | HTTP/1.1 or HTTP/2. Accepts both `snake_case` and `lowerCamelCase` field names on input; returns `lowerCamelCase` on output |
| Connect JSON (stream) | `POST /vinbero.v1.<Service>/<Method>` | `application/connect+json` | `CplanePluginPublications` only. Requires `Connect-Protocol-Version: 1` and 5-byte Connect envelope framing |
| Connect Protobuf (unary) | `POST /vinbero.v1.<Service>/<Method>` | `application/proto` | HTTP/1.1 or HTTP/2. Supports `Content-Encoding: gzip` and `Accept-Encoding: gzip` |
| Connect Protobuf (stream) | `POST /vinbero.v1.<Service>/<Method>` | `application/connect+proto` | `CplanePluginPublications` only. Requires `Connect-Protocol-Version: 1` |
| gRPC over HTTP/2 h2c | `POST /vinbero.v1.<Service>/<Method>` | `application/grpc` or `application/grpc+proto` | HTTP/2 prior knowledge (such as `grpcurl -plaintext`). Also accepts gRPC-Web (`application/grpc-web`) |
| Health check | `GET /health` | None | Returns HTTP `200 OK` with body `OK`, or HTTP `503 Service Unavailable` once shutdown starts |
| Prometheus metrics | `GET /metrics` | None | Returns metrics in Prometheus exposition format (see [configuration.md](configuration.md)) |

### Connect JSON examples (curl)

Connect JSON works directly with `curl` without any extra client tooling. Send `{}` even for empty request messages, and use full enum wire names such as `SRV6_LOCAL_ACTION_END`.

```bash
# Health check
curl -sS http://127.0.0.1:8080/health

# List registered SIDs (send {} for an empty request)
curl -sS -X POST \
  -H 'Content-Type: application/json' \
  -d '{}' \
  http://127.0.0.1:8080/vinbero.v1.SidFunctionService/SidFunctionList

# Create a SID (wrap even a single item in the sid_functions array)
curl -sS -X POST \
  -H 'Content-Type: application/json' \
  -d '{
    "sid_functions": [
      {
        "trigger_prefix": "fc00:1::1/128",
        "action": "SRV6_LOCAL_ACTION_END",
        "flavor": "SRV6_LOCAL_FLAVOR_PSP"
      }
    ]
  }' \
  http://127.0.0.1:8080/vinbero.v1.SidFunctionService/SidFunctionCreate
```

### Connect Protobuf binary example

Setting `Content-Type: application/proto` invokes any Connect unary RPC with binary Protobuf encoding. The example below encodes a text-format request and decodes the binary response with `protoc`.

```bash
# Send a binary VrfShowRequest and decode VrfShowResponse
printf 'skip_member_check: true\n' \
  | protoc -I proto --encode=vinbero.v1.VrfShowRequest proto/vinbero/v1/vinbero.proto \
  | curl -sS -X POST \
      -H 'Content-Type: application/proto' \
      --data-binary @- \
      http://127.0.0.1:8080/vinbero.v1.VrfService/VrfShow \
  | protoc -I proto --decode=vinbero.v1.VrfShowResponse proto/vinbero/v1/vinbero.proto
```

### gRPC over HTTP/2 h2c examples (grpcurl)

`vinberod` does not register gRPC server reflection, so pass `-import-path` and `-proto` (or a compiled protoset) to `grpcurl -plaintext`.

```bash
# List registered SIDs
grpcurl -plaintext \
  -import-path proto -proto vinbero/v1/vinbero.proto \
  -d '{}' \
  127.0.0.1:8080 vinbero.v1.SidFunctionService/SidFunctionList

# Show VRFs
grpcurl -plaintext \
  -import-path proto -proto vinbero/v1/vinbero.proto \
  -d '{"skip_member_check": true}' \
  127.0.0.1:8080 vinbero.v1.VrfService/VrfShow
```

## Request limits, timeouts, and error handling

### Request size limits

Every RPC handler enforces a per-message byte cap with `connect.WithReadMaxBytes`, applied both before and after decompression.

| Service scope | Limit | Details |
|---|---|---|
| All 20 services other than `PluginService` | 16 MiB (`16 << 20`) | Default `requestMaxBytes`; leaves room for batches of tens of thousands of entries |
| `PluginService` | `max(64 MiB, 2 * (max_module_bytes + max_buffer_bytes))` | Computed from `settings.cplane_plugins.limits` (defaults: `max_module_bytes` 16 MiB, `max_buffer_bytes` 4 MiB), capped at `math.MaxInt` on overflow |

`PluginService` has a larger cap because requests carry BPF ELF objects or WASM modules together with config blobs, input policies, and scopes, and JSON base64 encoding adds roughly 33% overhead.

Requests exceeding the limit fail with `resource_exhausted` (HTTP `429`). Split independent batch items across multiple requests. `BgpDefinedSetPut` and `BgpPolicyPut` replace whole sets or policies, and `BatchModifyRouteTargets` applies all operations atomically, so each must fit in a single request.

### HTTP timeouts, stream limits, and shutdown

`newHTTPServer` in `pkg/server/server.go` configures the following server deadlines. The read deadlines apply to `/health` and `/metrics` as well.

| Limit | Value | Scope and behavior |
|---|---|---|
| `ReadHeaderTimeout` | 10 seconds | Time from connection open to first HTTP/1.1 headers or HTTP/2 preface, and from the first four bytes to end of headers on subsequent HTTP/1.1 requests. A `ConnState` hook (`closeSilentConns`) also closes connections still in `StateNew` after 10 seconds |
| `ReadTimeout` | 5 minutes | Full HTTP/1.1 request or HTTP/2 request body after headers, without extending while bytes arrive. An HTTP/2 body timeout fails only that request and keeps the connection open |
| `IdleTimeout` | 2 minutes | Idle time waiting for the next request. Also closes HTTP/2 connections with incomplete headers once no other request is active |
| `CplanePluginPublications` write deadline | 60 seconds | Write deadline (`SetWriteDeadline`) for the entire snapshot response. Other RPCs have no server-side handler execution or client read deadline |
| `CplanePluginPublications` concurrent streams | Max 8 | A 9th concurrent stream returns `resource_exhausted`. Responses are paged at up to 128 publications per message and always send at least one message, even when empty |

During `Shutdown`, `vinberod` immediately stops admitting new requests (returning HTTP `503 Service Unavailable`) and gives active HTTP connections up to 10 seconds to finish. If a BGP route replay is in progress, it waits for the replay to finish even past the HTTP deadline before closing remaining connections. After closing connections, it waits up to 5 more seconds (`handlerGracePeriod`) for running handlers to complete before stopping BGP and closing BPF maps. See [configuration.md](configuration.md) for details.

### Connect error codes

Connect returns JSON error bodies with a lowercase `code` string and a `message` (over gRPC, the matching gRPC status code is returned).

| Connect `code` | HTTP status | Common triggers in `vinberod` |
|---|---|---|
| `invalid_argument` | 400 | Malformed CIDR / IP / MAC / ESI, missing required field, mutually exclusive fields set together, invalid enum or slot range, invalid `FieldMask` path, raw secret instead of `file:` / `env:` URI |
| `not_found` | 404 | Exact-match `Get` miss (`SidFunctionGet`, `Headendv4Get`, `Headendv6Get`, `HeadendL2Get`, `LocatorGet`, `HeadendGroupGet`, `PeerGet`), updating an unbound `vrf-bgp` binding or missing family, missing plugin, `DeviceDetach` on an existing unattached interface |
| `already_exists` | 409 | Duplicate BGP peer on `PeerAdd`, peer group or dynamic neighbor conflict, `AddFamily` when the family already exists, `VrfIrbAttach` on a VRF that already has an IRB facet |
| `failed_precondition` | 400 | Calling BGP services without `--bgp-enabled`, mutating `config_owned` resources (config BGP peers/groups/keychains/policies, `internal.devices` on `DeviceDetach`, config bridge members), detaching a bridge still referenced by a SID or runtime port, freeing/purging referenced or active-slot plugin aux, control-plane plugins disabled due to store failure |
| `resource_exhausted` | 429 | Request exceeds size limit (16 MiB or `PluginService` limit), `PluginAuxAlloc` index pool exhausted, VRF ID or bridge ID allocation exhausted, more than 8 concurrent `CplanePluginPublications` streams |
| `permission_denied` | 403 | `(map_type, slot)` owner mismatch on `PluginAux*`, control-plane plugin scope or capability violation |
| `unimplemented` | 501 | Non-empty `UpdateBindingRequest.expected_version`, unwired `DeviceService`, or control-plane plugins not enabled on the daemon (`cplaneMgr == nil`) |
| `internal` | 500 | Internal BPF map, netlink, or state-file persistence failure |

Example Connect JSON error response:

```json
{
  "code": "failed_precondition",
  "message": "bgp is not enabled on this daemon"
}
```

### Pitfall: unknown JSON fields and unknown enum values

Connect Go's JSON codec uses `protojson.UnmarshalOptions{DiscardUnknown: true}` by default, so unknown JSON keys and unrecognized enum string names are silently discarded to proto3 zero values instead of returning an error. This can let a mistyped request succeed with unintended behavior:

- Sending `"member": "eth0"` instead of `"members": ["eth0"]` in `VrfCreate` drops `member` and succeeds without enslaving the port.
- Sending `"flavor": "PSP"` instead of `"flavor": "SRV6_LOCAL_FLAVOR_PSP"` in `SidFunctionCreate` decodes `flavor` as `SRV6_LOCAL_FLAVOR_UNSPECIFIED` (`0`); the SID is created without PSP.
- Sending `"mode": "H_ENCAPS_L2_RED"` instead of `"mode": "SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED"` in `HeadendL2Create` or `BdPeerCreate` decodes `mode` as `SRV6_HEADEND_BEHAVIOR_UNSPECIFIED` (`0`), silently falling back to `H_ENCAPS_L2`.
- Sending `"action": "END_DT4"` decodes as `0` (`UNSPECIFIED`), which `SidFunctionCreate` rejects in per-entry `errors` because action `0` has no data-plane program, whereas optional enum fields silently keep the default.

When writing raw JSON requests, always use exact proto field names and full `SCREAMING_SNAKE_CASE` enum wire names from the tables below, or use generated Protobuf clients or the `vinbero` CLI ([cli.md](cli.md)).

### Batch operations and partial success with OperationError

If you omit `sid_functions` in `SidFunctionCreate` or `headend_l2s` in `HeadendL2Create`, or send an empty list, the RPC returns HTTP `200 OK` and creates nothing.
vinberod logs `create request without entries; nothing done` once per empty request. Check the spelling of the list field if you expected entries.

Bulk RPCs that accept a `repeated` list (`SidFunctionCreate`, `Headendv4Create`, `VrfCreate`, `LocatorCreate`, `VrfBgpBind`, `BgpAdvertise*`, `SrPolicyCreate`, `MupCreate`, and related delete/withdraw methods) return HTTP `200 OK` even when some or all items fail. Each failed item is reported in the `errors` array as an `OperationError`.

In `proto/vinbero/v1/enums.proto`, `OperationError` has two fields: `trigger_prefix` (string, tag 1) and `reason` (string, tag 2). For non-prefix resources, `trigger_prefix` holds the item's identifier, such as a VRF name, locator name, ESI, BD ID, `(table_id, vlan_id)`, `(interface_name, vlan_id)`, or BGP NLRI key.

Always inspect `errors` alongside the success array (`created`, `deleted_trigger_prefixes`, `bound`, `advertised`, `withdrawn`, and so on; `SrPolicy*` and `Mup*` mutation responses return only `errors`). By contrast, `VrfBgpService.BatchModifyRouteTargets` is an atomic batch on one binding: if any operation fails, the whole batch rolls back and returns a Connect RPC error.

Example partial-success response from `Headendv4Create` where one item succeeded and one failed (Connect JSON outputs keys in `lowerCamelCase`):

```json
{
  "created": [
    {
      "mode": "SRV6_HEADEND_BEHAVIOR_H_ENCAPS",
      "triggerPrefix": "10.0.0.0/24",
      "srcAddr": "fc00:1::1",
      "segments": ["fc00:2::1"]
    }
  ],
  "errors": [
    {
      "triggerPrefix": "INVALID",
      "reason": "invalid trigger_prefix: netip.ParsePrefix(\"INVALID\"): no '/'"
    }
  ]
}
```

## Service and RPC method catalog

The sections below list all 21 services and 143 RPC methods in `vinbero.v1`, grouped into four domains. Only `PluginService.CplanePluginPublications` is server-streaming; all other 142 RPCs are unary. For multi-step workflows, see [api_sequence.md](api_sequence.md).

### Data-plane SRv6 and L2VPN

#### SidFunctionService

Schema: `proto/vinbero/v1/vinbero.proto` (7 RPCs). Manages SRv6 endpoint entries (`sid_function_map`) and post-deletion SID holds.

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `SidFunctionCreate` | `SidFunctionCreateRequest` / `SidFunctionCreateResponse` | Bulk-creates `sid_functions`; returns `created` and `errors`. Exactly one of `trigger_prefix` or `locator_ref` is required |
| `SidFunctionDelete` | `SidFunctionDeleteRequest` / `SidFunctionDeleteResponse` | Bulk-deletes `trigger_prefixes`; returns `deleted_trigger_prefixes` and `errors`. Places `/48` or longer SIDs on hold when `sid_hold_time_sec > 0` |
| `SidFunctionList` | `SidFunctionListRequest` / `SidFunctionListResponse` | Lists all installed `sid_functions`, including `aux_index` and materialized `trigger_prefix` |
| `SidFunctionFlush` | `SidFunctionFlushRequest` / `SidFunctionFlushResponse` | Removes RPC-owned and ownerless SIDs (`deleted_count`). `release_holds: true` also ends operator holds (`released_hold_count`) |
| `SidFunctionGet` | `SidFunctionGetRequest` / `SidFunctionGetResponse` | Exact-prefix lookup of `trigger_prefix`; covering broader prefixes or held addresses return `not_found` |
| `SidHoldList` | `SidHoldListRequest` / `SidHoldListResponse` | Lists held SID addresses (`trigger_prefix`, `owner`, `identity`, `held_until`) in `holds` |
| `SidHoldRelease` | `SidHoldReleaseRequest` / `SidHoldReleaseResponse` | Immediately releases holds for `trigger_prefixes`; returns `released_trigger_prefixes` and `errors` |

Key `SidFunction` field rules:

- `action`: built-in `Srv6LocalAction` with a data-plane program, API alias (`100..106`), or endpoint plugin slot (`32..63`). `UNSPECIFIED`, `END_BM`, `END_S`, and `END_BPF` are rejected.
- `trigger_prefix` and `locator_ref`: mutually exclusive. With `locator_ref`, the server allocates from a registered locator (auto-allocated or pinned via `locator_ref.function`) and returns the materialized `trigger_prefix` (`locator_ref.function` is rejected on uN, uT, and End.LBS).
- Behavior-specific fields: `vrf_name` (optional on End.T/DT4/DT6/DT46; required Linux VRF device on uT and END_T_REPLACE), `bd_id` and `bridge_name` (End.DT2/DT2M), `oif` (required on End.DX2; also specifies link-local `nexthop` interface), `table_id` (End.DX2V), `nexthop` (required on End.X/uA/End.X(REP); optional on End.DX4/DX6; link-local IPv6 uses `fe80::1%eth0` or `oif`), `segments`/`headend_mode`/`src_addr` (End.B6/End.B6.Encaps/End.M.GTP6.D), `dst_addr` (End.M.GTP6.E), `args_offset` and `gtp_v4_src_addr` or `gtp_v4_src_position` (GTP actions), `usid_block_len`/`csid_len`/`target_block` (uSID, REPLACE-C-SID, and LBS; see [usid.md](usid.md)), and `iface_in`/`vlan_in`/`inner_type`/`service_mac`/`hop_limit_margin`/`service_name` (End.AS/AD/AM/AN; see [service_programming.md](service_programming.md)).
- Plugin aux: `plugin_aux_raw` (up to 256 bytes), `plugin_aux_json` (BTF-encoded by server), and `plugin_aux_index` (from `PluginAuxAlloc`) are mutually exclusive and require a plugin slot (`32..63`). `aux_index` is output-only (see [plugin-sdk.md](plugin-sdk.md)).

#### Headendv4Service

Schema: `proto/vinbero/v1/vinbero.proto` (5 RPCs). Manages IPv4 prefix-to-SRv6 encapsulation entries (`headend_v4_map`).

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `Headendv4Create` | `Headendv4CreateRequest` / `Headendv4CreateResponse` | Bulk-creates `headendv4s`; returns `created` and `errors` |
| `Headendv4Delete` | `Headendv4DeleteRequest` / `Headendv4DeleteResponse` | Exact-prefix deletes `trigger_prefixes` in `vrf_name` (empty or `"global"` = global VRF); misses return `not found` in `errors` |
| `Headendv4List` | `Headendv4ListRequest` / `Headendv4ListResponse` | Lists entries in `vrf_name`, or across all VRFs with `all_vrfs: true` (`vrf_name` must be empty) |
| `Headendv4Flush` | `Headendv4FlushRequest` / `Headendv4FlushResponse` | Flushes RPC-owned and ownerless entries in `vrf_name` or `all_vrfs: true` (`deleted_count`); leaves BGP and plugin entries intact |
| `Headendv4Get` | `Headendv4GetRequest` / `Headendv4GetResponse` | Exact-prefix lookup for `{vrf_name, trigger_prefix}`; broader covering prefixes return `not_found` |

`Headendv4.mode` accepts `H_ENCAPS`, `H_ENCAPS_RED`, `H_M_GTP4_D`, `H_M_GTP4_D_TEID`, or `headend_v4` plugin slots (`16..31`). `segments` holds up to 10 IPv6 SIDs (at least 1 for built-in modes except `H_M_GTP4_D_TEID`). `args_offset` accepts `1..7` for `H_M_GTP4_D` and `0..15` otherwise. An unknown `vrf_name` is rejected without creating a VRF; `vrf_id` is server-assigned.

#### Headendv6Service

Schema: `proto/vinbero/v1/vinbero.proto` (5 RPCs). Manages IPv6 prefix-to-SRv6 encapsulation and insertion entries (`headend_v6_map`).

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `Headendv6Create` | `Headendv6CreateRequest` / `Headendv6CreateResponse` | Bulk-creates `headendv6s`; returns `created` and `errors` |
| `Headendv6Delete` | `Headendv6DeleteRequest` / `Headendv6DeleteResponse` | Exact-prefix deletes `trigger_prefixes` in `vrf_name`; returns `deleted_trigger_prefixes` and `errors` |
| `Headendv6List` | `Headendv6ListRequest` / `Headendv6ListResponse` | Lists entries in `vrf_name` or across all VRFs (`all_vrfs: true`) |
| `Headendv6Get` | `Headendv6GetRequest` / `Headendv6GetResponse` | Exact-prefix lookup for `{vrf_name, trigger_prefix}`; returns `not_found` if absent |
| `Headendv6Flush` | `Headendv6FlushRequest` / `Headendv6FlushResponse` | Flushes RPC-owned and ownerless entries in `vrf_name` or `all_vrfs: true` (`deleted_count`) |

`Headendv6.mode` accepts `H_INSERT`, `H_ENCAPS`, `H_ENCAPS_RED`, `H_INSERT_RED`, `H_M_GTP6_D`, `H_M_GTP6_D_TEID`, or `headend_v6` plugin slots (`16..31`). `segments` holds up to 10 IPv6 SIDs (up to 9 for `H_INSERT`, whose SRH also carries the original destination); `args_offset` accepts `1..11` for `H_M_GTP6_D` and `0..11` otherwise.

#### HeadendL2Service

Schema: `proto/vinbero/v1/vinbero.proto` (5 RPCs). Manages `{interface_name, vlan_id}` L2 SRv6 encapsulation circuits (`headend_l2_map`) and persists them in `state.json`.

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `HeadendL2Create` | `HeadendL2CreateRequest` / `HeadendL2CreateResponse` | Bulk-creates `headend_l2s`; returns `created` and `errors`. `interface_name` must exist on the host |
| `HeadendL2Delete` | `HeadendL2DeleteRequest` / `HeadendL2DeleteResponse` | Bulk-deletes `targets` (`{interface_name, vlan_id}`); returns `deleted` and `errors` |
| `HeadendL2List` | `HeadendL2ListRequest` / `HeadendL2ListResponse` | Lists all installed L2 circuits in `headend_l2s` |
| `HeadendL2Get` | `HeadendL2GetRequest` / `HeadendL2GetResponse` | Exact lookup by `{interface_name, vlan_id}` |
| `HeadendL2Flush` | `HeadendL2FlushRequest` / `HeadendL2FlushResponse` | Deletes all L2 circuits and returns `deleted_count` |

`HeadendL2` uses `vlan_id` (`0..4095`, `0` = untagged), `bd_id` (`0` = P2P direct encap, `1..65535` = P2MP MAC learning), `mode` (`H_ENCAPS_L2` or `H_ENCAPS_L2_RED` only; `UNSPECIFIED` defaults to `H_ENCAPS_L2`; plugin slots are refused here and selected on `BdPeer.mode`), `segments` (up to 9 for `H_ENCAPS_L2`, up to 10 for `H_ENCAPS_L2_RED` or BD circuits; required when `bd_id == 0`), `esi`, and `optional df_id` (omitting keeps the existing override; `0` restores automatic selection).

#### HeadendGroupService

Schema: `proto/vinbero/v1/vinbero.proto` (2 RPCs). Read-only view of ECMP path groups populated by BGP routes or plugins (see [ecmp.md](ecmp.md)).

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `HeadendGroupList` | `HeadendGroupListRequest` / `HeadendGroupListResponse` | Lists all ECMP path groups (`group_id`, referencing `prefixes`, `members`, `owner`, `live_bitmap`, `live_known`) |
| `HeadendGroupGet` | `HeadendGroupGetRequest` / `HeadendGroupGetResponse` | Fetches one group by `group_id`; returns `not_found` if absent |

Each `HeadendGroupMember` reports `index`, `segments`, `weight`, `policy_id` (SR Policy handle, `0` = none), and `live` (all members report `live: true` when `live_known` is `false`).

#### FdbService

Schema: `proto/vinbero/v1/vinbero.proto` (4 RPCs). Inspects and manages the L2VPN forwarding database (FDB). Dynamic entries are learned by the data plane; static entries never age out.

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `FdbList` | `FdbListRequest` / `FdbListResponse` | Lists all FDB entries (`bd_id`, `mac`, `oif`, `is_remote`, `is_static`, `last_seen`, `esi`, `age_ns`) |
| `FdbCreate` | `FdbCreateRequest` / `FdbCreateResponse` | Creates one static FDB entry (`bd_id`, `mac`, `oif`); `oif` must name an existing host interface |
| `FdbDelete` | `FdbDeleteRequest` / `FdbDeleteResponse` | Deletes one FDB entry keyed by `{bd_id, mac}` |
| `FdbFlush` | `FdbFlushRequest` / `FdbFlushResponse` | Flushes entries scoped by `bd_id` (`0` = all BDs) and `keep_static` (`true` keeps static entries); returns `deleted_count` |

`last_seen` is a `bpf_ktime_get_ns()` host-monotonic timestamp (`0` for static entries) and cannot be compared across hosts; use the server-computed `optional uint64 age_ns` for entry age.

#### VlanTableService

Schema: `proto/vinbero/v1/vinbero.proto` (4 RPCs). Manages `(table_id, vlan_id)` to output interface cross-connect entries (`dx2v_map`) for `End.DX2V`.

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `VlanTableCreate` | `VlanTableCreateRequest` / `VlanTableCreateResponse` | Bulk-creates `entries` (`table_id`, `vlan_id` 0..4095, `interface_name`); returns `created` and `errors` |
| `VlanTableDelete` | `VlanTableDeleteRequest` / `VlanTableDeleteResponse` | Bulk-deletes by `(table_id, vlan_id)`; returns `deleted` and `errors` |
| `VlanTableList` | `VlanTableListRequest` / `VlanTableListResponse` | Lists `entries` filtered by `table_id` (`0` = all tables) |
| `VlanTableFlush` | `VlanTableFlushRequest` / `VlanTableFlushResponse` | Flushes entries in `table_id` (`0` = all tables) and returns `deleted_count` |

#### BdPeerService

Schema: `proto/vinbero/v1/vinbero.proto` (4 RPCs). Manages remote PEs in a Bridge Domain for P2MP BUM flooding and remote MAC forwarding.

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `BdPeerCreate` | `BdPeerCreateRequest` / `BdPeerCreateResponse` | Bulk-creates `peers`; returns `created` and `errors`. Does not require an existing circuit or SID |
| `BdPeerDelete` | `BdPeerDeleteRequest` / `BdPeerDeleteResponse` | Deletes operator-owned peers for `bd_ids`; returns `deleted_bd_ids` and `errors` (BGP IMET and plugin peers stay) |
| `BdPeerList` | `BdPeerListRequest` / `BdPeerListResponse` | Lists `peers` filtered by `bd_id` (`0` = all BDs) |
| `BdPeerFlush` | `BdPeerFlushRequest` / `BdPeerFlushResponse` | Flushes operator-owned peers for `bd_id` (`0` = all BDs); returns `deleted_count` (BGP and plugin peers stay) |

`BdPeer` takes `bd_id` (`1..65535`), `src_addr`, `segments` (1..10 IPv6 SIDs), `mode` (`H_ENCAPS_L2`, `H_ENCAPS_L2_RED`, or `headend_l2` plugin slots `16..31`; `UNSPECIFIED` defaults to `H_ENCAPS_L2`), `esi`, and `remote_src_addr` (outer IPv6 source used by `bd_peer_reverse_map` to learn MACs arriving from that PE; defaults to `src_addr` if empty). A `headend_l2` plugin slot handles known unicast to the peer while Vinbero encapsulates BUM copies with `H_ENCAPS_L2`.

#### EthernetSegmentService

Schema: `proto/vinbero/v1/vinbero.proto` (5 RPCs). Manages RFC 7432 Ethernet Segments (`esi_map`) and Designated Forwarder (DF) election, persisted in `state.json`.

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `EsCreate` | `EsCreateRequest` / `EsCreateResponse` | Bulk-creates or updates `entries`; returns `created` and `errors` |
| `EsDelete` | `EsDeleteRequest` / `EsDeleteResponse` | Bulk-deletes `esis` (10-octet colon-separated hex); returns `deleted` and `errors` |
| `EsList` | `EsListRequest` / `EsListResponse` | Lists all ES `entries` and `supports_df_election`, including RFC 7432 fields (`domain_dfs`, `origins`, `df_count`, `df_rank`, `df_ready`, `df_held`, `df_not_ready_reason`) |
| `EsSetDf` | `EsSetDfRequest` / `EsSetDfResponse` | Sets static `df_pe_src_addr` in legacy mode and returns `updated` (empty and `::` are rejected when BGP is enabled) |
| `EsClearDf` | `EsClearDfRequest` / `EsClearDfResponse` | Clears static DF selection for `esi` and returns `updated` |

`EthernetSegment` carries `esi`, `local_attached`, `local_pe_src_addr` (required when `local_attached: true`), `df_pe_src_addr`, `redundancy_mode` (`SINGLE_ACTIVE` is recorded only; forwarding behaves as `ALL_ACTIVE`), `rd` (enables RT4 auto-advertise when `local_attached: true` and EVPN auto-advertise is on), and `df_election` (`DF_ELECTION_LEGACY` or `DF_ELECTION_RFC7432`).
The optional `df_link_tracking` string accepts `auto`, `on` or `off` and preserves the old setting when omitted on update.
Check `EsListResponse.supports_df_link_tracking` before setting it.
`EsList` returns `df_link_tracked`, `df_link_reason`, `running_bridge_circuits`, `bridge_circuits`, `rt4_advertised` and `rt4_pending` for [DF failover](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon).

### VRF, Devices, and Locators

#### VrfService

Schema: `proto/vinbero/v1/vinbero.proto` (13 RPCs). Single management surface for every VRF facet: kernel VRF device, L2 bridge domain, ingress access circuits and default-deny policy, and EVPN IRB (see [vrf.md](vrf.md)).

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `VrfCreate` | `VrfCreateRequest` / `VrfCreateResponse` | Creates or adopts kernel-device facets (`name`, `table_id`, `members`, `enable_l3mdev_rule`, `no_unreachable_default`); returns `created` (with `vrf_id`, `ifindex`, and [`dropped_members`](persistence.md#a-repeated-create-or-attach)) and `errors`. `acs`, `vrf_id`, `ifindex`, and `bridge` must be unset |
| `VrfDelete` | `VrfDeleteRequest` / `VrfDeleteResponse` | Deletes `names`; returns `deleted_names` and `errors`. Rejects while any SID, AC, binding, bridge, IRB, headend entry, or plugin decap-VRF grant references the VRF |
| `VrfBridgeAttach` | `VrfBridgeAttachRequest` / `VrfBridgeAttachResponse` | Attaches L2 `Bridge{name, bd_id, members}` (`ifindex` unset) to `vrf_name`, registers with FDBWatcher, and returns updated `vrf` with [`dropped_members`](persistence.md#a-repeated-create-or-attach) |
| `VrfBridgeDetach` | `VrfBridgeDetachRequest` / `VrfBridgeDetachResponse` | Deletes the attached kernel bridge. Returns `failed_precondition` if an IRB facet, non-exporter SID reference, or runtime-added member port remains |
| `VrfBridgeMemberAdd` | `VrfBridgeMemberAddRequest` / `VrfBridgeMemberAddResponse` | Enslaves `interface_name` to the VRF's bridge, persists it in `state.json`, and returns updated `vrf` |
| `VrfBridgeMemberRemove` | `VrfBridgeMemberRemoveRequest` / `VrfBridgeMemberRemoveResponse` | Removes a port from the bridge and clears its entry in the bridge's `dropped_members`. Rejects config-owned members with `failed_precondition` |
| `VrfAcAdd` | `VrfAcAddRequest` / `VrfAcAddResponse` | Adds ingress AC (`VrfAc{interface_name, vlan, remove_with_interface}`) to `name`, creating the VRF if absent, and returns `vrf` |
| `VrfAcRemove` | `VrfAcRemoveRequest` / `VrfAcRemoveResponse` | Removes the specified ingress AC from `name` |
| `VrfSetPolicy` | `VrfSetPolicyRequest` / `VrfSetPolicyResponse` | Replaces the global ingress policy (`VrfPolicy{default_deny, deny_action}`; `default_deny` required, `deny_action` `"drop"` default or `"pass"`) |
| `VrfShow` | `VrfShowRequest` / `VrfShowResponse` | Returns all VRFs with every facet plus global `policy`. `skip_member_check: true` skips scanning host interfaces for `members_without_ac`. `dropped_members` lists the [members dropped since the last start](persistence.md#joining-a-dropped-member-again) |
| `VrfIrbAttach` | `VrfIrbAttachRequest` / `VrfIrbAttachResponse` | Attaches `VrfIrb` (`l3_vrf`, `anycast_mac`, `anycast_ipv4`, `anycast_ipv6`, `mode`: `"symmetric"` / `"asymmetric"`, `arp_nd_suppression`) to `vrf_name`'s bridge facet and returns `vrf` |
| `VrfIrbDetach` | `VrfIrbDetachRequest` / `VrfIrbDetachResponse` | Detaches the IRB facet from `vrf_name` |
| `VrfIrbList` | `VrfIrbListRequest` / `VrfIrbListResponse` | Lists all `VrfIrbEntry` objects (`vrf_name`, `bridge_name`, `bd_id`, `svi_ifindex`, `l3_vrf_id`, `irb`) |

#### VrfBgpService

Schema: `proto/vinbero/v1/vrf_bgp.proto` (10 RPCs). Binds each VRF to its per-family BGP route-target policy, RD, default locator, and auto-advertise settings (see [srv6_bgp.md](srv6_bgp.md)).

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `VrfBgpBind` | `VrfBgpBindRequest` / `VrfBgpBindResponse` | Bulk-binds `bindings`; returns `bound` and `errors`. Creates the VRF object in `VrfService` if absent |
| `VrfBgpUnbind` | `VrfBgpUnbindRequest` / `VrfBgpUnbindResponse` | Bulk-unbinds `vrf_names`; returns `unbound_vrf_names` and `errors` |
| `VrfBgpList` | `VrfBgpListRequest` / `VrfBgpListResponse` | Lists all `bindings` |
| `UpdateBinding` | `UpdateBindingRequest` / `UpdateBindingResponse` | Full-replaces an existing binding (`not_found` if absent). `expected_version` must be empty (non-empty returns `unimplemented`) |
| `BatchModifyRouteTargets` | `BatchModifyRouteTargetsRequest` / `BatchModifyRouteTargetsResponse` | Atomically applies `ops` (`KIND_ADD` / `KIND_REMOVE`) on one `vrf_name`; rolls back the entire batch on any error |
| `AddRouteTarget` | `AddRouteTargetRequest` / `AddRouteTargetResponse` | Idempotently adds `VrfBgpRouteTarget{rt, direction}` to `(vrf_name, family)` (ORs direction bitmask if RT exists) |
| `RemoveRouteTarget` | `RemoveRouteTargetRequest` / `RemoveRouteTargetResponse` | Removes one `direction` bit from `rt`, or removes `rt` entirely when `direction` is empty |
| `ListRouteTargets` | `ListRouteTargetsRequest` / `ListRouteTargetsResponse` | Lists route targets of `vrf_name` with optional `family` and `direction` filters |
| `AddFamily` | `AddFamilyRequest` / `AddFamilyResponse` | Adds a new `family` and `VrfBgpFamily` to an existing binding (`already_exists` if already declared) |
| `RemoveFamily` | `RemoveFamilyRequest` / `RemoveFamilyResponse` | Removes `family` from the binding while keeping the binding itself |

`VrfBgpBinding` uses the `families` map (keys: `"vpnv4"`, `"vpnv6"`, `"evpn"`, `"mup_ipv4"`, `"mup_ipv6"`, or registered RD-bearing opaque families) with `VrfBgpRouteTarget.direction` set to `"import"`, `"export"`, or `"both"` (empty means `"both"`). Legacy `import_rts` / `export_rts` expand to `vpnv4` + `vpnv6` only when `families` is empty. Other binding fields include `default_locator`, `rd`, `redistribute` (`"connected"` / `"static"`), `max_prefixes`, `mup_gtp4_source_prefix` (RFC 9433 §6.6, `/96` or shorter, requires `rd`), `endpoint_behavior` (`0` = built-in, `0x8000..0xFFFE` = control-plane plugin codepoint), and `evpn_rt5` (`enabled`, `use_dt46`, `router_mac`).

#### DeviceService

Schema: `proto/vinbero/v1/device.proto` (3 RPCs). Attaches and detaches Linux interfaces (XDP entry and TC ingress as a pair) at runtime (see [device_attach.md](device_attach.md)). Returns `unimplemented` when no device attacher is wired.

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `DeviceAttach` | `DeviceAttachRequest` / `DeviceAttachResponse` | Attaches `name` in `mode` (`"driver"`, `"generic"`, `"offload"`, or empty for `internal.bpf.device_mode`) and records it in `state.json`. Idempotent for the same mode; fails if already attached in a different mode |
| `DeviceDetach` | `DeviceDetachRequest` / `DeviceDetachResponse` | Detaches runtime-attached `name`. Succeeds if the interface is already gone; returns `not_found` if it exists but is unattached and unrecorded; refuses `internal.devices` (`config: true`) |
| `DeviceList` | `DeviceListRequest` / `DeviceListResponse` | Returns attached `devices` (`name`, `ifindex`, `mode`, `config`, `rx_vlan_offload`) sorted by name |

#### LocatorService

Schema: `proto/vinbero/v1/locator.proto` (4 RPCs). Manages SRv6 locator prefix pools and bit layouts (`block_len`, `node_len`, `function_len`, `argument_len`, `behavior`) used for SID allocation and RFC 9252 SID Structure encoding (see [usid.md](usid.md)).

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `LocatorCreate` | `LocatorCreateRequest` / `LocatorCreateResponse` | Bulk-creates `locators`; returns `created` and `errors` |
| `LocatorDelete` | `LocatorDeleteRequest` / `LocatorDeleteResponse` | Bulk-deletes `names`; returns `deleted_names` and `errors`. With `force: false` (default), rejects while SIDs reference the locator; `force: true` drops the locator without cascading |
| `LocatorList` | `LocatorListRequest` / `LocatorListResponse` | Lists all registered `locators` |
| `LocatorGet` | `LocatorGetRequest` / `LocatorGetResponse` | Fetches one `locator` by `name`; returns `not_found` if absent |

Layout rules by `Locator.behavior`: `CLASSIC` requires the four bit lengths to sum to 128; `USID` supports uniform NEXT-C-SID layouts (`F3216`, `F4816`, `F3232` with `argument_len == 0`); `REPLACE_CSID` requires byte-aligned `block_len >= 8`, `node_len + function_len` in `{16, 32}` (`function_len > 0`), sum up to 120, and `argument_len` either `0` or filling to 128. Omitting both `function_auto_start` and `function_auto_end` applies behavior defaults (`0xE000..0xFDFF` for 16-bit USID, `0xE0000000..0xFDFFFFFF` for 32-bit USID, `16..65534` for CLASSIC and REPLACE_CSID); setting both to `0` disables auto-allocation.

### BGP, SR Policy, and MUP

All five services in this domain require `vinberod --bgp-enabled`; otherwise RPCs fail with `failed_precondition` (see [srv6_bgp.md](srv6_bgp.md)).

#### BgpPeerService

Schema: `proto/vinbero/v1/bgp_peer.proto` (18 RPCs). Manages BGP neighbors, TCP-AO keychains, built-in BFD status, peer groups, and dynamic neighbor ranges on the in-process BGP speaker.

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `PeerAdd` | `PeerAddRequest` / `PeerAddResponse` | Adds and persists a runtime peer (`BgpPeerConfig`) and returns `BgpPeerStatus`; returns `already_exists` on duplicate |
| `PeerUpdate` | `PeerUpdateRequest` / `PeerUpdateResponse` | Updates a runtime peer (full replace without `update_mask`, partial update with `update_mask`). Supports `do_soft_reset_in` and reports `needs_soft_reset_in` |
| `PeerDelete` | `PeerDeleteRequest` / `PeerDeleteResponse` | Deletes a runtime peer by `neighbor` (or unnumbered interface name); refuses `config_owned` peers |
| `PeerGet` | `PeerGetRequest` / `PeerGetResponse` | Fetches one peer's `BgpPeerStatus`; returns `not_found` if absent |
| `PeerList` | `PeerListRequest` / `PeerListResponse` | Lists all `peers` (config-owned, runtime, dynamic, and pending) |
| `PeerReset` | `PeerResetRequest` / `PeerResetResponse` | Resets a neighbor with `direction` (`HARD`, `SOFT_IN`, `SOFT_OUT`, `SOFT_BOTH`) and optional `communication` |
| `PeerEnable` | `PeerEnableRequest` / `PeerEnableResponse` | Clears administrative shutdown (`admin_down`) on `neighbor` |
| `PeerDisable` | `PeerDisableRequest` / `PeerDisableResponse` | Administratively shuts down `neighbor` with optional `communication` |
| `TcpAoKeychainPut` | `TcpAoKeychainPutRequest` / `TcpAoKeychainPutResponse` | Creates or replaces a runtime TCP-AO keychain; refuses `config_owned` |
| `TcpAoKeychainDelete` | `TcpAoKeychainDeleteRequest` / `TcpAoKeychainDeleteResponse` | Deletes a runtime keychain by `name` |
| `TcpAoKeychainList` | `TcpAoKeychainListRequest` / `TcpAoKeychainListResponse` | Lists all keychains (metadata only; raw keys are never returned) |
| `BfdStatus` | `BfdStatusRequest` / `BfdStatusResponse` | Lists built-in BFD session states (`BgpBfdPeerState`) |
| `PeerGroupPut` | `PeerGroupPutRequest` / `PeerGroupPutResponse` | Creates or full-replaces a runtime `BgpPeerGroupConfig`; refuses `config_owned` |
| `PeerGroupDelete` | `PeerGroupDeleteRequest` / `PeerGroupDeleteResponse` | Deletes a runtime peer group by `name` |
| `PeerGroupList` | `PeerGroupListRequest` / `PeerGroupListResponse` | Lists all `peer_groups`, including `pending_reason` |
| `DynamicNeighborAdd` | `DynamicNeighborAddRequest` / `DynamicNeighborAddResponse` | Adds a dynamic CIDR range (`prefix`, `peer_group`, `max_dynamic_peers` default 64 max 4096, `allow_open_import`; TCP-AO unsupported) |
| `DynamicNeighborDelete` | `DynamicNeighborDeleteRequest` / `DynamicNeighborDeleteResponse` | Deletes a runtime dynamic range keyed by `{prefix, peer_group}`; refuses `config_owned` |
| `DynamicNeighborList` | `DynamicNeighborListRequest` / `DynamicNeighborListResponse` | Lists all `dynamic_neighbors` |

Authentication credentials (`md5_password_ref`, `master_key_ref`) must be supplied by reference (`"file:/abs/path"` or `"env:VAR_NAME"`); raw secrets are rejected and never returned. In `BgpPeerConfig`, `neighbor` and unnumbered `neighbor_interface` are mutually exclusive. In `PeerUpdate`, supplying `update_mask` (`google.protobuf.FieldMask`) updates only listed paths; naming optional `passive`, `add_paths_receive`, or `ebgp_multihop` while omitting its value restores peer-group inheritance.

#### BgpPolicyService

Schema: `proto/vinbero/v1/bgp_policy.proto` (9 RPCs). Manages declarative BGP defined sets, route policies, and global or per-neighbor import/export assignments.

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `BgpDefinedSetPut` | `BgpDefinedSetPutRequest` / `BgpDefinedSetPutResponse` | Creates or full-replaces `BgpDefinedSet` (`type`, `name`, `list` or `prefixes`); refuses `config_owned` |
| `BgpDefinedSetDelete` | `BgpDefinedSetDeleteRequest` / `BgpDefinedSetDeleteResponse` | Deletes a runtime defined set keyed by `{type, name}` |
| `BgpDefinedSetList` | `BgpDefinedSetListRequest` / `BgpDefinedSetListResponse` | Lists `defined_sets`, optionally filtered by `type` (`UNSPECIFIED` = all types) |
| `BgpPolicyPut` | `BgpPolicyPutRequest` / `BgpPolicyPutResponse` | Creates or full-replaces `BgpRoutePolicy` (`name`, `statements`); refuses `config_owned` |
| `BgpPolicyDelete` | `BgpPolicyDeleteRequest` / `BgpPolicyDeleteResponse` | Deletes a runtime route policy by `name` |
| `BgpPolicyList` | `BgpPolicyListRequest` / `BgpPolicyListResponse` | Lists all `policies`, including `pending_reason` |
| `BgpPolicyAssignmentSet` | `BgpPolicyAssignmentSetRequest` / `BgpPolicyAssignmentSetResponse` | Assigns `policies` and `default_action` for `{target, direction}` (`target` = `"global"` or canonical neighbor IP); optional `soft_reset` |
| `BgpPolicyAssignmentDelete` | `BgpPolicyAssignmentDeleteRequest` / `BgpPolicyAssignmentDeleteResponse` | Deletes a runtime assignment for `{target, direction}` with optional `soft_reset` |
| `BgpPolicyAssignmentList` | `BgpPolicyAssignmentListRequest` / `BgpPolicyAssignmentListResponse` | Lists all `assignments`, including `pending_reason` |

`BgpPolicyConditions` supports six defined-set references (`prefix_set`, `neighbor_set`, `as_path_set`, `community_set`, `ext_community_set`, `large_community_set`), `as_path_length`, and `families`. `BgpPolicyActions` supports `disposition`, `local_pref`, `med`, `as_prepend` (`asn: 0` prepends the leftmost ASN), `community`, `ext_community`, `large_community`, and `next_hop`.

#### BgpRouteService

Schema: `proto/vinbero/v1/bgp_route.proto` (17 RPCs). Explicitly advertises and withdraws routes through the in-process BGP speaker and persists them across restarts. Every RPC takes a batch array and returns a success array plus `errors` (`OperationError`).

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `BgpAdvertiseVpn` | `BgpAdvertiseVpnRequest` / `BgpAdvertiseVpnResponse` | Advertises L3VPN routes (`BgpVpnRoute`: `family` `"vpnv4"`/`"vpnv6"`, `prefix`, `rd`, `route_targets`, `srv6_sid`, `next_hop`, `color`) |
| `BgpAdvertiseUnicast` | `BgpAdvertiseUnicastRequest` / `BgpAdvertiseUnicastResponse` | Advertises IPv6 unicast routes (`BgpUnicastRoute`: `prefix`, `next_hop`) |
| `BgpWithdraw` | `BgpWithdrawRequest` / `BgpWithdrawResponse` | Withdraws VPN or IPv6 unicast routes by `BgpRouteKey` (`family`: `"vpnv4"`/`"vpnv6"`/`"ipv6_unicast"`, `prefix`, `rd`) |
| `BgpAdvertiseSrPolicy` | `BgpAdvertiseSrPolicyRequest` / `BgpAdvertiseSrPolicyResponse` | Advertises SAFI 73 SR Policies (`BgpSrPolicy`: `{color, endpoint, distinguisher}`, `segments`, `preference`, `next_hop`, `segment_meta`, `route_targets`; empty `route_targets` sends `NO_ADVERTISE`) |
| `BgpWithdrawSrPolicy` | `BgpWithdrawSrPolicyRequest` / `BgpWithdrawSrPolicyResponse` | Withdraws SR Policies by `BgpSrPolicyKey` (`color`, `endpoint`, `distinguisher`) |
| `BgpAdvertiseEvpnMac` | `BgpAdvertiseEvpnMacRequest` / `BgpAdvertiseEvpnMacResponse` | Advertises EVPN RT2 MAC/IP (`BgpEvpnMac`: `{rd, ethernet_tag, mac[, ip_addr]}`, `sid`, optional Dual-TLV IRB `l3_sid`/`l3_route_targets`/`router_mac`, `esi`) |
| `BgpWithdrawEvpnMac` | `BgpWithdrawEvpnMacRequest` / `BgpWithdrawEvpnMacResponse` | Withdraws EVPN RT2 by `BgpEvpnMacKey` (`rd`, `ethernet_tag`, `mac`, `ip_addr`) |
| `BgpAdvertiseEvpnImet` | `BgpAdvertiseEvpnImetRequest` / `BgpAdvertiseEvpnImetResponse` | Advertises EVPN RT3 IMET (`BgpEvpnImet`: `{rd, ethernet_tag}`, `route_targets`, `sid`, `next_hop`) |
| `BgpWithdrawEvpnImet` | `BgpWithdrawEvpnImetRequest` / `BgpWithdrawEvpnImetResponse` | Withdraws EVPN RT3 by `BgpEvpnImetKey` (`rd`, `ethernet_tag`) |
| `BgpAdvertiseEvpnEs` | `BgpAdvertiseEvpnEsRequest` / `BgpAdvertiseEvpnEsResponse` | Advertises EVPN RT4 Ethernet Segment (`BgpEvpnEs`: `{rd, esi}`, `es_import_rt`, `next_hop`) |
| `BgpWithdrawEvpnEs` | `BgpWithdrawEvpnEsRequest` / `BgpWithdrawEvpnEsResponse` | Withdraws EVPN RT4 by `BgpEvpnEsKey` (`rd`, `esi`) |
| `BgpAdvertiseEvpnAd` | `BgpAdvertiseEvpnAdRequest` / `BgpAdvertiseEvpnAdResponse` | Advertises EVPN RT1 Ethernet A-D (`BgpEvpnAd`: `{rd, esi, ethernet_tag}`; `0xFFFFFFFF` = per-ES with `single_active`, else per-EVI with `sid`) |
| `BgpWithdrawEvpnAd` | `BgpWithdrawEvpnAdRequest` / `BgpWithdrawEvpnAdResponse` | Withdraws EVPN RT1 by `BgpEvpnAdKey` (`rd`, `esi`, `ethernet_tag`) |
| `BgpAdvertiseEvpnPrefix` | `BgpAdvertiseEvpnPrefixRequest` / `BgpAdvertiseEvpnPrefixResponse` | Advertises EVPN RT5 IP Prefix (`BgpEvpnPrefix`: `{rd, ethernet_tag, prefix}`, `gw_ip_addr`, `sid`, `color`, `router_mac`, `endpoint_behavior`, `esi`) |
| `BgpWithdrawEvpnPrefix` | `BgpWithdrawEvpnPrefixRequest` / `BgpWithdrawEvpnPrefixResponse` | Withdraws EVPN RT5 by `BgpEvpnPrefixKey` (`rd`, `ethernet_tag`, `prefix`) |
| `BgpAdvertiseMup` | `BgpAdvertiseMupRequest` / `BgpAdvertiseMupResponse` | Advertises BGP MUP routes (SAFI 85, `BgpMupRoute`: `route_type` `"isd"`/`"dsd"`/`"t1st"`/`"t2st"`). Omitted `route_targets` or `route_targets_derived: true` tracks the matching RD's VRF binding export RTs |
| `BgpWithdrawMup` | `BgpWithdrawMupRequest` / `BgpWithdrawMupResponse` | Withdraws MUP routes by `route_type` and NLRI key fields; fails in `errors` if a T2ST TEID matches a stored entry at a different `teid_len` |

Operators cannot withdraw VPN, unicast, or EVPN keys owned by auto-advertise or a control-plane plugin; the per-key `OperationError` names the owner. Likewise, cross-service mutations against MUP keys owned by `MupService` or distinguisher-0 advertised SR Policies owned by `SrPolicyService` are rejected in `OperationError`.

#### SrPolicyService

Schema: `proto/vinbero/v1/sr_policy.proto` (4 RPCs). Manages local (operator-defined) SR Policies (RFC 9256) for color-based steering and lists all candidates. `bgp.global.sr_policy_max_policies` (`0` = unlimited) caps local policies.

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `SrPolicyCreate` | `SrPolicyCreateRequest` / `SrPolicyCreateResponse` | Upserts local `policies` (`SrPolicyDef`) keyed by `{color, endpoint}`; returns `errors` |
| `SrPolicyUpdate` | `SrPolicyUpdateRequest` / `SrPolicyUpdateResponse` | Upserts local `policies` keyed by `{color, endpoint}`; returns `errors`. Rejects BGP-learned (`SR_POLICY_ORIGIN_BGP`) policies |
| `SrPolicyDelete` | `SrPolicyDeleteRequest` / `SrPolicyDeleteResponse` | Deletes local policies by `keys` (`SrPolicyKey{color, endpoint}`); returns `errors`. Rejects BGP-learned policies |
| `SrPolicyList` | `SrPolicyListRequest` / `SrPolicyListResponse` | Lists `entries` (`SrPolicyEntry`) containing local, BGP, and plugin candidates |

`SrPolicyDef` takes `color`, `endpoint` (IPv6), either `segments` or multi-list weighted `lists` (mutually exclusive; `lists` is local steering only), `preference` (`0` = RFC default 100), `advertise` (`true` also advertises into SAFI 73), `segment_meta` (RFC 9830 metadata), and `route_targets` (requires `advertise`; empty sends `NO_ADVERTISE`). `SrPolicyEntry` reports the data-plane `policy_id`, each candidate's `active`, `not_for_this_headend`, and `invalid_segment_lists`, plus `retained_lists`.

#### MupService

Schema: `proto/vinbero/v1/mup.proto` (4 RPCs). Manages locally originated BGP MUP routes (SAFI 85), persisting and advertising them. `bgp.global.mup_max_routes` (`0` = unlimited) caps local routes.

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `MupCreate` | `MupCreateRequest` / `MupCreateResponse` | Upserts local `routes` (`BgpMupRoute`) by NLRI key, persists and advertises them; returns `errors` |
| `MupUpdate` | `MupUpdateRequest` / `MupUpdateResponse` | Upserts local `routes` by NLRI key; returns `errors` (rejects keys owned by `BgpRouteService`) |
| `MupDelete` | `MupDeleteRequest` / `MupDeleteResponse` | Deletes and withdraws local `routes` by `route_type` and key fields; returns `errors` (reports mismatch if a T2ST matches another `teid_len`) |
| `MupList` | `MupListRequest` / `MupListResponse` | Returns only MUP `routes` locally originated by this service (excludes BGP-learned routes) |

NLRI keys by `route_type`: `isd` uses `rd + prefix`, `dsd` uses `rd + address`, `t1st` uses `rd + prefix` (`teid` is not part of the key, so a new TEID replaces the route), and `t2st` uses `rd + endpoint + teid + teid_len`. Empty `next_hop` defaults to `bgp.global.next_hop`. `rqi` is stored and returned by `MupList`, but is not sent on the wire because the T1ST NLRI has no RQI field.

### Operations and plugins

#### ProberService

Schema: `proto/vinbero/v1/prober.proto` (1 RPC). Exposes the SRv6 liveness prober's view of ECMP path groups (see [ecmp.md](ecmp.md)).

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `ProberStatus` | `ProberStatusRequest` / `ProberStatusResponse` | Returns `enabled`, `interval_ms`, `multiplier`, and per-path `ProbePathStatus` (`group_id`, `path_index`, `dst`, `probeable`, `up`, `miss_streak`, `transitions`, `rtt_usec`, `last_reply_unix_nano`). Reports `enabled: false` with empty `paths` when disabled |

#### StatsService

Schema: `proto/vinbero/v1/vinbero.proto` (4 RPCs). Reads and resets per-CPU XDP counters (`stats_map` and `slot_stats_*`). Requires `settings.enable_stats: true`; otherwise all counters read zero (see [troubleshooting.md](troubleshooting.md)).

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `StatsShow` | `StatsShowRequest` / `StatsShowResponse` | Sums packets and bytes across CPUs and returns `counters` (`name`, `packets`, `bytes`) |
| `StatsReset` | `StatsResetRequest` / `StatsResetResponse` | Resets all keys in `stats_map` to zero (leaves per-slot counters intact) |
| `StatsSlotShow` | `StatsSlotShowRequest` / `StatsSlotShowResponse` | Returns per-slot `entries` filtered by `map_types` (empty = all five: `"endpoint"`, `"headend_v4"`, `"headend_v6"`, `"headend_l2"`, `"service_return"`) and `include_empty` (default `false` hides zero-packet slots) |
| `StatsSlotReset` | `StatsSlotResetRequest` / `StatsSlotResetResponse` | Resets per-slot counters for `map_types` (empty = all five) |

#### PluginService

Schema: `proto/vinbero/v1/plugin.proto` and `proto/vinbero/v1/cplane_plugin.proto` (15 RPCs). Manages XDP data-plane plugins (`PROG_ARRAY`), standalone plugin aux entries, and control-plane (WASM and native) plugins. Uses the elevated request size limit of at least 64 MiB (see [plugin-sdk.md](plugin-sdk.md) and [cplane-plugin.md](cplane-plugin.md)).

| RPC method | Request / Response | Key behavior |
|---|---|---|
| `PluginRegister` | `PluginRegisterRequest` / `PluginRegisterResponse` | Validates `program` in `bpf_elf` and installs it into `map_type` (`"endpoint"`, `"headend_v4"`, `"headend_v6"`, `"headend_l2"`) at slot `index` (`endpoint`: 32..63, `headend_*`: 16..31) |
| `PluginUnregister` | `PluginUnregisterRequest` / `PluginUnregisterResponse` | Clears `{map_type, index}` without refusing SID references or freeing standalone aux entries |
| `PluginList` | `PluginListRequest` / `PluginListResponse` | Lists registered `plugins` (BTF aux info, owned/shared map names, `registered_at`) sorted by `(map_type, slot)`, filtered by optional `map_type_filter` |
| `PluginAuxAlloc` | `PluginAuxAllocRequest` / `PluginAuxAllocResponse` | Allocates a standalone aux index owned by `{map_type, slot}`, writes `json` (BTF-encoded) or `raw` (up to 256 bytes), and returns `index` |
| `PluginAuxUpdate` | `PluginAuxUpdateRequest` / `PluginAuxUpdateResponse` | Overwrites payload (`json` or `raw`) at `index` owned by `{map_type, slot}` |
| `PluginAuxGet` | `PluginAuxGetRequest` / `PluginAuxGetResponse` | Returns fixed-size `raw` (`SidAuxPluginRawMax`), `owner` tag, and `has_aux_type` for `index` |
| `PluginAuxFree` | `PluginAuxFreeRequest` / `PluginAuxFreeResponse` | Zeroes and frees `index`; returns `failed_precondition` while any SID references it |
| `PluginAuxPurge` | `PluginAuxPurgeRequest` / `PluginAuxPurgeResponse` | Frees unreferenced aux entries owned by unregistered `{map_type, slot}`; returns `purged_count` and kept `in_use_indices` (`failed_precondition` while plugin is registered) |
| `PluginAuxList` | `PluginAuxListRequest` / `PluginAuxListResponse` | Lists live aux indices and `owner` tags; empty `map_type` returns all, `match_slot: true` filters to an exact slot |
| `CplanePluginRegister` | `CplanePluginRegisterRequest` / `CplanePluginRegisterResponse` | Starts or replaces in place a WASM or native control-plane plugin; returns `replaced` |
| `CplanePluginUnregister` | `CplanePluginUnregisterRequest` / `CplanePluginUnregisterResponse` | Stops control-plane plugin `name` and removes its owned forwarding entries and advertisements |
| `CplanePluginList` | `CplanePluginListRequest` / `CplanePluginListResponse` | Lists running control-plane plugin names in `plugins` |
| `CplanePluginStats` | `CplanePluginStatsRequest` / `CplanePluginStatsResponse` | Reports runtime counters (`plugins`) for `name` (empty = all) and failed-to-start `unrestored` entries (including `waiting_drains`) |
| `CplanePluginPublications` | `CplanePluginPublicationsRequest` / `stream CplanePluginPublicationsResponse` | Only server-streaming RPC. Streams one immutable snapshot of `name`'s publications (`state`: `absent`/`pending`/`current`/`stale`, paged at 128 items/message). Max 8 concurrent streams, 60-second write deadline |
| `CplanePluginForget` | `CplanePluginForgetRequest` / `CplanePluginForgetResponse` | Drops a stored unrestored plugin `name` and releases its claimed behaviors and delegated routes. Tracked forwarding state causes `failed_precondition`. Optional `force` (default `false`) allows headends and their owner records to remain even if the headend owner maps cannot be read. All other checks still apply. A manager without override support returns `unimplemented` for `force: true` |

`CplanePluginRegisterRequest` carries `name` (no colons), `wasm`, `config` (opaque bytes), `families` (`"ipv4_unicast"` rejected), `endpoint_behaviors`, `capabilities` (`"headend"`, `"advertise"`, `"local_sid"`, `"mup"`, `"evpn"`, `"sr_policy"`, `"publish"`), `tick_interval_ms`, `scope` (`CplanePluginScope`), `input` (`CplaneInputPolicy`), `backend` (`"wasm"` or `"native"`), `native_id`, and `native_version`. `proto/vinbero/v1/cplane_plugin.proto` defines no RPC service of its own; it defines the host-guest ABI messages (`PluginEventBatch`, `PluginEventStatus`, `PluginApplyChunk`, `PluginGrants`, `PluginQuery`, `PluginQueryResult`, plus `PluginPublication` reused by `CplanePluginPublications`).

## Wire enum reference

In Connect JSON requests, pass the exact `SCREAMING_SNAKE_CASE` wire names below because unknown strings silently decode to `0`. All four enums from `proto/vinbero/v1/enums.proto` are listed in full, followed by a summary of service-specific enums from the remaining `.proto` files.

### Srv6LocalAction

Defined in `proto/vinbero/v1/enums.proto` and used by `SidFunction.action`. In addition to the 38 named values (`0..30` and `100..106`), integers `32..63` share the same value space for endpoint plugin slots.

| Wire name | Number | SRv6 behavior / meaning | Data-plane / API notes |
|---|---|---|---|
| `SRV6_LOCAL_ACTION_UNSPECIFIED` | 0 | Unspecified | Rejected by `SidFunctionCreate` |
| `SRV6_LOCAL_ACTION_END` | 1 | End | Basic SRH endpoint processing |
| `SRV6_LOCAL_ACTION_END_X` | 2 | End.X | L3 cross-connect to `nexthop` |
| `SRV6_LOCAL_ACTION_END_T` | 3 | End.T | FIB lookup in VRF table (`vrf_name`) |
| `SRV6_LOCAL_ACTION_END_DX2` | 4 | End.DX2 | Direct L2 output to `oif` |
| `SRV6_LOCAL_ACTION_END_DX6` | 5 | End.DX6 | IPv6 decapsulation (optional `nexthop`) |
| `SRV6_LOCAL_ACTION_END_DX4` | 6 | End.DX4 | IPv4 decapsulation (optional `nexthop`) |
| `SRV6_LOCAL_ACTION_END_DT6` | 7 | End.DT6 | VRF IPv6 table lookup (`vrf_name`) |
| `SRV6_LOCAL_ACTION_END_DT4` | 8 | End.DT4 | VRF IPv4 table lookup (`vrf_name`) |
| `SRV6_LOCAL_ACTION_END_DT46` | 9 | End.DT46 | VRF IPv4/IPv6 table lookup (`vrf_name`) |
| `SRV6_LOCAL_ACTION_END_B6` | 10 | End.B6 | SRH insertion policy binding (1..9 segments) |
| `SRV6_LOCAL_ACTION_END_B6_ENCAPS` | 11 | End.B6.Encaps | Outer IPv6+SRH policy binding (1..10 segments, requires `src_addr`) |
| `SRV6_LOCAL_ACTION_END_BM` | 12 | End.BM | No data-plane program; rejected by `SidFunctionCreate` |
| `SRV6_LOCAL_ACTION_END_S` | 13 | End.S | No data-plane program; rejected by `SidFunctionCreate` |
| `SRV6_LOCAL_ACTION_END_AS` | 14 | End.AS | Static service-programming proxy (`oif`, `iface_in`, `inner_type`, `src_addr`, `segments`) |
| `SRV6_LOCAL_ACTION_END_AM` | 15 | End.AM | Masquerading service-programming proxy |
| `SRV6_LOCAL_ACTION_END_BPF` | 16 | End.BPF | No data-plane program; rejected by `SidFunctionCreate` (use plugin slots `32..63`) |
| `SRV6_LOCAL_ACTION_END_DT2` | 17 | End.DT2 | L2 table lookup with FDB learning and bridge flood (`bd_id`, `bridge_name`) |
| `SRV6_LOCAL_ACTION_END_M_GTP6_D` | 18 | End.M.GTP6.D | GTP-U/IPv6 to SRv6 (`args_offset` 1..11) |
| `SRV6_LOCAL_ACTION_END_M_GTP6_D_DI` | 19 | End.M.GTP6.D.Di | GTP-U/IPv6 to SRv6 drop-in mode |
| `SRV6_LOCAL_ACTION_END_M_GTP6_E` | 20 | End.M.GTP6.E | SRv6 to GTP-U/IPv6 (`src_addr`, `dst_addr`) |
| `SRV6_LOCAL_ACTION_END_M_GTP4_E` | 21 | End.M.GTP4.E | SRv6 to GTP-U/IPv4 (`gtp_v4_src_addr` or `gtp_v4_src_position`) |
| `SRV6_LOCAL_ACTION_END_DX2V` | 22 | End.DX2V | VLAN L2 cross-connect (`table_id`) |
| `SRV6_LOCAL_ACTION_END_DT2M` | 23 | End.DT2M | L2 table BUM flooding (RFC 8986 Sec.4.12; `bd_id`, `bridge_name`) |
| `SRV6_LOCAL_ACTION_END_AD` | 24 | End.AD | Dynamic service-programming proxy (supports `hop_limit_margin`) |
| `SRV6_LOCAL_ACTION_END_AN` | 25 | End.AN | SR-aware native service (supports `service_name` metadata) |
| `SRV6_LOCAL_ACTION_END_UN` | 26 | uN (NEXT-C-SID End) | RFC 9800 Sec.4.1.1; supports `usid_block_len` and `csid_len` |
| `SRV6_LOCAL_ACTION_END_UA` | 27 | uA (NEXT-C-SID End.X) | RFC 9800 Sec.4.1.2; requires `nexthop` |
| `SRV6_LOCAL_ACTION_END_UT` | 28 | uT (NEXT-C-SID End.T) | RFC 9800 Sec.4.1.3; requires Linux VRF `vrf_name` |
| `SRV6_LOCAL_ACTION_END_REPLACE` | 29 | End with REPLACE-CSID | RFC 9800 Sec.4.2.1; supports `usid_block_len` and `csid_len` |
| `SRV6_LOCAL_ACTION_END_X_REPLACE` | 30 | End.X with REPLACE-CSID | RFC 9800 Sec.4.2.2; requires `nexthop` |
| `SRV6_LOCAL_ACTION_END_LBS` | 100 | End.LBS (NEXT-C-SID) | RFC 9800 Sec.7.1.1; API alias mapped to slot 26 (`END_UN`) with `target_block` in aux |
| `SRV6_LOCAL_ACTION_END_XLBS` | 101 | End.XLBS (NEXT-C-SID) | RFC 9800 Sec.7.2.1; API alias mapped to slot 27 (`END_UA`) with `target_block` in aux |
| `SRV6_LOCAL_ACTION_END_LBS_REPLACE` | 102 | End.LBS (REPLACE-CSID) | RFC 9800 Sec.7.1.2; API alias mapped to slot 29 (`END_REPLACE`) with `target_block` in aux |
| `SRV6_LOCAL_ACTION_END_XLBS_REPLACE` | 103 | End.XLBS (REPLACE-CSID) | RFC 9800 Sec.7.2.2; API alias mapped to slot 30 (`END_X_REPLACE`) with `target_block` in aux |
| `SRV6_LOCAL_ACTION_END_T_REPLACE` | 104 | End.T (REPLACE-CSID) | RFC 9800 Sec.4.2; API alias mapped to slot 29 (`END_REPLACE`) with VRF in aux (requires `vrf_name`) |
| `SRV6_LOCAL_ACTION_END_B6_ENCAPS_NEXT` | 105 | End.B6.Encaps (NEXT-C-SID) | RFC 9800 Sec.4.1.4-5; API alias mapped to slot 11 (`END_B6_ENCAPS`) with NEXT-C-SID in aux |
| `SRV6_LOCAL_ACTION_END_B6_ENCAPS_REPLACE` | 106 | End.B6.Encaps (REPLACE-CSID) | RFC 9800 Sec.4.2.4-5; API alias mapped to slot 11 (`END_B6_ENCAPS`) with REPLACE-C-SID in aux |

Passing an integer in `32..63` (for example `"action": 32` in JSON) dispatches the SID to that endpoint plugin slot. Values `31`, `64..99`, and `107` or higher are rejected.

### Srv6LocalFlavor

Defined in `proto/vinbero/v1/enums.proto` and used by `SidFunction.flavor`.

| Wire name | Number | Meaning |
|---|---|---|
| `SRV6_LOCAL_FLAVOR_UNSPECIFIED` | 0 | Unspecified (equivalent to no flavor) |
| `SRV6_LOCAL_FLAVOR_NONE` | 1 | Explicitly no flavor |
| `SRV6_LOCAL_FLAVOR_PSP` | 2 | Penultimate Segment Pop (pops SRH on the penultimate segment) |
| `SRV6_LOCAL_FLAVOR_USP` | 3 | Ultimate Segment Pop (pops SRH on the final segment) |
| `SRV6_LOCAL_FLAVOR_USD` | 4 | Ultimate Segment Decapsulation (decapsulates the outer IPv6 header on the final segment) |

`SRV6_LOCAL_ACTION_END_B6_ENCAPS_NEXT` and `SRV6_LOCAL_ACTION_END_B6_ENCAPS_REPLACE` accept only `UNSPECIFIED` or `NONE`.

### Srv6ProxyInnerType

Defined in `proto/vinbero/v1/enums.proto` and required on `SidFunction.inner_type` for service-programming proxies (`End.AS`, `End.AD`, `End.AM`).

| Wire name | Number | Inner payload type |
|---|---|---|
| `SRV6_PROXY_INNER_TYPE_UNSPECIFIED` | 0 | Unspecified (rejected on proxy actions) |
| `SRV6_PROXY_INNER_TYPE_IPV4` | 1 | IPv4 payload |
| `SRV6_PROXY_INNER_TYPE_IPV6` | 2 | IPv6 payload |
| `SRV6_PROXY_INNER_TYPE_ETHERNET` | 3 | Ethernet frame (up to 9 segments on the `End.AS` return path) |

### Srv6HeadendBehavior

Defined in `proto/vinbero/v1/enums.proto` and used by `Headendv4.mode`, `Headendv6.mode`, `HeadendL2.mode`, `BdPeer.mode`, and `SidFunction.headend_mode`. In addition to the 11 named values (`0..10`), integers `16..31` share the same value space for headend plugin slots.

| Wire name | Number | Meaning | Accepted by |
|---|---|---|---|
| `SRV6_HEADEND_BEHAVIOR_UNSPECIFIED` | 0 | Unspecified | Rejected on `Headendv4` / `Headendv6`; defaults to `H_ENCAPS_L2` on `HeadendL2` / `BdPeer`, `H_INSERT` on `End.B6`, and `H_ENCAPS` on `End.B6.Encaps` |
| `SRV6_HEADEND_BEHAVIOR_H_INSERT` | 1 | H.Insert (insert SRH after IPv6 header) | `Headendv6`, `SidFunction.headend_mode` (`End.B6`) |
| `SRV6_HEADEND_BEHAVIOR_H_ENCAPS` | 2 | H.Encaps (encapsulate with outer IPv6+SRH) | `Headendv4`, `Headendv6`, `SidFunction.headend_mode` (`End.B6.Encaps`) |
| `SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2` | 3 | H.Encaps.L2 (L2 frame encapsulation) | `HeadendL2`, `BdPeer` |
| `SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D` | 4 | H.M.GTP4.D (GTP-U/IPv4 to SRv6) | `Headendv4` |
| `SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED` | 5 | H.Encaps.Red (reduced SRH encapsulation) | `Headendv4`, `Headendv6`, `SidFunction.headend_mode` (`End.B6.Encaps`) |
| `SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED` | 6 | H.Encaps.L2.Red (reduced SRH L2 encapsulation) | `HeadendL2`, `BdPeer` |
| `SRV6_HEADEND_BEHAVIOR_H_INSERT_RED` | 7 | H.Insert.Red (reduced SRH insertion) | `Headendv6`, `SidFunction.headend_mode` (`End.B6`) |
| `SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID` | 8 | H.M.GTP4.D with F-TEID lookup (BGP MUP) | `Headendv4` |
| `SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D` | 9 | H.M.GTP6.D (GTP-U/IPv6 to SRv6) | `Headendv6` |
| `SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID` | 10 | H.M.GTP6.D with F-TEID lookup (BGP MUP) | `Headendv6` |

Integers `16..31` are accepted on `Headendv4.mode` (`headend_v4` plugin slots), `Headendv6.mode` (`headend_v6` plugin slots), and `BdPeer.mode` (`headend_l2` plugin slots). Plugin slot numbers are rejected on `HeadendL2.mode` and `SidFunction.headend_mode`.

### Other service-specific enums

Non-zero wire values for enums defined in `.proto` files other than `enums.proto` (every enum also defines `*_UNSPECIFIED = 0`).

| Enum | Schema file | Non-zero wire values (`NAME = number`) |
|---|---|---|
| `RxVlanOffload` | `device.proto` | `RX_VLAN_OFFLOAD_OFF` = 1, `RX_VLAN_OFFLOAD_TURNED_OFF` = 2, `RX_VLAN_OFFLOAD_ON` = 3, `RX_VLAN_OFFLOAD_SOFTWARE` = 4 |
| `LocatorBehaviorMode` | `locator.proto` | `LOCATOR_BEHAVIOR_MODE_CLASSIC` = 1, `LOCATOR_BEHAVIOR_MODE_USID` = 2, `LOCATOR_BEHAVIOR_MODE_REPLACE_CSID` = 3 |
| `EsiRedundancyMode` | `vinbero.proto` | `ESI_REDUNDANCY_MODE_SINGLE_HOMING` = 1, `ESI_REDUNDANCY_MODE_ALL_ACTIVE` = 2, `ESI_REDUNDANCY_MODE_SINGLE_ACTIVE` = 3 |
| `DfElection` | `vinbero.proto` | `DF_ELECTION_LEGACY` = 1, `DF_ELECTION_RFC7432` = 2 |
| `RouteTargetOp.Kind` | `vrf_bgp.proto` | `KIND_ADD` = 1, `KIND_REMOVE` = 2 |
| `SrPolicyOrigin` | `sr_policy.proto` | `SR_POLICY_ORIGIN_LOCAL` = 1, `SR_POLICY_ORIGIN_BGP` = 2, `SR_POLICY_ORIGIN_PLUGIN` = 3 |
| `BgpPeerAuthMode` | `bgp_peer.proto` | `BGP_PEER_AUTH_MODE_NONE` = 1, `BGP_PEER_AUTH_MODE_MD5` = 2, `BGP_PEER_AUTH_MODE_TCP_AO` = 3 |
| `BgpPeerResetDirection` | `bgp_peer.proto` | `BGP_PEER_RESET_DIRECTION_HARD` = 1, `BGP_PEER_RESET_DIRECTION_SOFT_IN` = 2, `BGP_PEER_RESET_DIRECTION_SOFT_OUT` = 3, `BGP_PEER_RESET_DIRECTION_SOFT_BOTH` = 4 |
| `BgpTcpAoAlgorithm` | `bgp_peer.proto` | `BGP_TCP_AO_ALGORITHM_HMAC_SHA1_96` = 1, `BGP_TCP_AO_ALGORITHM_AES_128_CMAC_96` = 2, `BGP_TCP_AO_ALGORITHM_HMAC_SHA256_96` = 3, `BGP_TCP_AO_ALGORITHM_HMAC_SHA256_128` = 4 |
| `BgpDefinedSetType` | `bgp_policy.proto` | `BGP_DEFINED_SET_TYPE_PREFIX` = 1, `BGP_DEFINED_SET_TYPE_NEIGHBOR` = 2, `BGP_DEFINED_SET_TYPE_AS_PATH` = 3, `BGP_DEFINED_SET_TYPE_COMMUNITY` = 4, `BGP_DEFINED_SET_TYPE_EXT_COMMUNITY` = 5, `BGP_DEFINED_SET_TYPE_LARGE_COMMUNITY` = 6 |
| `BgpMatchSetOption` | `bgp_policy.proto` | `BGP_MATCH_SET_OPTION_ANY` = 1, `BGP_MATCH_SET_OPTION_ALL` = 2, `BGP_MATCH_SET_OPTION_INVERT` = 3 |
| `BgpAsPathLengthOp` | `bgp_policy.proto` | `BGP_AS_PATH_LENGTH_OP_EQ` = 1, `BGP_AS_PATH_LENGTH_OP_GE` = 2, `BGP_AS_PATH_LENGTH_OP_LE` = 3 |
| `BgpRouteDisposition` | `bgp_policy.proto` | `BGP_ROUTE_DISPOSITION_ACCEPT` = 1, `BGP_ROUTE_DISPOSITION_REJECT` = 2 |
| `BgpCommunityModOp` | `bgp_policy.proto` | `BGP_COMMUNITY_MOD_OP_ADD` = 1, `BGP_COMMUNITY_MOD_OP_REMOVE` = 2, `BGP_COMMUNITY_MOD_OP_REPLACE` = 3 |
| `BgpMedModOp` | `bgp_policy.proto` | `BGP_MED_MOD_OP_SET` = 1, `BGP_MED_MOD_OP_ADD` = 2 |
| `BgpPolicyDirection` | `bgp_policy.proto` | `BGP_POLICY_DIRECTION_IMPORT` = 1, `BGP_POLICY_DIRECTION_EXPORT` = 2 |
| `CplaneInputLoss` | `plugin.proto` | `CPLANE_INPUT_LOSS_KEEP` = 1, `CPLANE_INPUT_LOSS_REMOVE` = 2, `CPLANE_INPUT_LOSS_STRICT` = 3 |

## Related documentation

- [API usage sequences](api_sequence.md): end-to-end RPC call sequences for L2VPN, L3VPN, BGP, SR Policy, and plugins
- [CLI reference](cli.md): `vinbero` commands and flags corresponding to each RPC
- [Configuration (vinbero.yml)](configuration.md): `internal.server.bind`, HTTP limits, `/metrics`, and `settings.cplane_plugins.limits`
- [XDP plugins](plugin-sdk.md): ELF contracts, slot ranges, and BTF aux used with `PluginRegister` and `PluginAux*`
- [Control-plane plugins](cplane-plugin.md): design of `CplanePlugin*` RPCs, capabilities, scopes, input policies, and publication streams
- [Persistence and restart behavior](persistence.md): which RPC-created resources persist in `state.json` or via `settings.pin_maps.enabled`
