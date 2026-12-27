# Configuration (`vinbero.yml`)

The Vinbero daemon (`vinberod`) reads its configuration from a single YAML file, given with `-c <path>` and by default `/etc/vinbero/vinbero.yaml`. Runtime state such as SIDs, headends and the FDB is meant to be pushed through the API or CLI, so the YAML holds only the values you want fixed at startup.

## File structure

The top level has five sections:

```yaml
internal:    # daemon internals (devices, BPF, server bind, logger)
  ...
settings:    # behavior flags and map capacity
  ...
bgp:         # in-process BGP (the speaker runs only when started with --bgp-enabled; keys, peer timers and vrf_bindings are always checked)
  ...
vrfs:        # VRFs declared at boot
  ...
prober:      # liveness prober for ECMP path groups
  ...
```

If the file has a key that is not in this list, vinberod does not start and exits with an error. The error names the file, the key and its line, as in `vinbero.yml: invalid config: line 2: unknown key vrfs.default_denny`. When this check finds more than 20 problems, it shows the first 20 and only counts the rest, as in `and 5 more`. A value of the wrong type, such as `hold_time_sec: 9s`, passes this check and then fails while loading with the same error as before, and those errors are not capped. Earlier versions silently skipped unknown keys, so a misspelling such as `default_denny` or `graceful_restart.enable` left that setting at its default and the daemon started anyway. From this version on, the daemon refuses to start while such a key remains. Fix or remove the key the error names.

Earlier versions also dropped values without a warning in the following cases, so these now stop with an error too.

- A list element with no value: a line with only `-`, or `null`. The whole element was dropped and the indexes of the elements after it shifted.
- A number with a fractional part written for an integer key, such as `hold_time_sec: 0.5`. The fractional part was truncated, which in this example gave the default of 90. Numbers that are read as floating point and that float64 rounds, such as `9007199254740993.0` or `-9223372036854775809`, which is outside the int64 range, are treated the same way. Among floating-point numbers outside the range of the key's type, `9223372036854775808.0` written for an `int` or `int64` key silently became the most negative value in earlier versions. Ones written for a key of a narrower type, such as `-9.0` for an unsigned key or `block_len: 256.0`, were already errors in earlier versions, but the error gave only the line and not the key; it now names the key in the same form as for other values.
- The same key written a second time through an alias. For keys with free-form names, as in `families`, the value written first was replaced.
- A key with a free-form name, as in `families`, written as a bare number such as `220:` when a key of the same name also receives a non-null value through a merge (`<<`). The merged value replaced the one written. If you quote the key without a tag (`"220":`), the value you wrote is kept.
- A second or later YAML document after a `---` separator, unless it is empty. Only the first document was read.

The only keys that are skipped are top-level keys that start with `x-`. Use them to hold YAML anchors that you reference further down.

```yaml
x-uplink: &uplink {interface: eth1}
vrfs:
  entries:
    - name: vrf-a
      acs: [*uplink]
```

## All fields

### `internal.devices` (required)

An array of the names of the interfaces to attach XDP to. The BPF objects built by `make bpf-gen` are attached to the ingress of each device. Interfaces created after startup can be added with `vinbero device attach` ([device_attach.md](device_attach.md)).

```yaml
internal:
  devices:
    - eth0
    - eth1
```

### `internal.bpf.*`

| Key | Type | Default | Description |
|---|---|---|---|
| `device_mode` | enum | `driver` | XDP attach mode: `generic` / `driver` / `offload` |
| `verifier_log_level` | int | `0` | eBPF verifier log level. 0 disables it, 1 logs per branch, 2 per instruction |
| `verifier_log_size` | uint32 | `0` | Initial size of the verifier log buffer. 0 leaves it to the cilium/ebpf default; the maximum is 64 MiB |
| `fib_lookup_tbid` | string | `auto` | How the outer route of the encap is looked up for packets from an AC of a tenant VRF. With `auto`, if the kernel's `bpf_fib_lookup` accepts `BPF_FIB_LOOKUP_TBID`, the main table is looked up directly and the VRF's table is closed with an unreachable default. `off` looks up through the ingress interface, as on a kernel that does not accept it, and does not close the VRF's table ([vrf.md](vrf.md#outer-route-of-an-encap)) |
| `fib_lookup_global` | string | `rules` | How FIB lookups are done for the global VRF (vrf_id 0). `rules` always uses the kernel's full lookup (through ip rules). With `auto`, vinberod watches the netns's ip rules, the local table, the IPv4 default table and the VRF tables, and uses a direct lookup (which does not read rules) per family only while it gives the same answer as the full lookup. Falls back to `rules` when `fib_lookup_tbid` is not available ([vrf.md](vrf.md#direct-lookup-in-the-global-vrf-fib_lookup_global)) |

```yaml
internal:
  bpf:
    device_mode: generic       # use generic for veth / netns tests
```

`verifier_log_level` is disabled by default. The log is generated for each program, so enabling it makes loading noticeably slower. When verification fails, cilium/ebpf retries with a branch-level log even if you set nothing, so you normally do not need to touch it. The setting only changes how detailed the log attached to the failure error is; 2 makes it per instruction. Logs for programs that load successfully are not printed.

When to use each `device_mode`:
- `generic`: generic mode that works on any NIC or veth. For dev / test
- `driver`: NIC driver (XDP native) mode. Best production performance
- `offload`: offload to the NIC hardware (supported NICs only)

### `internal.server.*`

| Key | Type | Default | Description |
|---|---|---|---|
| `bind` | string | `0.0.0.0:8080` | Listen address of the Connect RPC server |

```yaml
internal:
  server:
    bind: "127.0.0.1:8080"
```

If vinberod cannot listen on `bind`, for example because the port is in use or the address is not on any interface, it exits with a `start server: listen tcp ...` error. The `Vinbero started successfully` log line appears after listening has started. If the API listener stops after startup, vinberod logs the error and keeps forwarding and running BGP. It accepts no new API connections until vinberod is restarted.

The same HTTP server exposes the following operational endpoints.

- `GET /health`: liveness check (`200 OK`)
- `GET /metrics`: metrics in the Prometheus exposition format (collected on demand at scrape time)
  - Data plane: `vinbero_xdp_stats_enabled`, `vinbero_xdp_packets_total{counter}`, `vinbero_xdp_bytes_total{counter}`, `vinbero_xdp_slot_packets_total{map_type,slot,name}`, `vinbero_xdp_slot_bytes_total{map_type,slot,name}`
  - BPF map usage: `vinbero_bpf_map_entries{map}`, `vinbero_bpf_map_max_entries{map}`
  - BGP / Exporter: `vinbero_bgp_enabled`, `vinbero_bgp_peer_established{neighbor,peer_asn}`, `vinbero_bgp_peer_state_info{neighbor,peer_asn,state}`, `vinbero_bgp_export_prefixes{vrf}`, `vinbero_bgp_export_limit_reached{vrf}`, `vinbero_bgp_underlay_export_prefixes`, `vinbero_bgp_underlay_export_limit_reached`, `vinbero_bgp_evpn_export_macs{bd_id,vrf}`, `vinbero_bgp_evpn_export_rt3_advertised{bd_id,vrf}`, `vinbero_bgp_evpn_export_limit_reached{bd_id,vrf}`, `vinbero_bgp_evpn_export_ethernet_segments`
  - Prober / control-plane plugins / scrape status: `vinbero_prober_enabled`, `vinbero_prober_path_up{group_id,path_index,dst}`, `vinbero_prober_path_rtt_seconds{group_id,path_index,dst}`, `vinbero_prober_path_transitions_total{group_id,path_index,dst}`, `vinbero_prober_path_miss_streak{group_id,path_index,dst}`, `vinbero_cplane_plugin_*`, `vinbero_scrape_success{subsystem}`
  - Go / process runtime: `go_*`, `process_open_fds`, `process_resident_memory_bytes` and so on (the standard `prometheus/client_golang` collectors)

One RPC request is at most 16 MiB, both compressed and decompressed. `PluginService`, which registers plugins, takes up to 64 MiB, or twice the sum of `max_module_bytes` and `max_buffer_bytes` under `settings.cplane_plugins.limits` (the defaults where they are not set) when that is more than 64 MiB. The input policy and scope of `CplanePluginRegister` count toward this size. A larger request fails with `resource_exhausted`. A client that sends many independent entries splits them over several requests. `BgpDefinedSetPut` and `BgpPolicyPut`, which replace a whole defined set or policy, and `BatchModifyRouteTargets`, which applies its operations together, cannot be split, so this size is their limit.

A connection whose client stops sending is closed after the following times. The same holds for connections to `/health` and `/metrics`. How long a handler runs and how long the client takes to read the answer are not bounded.

| What | Time |
|---|---|
| From the connection until the headers of the first request (HTTP/1.1) or the connection preface (HTTP/2) have arrived | 10 seconds |
| On HTTP/1.1, from the first 4 bytes of a later request to the end of its headers | 10 seconds |
| Receiving a request (on HTTP/1.1 from its first few bytes, on HTTP/2 the body after the headers) | 5 minutes |
| A connection waiting for its next request (on HTTP/1.1 until the first 4 bytes of it) | 2 minutes |

The 5 minutes do not grow while data keeps arriving. On HTTP/2, a connection whose headers stop halfway is also closed 2 minutes after no other request runs on it. When receiving a body takes more than 5 minutes, only that request fails and the connection stays open.

### `internal.logger.*`

| Key | Type | Default | Description |
|---|---|---|---|
| `level` | enum | `info` | `debug` / `info` / `warn` / `error` |
| `format` | enum | `text` | `text` / `json`. Both carry the level and the logger name (the `level` and `logger` keys in JSON). JSON also carries the stack trace from `error` up (`stacktrace`); a text entry is one line without it. Any other value uses `text` and logs a warning, whatever the `level` |
| `no_color` | bool | `false` | Disable colored output (for the journal and the like) |
| `add_caller` | bool | `false` | Add the caller file:line (for debugging) |

```yaml
internal:
  logger:
    level: debug
    format: text
    no_color: false
    add_caller: true
```

### `settings.enable_stats`

`true` enables per-action global stats (`stats_map`) and per-slot invocation stats (`slot_stats_*`). On the BPF side it is substituted at compile time as `const volatile enable_stats`, and when it is `false` the whole stats write path becomes dead code, so the hot path pays nothing for it.

```yaml
settings:
  enable_stats: true
```

Without it, `vinbero stats show` and `stats slot show` return all zeros. For what each counter means, how to narrow down a problem, and per-packet tracing with `bpf-ninja`, see [troubleshooting.md](troubleshooting.md).

### `settings.pin_maps.*`

This option pins the control-state BPF maps under `/sys/fs/bpf/` so that their data survives a daemon restart. It is disabled by default, which keeps the maps in memory as before. See [persistence.md](persistence.md) for details and operational caveats.

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `false` | Enable pinning |
| `path` | string | `/sys/fs/bpf/vinbero` | Pin directory (on bpffs) |

```yaml
settings:
  pin_maps:
    enabled: true
    path: /sys/fs/bpf/vinbero
```

The pinned maps are the control maps listed in `pinnedControlMaps` in `pkg/bpf/bpf.go`: SIDs (`sid_function_map`, `sid_aux_map`), headends (`headend_v4_map`, `headend_v6_map`, `headend_l2_map`), the FDB and bd_peer, MUP F-TEID, `dx2v_map`, `sr_policy_map`, ECMP groups and `service_ingress_map`, each with its owner map. The Ethernet Segments' `esi_map` and `esi_peer_map` (`pinnedRebuiltMaps`) are pinned too, but kept only by a graceful restart, and a pin of either with another layout is replaced instead of refusing the start ([persistence.md](persistence.md#ethernet-segment)). stats, slot_stats, PROG_ARRAY, `ecmp_live_map` and the like are not pinned. With `settings.graceful_restart`, PROG_ARRAY is pinned under a per-load name ([persistence.md](persistence.md#attaching-the-xdp-program)). For the conditions under which an existing pin can be reused, including the key size, see [persistence.md](persistence.md#pin-compatibility-conditions).

### `settings.graceful_restart.*`

This option keeps forwarding while vinberod restarts, whether the stop is planned or a crash. It pins the XDP / TC links so they stay attached while the daemon is down, and keeps forwarding on the routes learned over BGP until they are received again. It is disabled by default and needs `settings.pin_maps.enabled`; without it, loading the configuration fails. For how it works and what it covers, see [graceful restart in persistence.md](persistence.md#graceful-restart) and [graceful restart in srv6_bgp.md](srv6_bgp.md#graceful-restart). Data plane retention works even for a daemon that does not use BGP. If the tail-call tables of this load cannot be pinned, no link is pinned either: vinberod logs `graceful restart: the data plane detaches when vinberod stops`, and a stop of that run detaches the data plane.

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `false` | Enable graceful restart |
| `restart_time_sec` | uint | `120` | Restart Time sent to the peer in the BGP Graceful Restart Capability (1..4095 seconds). A restarted vinberod also uses it as the limit on how long it keeps its previous state while waiting for the peer's End-of-RIB |
| `families` | list of strings | all | Families that negotiate Graceful Restart: `vpnv4`, `vpnv6`, `evpn`, `sr_policy_ipv6`, `mup_ipv4`, `mup_ipv6`, `ipv4_unicast`, `ipv6_unicast` and the names of `bgp.global.opaque_families`. Without the key, all of them do. Add `ls` explicitly to include BGP-LS. With `enabled`, an unknown name fails loading the configuration |
| `long_lived.enabled` | bool | `false` | Negotiate Long-Lived Graceful Restart (RFC 9494) as well. Needs `enabled` |
| `long_lived.restart_time_sec` | uint | `3600` | Long-lived Stale Time sent to the peer (1..16777215 seconds): how long the peer keeps this node's routes, marked LLGR_STALE, after the Restart Time has run out |
| `long_lived.families` | list of strings | the Graceful Restart families | Families that negotiate Long-Lived Graceful Restart. Each must be enabled for Graceful Restart. To list `ls` here, include it in `graceful_restart.families` too |

```yaml
settings:
  pin_maps:
    enabled: true
  graceful_restart:
    enabled: true
    restart_time_sec: 120
```

If the peer vinberod enables it too, each side keeps the other's routes while the other restarts.

With `long_lived` on, the routes of a peer whose Restart Time ran out are kept for the Long-lived Stale Time and delivered again marked LLGR_STALE. For every built-in forwarding family (`vpnv4`, `vpnv6`, `ipv4_unicast`, `ipv6_unicast`, `sr_policy_ipv6`, `evpn`, `mup_ipv4`, `mup_ipv6`) the applier then prefers a route without the mark to a stale one, as RFC 9494 §4.4 asks, and removes a stale route that carries NO_LLGR. For MUP this also decides which RD's session holds an entry several RDs share ([srv6_bgp.md](srv6_bgp.md#srv6-mup-mobile-user-plane)).

If `passive: true` is set on a peer or inherited from its group, vinberod waits for the neighbor to reconnect after a restart. Some peers do not connect until the Restart Time has passed; see [graceful restart in srv6_bgp.md](srv6_bgp.md#graceful-restart).

### `settings.state_path`

A JSON file that persists the management state of network resources (Bridge / VRF). See [persistence.md](persistence.md) for details.

| Type | Default | Description |
|---|---|---|
| string | `/var/lib/vinbero/state.json` | State file path |

```yaml
settings:
  state_path: /var/lib/vinbero/state.json
```

### `settings.fdb_aging_seconds`

The number of seconds after which End.DT2 FDB entries are removed by aging. `0` disables aging (static FDB only). Local MACs in a BD with `settings.l2.bum_mode: xdp`, however, are removed after 300 seconds even at `0`, the same as the bridge default (see [bum_mode.md](bum_mode.md)). The setting has no effect on local MACs that the bridge holds in a BD in tc mode; their lifetime is set by the bridge's `ageing_time`. Local MACs that the bridge does not hold are removed after 300 seconds even at `0` (see [bridge_domain.md](bridge_domain.md)).

| Type | Default |
|---|---|
| int | `300` (5 minutes) |

```yaml
settings:
  fdb_aging_seconds: 300
```

### `settings.sid_hold_time_sec`

The number of seconds a deleted SID's address is held for the owner that installed the SID. Packets that arrive at a held address are dropped, and only the same owner can install a SID at that address again. You can list holds with `vinbero sid hold list` and end one with `vinbero sid hold release`. With `0`, a deleted address is freed at once, and holds left by the previous run are also ended at startup. A hold replaces the SID's entry with a marker; on a kernel that refuses to change an entry of a full LPM trie ([getting_started.md](getting_started.md#prerequisites)), a full `sid_function_map` takes the marker by a delete and a write, and if that write fails, the SID is removed without a hold, with a warning (`SID removed without a hold`). Likewise, when the owner takes a held address back there and neither its new SID nor the marker can be written after the delete, the address stays held for that owner with no entry: other owners are still refused at that address, but packets to it reach a covering SID, if any, instead of being dropped, a SID of a shorter prefix that covers it is not refused, and a restart ends the hold.

A hold lasts through a restart only with `settings.pin_maps.enabled: true`, which keeps the held addresses in the pinned maps. The end of a hold is not saved, so a start holds each held address it finds for the whole hold time again. Without `pin_maps` (the default), every hold ends when vinberod stops: after a restart, the address of a SID deleted just before can be allocated to another VRF or plugin while remote nodes still send to it. vinberod logs a warning at startup when this setting is not `0` and `pin_maps` is disabled.

A SID whose prefix is shorter than /48 is never held: it is freed at once at any value, with an info log, and a hold of one left by an earlier version is ended at startup. A held address drops every IPv6 packet of the default VRF under it that no longer SID matches, so a hold of `::/0` or of another short prefix would drop the traffic to every address under it for the whole hold, SRv6 or not. The SIDs of the usual locators are /48 or longer (the uN, uT and End.LBS of an F3216 uSID locator are /48). A classic locator with a short prefix, or a REPLACE-C-SID locator with a short block, can give a shorter SID (block 16, node 8 and function 8 give a /32), and such a SID is not held either.

When you set a value other than `0`, the allocations that avoid held addresses are those done by BGP, EVPN, `vinbero sid create --locator-ref`, and plugins allocating SIDs from a locator. Instead of using an address held for another owner, they allocate the next function value. A request that names a function value is rejected with a message saying that the address is held.

The owner of a plugin's SID is determined by the plugin name, the SID name and the decap target VRF; the plugin module is not part of the owner. A plugin registered again under the same name therefore gets back the addresses held for the previous plugin, even if its module has changed. The decap target VRF is a VRF object: a VRF deleted and made again under the same name is another owner, so a plugin SID that decapped into the old one is not taken back, and the plugin's declaration gets a new address.

| Type | Default | Range |
|---|---|---|
| uint | `0` (no hold) | 0..86400 |

```yaml
settings:
  sid_hold_time_sec: 0
```

### `settings.l2.*`

BUM replication mode of Bridge Domains. See [bum_mode.md](bum_mode.md) for details.

| Field | Type | Default | Description |
|---|---|---|---|
| `bum_mode` | string | `tc` | Default for all BDs: `tc` or `xdp`. `xdp` is available when `internal.bpf.device_mode` is `generic` or `driver`, and not on PREEMPT_RT kernels. On kernels where the broadcast copies of generic XDP share a buffer, this is detected at startup and the BD runs in tc mode |
| `bridge_domains[].bd_id` | int | - | BD to override |
| `bridge_domains[].bum_mode` | string | follows the default | Mode for that BD |
| `bridge_domains[].max_learned_macs` | int | `0` (no cap) | Most dynamic entries the BD may have in `fdb_map`: the MACs the data plane learns on its circuits or from the core, and those the kernel bridge reports (the bridge's own FDB is not capped). Beyond it a frame from a new MAC is still forwarded, but the MAC is not written to `fdb_map` and frames to it are flooded; in a tc mode BD the bridge still delivers them to the port it learned. Entries a route or an RPC writes are not counted |

```yaml
settings:
  l2:
    bum_mode: xdp
    bridge_domains:
      - bd_id: 200
        bum_mode: tc
      - bd_id: 300
        max_learned_macs: 500
```

`fdb_map` is one table for the MACs of every BD (`settings.entries.fdb.capacity`). Without a cap, one circuit that sends from many source MACs can fill it, after which no BD learns a new MAC and the entries a route or an RPC writes fail too. `max_learned_macs` keeps a BD below its share. A place is free again as soon as vinberod removes an entry (by ageing, a lost circuit, a bridge notification or a flush). The cap is soft: CPUs that learn at the same moment, and additions the data plane makes while vinberod writes the count, can take a BD some entries over it until the count is taken again, every 30 seconds. At the cap a host that moves here from another PE is not taken over either: the entry of the other PE's RT2 stays until that PE withdraws it. vinberod logs a warning when a BD reaches its cap.

vinberod warns once when an ageing pass finds `fdb_map` full after deletions (including MACs learned by XDP in the count), or a bridge insert fails with `E2BIG`. It logs recovery when a later pass finds room. With `settings.fdb_aging_seconds: 0`, the local pass skips the walk if there is no registered bridge, no XDP-mode BUM, no local MAC sink and no route applier claiming local MACs. A bridge-free tc-mode headend can still learn in XDP. If those MACs fill the map while the pass is idle, there is no warning.

Free unused FDB entries to make room now. To increase `settings.entries.fdb.capacity` on pinned maps, [schedule a rebuild](persistence.md#rebuilding-pinned-maps) and reapply the pinned state. Changing the capacity alone prevents startup.

### `settings.entries.*.capacity`

`max_entries` of each BPF map, set at load time. Without the key a map gets the default below, which can be smaller than the size compiled into the ELF: `fdb_map` is 8192 there, and the ECMP group tables 4096 (`ecmp_path_map` 32768), but they are loaded with 1024 (`ecmp_path_map` 8192). `capacity: 0` keeps the ELF size. A pinned map keeps the size it was created with, so a changed capacity makes the pin incompatible ([persistence.md](persistence.md#pin-compatibility-conditions)).

| Key | Default | Map |
|---|---|---|
| `sid_function.capacity` | `1024` | `sid_function_map` (LPM_TRIE) |
| `headendv4.capacity` | `1024` | `headend_v4_map` |
| `headendv6.capacity` | `1024` | `headend_v6_map` |
| `local_prefix.capacity` | `16384` | Limit per family for the unpinned `local_prefix_v4_map` and `local_prefix_v6_map`. The [longest prefix](vrf.md#connected-prefixes-and-own-addresses) wins. Equal prefixes rank operator, plugin or MUP gate first, then local, then BGP. |
| `headend_l2.capacity` | `1024` | `headend_l2_map` |
| `fdb.capacity` | `1024` | `fdb_map`, shared by the MACs of every BD (see `settings.l2.bridge_domains[].max_learned_macs`) |
| `bd_peer.capacity` | `1024` | `bd_peer_map` |
| `vlan_table.capacity` | `1024` | `dx2v_map` |
| `sr_policy.capacity` | `1024` | `sr_policy_map` |
| `ecmp_group.capacity` | `1024` | `ecmp_group_map` / owner / live (`ecmp_path_map` is 8 times this) |
| `service_ingress.capacity` | `1024` | `service_ingress_map` and `ad_cache_map` (both keyed by proxy circuit) |
| `max_segments` | `10` | Has no effect: a segment list holds at most 10 segments, fixed when the data plane is built. Another value is accepted, and vinberod logs a warning at start |

```yaml
settings:
  entries:
    sid_function:
      capacity: 8192
    fdb:
      capacity: 65536
```

### `settings.cplane_plugins.*`

Sets where control-plane plugins ([cplane-plugin.md](cplane-plugin.md)) are stored, how much one plugin can hold (quotas), and how much it can use to run (limits). `0` or omission gives the default.

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | Save registrations to `path` and restore them after a daemon restart. Registration and execution work even with `false` |
| `native_enabled` | `true` | Allow registering native controllers built into the daemon |
| `path` | `/var/lib/vinbero/cplane-plugins` | Where registrations are stored. A directory that does not exist and cannot be created does not stop the start: the daemon runs without the store and refuses the plugin RPCs ([persistence.md](persistence.md)) |
| `quotas.max_headend_entries` | `4096` | One plugin shares this limit across v4 and v6 headend keys (including groups), MUP uplinks, EVPN peers and MAC entries. Equivalent service declarations share a key. Reverse entries, shared MUP gates and EVPN peers and MAC entries kept only for graceful restart are exempt. A negative value means unlimited. One declaration can have up to 131072 entries. Whatever the quota, a declaration whose count in one family exceeds the capacity of its headend map (`headendv4.capacity` / `headendv6.capacity`, default 1024) cannot add or update entries |
| `quotas.max_advertised_routes` | `4096` | Number of routes one plugin can advertise. A negative value means unlimited. One declaration can have up to 131072 entries |
| `quotas.max_local_sids` | `256` | Number of local SIDs one plugin can allocate. A negative value means unlimited. One declaration can have up to 131072 entries |
| `limits.max_module_bytes` | `16777216` (16 MiB) | Maximum size of a WASM module to load |
| `limits.max_memory_pages` | `1024` (64 MiB) | Limit on WASM linear memory, in 64 KiB pages. The maximum is 65536 (4 GiB); larger values are rejected at startup |
| `limits.call_timeout_ms` | `2000` | Time limit for one call into the guest: the guest's code and the host's work for it, not the time a commit waits for another plugin's reconcile. When it is exceeded, the instance is recreated |
| `limits.max_buffer_bytes` | `4194304` (4 MiB) | Maximum size of one event batch, return value or `apply_put` chunk. The Go SDK puts chunks of up to 32 KiB, so below 32768 the daemon warns at startup and native controllers size their chunks to this limit. A WASM plugin's chunk over it is refused and logged |

```yaml
settings:
  cplane_plugins:
    limits:
      max_memory_pages: 2048   # 128 MiB
```

Keep each declaration within the capacity of each headend map.
If the declaration exceeds that limit, vinberod rejects the headend write before writing any of its entries.
By then, a composition may already have withdrawn earlier routes and pruned service entries omitted from the new declaration.
Rejecting the write does not restore them.

If you lower `max_local_sids` and restart, a plugin may still hold more local SIDs than the new quota. Even for such a plugin, only declarations that increase the number it holds are rejected. Declarations that do not exceed what it holds are accepted: the same set, a smaller set, and also a set with names swapped. The plugin can shrink toward the quota, and removals when its scope narrows are not blocked. The number held appears in the `SIDS` column of `vinbero plugin cplane stats` as `held/quota`.

The `limits` values in effect at registration are saved with the registration. Restore after a restart uses the saved values, so a changed setting applies to plugins registered after the change. To apply it to an already registered plugin, register it again. Items not set in the configuration are not saved; they use the configuration at that time or the default. Native controllers are not subject to `max_module_bytes` and `max_memory_pages`, and `call_timeout_ms` is checked only when they call a host function and when processing returns, without stopping work in progress.

The memory a WASM plugin uses appears in the `MEM_PAGES` column of `vinbero plugin cplane stats` as page counts in the form `current/peak/limit` ([cplane-plugin.md](cplane-plugin.md#operation)).

`max_memory_pages` is a limit and nothing is reserved in advance. Linear memory grows only as far as the guest uses it, so for a plugin that can reclaim memory, raising the limit does not change how much it uses. On the other hand, the memory a single misbehaving plugin can use also grows up to the limit, which is 64 MiB by default and 512 MiB in the worst case for 8 plugins. Modules built with an older SDK, in which the GC gets no chance to run during a call, may grow the heap up to the limit. When a plugin is registered again under the same name, the new instance is created before the old one is closed, so during that time one plugin can hold up to twice the limit. Linear memory lives on the daemon's Go heap, and while it grows the old and new buffers briefly exist side by side, so the daemon's RSS can grow by up to about three times the increase in linear memory.

WebAssembly tables are not linear memory and are not counted against `max_memory_pages`. wazero keeps them on the daemon's Go heap at 8 bytes per entry, so the host bounds them separately with a fixed limit that has no setting: all of a plugin's tables together hold at most 1,048,576 entries (8 MiB, plus the spare capacity Go may keep when `table.grow` extends a table). A module whose tables declare initial sizes larger than that in total is refused at registration with an error that names the limit. What is left of the limit after the initial sizes is room to grow, handed out in table order: every table is given a maximum of its initial size plus the room the tables before it left, or the maximum it declared if that is lower. `table.grow` past a table's maximum fails and returns -1 to the guest. As with linear memory, the limit applies to each instance, so while a plugin is registered again its old and new instances can hold up to twice as much for a moment. Modules built with Go use one table of about 6,400 to 8,300 entries for the SDK examples, and modules built with TinyGo one of a few hundred.

The host reads what a module declares before compiling it, and refuses a module that declares more than the fixed limits below; none of them has a setting, and the error names the limit. A module whose declared lengths and counts (of a section, a name, a vector of functions or of element or data entries) do not fit in its own bytes is refused before that, because wazero would allocate them before finding out.

| What a module declares | Limit | Most in the SDK examples |
|---|---|---|
| Locals of one function | 50,000 | 671 (TinyGo; 20 with Go) |
| Locals of all functions | 1,048,576 | about 18,400 |
| Parameters of a function type | 1,000 | 60 (TinyGo; 9 with Go) |
| Results of a function type | 16 | 1 |
| Blocks, loops and ifs of one function, counting the code the host inserts (each charge of its counter twice) and the parameters and results of a block whose type is a function type | 10,000 | 2,448 (Go; 1,771 with TinyGo) |
| Types | 10,000 | 98 |
| Imports | 10,000 | 25 |
| Functions | 100,000 | 4,133 |
| Tables | 100 | 1 |
| Globals | 1,000 | 8 |
| Mutable globals | 100 | 8 (Go; 1 with TinyGo) |
| Exports | 10,000 | 13 |
| Element segments | 10,000 | 1 |
| Entries of all element segments | 1,048,576 | fewer than the table |
| Data segments | 1,048,576 | 71,761 |
| Entries of the name section | 1,048,576 | 1,310 (TinyGo; Go writes none) |

The host accepts WebAssembly 2.0 encodings and rejects imports of tables or globals.
`max_module_bytes` limits the module as read.
Before compiling, the host inserts the termination checks that let `call_timeout_ms` stop a call.
If they would make the module larger than three times its size plus 64 KiB, registration fails with an error that names this limit.

Compilation can use much more memory than the module's size suggests.
`call_timeout_ms` does not cover compilation.
WASM registrations compile one at a time.
Cancelling a request releases the caller, but the next registration still waits for the running compile to finish.
Plugins can be unregistered and the daemon can shut down during compilation.

As a guide for the limit, the table below shows the linear memory size measured for the MUP composition controller (`sdk/examples/cplane-route-composition`) per number of sessions (ST1), after replay and 200 updates, taking the maximum over several runs.

| session | Built with Go 1.27.3 | Built with Go 1.25.5 |
|---:|---:|---:|
| 512 | 12 MiB | 14 MiB |
| 2,048 | 19 MiB | 24 MiB |
| 4,095 | 26 MiB | can exceed 32 MiB (up to 36 MiB observed) |
| 8,192 | 44 MiB | 48 MiB |
| 16,384 | over 64 MiB | over 64 MiB |

The default of 64 MiB corresponds to the memory this controller needs for 8,192 sessions. To hold that many sessions, raise the other limits with it:

- `max_paths` (input policy, default 4096) to at least the number of sessions plus the ISD and other routes.
- `quotas.max_headend_entries` (default 4096) to at least the total of downlink and uplink entries, not counting shared MUP gates.
- `max_memory_pages` (default 1024, 64 MiB) to at least the table's MiB times 16 for that number of sessions (1 MiB is 16 pages), plus headroom.
- Size `headendv4.capacity` and `headendv6.capacity` (default 1024 each) for the downlinks in each family.
  For IPv4, add one `/32` per distinct uplink endpoint address in each VRF.
  Uplinks to the same address in that VRF share the entry.
  Before resizing a pinned map, plan to [rebuild it](persistence.md#rebuilding-pinned-maps).
  A size mismatch prevents startup.
- `call_timeout_ms` (default 2000): each call that changes the routes after a replay evaluates every session again, and the call that ends a replay evaluates all of them for the first time, which takes longest. On two cores of a busy server it took most of the default at 8,192 sessions and exceeded it at 16,384. Raise it together with the memory from about 8,192 sessions, or on a slower or busier host.

A call that runs past the timeout stops the instance and removes its output, and the replay after the restart takes as long, so the plugin stays stopped after repeated restarts.

The host passes the call timeout to a WASM instance in its configure envelope, and the SDK's evaluation sizes the work it allows from it (2^19 units at 2 seconds, in proportion up to 2^31 - 1 units), so for a guest built with an SDK that reads the field, a raised timeout also lets an evaluation do more work before it reports its input incomplete.

The values change with the controller, the build toolchain and the host, so check the actual values with the harness's `MemoryStats`, with `MEM_PAGES` and with the time of a replay, and add headroom. The input limits themselves are described in [the route API sizing](../../../sdk/cplane-route-api.md).

### `settings.validate.*`

How `PluginRegister` treats a plugin that the validator finds writing a map the data plane reads.

| Key | Type | Default | Description |
|---|---|---|---|
| `ro_enforce` | string | `warn` | What `PluginRegister` does with a write the validator finds. `warn` logs it and lets the registration go on, but the kernel still rejects a write to the 25 shared read-only maps that carry `BPF_F_RDONLY_PROG`, so only `headend_l2_ext_map`, and writes through the helpers listed in [plugin-sdk.md](plugin-sdk.md#ro-maps-enforced-by-the-kernel), still load. A write to an integrity map (`sid_function_map`, `sid_aux_map`, `tailcall_ctx_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `esi_peer_map`, `mup_uplink_v4_map`, `mup_uplink_v6_map`, `sr_policy_map` and the four dispatch PROG_ARRAYs) is refused whatever this key says. `enforce` refuses every such registration. An empty value acts as `warn` without a warning; any other value logs a warning and acts as `warn` |

`vinbero plugin validate` always reports as with `enforce`, whatever this key says ([plugin-sdk.md](plugin-sdk.md#ro-maps-enforced-by-the-kernel)).

The `bgp.*` sections follow. The in-process speaker starts only with `--bgp-enabled`, but the section is read and checked at start either way (keys, peer timers and `vrf_bindings`), and the whole file is read at start, so a change applies at the next start. What each protocol does with the values is in [srv6_bgp.md](srv6_bgp.md).

### `bgp.global.*`

The speaker's own identity and the switches for what it originates.

| Key | Type | Default | Description |
|---|---|---|---|
| `local_asn` | uint32 | — | The AS this node announces |
| `router_id` | string | — | BGP Identifier, an IPv4 address. Required when BGP is enabled: the speaker refuses to start without a valid one |
| `listen_port` | int32 | `-1` | TCP port for inbound sessions. `-1` opens no listener, so the daemon coexists with a host BGP daemon and only dials out; `0` is 179. The listener opens after the configured peers are added |
| `source_locator` | string | — | Locator whose base supplies the outer source for BGP-installed SRv6 headends. The prober uses this base only when `next_hop` is unset. Routes received before registration are written when the locator is registered |
| `auto_advertise` | bool | `false` | Advertise the VRF-local prefixes that a binding's `redistribute` selects, without a `BgpRouteService` call |
| `evpn_auto_advertise` | bool | `false` | Advertise locally learned bridge MACs (RT2), the RT3 of a bridge domain, and the RT4 of each locally attached Ethernet Segment that has an `rd`, without an RPC |
| `next_hop` | string | — | IPv6 next hop on the routes the exporters originate, except the EVPN RT4, which names the Ethernet Segment's `local_pe_src_addr` so that every PE orders the DF candidates the same way. It is this PE's own address, on a local interface. Required when `auto_advertise` is on: the exporter refuses to start without a routable IPv6 address. Without one a bridge domain cannot be enabled for EVPN auto-advertise either, though at boot that failure is logged and the rest of the node starts. IPv4, `::`, loopback, link-local and multicast are refused, and it must not be a locator base |
| `underlay_redistribute` | list of strings | empty | Protocols whose main-table IPv6 prefixes are advertised as IPv6 unicast: `connected` (kernel routes) and `static` (`RTPROT_STATIC` only; an unqualified `ip route add` uses `RTPROT_BOOT` and is not advertised). Empty means no underlay advertisement. Applied only with `auto_advertise` |
| `underlay_max_prefixes` | uint32 | `0` | Cap on the underlay prefixes advertised. 0 means unlimited |
| `sr_policy_max_policies` | uint32 | `0` | Cap on the local SR Policies `SrPolicyService` holds. 0 means unlimited; a create past it fails with a message naming this key |
| `mup_max_routes` | uint32 | `0` | Cap on the local MUP routes `MupService` originates. 0 means unlimited; a create past it fails with a message naming this key |
| `mup_default_allow` | bool | `false` | Allow T1ST and T2ST routes that match no import RT to enter the global VRF |
| `opaque_families[]` | list | empty | Plugin-defined MP-BGP families, registered before the session starts (below) |

Vinbero filters T1ST and T2ST separately for `mup_ipv4` and `mup_ipv6`.
The filter applies only if at least one binding has an RT for that family, even an export-only RT.
An empty family block such as `mup_ipv4: {}` contributes no RT.
If no import RT matches, the route goes to the global VRF when the family has no RTs or `mup_default_allow` is `true`.
Otherwise Vinbero drops the unmatched route.
ISD and DSD bypass this filter.

Other PEs learn the MACs behind this PE in End.DT2 only if `source_locator` and the `default_locator` of each EVPN binding have the same base.
With different bases vinberod logs a warning and still advertises.
MACs that this PE advertises in RT2 still reach the FDBs of the other PEs. They do not learn the MACs that it does not advertise, and flood unicast to those.

```yaml
bgp:
  global:
    local_asn: 65000
    router_id: 10.0.0.1
    listen_port: 179
    source_locator: LOC1
    auto_advertise: true
    evpn_auto_advertise: true
    next_hop: "2001:db8::1"
```

With `auto_advertise`, a binding without `redistribute` is receive-only for the VRF's own prefixes (VPN and RT5), and one with it advertises the prefixes of the listed protocols ([srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal)). This does not stop EVPN auto-advertise: with `evpn_auto_advertise`, a binding with an EVPN export RT advertises its bridge domain's RT2 and RT3, and each locally attached Ethernet Segment with an `rd` advertises its RT4.

### `bgp.global.opaque_families[]`

A family whose NLRI a control-plane plugin defines. It is registered with GoBGP before the session starts, so `families` lists, a policy statement's `conditions.families` and the graceful restart keys can name it, and a `vrf_bindings` entry can when the family carries an RD.

The name `ls` is reserved for BGP-LS. If an older configuration uses it for an opaque family, `vinberod` with BGP disabled skips that declaration and logs one warning. Rename the family and update its references before enabling BGP, or the daemon will refuse to start.

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | — | The name used in `families` and in status. Required, and not one of the built-in family names |
| `afi` / `safi` | uint16 / uint8 | — | AFI and SAFI. Both non-zero, and not a pair a built-in family uses |
| `fixed_len` | int | `0` | Bytes of the NLRI. 0 means length-delimited |
| `header_before_len` | int | `0` | Bytes before the length field |
| `length_field_len` | int | `0` | Bytes of the length field: 1 or 2 when `fixed_len` is 0, and not allowed with a `fixed_len` |
| `key_bytes` | int | `0` | Bytes of the NLRI that are its key; see below |
| `has_rd` / `rd_offset` | bool / int | `false` / `0` | The NLRI carries an RD at this byte offset (0..248) |

An NLRI is at most 256 bytes. A spec that breaks one of these rules stops the start.

For fixed framing, set `fixed_len` and omit `header_before_len` and `length_field_len`.
The key consists of the first `key_bytes` bytes of the NLRI.
`key_bytes` cannot exceed `fixed_len`.
Zero selects the whole NLRI.

For length-delimited framing (`fixed_len: 0`), `key_bytes: 0` also selects the whole NLRI.
A nonzero `key_bytes` must be at least `header_before_len + length_field_len` and greater than `length_field_len`.
Vinbero takes that many bytes from the start of the NLRI and removes the length field to form the key.
With no header and a one-byte length, `key_bytes: 1` would leave an empty key and is rejected.
For `[2,44,45]`, `key_bytes: 2` selects `44`.

With `has_rd: true`, all eight RD bytes must fit in the selected key in either format.
The RD cannot overlap the length field.

### `bgp.peers[]`

One entry per neighbor. Exactly one of `neighbor` and `neighbor_interface` is set. The Hold Time and KEEPALIVE interval are described in the next section.

| Key | Type | Default | Description |
|---|---|---|---|
| `neighbor` | string | — | The neighbor's IP address |
| `neighbor_interface` | string | — | Unnumbered peering with the link-local neighbor on this interface (below). At most 15 printable ASCII characters, without space, `/` or `%` |
| `peer_group` | string | — | A `bgp.peer_groups[]` entry this peer takes settings from |
| `peer_asn` | uint32 | — | The neighbor's AS |
| `description` | string | — | Free text shown in the peer's status |
| `local_address` | string | — | Source address of the session |
| `remote_port` | uint32 | `0` (179) | The neighbor's TCP port. 0..65535, 0 means 179 |
| `families` | list of strings | empty | Families negotiated: `vpnv4`, `vpnv6`, `ipv4_unicast`, `ipv6_unicast`, `sr_policy_ipv6`, `evpn`, `mup_ipv4`, `mup_ipv6`, `ls`, and the names of `bgp.global.opaque_families`. Empty takes the peer group's list, else the unicast family of the neighbor's address (both for an unnumbered peer) |
| `passive` | bool | `false` | Do not dial out; accept the neighbor's connection only |
| `connect_retry_sec` | uint32 | `5` | ConnectRetry timer |
| `add_paths_receive` | bool | `false` | Negotiate ADD-PATH receive (RFC 7911), so the neighbor may send several paths for one prefix |
| `ebgp_multihop` | uint32 | `0` | TTL of a multihop eBGP session (0..255). 0 leaves it single-hop |
| `admin_down` | bool | `false` | Configure the peer without starting its session |
| `auth.*` | block | — | TCP-MD5 or TCP-AO (below) |
| `bfd.*` | block | — | BFD (below) |

An unnumbered peer whose link is not ready at start waits as pending rather than stopping the start; see the section after the timers.

To receive BGP-LS (AFI 16388, SAFI 71), set `families: [ls]` on a dedicated peer or add `ls` to the peer's existing list.
The peer can also inherit `ls` from a peer group.
The default unicast families never enable LS.
The plugin only reads LS routes. GoBGP can advertise learned routes to other eligible LS peers.
To prevent this, apply an export policy with `conditions.families: [ls]` and `actions.disposition: reject` before any matching accept rule.
For [plugin delivery](cplane-plugin.md#bgp-ls-topology-input), set the peer grant and `max_paths` in the input policy.
For 1,000 nodes and about 8,000 paths, allow at least 16,384 paths.
The read-only example consumes no SR Policy entries.

### `bgp.peers[]` timers

| Key | Type | Default | Description |
|---|---|---|---|
| `hold_time_sec` | uint32 | `90` | Hold Time offered in OPEN. From 3 to 65535. 0 is the same as omitting it |
| `keepalive_sec` | uint32 | one third of `hold_time_sec` (fractions of a second truncated) | KEEPALIVE interval when the session's Hold Time is `hold_time_sec`. Must be smaller than `hold_time_sec`. 0 is the same as omitting it |

The Hold Time is the smaller of the values the two ends offer in OPEN. On a session where the peer offered 0, KEEPALIVEs are not sent periodically. When the peer offers a shorter Hold Time, KEEPALIVEs are sent at one third of it, regardless of `keepalive_sec`. If you shorten only `hold_time_sec`, an omitted `keepalive_sec` also becomes one third of it, truncated to whole seconds, so `hold_time_sec: 5` gives 1 second. Earlier versions set an omitted `keepalive_sec` to 30 seconds and did not check ranges. As a result, a session with only `hold_time_sec: 9` written, where the peer offered a longer Hold Time, was torn down by the peer when UPDATEs paused for 9 seconds, and a `hold_time_sec` above 65535 was truncated in OPEN. From this version on, out-of-range values and a `keepalive_sec` equal to or greater than `hold_time_sec` stop loading.

### `bgp.peers[].neighbor_interface`

A peer with `neighbor_interface` instead of `neighbor` (an unnumbered peer) peers with the IPv6 link-local neighbour on that interface. The peer's address comes from the Linux neighbour table, so this works only on the point-to-point links GoBGP supports.

A peer whose neighbor cannot be determined does not stop the start: it waits as pending and is added once its neighbor is known. This is the case when:

- the interface is missing or down, or has no link-local address or neighbour entry yet;
- the interface has two or more link-local neighbour entries that are not FAILED. This happens when the peer is replaced while vinberod is stopped and the old entry stays STALE, or when the peer uses two link-local addresses. `ip -6 neigh flush dev <interface>` removes the old entry.

A pending peer appears below the table of `vinbero bgp peer get` and `list` as a line `pending <interface>: <reason>` (`BgpPeerStatus.pending_reason` over Connect RPC). The log gets a warning when the peer becomes pending and when the reason of an error that stays changes, and at no other time. While the link is not ready, the peer is tried every 0.5 seconds. For an error that stays (two or more neighbour entries, an MD5 secret that cannot be read, a TCP-AO keychain or send_id that GoBGP does not have), each try doubles the wait, up to 30 seconds. A change of the settings of the peer or its peer group, and `vinbero bgp peer reset --neighbor <interface>` (a hard reset) try it again at once. When the cause is fixed outside the peer (the old neighbour entry flushed, the secret readable again), this reset tries it again without waiting.

A change to the settings of an unnumbered peer that was added, or to the peer group it belongs to, makes GoBGP look up the neighbor again. If the interface is down or has lost its carrier, the peer goes back to pending, the change is accepted, and the peer is added with the new settings once the link is back. If the session is Established and the link is up but only the neighbour entry is missing (just after a manual flush, or after a carrier loss shorter than the Hold Time), the peer is kept so that its session is not reset, and the change fails. The entry comes back when the next packet (a KEEPALIVE, for example) goes to the peer; the same change sent again after that succeeds.

Once vinberod is running, `vinbero bgp peer add` (PeerAdd) refuses a peer whose interface has two or more link-local neighbour entries, and the peer is not added. A configuration that is wrong without looking at the neighbour table (an MD5 secret that cannot be read, a peer group that does not exist) still stops the start, as before.

### `bgp.peers[].auth.*`

TCP-MD5 or TCP-AO for one session. Secrets are referenced, never written here.

| Key | Type | Default | Description |
|---|---|---|---|
| `mode` | string | `none` | `none`, `md5` (TCP-MD5) or `tcp_ao` (TCP-AO, RFC 5925) |
| `md5_password_ref` | string | — | Where the MD5 secret is: `file:/absolute/path` or `env:VAR_NAME`. A raw secret is refused |
| `tcp_ao_keychain` | string | — | Name of a `bgp.tcp_ao_keychains[]` entry. Required with `tcp_ao` |
| `tcp_ao_send_id` | uint32 | `0` | The key this peer sends with (0..255) |

Each mode takes only its own fields: `none` takes neither a secret nor a keychain, `md5` takes only `md5_password_ref`, and `tcp_ao` takes only the keychain and the send ID.
With MD5 or no authentication, vinberod warns about a nonzero `tcp_ao_send_id` and ignores it.
A peer cannot use a different authentication mode from its peer group when both name one (`md5` and `tcp_ao` conflict), and `mode: none` or no `auth` block does not turn the group's authentication off: the peer takes the group's mode and secret. A `tcp_ao` peer whose send ID is 0 conflicts with a group whose send ID is not 0. The secret is read before the session starts; one that cannot be read stops the start, while a peer that is already pending keeps waiting and retries with that reason. A `file:` secret must be an absolute path to a regular file whose value, after one trailing newline is removed, is at most 80 bytes; it must be owned by root or the daemon's user, with no symlink in the path and no group or other permission bits. Otherwise the start fails. The same rules apply to a keychain's `master_key_ref`. A `tcp_ao` peer's send ID, including the default 0, must name a key of its keychain.

### `bgp.peers[].bfd.*`

BFD for one session.

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `false` | Run BFD for this session |
| `min_tx_ms` / `min_rx_ms` | uint32 | `0` | Desired minimum transmit interval, and required minimum receive interval, in milliseconds (at most 4,294,967) |
| `multiplier` | uint32 | `0` | Detection multiplier (0..255) |
| `multihop` | bool | `false` | Multihop session |

With `enabled: true`, a zero `min_tx_ms`, `min_rx_ms` or `multiplier` takes the peer group's value when the member's group enables BFD and sets one, and otherwise GoBGP's default: 1000 ms, 1000 ms and 3. The range checks apply only when BFD is enabled.

### `bgp.peer_groups[]`

Settings shared by several peers. A peer that names a group takes the group's settings for the fields it leaves out.

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | — | Required, and unique. At most 128 bytes, without `/`, white space or control characters |
| `peer_asn` | uint32 | — | The members' AS |
| `description` | string | — | Free text kept on the peer group and returned by `PeerGroupList` (`vinbero bgp peer-group list --json`). It is not copied to the members, whose status shows their own `description` |
| `local_address` | string | — | Source address of the members' sessions |
| `hold_time_sec` | uint32 | `90` | 3..65535 |
| `keepalive_sec` | uint32 | a third of `hold_time_sec` | Must be smaller than it |
| `connect_retry_sec` | uint32 | `5` | ConnectRetry timer |
| `families` | list of strings | empty | Families negotiated, as in a peer |
| `ebgp_multihop` | uint32 | `0` | TTL of a multihop eBGP session (0..255) |
| `add_paths_receive` | bool | `false` | Negotiate ADD-PATH receive |
| `passive` | bool | `false` | The members do not dial out |
| `auth.*` / `bfd.*` | block | — | As in a peer |
| `import_policies` / `export_policies` | list of strings | empty | Policies applied to the members' sessions, in order. A per-peer assignment replaces these for that neighbor and direction (`bgp.policy_assignments[]`) |
| `default_import_action` / `default_export_action` | string | empty | `accept` or `reject` for a route no policy matched; empty leaves it |

If a member omits `hold_time_sec` or sets it to 0, it inherits the group timer and cannot set `keepalive_sec` alone.
With its own nonzero `hold_time_sec`, the member can set `keepalive_sec` or leave it at one third of that time.

A static peer inherits each of `passive`, `ebgp_multihop` and `add_paths_receive` that it omits, even with its own `families`.
Dynamic neighbors remain passive.

**Upgrading YAML peers.** A peer with `passive: false` now dials out.
A peer with `ebgp_multihop: 0` now uses a single hop.
To keep inheriting the group's settings, remove the keys named in the startup warning from the peer.
If the group enables ADD-PATH receive, a peer with its own `families` now inherits it too.
To keep it off, set `add_paths_receive: false` on the peer.
Saved runtime peers with their own families retain their previous ADD-PATH setting on upgrade.

**Before downgrading**, stop vinberod and back up `state.json`.
The previous version rejects `passive_set`, `ebgp_multihop_set` and `add_paths_receive_set` in `runtime_bgp_peers`.
Remove those keys from the saved peers and check the affected peers' settings before restarting.

### `bgp.dynamic_neighbors[]`

Admit inbound sessions from a range without configuring each neighbor.

| Key | Type | Default | Description |
|---|---|---|---|
| `prefix` | string | — | Source range whose connections are admitted, as a CIDR. IPv4-mapped IPv6 is refused |
| `peer_group` | string | — | Group applied to the admitted peers. Required |
| `max_dynamic_peers` | uint32 | `64` | Most sessions admitted from the range (0 gives 64; at most 4096) |
| `allow_open_import` | bool | `false` | Admit peers whose group has no import policy |

The group must have `import_policies`, `default_import_action: reject`, or this entry must set `allow_open_import: true`; a group with `tcp_ao` cannot serve dynamic neighbors. Two entries whose prefixes are the same after masking stop the start.

### `bgp.tcp_ao_keychains[]`

Keys for TCP-AO, named by a peer's `auth.tcp_ao_keychain`.

| Key | Type | Description |
|---|---|---|
| `name` | string | Required, and unique |
| `keys[].send_id` / `keys[].receive_id` | uint32 | Key IDs for sending and receiving (0..255), each unique within the keychain |
| `keys[].algorithm` | string | `hmac-sha-1-96`, `aes-128-cmac-96`, `hmac-sha-256-96` or `hmac-sha-256-128` |
| `keys[].master_key_ref` | string | `file:/absolute/path` or `env:VAR_NAME` |
| `keys[].exclude_tcp_options` | bool | Do not cover the TCP options |

A keychain needs at least one key.

### `bgp.defined_sets[]`

Named sets that a policy matches against. At run time the same objects are written with `BgpDefinedSetPut` ([bgp_policy.proto](../../../proto/vinbero/v1/bgp_policy.proto)). A set declared here cannot be put or deleted through the RPC: it returns `FailedPrecondition`, so edit the file and restart.

| Key | Type | Description |
|---|---|---|
| `type` | string | `prefix`, `neighbor`, `as_path`, `community`, `ext_community` or `large_community` |
| `name` | string | Required, at most 128 bytes, and without a `/`, white space or control characters |
| `list` | list of strings | The members, for every type but `prefix` |
| `prefixes[].cidr` | string | A `prefix` set's entries, one family per set |
| `prefixes[].mask_length_min` / `mask_length_max` | uint32 | Accepted mask lengths. The set fails to load unless the prefix length P satisfies P ≤ min ≤ max ≤ 32 (IPv4) or 128 (IPv6); see below |

A `prefix` set takes `prefixes` and no `list`; every set needs at least one entry, a `prefix` set in `prefixes` and the others in `list`. A set whose type and name are both the same as another stops the start.

Both mask lengths left out means the prefix's own length; `mask_length_min` alone left out means the prefix length; `mask_length_max` alone left out means the family width. The check runs when the configuration loads, so a /24 with `mask_length_max: 33` fails even with BGP off.

### `bgp.policies[]`

A route policy: an ordered list of statements, each with conditions and actions. At run time the same object is written with `BgpPolicyPut`. A policy declared here cannot be put or deleted through the RPC: it returns `FailedPrecondition`, so edit the file and restart.

| Key | Type | Description |
|---|---|---|
| `name` | string | Required and unique, with the same character rules as a set name |
| `statements[].name` | string | Required, and unique in the policy. At most 128 bytes, without `/`, white space or control characters |
| `statements[].conditions.*_set` | block | `prefix_set`, `neighbor_set`, `as_path_set`, `community_set`, `ext_community_set`, `large_community_set`; each is `{name, option}` with `option` `any` (default), `all` (not for the two that match an address) or `invert` |
| `statements[].conditions.as_path_length` | block | `{op, value}` with `op` `eq`, `ge` or `le` |
| `statements[].conditions.families` | list | Apply only to these families |
| `statements[].actions.disposition` | string | `accept` or `reject`; empty leaves the route to the next statement |
| `statements[].actions.local_pref` | uint32 | LOCAL_PREF to set (1..4,294,967,295; 0 is refused) |
| `statements[].actions.med` | block | `{op, value}` with `op` `set` (0..4,294,967,295) or `add` (a non-zero delta within ±4,294,967,295) |
| `statements[].actions.as_prepend` | block | `{asn, repeat}` with `repeat` 1..32 |
| `statements[].actions.community` / `ext_community` / `large_community` | block | `{op, values}` with `op` `add`, `remove` or `replace`. `values` must not be empty; `remove` takes regular expressions, while `add` and `replace` take exact values |
| `statements[].actions.next_hop` | string | `self` or an unzoned unicast IP address to set as the next hop |

A policy that names a set which does not exist stops the start, as does a duplicate policy name.

### `bgp.policy_assignments[]`

Which policies a session or the whole speaker applies, and in which direction. At run time the same object is written with `BgpPolicyAssignmentSet`. An assignment declared here cannot be set or deleted through the RPC: it returns `FailedPrecondition`, so edit the file and restart.

| Key | Type | Description |
|---|---|---|
| `target` | string | `global`, or the neighbor's IP address. An address with a zone, such as a link-local `%interface`, is refused |
| `direction` | string | `import` or `export` |
| `policies` | list of strings | Policies applied in order; each must exist and appear once |
| `default_action` | string | Required: `accept` or `reject` for a route no policy matched |

Two assignments for the same target and direction prevent startup.
A peer's assignment replaces the group's policy list for that direction.
Repeat any group policies the peer should keep.
Only an empty list (`policies: []`) leaves every decision to `default_action`.

### `bgp.vrf_bindings[]`

Creates the bindings between VRFs and route targets before the BGP sessions start receiving routes. A VRF has one binding, which lists every family it uses in one `families` map.

| Key | Type | Default | Description |
|---|---|---|---|
| `vrf_name` | string | — | The VRF the binding belongs to. Required, and unique in the file |
| `rd` | string | — | Route distinguisher for the routes auto-advertise originates. Required for auto-advertise; a receive-only binding may leave it out |
| `default_locator` | string | — | Locator that mints the VRF's service SIDs. Required for auto-advertise unless `endpoint_behavior` names a plugin's SID, and for EVPN auto-advertise; a receive-only binding may leave it out. For End.DT2 learning, match the base of `bgp.global.source_locator` |
| `families.<name>.route_targets[].rt` | string | — | A route target of that family. `<name>` is `vpnv4`, `vpnv6`, `evpn`, `mup_ipv4`, `mup_ipv6` or an opaque family that carries an RD |
| `families.<name>.route_targets[].direction` | string | both | `import`, `export` or `both`; empty means `both` |
| `import_rts` / `export_rts` | list of strings | empty | The legacy flat form. It expands to `vpnv4` and `vpnv6` only, so an EVPN binding needs `families`. Cannot be combined with `families` |
| `redistribute` | list of strings | empty | Protocols of this VRF's own prefixes that auto-advertise originates: `connected` and `static`. Routes Vinbero installed itself are never re-advertised. RT5 needs this list too |
| `max_prefixes` | uint32 | `0` | Cap on the prefixes auto-advertise originates for this VRF, and separately on the RT2 advertisements of its bridge domain. 0 means unlimited in both. A MAC-only route and a MAC+IP route each take one place, and VPN and RT5 prefixes share one count |
| `mup_gtp4_source_prefix` | string | empty | IPv6 prefix, at most /96, whose bits precede the session's IPv4 anchor in the outer source of a MUP GTP4 downlink (RFC 9433 §6.6). Requires `rd` |
| `endpoint_behavior` | uint32 | `0` | `0`: the built-in End.DT4/End.DT6 on service SIDs from `default_locator`. Otherwise a codepoint in 0x8000–0xFFFE that a control-plane plugin claims; nothing is advertised until the plugin holds the SID |
| `evpn_rt5.enabled` | bool | `false` | Advertise this VRF's prefixes as EVPN RT5. Requires `auto_advertise`, a nonempty `redistribute` list and an EVPN export RT on this binding. Without the EVPN RT no RT5 is sent, but the VPNv4 and VPNv6 routes still go out with the export RTs of their own families. Incompatible with `endpoint_behavior` |
| `evpn_rt5.use_dt46` | bool | `false` | Advertise them with the VRF's End.DT46 SID instead of its End.DT4/End.DT6 |
| `evpn_rt5.router_mac` | string | — | The Router's MAC carried in the RT5: a 48-bit MAC address |

An entry whose `vrf_name` is empty, or two entries for the same `vrf_name`, stop loading even when BGP is not enabled: the second entry would replace the first, and the first entry's route targets would be lost without a warning. A route target, an RD, a family name, a direction or an `endpoint_behavior` outside these rules also stops loading.

### `bgp.locators[]`

Registers SRv6 locators at startup, before the BGP sessions start, so that auto-advertise finds the `default_locator` of each binding. The keys are those of `vinbero locator create` (`LocatorCreate`).

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | — | Locator name |
| `prefix` | string | — | IPv6 prefix, block + node bits long |
| `block_len` / `node_len` / `function_len` / `argument_len` | uint8 | — | Bit lengths of the SID structure |
| `behavior` | string | `classic` | `classic`, `usid` or `replace_csid` |
| `function_auto_start` / `function_auto_end` | uint32 | the default of `behavior` (below) | Inclusive bounds of the functions handed out automatically. 0 and 0 mean no automatic allocation. Otherwise, when one bound is written, a bound not written or written as 0 is 16 or 65534, on a `usid` locator too |

With neither bound written, a `usid` locator takes the LIB band 0xE000–0xFDFF (0xE0000000–0xFDFFFFFF with a 32-bit function), whose functions cannot equal a node C-SID numbered below 0xE000, and `classic` and `replace_csid` take 16–65534, ending below the largest value of a function narrower than 16 bits ([usid.md](usid.md#automatic-function-range-gib--lib)). The band holds 7,680 functions. A node that needs more writes both bounds, for example:

```yaml
bgp:
  locators:
    - name: LOC1
      prefix: "fc00:0:b002::/48"
      block_len: 32
      node_len: 16
      function_len: 16
      behavior: usid
      function_auto_start: 0xe000
      function_auto_end: 0xfffe
```

Write both. A bound left out while the other is written reads as 16 or 65534, on a `usid` locator too: `function_auto_end: 0xfffe` alone gives 16–65534, the earlier range, whose functions can equal node C-SIDs of the block. The range above also covers 0xFE00 and up, which the default leaves for functions pinned by hand.

When the range is full, an automatic allocation fails with an error that names the locator, its range and these two keys, and asks for both.

Upgrade note: earlier versions gave a locator without these keys 16–65534. A `usid` locator without them now hands out new functions from 0xE000, while the service SIDs an earlier version allocated keep their values at the first start (graceful restart and `service_sids` in the state file), so their routes are not withdrawn. Earlier versions read a 0 written for these keys as unwritten, so `0` and `0` gave 16–65534; they now mean no automatic allocation, while a 0 written for one key still reads as 16 or 65534. Write `function_auto_start: 16` and `function_auto_end: 65534` to keep the earlier range; the log then warns at each start that a function below the LIB band is in use, and also when the range holds the node C-SID of a uSID locator of the block. On a `usid` locator without these keys, a function of 0xE000–0xFDFF pinned by hand can now meet one handed out automatically: the automatic SIDs, such as the service SIDs made at start, take 0xE000 and up first, so a pinned function registered after them fails as already in use. Pin functions from 0xFE00 up, which the default leaves free ([usid.md](usid.md#upgrade-from-an-earlier-version)).

### `vrfs.*`

Declares VRF objects at boot (see [vrf.md](vrf.md) for the design). Runtime changes go through `vinbero vrf` / `VrfService`, and this section is additive. Removing an entry does not remove a kernel device that was already created; delete it explicitly with `vinbero vrf delete`.

| Key | Type | Description |
|---|---|---|
| `vrfs.default_deny` | bool | Drop packets from ingress ACs that are not classified into any VRF (global default-deny) |
| `vrfs.deny_action` | string | Action under default-deny: `drop` (default) or `pass` |
| `vrfs.entries[].name` | string | VRF name. The reserved name `global` maps to vrf_id 0 (underlay); it can have ACs but not a kernel device |
| `vrfs.entries[].table_id` | uint32 | A non-zero value creates a kernel VRF device (an existing device is adopted). The FIB lookup target of End.DT4/DT6/DT46. The kernel-reserved 253 (default), 254 (main) and 255 (local) cannot be used; specifying one stops startup ([vrf.md](vrf.md#kernel-device-facet)) |
| `vrfs.entries[].members` | []string | Interfaces to enslave to the device. Requires `table_id` |
| `vrfs.entries[].enable_l3mdev_rule` | bool | Omitted: while the VRF has ACs, add the l3mdev ip rule at prio 1000 if it is missing. `true`: also add it when the device is created or adopted. `false`: do not add it, and log a warning while the VRF has ACs. Requires `table_id` ([vrf.md](vrf.md#l3mdev-rule)) |
| `vrfs.entries[].no_unreachable_default` | bool | Do not add the IPv4 / IPv6 `unreachable default` to the device's table. By default (false) it is added, so destinations not in the table stop there instead of going on to the main table. The value is applied at startup, taking precedence over the recorded state, and a changed value takes effect at the next startup (opting out removes the routes Vinbero added). Requires `table_id` |
| `vrfs.entries[].acs[].interface` | string | Ingress interface to classify into this VRF |
| `vrfs.entries[].acs[].vlan` | uint16 | VLAN ID (0 = untagged) |
| `vrfs.entries[].bridge.name` | string | Name of the L2 facet's bridge device. Delivery target of End.DT2/DT2M |
| `vrfs.entries[].bridge.bd_id` | uint16 | Bridge Domain ID (1..65535). This facet is the only source of the EVPN bridge domain; EVPN routes received by the same VRF's binding are installed into this bd |
| `vrfs.entries[].bridge.members` | []string | Interfaces to enslave to the bridge |
| `vrfs.entries[].irb.l3_vrf` | string | VRF whose kernel device the gateway routes into. The entry's own VRF by default; it must exist with a `table_id`, and cannot be `global` |
| `vrfs.entries[].irb.anycast_mac` | string | Required gateway MAC: 48 bits, unicast, non-zero |
| `vrfs.entries[].irb.anycast_ipv4` / `anycast_ipv6` | string | Gateway address as a CIDR. At least one of the two is required. The prefix length is 1..32 for IPv4 and 1..128 for IPv6 that is not IPv4-mapped, so `/0` is refused. An unspecified, loopback, link-local or multicast address is refused; for IPv4, so are the network and broadcast address of a prefix up to /30 and the limited broadcast 255.255.255.255 |
| `vrfs.entries[].irb.mode` | string | `symmetric` (default) or `asymmetric` EVPN IRB |
| `vrfs.entries[].irb.arp_nd_suppression` | bool | Fill the gateway's neighbour table from received RT2 MAC+IP routes, so traffic to a remote host is sent to its MAC. Always on with `asymmetric` |

```yaml
vrfs:
  default_deny: false
  entries:
    - name: vrf-cust          # both facets: kernel device + ingress classification
      table_id: 100
      enable_l3mdev_rule: true
      acs:
        - interface: eth1
          vlan: 100
    - name: vpn-a             # deviceless (ingress classification only, e.g. MUP gateway)
      acs:
        - interface: eth2
```

If you enable default_deny, be sure to map the interfaces that the underlay and the control plane use to some VRF as well, usually `global`. Unclassified ACs are dropped, so if you forget, BGP/NDP traffic to the host stops getting through.

An `irb` needs a `bridge` facet on the same entry with a `bd_id` of 1..65535, and two entries with the same `bd_id` and `anycast_mac` are refused. The gateway is attached at start after every VRF device and bridge exists, so the order of the entries does not matter, and removing the entry does not detach it (`vinbero vrf irb-detach`). A bridge that cannot carry a gateway, such as a CNI L2 network's or one with IPv6 off when the gateway has an `anycast_ipv6`, is logged and the rest of the node still starts; a gateway with only an IPv4 address attaches to a bridge with IPv6 off. A bridge domain with an IRB gateway runs its BUM in tc mode even when it is set to xdp ([bum_mode.md](bum_mode.md#bridge-features-lost-in-xdp-mode)).

### `prober.*`

Configures the SRv6 liveness prober for ECMP path groups. When enabled, it sends an ICMPv6 echo self-probe for each group member and masks paths that stop answering in `ecmp_live_map`. It requires the BGP applier (`--bgp-enabled`) and a probe source this node owns: `bgp.global.next_hop` when it is set, otherwise the base of `bgp.global.source_locator`. The address must be assigned to an interface, because the echo replies come back to it without SRv6. If a condition is not met, vinberod logs a warning and starts with the prober off. See the prober section of ecmp.md for details.

| Key | Type | Default | Description |
|---|---|---|---|
| `enable` | bool | `false` | Start the prober |
| `interval_ms` | uint32 | `100` | Interval between the probes of one path; 0 means 100 |
| `multiplier` | uint32 | `3` | Consecutive unanswered probes that mark a path down, and answered ones that mark it up; 0 means 3 |

```yaml
prober:
  enable: true
  interval_ms: 100   # per-path probe interval (default 100)
  multiplier: 3      # consecutive results needed to decide down/up (default 3)
```

## Minimal example

```yaml
internal:
  devices:
    - eth0
    - eth1
  bpf:
    device_mode: driver
  server:
    bind: "0.0.0.0:8080"
  logger:
    level: info

settings:
  enable_stats: true
  entries:
    sid_function:
      capacity: 1024
```

## Demo / development example

For a veth + netns environment, as in `sdk/examples/plugin-counter/vinbero_config.yaml`:

```yaml
internal:
  devices:
    - plgcnt-rt2rt1
    - plgcnt-rt2rt3
  bpf:
    device_mode: generic          # veth does not support native XDP
  server:
    bind: "127.0.0.1:8082"
  logger:
    level: debug
    format: text
    add_caller: true

settings:
  enable_stats: true
  entries:
    sid_function:
      capacity: 1024
    headendv4:
      capacity: 1024
    headendv6:
      capacity: 1024
```

## Starting vinberod

```bash
sudo ./out/bin/vinberod -c vinbero.yml
```

vinberod takes no positional arguments. If there are extra words other than flags, it does not start and exits with an error. Flags after an extra word are not read, so if it started anyway, `vinberod --bgp-enabled false -c vinbero.yml` would enable BGP and use the configuration at the default path. Join the value of a boolean flag with `=`, as in `--bgp-enabled=false`. `help`, `--help` and `--version` only print and exit without starting the daemon.

Earlier versions started with the wrong configuration even when there were extra words. If a unit file or startup script still has extra words, the daemon no longer starts from this version on. Remove the word the error names, and if it is the value of a boolean flag, join it with `=`. Removing only `false` from `--bgp-enabled false` enables BGP.

Dynamic configuration that is not written in the YAML, such as SID functions, Headend, Bridge, VRF, FDB and plugins, is pushed to the daemon with the [`vinbero` CLI](getting_started.md) or over Connect RPC.
