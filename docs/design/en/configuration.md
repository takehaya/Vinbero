# Configuration (`vinbero.yml`)

The Vinbero daemon (`vinberod`) reads its configuration from a single YAML file, given with `-c <path>` and by default `/etc/vinbero/vinbero.yaml`. Runtime state such as SIDs, headends and the FDB is meant to be pushed through the API or CLI, so the YAML holds only the values you want fixed at startup.

## File structure

List the interfaces for XDP attachment at startup in `internal.devices`.
For a node with just `eth0`, start with this file.

```yaml
internal:
  devices: [eth0]
```

Omit `devices` to attach interfaces later with `vinbero device attach`.
`internal` also sets BPF options, the API listen address, and logging.
Use `settings` for runtime behavior and map capacities, `vrfs` for startup VRF definitions, and `prober` for ECMP path group liveness monitoring.
The in-process `bgp` speaker starts only with `--bgp-enabled`, but `vinberod` always validates keys, peer timers, and `vrf_bindings` at startup.

Unknown keys, type mismatches, empty list items, fractional values in integer fields, duplicate keys, and trailing non-empty YAML documents stop startup and print the offending line number and error.
Records in [`settings.empty_plugin_slots`](#settingsempty_plugin_slots) are checked individually. The daemon warns and skips an invalid record.
Only top-level keys starting with `x-` are skipped, so you can use them to define YAML anchors referenced later in the file.

```yaml
x-uplink: &uplink {interface: eth1}
vrfs:
  entries:
    - name: vrf-a
      acs: [*uplink]
```

## All fields

### `internal.devices`

An array of interface names to attach XDP and TCX eBPF programs to at startup. Interfaces created after startup can be added dynamically with `vinbero device attach`; see [device_attach.md](device_attach.md) for how it works and its constraints.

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
| `fib_lookup_tbid` | string | `auto` | How the outer route of an encap is looked up for packets from a tenant VRF AC. With `auto`, if the kernel's `bpf_fib_lookup` accepts `BPF_FIB_LOOKUP_TBID`, the main table is looked up directly and the VRF table is closed with an unreachable default. `off` looks up through the ingress interface, as on older kernels, and leaves the VRF table open; see [vrf.md](vrf.md#outer-route-of-an-encap) |
| `fib_lookup_global` | string | `rules` | How FIB lookups are done for the global VRF, where `vrf_id` is 0. `rules` always uses the kernel's full lookup through ip rules. With `auto`, `vinberod` watches netns ip rules, the local table, the IPv4 default table, and VRF tables, using a direct lookup per family only while it matches the full lookup result. Falls back to `rules` when `fib_lookup_tbid` is unavailable; see [vrf.md](vrf.md#direct-lookup-in-the-global-vrf-fib_lookup_global) |

```yaml
internal:
  bpf:
    device_mode: generic       # use generic for veth / netns tests
```

`verifier_log_level` is disabled by default. The log is generated for each program, so enabling it makes loading noticeably slower. When verification fails, cilium/ebpf retries with a branch-level log even if you set nothing, so you normally do not need to touch it. The setting only changes how detailed the log attached to the failure error is; 2 makes it per instruction. Logs for programs that load successfully are not printed.

When to use each `device_mode`:
- `generic`: generic mode for development and testing on NICs and veth pairs.
  Connect test PEs through a bridge.
  With the default [`bum_mode`](bum_mode.md) of `tc`, tc redirects copies of BUM frames to the uplink.
  On a direct veth pair, the peer's generic XDP skips these redirected frames, so flooding fails.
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

Check liveness with `GET http://127.0.0.1:8080/health`.
Expect `200 OK`.
Scrape `/metrics` at the same address.
See [HTTP limits and metrics](#http-limits-and-metrics).

### `internal.logger.*`

| Key | Type | Default | Description |
|---|---|---|---|
| `level` | enum | `info` | `debug` / `info` / `warn` / `error` |
| `format` | enum | `text` | `text` / `json`. Both carry the level and logger name, emitted as `level` and `logger` in JSON. JSON also includes a `stacktrace` field from `error` upward; text entries are single-line without stack traces. Any other value falls back to `text` and logs a warning regardless of `level` |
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

Set `enable_stats: true` to count actions (`stats_map`) and slot invocations (`slot_stats_*`).
Vinberod sets `const volatile enable_stats` at BPF load time.
With the default `false`, the verifier eliminates the counter writes, so they cost nothing per packet.

```yaml
settings:
  enable_stats: true
```

Without it, `vinbero stats show` and `stats slot show` return all zeros. For what each counter means, how to narrow down a problem, and per-packet tracing with `bpf-ninja`, see [troubleshooting.md](troubleshooting.md).

### `settings.empty_plugin_slots`

```yaml
settings:
  empty_plugin_slots:
    - {map_type: endpoint, slot: 32, action: drop}
    - {map_type: headend_v4, slot: 16, action: linux}
    - {map_type: headend_v6, slot: 16, action: auto}
```

At startup, `vinberod` reads one action per program array and slot. It applies to every VRF sharing the slot and survives plugin removal. Use slots 32–63 for `endpoint` and 16–31 for each of `headend_v4` and `headend_v6`. The first valid record for each pair wins. The daemon warns with the zero-based index of each invalid or duplicate record and skips it.
Leaving `empty_plugin_slots:` blank or setting it to `null` or `[]` keeps every slot on `auto` without a warning.

- `auto` (the default) checks the ingress port’s FIB for an initial SID or global L3 headend. It drops traffic the port would forward as received. Other packets continue to the headend stage after a SID or pass to Linux after a headend. Tenant L3 headends pass directly to Linux.
- `drop` skips the FIB lookup and drops the packet. With statistics enabled it increments `SLOT_EMPTY_DROP`.
- `linux` passes directly to Linux, skipping both the FIB lookup and any covering headend. Linux may forward without the tunnel, so the daemon warns once per slot at startup.

`auto` cannot see a VRF behind a VLAN device, bridge or macvlan. Choose `drop` or `linux` to make the decision independent of the port’s FIB. L2, IRB and handoffs to another local SID still drop on an empty slot. See [VRF routing](vrf.md).

Replace a live plugin by registering it again in the same slot without unregistering first.
Choose `drop` if the plugin must run, and choose `linux` only if every entry sharing the slot can safely use the host’s routes.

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

The pinned maps are the control maps listed in `pinnedControlMaps` in `pkg/bpf/bpf.go`: SIDs (`sid_function_map`, `sid_aux_map`), headends (`headend_v4_map`, `headend_v6_map`, `headend_l2_map`), the FDB and `bd_peer`, MUP F-TEID, `dx2v_map`, `sr_policy_map`, `sr_policy_lists_map`, ECMP groups and `service_ingress_map`, along with the corresponding owner maps where present. The Ethernet Segment maps `esi_map` and `esi_peer_map` (`pinnedRebuiltMaps`) are also pinned, though their contents survive only across a graceful restart and an incompatible pin is replaced rather than blocking startup; see [persistence.md](persistence.md#ethernet-segment). `stats`, `slot_stats`, `PROG_ARRAY`, `ecmp_live_map`, and similar runtime maps are not pinned, except that `settings.graceful_restart` pins `PROG_ARRAY` under a per-load name; see [persistence.md](persistence.md#attaching-the-xdp-program). For pin reuse rules including key sizes, see [persistence.md](persistence.md#pin-compatibility-conditions).

### `settings.graceful_restart.*`

This option keeps forwarding while vinberod restarts, whether the stop is planned or a crash. It pins the XDP / TC links so they stay attached while the daemon is down, and keeps forwarding on the routes learned over BGP until they are received again. It is disabled by default and needs `settings.pin_maps.enabled`; without it, loading the configuration fails. For how it works and what it covers, see [graceful restart in persistence.md](persistence.md#graceful-restart) and [graceful restart in srv6_bgp.md](srv6_bgp.md#graceful-restart). Data plane retention works even for a daemon that does not use BGP. If the tail-call tables of this load cannot be pinned, no link is pinned either: vinberod logs `graceful restart: the data plane detaches when vinberod stops`, and a stop of that run detaches the data plane.

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `false` | Enable graceful restart |
| `restart_time_sec` | uint32 | `120` | Restart Time sent to the peer in the BGP Graceful Restart Capability, from 1 to 4095 seconds. A restarted `vinberod` also uses it as the limit on how long it retains previous state while waiting for the peer's End-of-RIB |
| `families` | list of strings | all | Families that negotiate Graceful Restart: `vpnv4`, `vpnv6`, `evpn`, `sr_policy_ipv6`, `mup_ipv4`, `mup_ipv6`, `ipv4_unicast`, `ipv6_unicast` and the names of `bgp.global.opaque_families`. Without the key, all of them do. Add `ls` explicitly to include BGP-LS. With `enabled`, an unknown name fails loading the configuration |
| `long_lived.enabled` | bool | `false` | Negotiate Long-Lived Graceful Restart (RFC 9494) as well. Needs `enabled` |
| `long_lived.restart_time_sec` | uint32 | `3600` | Long-lived Stale Time sent to the peer (1..16777215 seconds): how long the peer keeps this node's routes, marked LLGR_STALE, after the Restart Time has run out |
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

With `long_lived` enabled, routes of a peer whose Restart Time expired are kept for the Long-lived Stale Time and re-delivered marked `LLGR_STALE`. For every built-in forwarding family (`vpnv4`, `vpnv6`, `ipv4_unicast`, `ipv6_unicast`, `sr_policy_ipv6`, `evpn`, `mup_ipv4`, `mup_ipv6`), the applier prefers a route without the mark over a stale one per RFC 9494 §4.4 and removes any stale route carrying `NO_LLGR`. For MUP, this also determines which RD's session owns an entry shared across multiple RDs; see [srv6_bgp.md](srv6_bgp.md#srv6-mup-mobile-user-plane).

If `passive: true` is set on a peer or inherited from its group, `vinberod` waits for the neighbor to reconnect after a restart. Some peers do not connect until the Restart Time has passed; see [graceful restart in srv6_bgp.md](srv6_bgp.md#graceful-restart).

### `settings.state_path`

Path to the JSON file that persists management state for bridges, VRFs, runtime-attached devices, and BGP bindings. See [persistence.md](persistence.md) for details.

| Type | Default | Description |
|---|---|---|
| string | `/var/lib/vinbero/state.json` | State file path |

```yaml
settings:
  state_path: /var/lib/vinbero/state.json
```

### `settings.fdb_aging_seconds`

Set the lifetime in seconds of dynamic FDB entries, including remote MACs learned by End.DT2.
At zero or below, learning continues but remote MACs do not age out.
In tc mode, the bridge's `ageing_time` controls the lifetime of local MACs it holds.
At zero or below, other local MACs in [XDP-mode BDs](bum_mode.md) or on [monitored bridges](bridge_domain.md) still age out after 300 seconds.

| Type | Default |
|---|---|
| int | `300` (5 minutes) |

```yaml
settings:
  fdb_aging_seconds: 300
```

### `settings.sid_hold_time_sec`

Set the hold time in seconds (uint32, 0..86400) to reserve a deleted SID's address for its owner.
The default `0` frees it immediately and clears previous holds at startup.
This example holds addresses for 60 seconds.

```yaml
settings:
  sid_hold_time_sec: 60
```

A marker replaces the SID entry during the hold.
Only the same owner can reclaim the address.
Check holds with `vinbero sid hold list` and end one with `vinbero sid hold release`.
When allocating from a locator, BGP, EVPN, `vinbero sid create --locator-ref` and plugins skip addresses held for others and try the next function.
Explicitly requesting a function held for someone else returns a hold error.

A module change still allows a plugin to reclaim a held address if the recorded plugin name, SID name, generation and decap VRF object match.
If the decap VRF ID was unsaved at installation, the owner is unknown and nobody can reclaim the address during the hold.
Recreating a VRF under the same name changes its identity.
Moving a SID name while the old SID still serves creates a new generation.
Both cases require another address.

Set `settings.pin_maps.enabled: true` to keep holds across restarts.
Pinned maps retain markers but no expiry times, so each recovered hold starts again for the full duration.
With pinning off (the default), a nonzero hold time triggers a startup warning.
Holds end at shutdown and another VRF or plugin can receive an address while remote nodes still send to it.

In the default VRF a marker drops matching IPv6 traffic, even without SRv6, unless a longer SID matches.
To avoid dropping traffic under broad prefixes like `::/0`, `vinberod` immediately frees SIDs shorter than /48, logs at info level, and clears older holds for them at startup.
Typical SIDs are /48 or longer, such as F3216 uN, uT, and End.LBS at /48.
Short classic locators and short REPLACE-C-SID blocks can produce shorter SIDs, such as a /32 from block 16, node 8, and function 8, and follow the same rule.

On [kernels that reject updates to full LPM tries](getting_started.md#prerequisites), vinberod deletes the entry before writing the marker in a full `sid_function_map`.
If writing the marker fails, it logs `SID removed without a hold` and leaves no hold.
If reclaiming an address fails to write either the new SID or the marker after deletion, the hold survives without a marker until it expires, an operator releases it or the daemon restarts.
Other owners still cannot take the address, but a covering SID can be installed and receive the packets.

### `settings.l2.*`

BUM replication mode of Bridge Domains. See [bum_mode.md](bum_mode.md) for details.

| Field | Type | Default | Description |
|---|---|---|---|
| `bum_mode` | string | `tc` | Default for all BDs: `tc` or `xdp`. `xdp` is available when `internal.bpf.device_mode` is `generic` or `driver`, and not on PREEMPT_RT kernels. On kernels where the broadcast copies of generic XDP share a buffer, this is detected at startup and the BD runs in tc mode |
| `bridge_domains[].bd_id` | uint16 | - | BD to override (1..65535, unique in the list) |
| `bridge_domains[].bum_mode` | string | follows the default | Mode for that BD |
| `bridge_domains[].max_learned_macs` | uint32 | `0` (no cap) | Maximum dynamic entries the BD may hold in `fdb_map`: MACs learned by the data plane on circuits or from the core, plus MACs reported by the kernel bridge without capping the bridge's own FDB. Beyond this cap, frames from new MACs are still forwarded, but the MAC is not written to `fdb_map` and frames to it are flooded; in a tc-mode BD the bridge still delivers them to its learned port. Route- and RPC-written entries are not counted |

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

`fdb_map` is a single table shared by the MACs of every BD, sized by `settings.entries.fdb.capacity`. Without a cap, one circuit sending from many source MACs can fill it, after which no BD learns new MACs and route or RPC writes fail as well. `max_learned_macs` keeps each BD within its share. Space opens again as soon as `vinberod` removes an entry through ageing, circuit loss, bridge notification, or flush. The cap is soft: concurrent learning across CPUs and data-plane writes during count updates can push a BD slightly over the limit until the next 30-second recount. At the cap, a host moving here from another PE is not taken over either; the other PE's RT2 entry remains until withdrawn. `vinberod` logs a warning when a BD reaches its cap.

vinberod warns once when an ageing pass finds `fdb_map` full after deletions (including MACs learned by XDP in the count), or a bridge insert fails with `E2BIG`. It logs recovery when a later pass finds room. If a bridge insert fails this way while a pass is running, the map counts as full until the next pass, even if the running pass deletes entries and makes room. With `settings.fdb_aging_seconds: 0`, the local pass skips the walk if there is no registered bridge, no XDP-mode BUM, no local MAC sink and no route applier claiming local MACs. A bridge-free tc-mode headend can still learn in XDP. If those MACs fill the map while the pass is idle, there is no warning.

Free unused FDB entries to make room now. To increase `settings.entries.fdb.capacity` on pinned maps, [schedule a rebuild](persistence.md#rebuilding-pinned-maps) and reapply the pinned state. Changing the capacity alone prevents startup.

### `settings.entries.*.capacity`

Specify `capacity` as an integer from 0 to 4,294,967,295.
For `ecmp_group.capacity` the maximum is 536,870,911 because each group needs eight path entries.
For `sr_policy.capacity` the maximum is 4,294,967,294 because the loader reserves one extra trie slot for replacements.

`max_entries` of each BPF map, set at load time. Without the key a map gets the default below, which can be smaller than the size compiled into the ELF: `fdb_map` is 8192 there, and the ECMP group tables are 4096 with `ecmp_path_map` at 32768, but they load with 1024 and `ecmp_path_map` at 8192. `capacity: 0` keeps the ELF size. A pinned map retains the size it was created with, so changing capacity makes the pin incompatible; see [persistence.md](persistence.md#pin-compatibility-conditions).

| Key | Default | Map |
|---|---|---|
| `sid_function.capacity` | `1024` | `sid_function_map` (LPM_TRIE), `sid_function_owner_map`, `sid_aux_map`, `aux_owner_map`, `plugin_endt_vrf_map` |
| `headendv4.capacity` | `1024` | `headend_v4_map`, `headend_v4_owner_map` |
| `headendv6.capacity` | `1024` | `headend_v6_map`, `headend_v6_owner_map` |
| `local_prefix.capacity` | `16384` | Limit per family for the unpinned `local_prefix_v4_map` and `local_prefix_v6_map`. The [longest prefix](vrf.md#connected-prefixes-and-own-addresses) wins. Equal prefixes rank operator, plugin or MUP gate first, then local, then BGP. |
| `headend_l2.capacity` | `1024` | `headend_l2_map`, `headend_l2_ext_map`, `bd_local_esi_map`, `bd_es_port_map` |
| `fdb.capacity` | `1024` | `fdb_map`, `fdb_owner_map`, shared by the MACs of every BD (see `settings.l2.bridge_domains[].max_learned_macs`) |
| `bd_peer.capacity` | `1024` | `bd_peer_map`, `bd_peer_owner_map`, `bd_peer_reverse_map`, `bd_peer_l2_ext_map` |
| `vlan_table.capacity` | `1024` | `dx2v_map` |
| `sr_policy.capacity` | `1024` | `sr_policy_map`, `sr_policy_lists_map` (one extra slot for replacements) |
| `ecmp_group.capacity` | `1024` | `ecmp_group_map`, `ecmp_group_owner_map`, `ecmp_live_map` (`ecmp_path_map` is 8 times this) |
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

Start vinberod with `--bgp-enabled` to register and run [control-plane plugins](cplane-plugin.md).
`enabled` controls whether vinberod saves and restores registrations.
With BGP off and `enabled: true`, vinberod still reserves stored local SIDs but does not restore plugins.

`quotas` caps the entries each plugin can hold and `limits` sets execution limits.
Omit a quota or limit or set it to `0` to use its default.

| Key | Default | Description |
|---|---|---|
| `enabled` | `true` | Save registrations to `path` and restore them when BGP starts. With `false` and BGP running, plugins can still register and run. Registrations stay in memory only and are lost on restart |
| `native_enabled` | `true` | Allow registering native controllers built into the daemon |
| `path` | `/var/lib/vinbero/cplane-plugins` | Where registrations are stored. A directory that does not exist and cannot be created does not stop the start: the daemon runs without the store and refuses the plugin RPCs ([persistence.md](persistence.md)) |
| `quotas.max_headend_entries` | `4096` | One plugin shares this limit across v4 and v6 headend keys (including groups), MUP uplinks, EVPN peers and MAC entries. Equivalent service declarations share a key. Reverse entries, shared MUP gates and EVPN peers and MAC entries kept only for graceful restart are exempt. A negative value means unlimited. One declaration can have up to 131072 entries. Whatever the quota, a declaration whose count in one family exceeds the capacity of its headend map (`headendv4.capacity` / `headendv6.capacity`, default 1024) cannot add or update entries |
| `quotas.max_ecmp_groups` | `256` | Distinct path sets in the plugin's [accepted declarations](cplane-plugin.md#failover-for-a-headend) across both families. All plugins together can hold up to 1024 groups, including groups pending removal. Replacements need a free group. Plugins cannot evict BGP groups |
| `quotas.max_probe_targets` | `256` | Distinct combinations of probe destination and ordered transit segments in the plugin's accepted declarations, even with the prober off. A negative value disables either per-plugin limit |
| `quotas.max_advertised_routes` | `4096` | Number of routes one plugin can advertise. A negative value means unlimited. One declaration can have up to 131072 entries |
| `quotas.max_local_sids` | `256` | Number of local SIDs one plugin can allocate. A negative value means unlimited. One declaration can have up to 131072 entries |
| `quotas.max_observed_keys` | `1024` | Maximum distinct keys per registration across `link`, `route` and `peer` combined. Values outside 1–1024 use the default. The host counts absent keys too. Narrow the link pattern, prefixes or peer list if registration fails. These topics require at least 1024 buffer bytes. The limit excludes `self` |
| `quotas.max_map_entries` | `131072` | Total declared keys across a controller's maps. Zero selects the default. A negative value removes this quota. Each transaction still has a byte limit and a ceiling of 131072 items. |
| `quotas.max_sr_policy_candidates` | `256` | Maximum (color, endpoint) pairs per plugin. A negative value removes this quota. A transaction still has a limit of 131072 items. |
| `quotas.max_publications` | `1024` | Pairs per plugin. A negative value removes this quota. Each key takes 1–256 bytes and each value up to 4096 bytes. One declaration can hold up to 65536 pairs and 4 MiB of values. |
| `sr_policy_pool` | `256` | Maximum distinct keys with plugin candidates across the node (1–1024). Several plugins sharing a key count once. The 1024 map entries also serve LOCAL and BGP. The pool reserves no space. |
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

The `limits` values in effect at registration are saved with the registration and reused on restore after a restart. To apply new `limits` to an already registered plugin, register it again. Native controllers are not subject to `max_module_bytes` or `max_memory_pages`.

`max_memory_pages` sets the per-instance WASM linear memory cap: the default `1024` equals 64 MiB and `2048` above equals 128 MiB. Check live usage in [`MEM_PAGES`](cplane-plugin.md#operation) with `vinbero plugin cplane stats`. Memory grows only as needed, but re-registering under the same name starts the replacement instance before closing the old one, so briefly twice the memory is needed.

For plugins handling many routes or sessions, raise the related limits together. As a baseline, the standard-Go MUP composition controller (`sdk/examples/cplane-route-composition`) fits roughly 8,192 sessions within the default 64 MiB and 2,000 ms limits:

- Set input policy `max_paths` (default 4,096) to at least the total number of held sessions plus related routes.
- Set `quotas.max_headend_entries` (default 4,096) and the corresponding `headendv4.capacity` / `headendv6.capacity` (default 1,024) to at least the required entry count. Before resizing a pinned map, follow [rebuilding pinned maps](persistence.md#rebuilding-pinned-maps).
- Size `max_memory_pages` and `call_timeout_ms` with headroom based on the test harness `MemoryStats`, production `MEM_PAGES`, and initial replay duration. See [cplane-plugin.md](cplane-plugin.md) and [the route API](../../../sdk/cplane-route-api.md) for input policy and WASM validation limits.

If a declaration exceeds a headend map's capacity, `vinberod` rejects that declaration without writing its headend entries. After lowering `max_local_sids` and restarting, a plugin already holding more local SIDs than the new quota is blocked only from increasing its count; declarations that keep or reduce the count continue to succeed.

### `settings.validate.*`

How `PluginRegister` treats a plugin that the validator finds writing a map the data plane reads.

| Key | Type | Default | Description |
|---|---|---|---|
| `ro_enforce` | string | `warn` | What `PluginRegister` does with a write the validator finds. `warn` logs it and lets the registration go on, but the kernel still rejects a write to the 25 shared read-only maps that carry `BPF_F_RDONLY_PROG`, so only `headend_l2_ext_map`, and writes through the helpers listed in [plugin-sdk.md](plugin-sdk.md#ro-maps-enforced-by-the-kernel), still load. A write to an integrity map (`sid_function_map`, `sid_aux_map`, `tailcall_ctx_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `esi_peer_map`, `mup_uplink_v4_map`, `mup_uplink_v6_map`, and `sr_policy_map`) is refused whatever this key says. `enforce` refuses every such registration. An empty value acts as `warn` without a warning; any other value logs a warning and acts as `warn` |

`vinbero plugin validate` always reports as with `enforce`, whatever this key says; see [plugin-sdk.md](plugin-sdk.md#ro-maps-enforced-by-the-kernel).

The `bgp.*` sections follow. The in-process speaker starts only with `--bgp-enabled`, but the section is read and checked at start either way (keys, peer timers, and `vrf_bindings`), and the whole file is read at start, so a change applies at the next start. What each protocol does with the values is in [srv6_bgp.md](srv6_bgp.md).

### `bgp.global.*`

The speaker's own identity and the switches for what it originates.

| Key | Type | Default | Description |
|---|---|---|---|
| `local_asn` | uint32 | - | The AS this node announces |
| `router_id` | string | - | BGP Identifier, an IPv4 address. Required when BGP is enabled: the speaker refuses to start without a valid one |
| `listen_port` | int32 | `-1` | TCP port for inbound sessions. `-1` opens no listener, so the daemon coexists with a host BGP daemon and only dials out; `0` is 179. The listener opens after the configured peers are added |
| `source_locator` | string | - | Locator whose base supplies the outer source for BGP-installed SRv6 headends. The prober uses this base only when `next_hop` is unset. Routes received before registration are written when the locator is registered |
| `auto_advertise` | bool | `false` | Advertise the VRF-local prefixes that a binding's `redistribute` selects, without a `BgpRouteService` call |
| `evpn_auto_advertise` | bool | `false` | Advertise locally learned bridge MACs (RT2), the RT3 of a bridge domain, and the RT4 of each locally attached Ethernet Segment that has an `rd`, without an RPC |
| `evpn_df_wait` | duration | `3s` | A positive duration for all `rfc7432` segments, for example `200ms`. Set the same wait on all members. Values below `100ms` trigger a warning. See [DF election on link recovery](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon). |
| `next_hop` | string | - | IPv6 next hop on the routes the exporters originate, except the EVPN RT4, which names the Ethernet Segment's `local_pe_src_addr` so that every PE orders the DF candidates the same way. Use a reachable IPv6 address on this PE’s loopback interface outside the locator prefix for RT1 and RT2. For End.DT2U to recognize segment members, set `--local-pe` (RT4) to the encapsulation source, the locator base. Required when `auto_advertise` is on: the exporter refuses to start without a routable IPv6 address. Without one a bridge domain cannot be enabled for EVPN auto-advertise either, though at boot that failure is logged and the rest of the node starts. IPv4, `::`, `::1`, link-local and multicast are refused, and it must not be a locator base |
| `underlay_redistribute` | list of strings | empty | Protocols whose main-table IPv6 prefixes are advertised as IPv6 unicast: `connected` (kernel routes) and `static`, which matches `RTPROT_STATIC` only because an unqualified `ip route add` uses `RTPROT_BOOT` and is not advertised. Empty disables underlay advertisement. Applied only with `auto_advertise` |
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

With `auto_advertise`, a binding without `redistribute` is receive-only for the VRF's own prefixes (VPN and RT5), and one with it advertises the prefixes of the listed protocols; see [srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal). This does not stop EVPN auto-advertise: with `evpn_auto_advertise`, a binding with an EVPN export RT advertises its bridge domain's RT2 and RT3, and each locally attached Ethernet Segment with an `rd` advertises its RT4.

### `bgp.global.opaque_families[]`

A family whose NLRI a control-plane plugin defines. It is registered with GoBGP before the session starts, so `families` lists, a policy statement's `conditions.families` and the graceful restart keys can name it, and a `vrf_bindings` entry can when the family carries an RD.

The name `ls` is reserved for BGP-LS. If an older configuration uses it for an opaque family, `vinberod` with BGP disabled skips that declaration and logs one warning. Rename the family and update its references before enabling BGP, or the daemon will refuse to start.

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | - | The name used in `families` and in status. Required, and not one of the built-in family names |
| `afi` / `safi` | uint16 / uint8 | - | AFI and SAFI. Both non-zero, and not a pair a built-in family uses |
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
| `neighbor` | string | - | The neighbor's unicast IP address |
| `neighbor_interface` | string | - | Unnumbered peering with the link-local neighbor on this interface (below). At most 15 printable ASCII characters, without space, `/` or `%` |
| `peer_group` | string | - | A `bgp.peer_groups[]` entry this peer takes settings from |
| `peer_asn` | uint32 | - | The neighbor's AS |
| `description` | string | - | Free text shown in the peer's status |
| `local_address` | string | - | Source address of the session |
| `remote_port` | uint32 | `0` (179) | The neighbor's TCP port. 0..65535, 0 means 179 |
| `families` | list of strings | empty | Families negotiated: `vpnv4`, `vpnv6`, `ipv4_unicast`, `ipv6_unicast`, `sr_policy_ipv6`, `evpn`, `mup_ipv4`, `mup_ipv6`, `ls`, and the names of `bgp.global.opaque_families`. Empty takes the peer group's list, else the unicast family of the neighbor's address (both for an unnumbered peer) |
| `passive` | bool | `false` | Do not dial out; accept the neighbor's connection only |
| `connect_retry_sec` | uint32 | `5` | ConnectRetry timer |
| `add_paths_receive` | bool | `false` | Negotiate ADD-PATH receive (RFC 7911), so the neighbor may send several paths for one prefix |
| `ebgp_multihop` | uint32 | `0` | TTL of a multihop eBGP session (0..255). 0 leaves it single-hop |
| `admin_down` | bool | `false` | Configure the peer without starting its session |
| `auth.*` | block | - | TCP-MD5 or TCP-AO (below) |
| `bfd.*` | block | - | BFD (below) |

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

The Hold Time is the smaller of the values both sides offer in OPEN. If the peer offers 0, periodic KEEPALIVEs are not sent. When the peer offers a shorter Hold Time, KEEPALIVEs are sent at one third of that value. If `hold_time_sec` is outside 3..65535 or `keepalive_sec` is greater than or equal to `hold_time_sec`, loading the configuration fails at startup.

### `bgp.peers[].neighbor_interface`

A peer with `neighbor_interface` instead of `neighbor` (an unnumbered peer) peers with the IPv6 link-local neighbor on that interface. The peer's address comes from the Linux neighbor table, so this works only on the point-to-point links GoBGP supports.

A peer whose neighbor cannot be determined does not stop startup: it waits as pending and is added once its neighbor is known. This happens when:

- the interface is missing or down, or has no link-local address or neighbor entry yet;
- the interface has two or more link-local neighbor entries that are not FAILED. This happens when the peer is replaced while `vinberod` is stopped and the old entry stays STALE, or when the peer uses two link-local addresses. `ip -6 neigh flush dev <interface>` removes the old entry.

A pending peer appears below the table of `vinbero bgp peer get` and `list` as a `pending <interface>: <reason>` line, and over Connect RPC in `BgpPeerStatus.pending_reason`. The log emits a warning only when the peer becomes pending and when the reason of a persisting error changes. While the link is not ready, the peer is retried every 0.5 seconds. For a persisting error (two or more neighbor entries, an unreadable MD5 secret, or a missing TCP-AO keychain or send_id in GoBGP), each retry doubles the wait up to 30 seconds. Updating the peer or its peer group, or running `vinbero bgp peer reset --neighbor <interface>` (a hard reset), retries immediately. When the cause is fixed outside the peer, such as flushing a stale neighbor entry or restoring secret permissions, this reset retries without waiting.

Changing the settings of an added unnumbered peer or its peer group makes GoBGP look up the neighbor again. If the interface is down or has lost carrier, the peer returns to pending, the change is accepted, and the peer is re-added once the link returns. If the session is Established and the link is up with only the neighbor entry missing (after a manual flush or a brief carrier drop shorter than Hold Time), the peer stays in place so the session is not torn down and the change fails. The entry reappears on the next packet sent to the peer, such as a KEEPALIVE, after which resending the change succeeds.

Once `vinberod` is running, `vinbero bgp peer add` (PeerAdd) rejects a peer whose interface has two or more link-local neighbor entries. Configuration errors that do not depend on the neighbor table (an unreadable MD5 secret or a missing peer group) still fail at startup.

### `bgp.peers[].auth.*`

TCP-MD5 or TCP-AO for one session. Secrets are referenced, never written here.

| Key | Type | Default | Description |
|---|---|---|---|
| `mode` | string | `none` | `none`, `md5` (TCP-MD5) or `tcp_ao` (TCP-AO, RFC 5925) |
| `md5_password_ref` | string | - | Where the MD5 secret is: `file:/absolute/path` or `env:VAR_NAME`. A raw secret is refused |
| `tcp_ao_keychain` | string | - | Name of a `bgp.tcp_ao_keychains[]` entry. Required with `tcp_ao` |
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
| `name` | string | - | Required, and unique. At most 128 bytes, without `/`, white space or control characters |
| `peer_asn` | uint32 | - | The members' AS |
| `description` | string | - | Free text kept on the peer group and returned by `PeerGroupList` (`vinbero --json bgp peer-group list`). It is not copied to the members, whose status shows their own `description` |
| `local_address` | string | - | Source address of the members' sessions |
| `hold_time_sec` | uint32 | `90` | 3..65535 |
| `keepalive_sec` | uint32 | a third of `hold_time_sec` | Must be smaller than it |
| `connect_retry_sec` | uint32 | `5` | ConnectRetry timer |
| `families` | list of strings | empty | Families negotiated, as in a peer |
| `ebgp_multihop` | uint32 | `0` | TTL of a multihop eBGP session (0..255) |
| `add_paths_receive` | bool | `false` | Negotiate ADD-PATH receive |
| `passive` | bool | `false` | The members do not dial out |
| `auth.*` / `bfd.*` | block | - | As in a peer |
| `import_policies` / `export_policies` | list of strings | empty | Policies applied to the members' sessions, in order. A per-peer assignment replaces these for that neighbor and direction; see `bgp.policy_assignments[]` |
| `default_import_action` / `default_export_action` | string | empty | `accept` or `reject` for a route no policy matched; empty leaves it |

If a member omits `hold_time_sec` or sets it to 0, it inherits the group timer and cannot set `keepalive_sec` alone.
With its own nonzero `hold_time_sec`, the member can set `keepalive_sec` or leave it at one third of that time.

A static peer inherits any omitted `passive`, `ebgp_multihop`, or `add_paths_receive` setting from its peer group. Setting `false` or `0` explicitly on the peer overrides the group value, so omit those keys on the peer to inherit from the group. In `state.json`, `runtime_bgp_peers` records explicit override flags (`passive_set`, `ebgp_multihop_set`, `add_paths_receive_set`), so back up `state.json` and remove those three fields before downgrading to an older version. Dynamic neighbors are always passive.

### `bgp.dynamic_neighbors[]`

Admit inbound sessions from a range without configuring each neighbor.

| Key | Type | Default | Description |
|---|---|---|---|
| `prefix` | string | - | Source range whose connections are admitted, as a CIDR. IPv4-mapped IPv6 is refused |
| `peer_group` | string | - | Group applied to the admitted peers. Required |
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

Named sets that a policy matches against. At run time the same objects are written with `BgpDefinedSetPut`, defined in [bgp_policy.proto](../../../proto/vinbero/v1/bgp_policy.proto). A set declared here cannot be put or deleted through the RPC: it returns `FailedPrecondition`, so edit the file and restart.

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

A `global` import assignment filters routes received from neighbors.
It leaves this node’s own routes unchanged, even with `default_action: reject`.
Use an export assignment to control which local routes neighbors receive.

Two assignments for the same target and direction prevent startup.
A peer's assignment replaces the group's policy list for that direction.
Repeat any group policies the peer should keep.
Only an empty list (`policies: []`) leaves every decision to `default_action`.

### `bgp.vrf_bindings[]`

Creates the bindings between VRFs and route targets before the BGP sessions start receiving routes. A VRF has one binding, which lists every family it uses in one `families` map.

| Key | Type | Default | Description |
|---|---|---|---|
| `vrf_name` | string | - | The VRF the binding belongs to. Required, and unique in the file |
| `rd` | string | - | Route distinguisher for the routes auto-advertise originates. Required for auto-advertise; a receive-only binding may leave it out |
| `default_locator` | string | - | Locator that mints the VRF's service SIDs. Required for auto-advertise unless `endpoint_behavior` names a plugin's SID, and for EVPN auto-advertise; a receive-only binding may leave it out. For End.DT2 learning, match the base of `bgp.global.source_locator` |
| `families.<name>.route_targets[].rt` | string | - | A route target of that family. `<name>` is `vpnv4`, `vpnv6`, `evpn`, `mup_ipv4`, `mup_ipv6` or an opaque family that carries an RD |
| `families.<name>.route_targets[].direction` | string | both | `import`, `export` or `both`; empty means `both` |
| `import_rts` / `export_rts` | list of strings | empty | The legacy flat form. It expands to `vpnv4` and `vpnv6` only, so an EVPN binding needs `families`. Cannot be combined with `families` |
| `redistribute` | list of strings | empty | Protocols of this VRF's own prefixes that auto-advertise originates: `connected` and `static`. Routes Vinbero installed itself are never re-advertised. RT5 needs this list too |
| `max_prefixes` | uint32 | `0` | Cap on the prefixes auto-advertise originates for this VRF, and separately on the RT2 advertisements of its bridge domain. 0 means unlimited in both. A MAC-only route and a MAC+IP route each take one place, and VPN and RT5 prefixes share one count |
| `mup_gtp4_source_prefix` | string | empty | IPv6 prefix, at most /96, whose bits precede the session's IPv4 anchor in the outer source of a MUP GTP4 downlink per RFC 9433 §6.6. Requires `rd` |
| `endpoint_behavior` | uint32 | `0` | `0`: the built-in End.DT4/End.DT6 on service SIDs from `default_locator`. Otherwise a codepoint in 0x8000–0xFFFE that a control-plane plugin claims; nothing is advertised until the plugin holds the SID |
| `evpn_rt5.enabled` | bool | `false` | Advertise this VRF's prefixes as EVPN RT5. Requires `auto_advertise`, a nonempty `redistribute` list and an EVPN export RT on this binding. Without the EVPN RT no RT5 is sent, but the VPNv4 and VPNv6 routes still go out with the export RTs of their own families. Incompatible with `endpoint_behavior` |
| `evpn_rt5.use_dt46` | bool | `false` | Advertise them with the VRF's End.DT46 SID instead of its End.DT4/End.DT6 |
| `evpn_rt5.router_mac` | string | - | The Router's MAC carried in the RT5: a 48-bit MAC address |

An entry whose `vrf_name` is empty, or two entries for the same `vrf_name`, stop loading even when BGP is not enabled: the second entry would replace the first, and the first entry's route targets would be lost without a warning. A route target, an RD, a family name, a direction or an `endpoint_behavior` outside these rules also stops loading.

### `bgp.locators[]`

Registers SRv6 locators at startup, before the BGP sessions start, so that auto-advertise finds the `default_locator` of each binding. The keys are those of `vinbero locator create` (`LocatorCreate`).

| Key | Type | Default | Description |
|---|---|---|---|
| `name` | string | - | Locator name |
| `prefix` | string | - | IPv6 prefix, block + node bits long |
| `block_len` / `node_len` / `function_len` / `argument_len` | uint8 | - | Bit lengths of the SID structure |
| `behavior` | string | `classic` | `classic`, `usid` or `replace_csid` (also `replace-csid`) |
| `function_auto_start` / `function_auto_end` | uint32 | By behavior | Inclusive automatic range. Both bounds must fit `function_len` and the start cannot exceed the end |

For 16-bit `usid`, omit both bounds, number node C-SIDs below 0xE000 and pin functions manually from 0xFE00 up.
Automatic allocation uses the [LIB band](usid.md#automatic-function-range-gib--lib) 0xE000–0xFDFF (7,680 functions), or 0xE0000000–0xFDFFFFFF for 32 bits.

To allocate more than 7,680 functions automatically with 16-bit `usid`, set both bounds.
This example also allocates 0xFE00–0xFFFE automatically, using space normally reserved for manual assignments.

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

Exhaustion errors name the locator, range and both keys to set.
A single missing or zero bound defaults to 16 for the start or 65534 for the end, even for `usid`.
Setting only `function_auto_end: 0xfffe` gives 16–65534 and risks collisions with node C-SIDs.
Two explicit zeros disable automatic allocation.

Omitting both bounds for `classic` or `replace_csid` gives 16–65534. For functions narrower than 16 bits, the range ends one below the maximum and starts at 1 if 16 does not fit. See [usid.md](usid.md#upgrade-from-an-earlier-version) for compatibility behavior when upgrading from an earlier version.

### `vrfs.*`

Declares VRF objects at boot; see [vrf.md](vrf.md) for the design. Runtime changes go through `vinbero vrf` / `VrfService`, and this section is additive. Removing an entry does not remove a kernel device that was already created; delete it explicitly with `vinbero vrf delete`.

| Key | Type | Description |
|---|---|---|
| `vrfs.default_deny` | bool | Apply `deny_action` to unclassified ingress ACs (default `false`) |
| `vrfs.deny_action` | string | Action under default-deny: `drop` (default) or `pass` |
| `vrfs.entries[].name` | string | VRF name. The reserved name `global` maps to vrf_id 0 (underlay); it can have ACs but not a kernel device |
| `vrfs.entries[].table_id` | uint32 | A non-zero value creates a kernel VRF device or adopts an existing one. The FIB lookup target of End.DT4/DT6/DT46. The kernel-reserved 253 (default), 254 (main) and 255 (local) cannot be used; specifying one stops startup; see [vrf.md](vrf.md#kernel-device-facet) |
| `vrfs.entries[].members` | []string | Interfaces to enslave to the device. Requires `table_id` |
| `vrfs.entries[].enable_l3mdev_rule` | bool | By default, add a missing l3mdev rule at priority 1000 while the VRF has an active AC or an IRB bridge SVI. `true` also maintains the rule from device creation or adoption. `false` skips installation and warns while an AC or SVI is active. Requires `table_id`. See [vrf.md](vrf.md#l3mdev-rule) |
| `vrfs.entries[].no_unreachable_default` | bool | Do not add the IPv4 / IPv6 `unreachable default` to the device's table. By default (false) it is added, so destinations not in the table stop there instead of going on to the main table. The value is applied at startup, taking precedence over the recorded state, and a changed value takes effect at the next startup, where opting out removes the routes Vinbero added. Requires `table_id` |
| `vrfs.entries[].acs[].interface` | string | Ingress interface to classify into this VRF |
| `vrfs.entries[].acs[].vlan` | uint16 | VLAN ID (0..4095, 0 = untagged) |
| `vrfs.entries[].bridge.name` | string | Name of the L2 facet's bridge device. Delivery target of End.DT2/DT2M |
| `vrfs.entries[].bridge.bd_id` | uint32 | Bridge Domain ID, from 1 to 65535. This facet is the only source of the EVPN bridge domain; EVPN routes received by the same VRF's binding are installed into this bd |
| `vrfs.entries[].bridge.members` | []string | Interfaces to attach to the bridge. If more than one device lists an interface, [vinberod warns and applies the last list](vrf.md#config). |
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

With `default_deny: true` and the default `drop`, assign underlay and control-plane interfaces to a VRF (usually `global`) so BGP and NDP can reach the host.
With `pass`, unclassified packets go to Linux.

Omit both `default_deny` and `deny_action` to restore any policy saved through the API.
Setting either key selects the file's policy and removes the saved API policy from the state file.

An `irb` needs a `bridge` facet on the same entry with a `bd_id` of 1..65535, and two entries with the same `bd_id` and `anycast_mac` are refused. The gateway is attached at startup after every VRF device and bridge exists, so entry order does not matter; removing the entry from the file does not detach it, so use `vinbero vrf irb-detach` to remove it. A bridge that cannot carry a gateway, such as a CNI L2 network bridge or one with IPv6 disabled when the gateway has an `anycast_ipv6`, is logged and the rest of the node still starts; an IPv4-only gateway attaches to a bridge with IPv6 disabled. A bridge domain with an IRB gateway runs its BUM in `tc` mode even when configured for `xdp`; see [bum_mode.md](bum_mode.md#bridge-features-lost-in-xdp-mode).

### `prober.*`

For [plugin headends](cplane-plugin.md#failover-for-a-headend), one probe serves all paths with the same destination and transit segments. Paths without a probe stay up.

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

`vinberod` takes no positional arguments. If extra words other than flags appear on the command line, it exits with an error instead of starting. When specifying a boolean flag value explicitly, join it with `=`, as in `--bgp-enabled=false`. `help`, `--help`, and `--version` print output and exit without starting the daemon.

Dynamic configuration not written in YAML, such as SID functions, headends, bridges, VRFs, FDB entries, and plugins, is pushed to the daemon with the [`vinbero` CLI](getting_started.md) or over Connect RPC.

## HTTP limits and metrics

Keep RPC requests within 16 MiB both compressed and decompressed.
`PluginService` allows the larger of 64 MiB and twice the sum of `max_module_bytes` and `max_buffer_bytes` under `settings.cplane_plugins.limits`, using defaults if omitted.
This includes the input policy and scope of `CplanePluginRegister`.
Larger requests fail with `resource_exhausted`.
Split independent entries across requests.
`BgpDefinedSetPut` and `BgpPolicyPut` replace whole sets and policies, and `BatchModifyRouteTargets` applies all operations together, so each must fit in one request.

These read deadlines include `/health` and `/metrics`.
For `CplanePluginPublications`, the server allows up to eight concurrent streams and sets a 60-second write deadline for the entire response.
An additional stream gets `resource_exhausted`.
Other RPCs have no time limit on handler execution or client reads.

| Deadline | Applies to |
|---|---|
| 10 seconds | Connection to complete first HTTP/1.1 headers or HTTP/2 preface |
| 10 seconds | First four bytes to complete headers of each later HTTP/1.1 request |
| 5 minutes | HTTP/1.1 request from its first few bytes or HTTP/2 body after headers, even while data arrives |
| 2 minutes | Waiting for the next request (first four bytes on HTTP/1.1) |

Incomplete HTTP/2 headers close the connection after two minutes with no other active request.
An HTTP/2 body timeout fails only that request and leaves the connection open.

At shutdown, `vinberod` stops accepting requests and gives HTTP connections up to 10 seconds to finish.
It waits for any route replay in progress before closing the remaining connections, even if the deadline has passed.
After the connections close, `vinberod` waits up to 5 more seconds for handlers to finish before stopping BGP and closing the maps.
If any handlers are still running, it logs their count in a warning and continues shutdown. These handlers can still write routes or maps during teardown.

`GET /metrics` collects these metrics on each scrape in Prometheus exposition format.

- Data plane: `vinbero_xdp_stats_enabled`, `vinbero_xdp_packets_total{counter}`, `vinbero_xdp_bytes_total{counter}`, `vinbero_xdp_slot_packets_total{map_type,slot,name}`, `vinbero_xdp_slot_bytes_total{map_type,slot,name}`
- BPF map usage: `vinbero_bpf_map_entries{map}`, `vinbero_bpf_map_max_entries{map}`
- BGP / Exporter: `vinbero_bgp_enabled`, `vinbero_bgp_peer_established{neighbor,peer_asn}`, `vinbero_bgp_peer_state_info{neighbor,peer_asn,state}`, `vinbero_bgp_export_prefixes{vrf}`, `vinbero_bgp_export_limit_reached{vrf}`, `vinbero_bgp_underlay_export_prefixes`, `vinbero_bgp_underlay_export_limit_reached`, `vinbero_bgp_evpn_export_macs{bd_id,vrf}`, `vinbero_bgp_evpn_export_rt3_advertised{bd_id,vrf}`, `vinbero_bgp_evpn_export_limit_reached{bd_id,vrf}`, `vinbero_bgp_evpn_export_ethernet_segments`, `vinbero_bgp_evpn_export_rt4_pending_withdrawals`
- Prober / control-plane plugins / scrape status: `vinbero_prober_enabled`, `vinbero_prober_path_up{group_id,path_index,dst}`, `vinbero_prober_path_rtt_seconds{group_id,path_index,dst}`, `vinbero_prober_path_transitions_total{group_id,path_index,dst}`, `vinbero_prober_path_miss_streak{group_id,path_index,dst}`, `vinbero_cplane_plugin_*`, `vinbero_scrape_success{subsystem}`
- Go / process runtime: `go_*`, `process_open_fds`, `process_resident_memory_bytes` and so on (the standard `prometheus/client_golang` collectors)

The following metrics cover BGP sessions and imported routes. A path imported into two VRFs counts twice in the VPN destination table. The table includes backup paths and paths awaiting a data plane write. Use the path counts to check imports, even when several paths share one forwarding entry.

| Metric | What to check |
| --- | --- |
| `vinbero_bgp_bfd_session_up{neighbor}` | Alert when a BFD-enabled neighbor stays at 0. An up session reports 1. |
| `vinbero_bgp_bfd_session_state_info{neighbor,state}` | The current local state has value 1. Check whether a session is stuck in `init`. |
| `vinbero_bgp_peer_received_paths{neighbor,peer_asn,family}` | Watch for a drop in Adj-RIB-In paths before import policy. Add-Paths can supply several paths per prefix. The count includes stale paths retained during GR and LLGR, even while the peer is down. |
| `vinbero_bgp_gr_active{neighbor,peer_asn,family}` | A value of 1 means the graceful restart helper is in GR or LLGR. Check how long recovery takes. |
| `vinbero_bgp_gr_phase_info{neighbor,peer_asn,family,phase}` | The current helper phase has value 1. Look for a transition from `stale` to `llgr_stale` before the return to `idle`. |
| `vinbero_bgp_llgr_stale_vpn_paths{family}` | Check how many paths in VPN destinations remain stale after recovery. The families are `vpnv4`, `vpnv6` and `evpn`. An RT5 path can inherit a stale gateway. |
| `vinbero_bgp_evpn_rt5_paths` | Check the RT5 path count in VPN destinations after a change to import route targets. |
| `vinbero_bgp_evpn_rt5_pending_gateway_paths` | A sustained increase means more RT5 paths have no matching RT2 gateway in any importing VRF. Each received path counts once. |
| `vinbero_bgp_evpn_irb_host_paths` | Check how many RT2 host paths reached VPN destinations through IRB. |
| `vinbero_bgp_evpn_irb_svi_neighbors` | Check how many SVI neighbours the applier records as installed. Compare with the kernel neighbour table if forwarding fails. |
