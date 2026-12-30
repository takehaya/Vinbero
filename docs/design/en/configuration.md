# Configuration (`vinbero.yml`)

The Vinbero daemon (`vinberod`) reads its configuration from a single YAML file, given with `-c <path>` and by default `/etc/vinbero/vinbero.yaml`. Runtime state such as SIDs, headends and the FDB is meant to be pushed through the API or CLI, so the YAML holds only the values you want fixed at startup.

## File structure

List the interfaces for XDP attachment at startup in `internal.devices`.
For a node with just `eth0`, start with this file.

```yaml
internal:
  devices: [eth0]
```

Omit `devices` to attach interfaces later.
`internal` also sets BPF options, the listen address and logging.
Use `settings` for behavior and map sizes, `vrfs` for startup VRFs and `prober` for ECMP path group liveness.
The in-process `bgp` speaker needs `--bgp-enabled`, but vinberod always checks keys, peer timers and `vrf_bindings`.

Unknown keys prevent startup.
After `vinbero.yml: invalid config`, look for messages such as `line 2: unknown key vrfs.default_denny` and fix or remove the named key.
Earlier versions ignored typos like `default_denny` or `graceful_restart.enable` and started with defaults.
The check lists the first 20 problems and counts the rest (`and 5 more`).
Type errors such as `hold_time_sec: 9s` still fail at decoding, without a count limit.

These cases also prevent startup because earlier versions lost values.

- A bare `-` or `null` in a list disappeared, shifting later indexes.
- Fractional values in integer fields such as `hold_time_sec: 0.5` were truncated, here to 0 (default 90). Vinberod also rejects numbers rounded by float64, including `9007199254740993.0` and `-9223372036854775809` (outside int64). For `int` or `int64`, `9223372036854775808.0` became the minimum value. An unsigned `-9.0` or `block_len: 256.0` already failed but now names the key as well as the line.
- Repeating a key through an alias overwrote the first value for free-form keys such as names in `families`.
- For a numeric free-form key like `220:`, merging a non-null value of the same name with `<<` overwrote the explicit value. Quote the key without a tag (`"220":`) to keep it.
- Only the first YAML document was read. Further documents after `---` must be empty.

The only keys that are skipped are top-level keys that start with `x-`. Use them to hold YAML anchors that you reference further down.

```yaml
x-uplink: &uplink {interface: eth1}
vrfs:
  entries:
    - name: vrf-a
      acs: [*uplink]
```

## All fields

### `internal.devices`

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
- `generic`: generic mode that works on any NIC or veth. For dev / test. Join test PEs through a bridge, not a direct veth: tc sends the BUM copies with a redirect (the default [`bum_mode`](bum_mode.md), `tc`), and over a direct veth the peer's generic XDP skips redirected frames, so flooding does not arrive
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

Set `enable_stats: true` to count actions (`stats_map`) and slot invocations (`slot_stats_*`).
Vinberod sets `const volatile enable_stats` at BPF load time.
With the default `false`, the verifier eliminates the counter writes, so they cost nothing per packet.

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
| `restart_time_sec` | uint32 | `120` | Restart Time sent to the peer in the BGP Graceful Restart Capability (1..4095 seconds). A restarted vinberod also uses it as the limit on how long it keeps its previous state while waiting for the peer's End-of-RIB |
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

Set the lifetime in seconds of dynamic FDB entries, including remote MACs learned by End.DT2.
At zero or below, learning continues but remote MACs do not age out.
In tc mode, the bridge’s `ageing_time` controls the lifetime of local MACs it holds.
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
To avoid dropping traffic under broad prefixes like `::/0`, vinberod immediately frees SIDs shorter than /48, logs at info level and clears older holds for them at startup.
Typical SIDs are /48 or longer (F3216 uN, uT and End.LBS are /48).
Short classic locators and short REPLACE-C-SID blocks can produce shorter SIDs (block 16, node 8 and function 8 give /32).

On [kernels that reject updates to full LPM tries](getting_started.md#prerequisites), vinberod deletes the entry before writing the marker in a full `sid_function_map`.
If writing the marker fails, it logs `SID removed without a hold` and leaves no hold.
If reclaiming an address fails to write either the new SID or the marker after deletion, the hold survives without a marker until expiry or restart.
Other owners still cannot take the address, but a covering SID can be installed and receive the packets.

### `settings.l2.*`

BUM replication mode of Bridge Domains. See [bum_mode.md](bum_mode.md) for details.

| Field | Type | Default | Description |
|---|---|---|---|
| `bum_mode` | string | `tc` | Default for all BDs: `tc` or `xdp`. `xdp` is available when `internal.bpf.device_mode` is `generic` or `driver`, and not on PREEMPT_RT kernels. On kernels where the broadcast copies of generic XDP share a buffer, this is detected at startup and the BD runs in tc mode |
| `bridge_domains[].bd_id` | uint16 | - | BD to override (1..65535, unique in the list) |
| `bridge_domains[].bum_mode` | string | follows the default | Mode for that BD |
| `bridge_domains[].max_learned_macs` | uint32 | `0` (no cap) | Most dynamic entries the BD may have in `fdb_map`: the MACs the data plane learns on its circuits or from the core, and those the kernel bridge reports (the bridge's own FDB is not capped). Beyond it a frame from a new MAC is still forwarded, but the MAC is not written to `fdb_map` and frames to it are flooded; in a tc mode BD the bridge still delivers them to the port it learned. Entries a route or an RPC writes are not counted |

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

Specify `capacity` as an integer from 0 to 4,294,967,295.
For `ecmp_group.capacity` the maximum is 536,870,911 because each group needs eight path entries.

`max_entries` of each BPF map, set at load time. Without the key a map gets the default below, which can be smaller than the size compiled into the ELF: `fdb_map` is 8192 there, and the ECMP group tables 4096 (`ecmp_path_map` 32768), but they are loaded with 1024 (`ecmp_path_map` 8192). `capacity: 0` keeps the ELF size. A pinned map keeps the size it was created with, so a changed capacity makes the pin incompatible ([persistence.md](persistence.md#pin-compatibility-conditions)).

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
| `sr_policy.capacity` | `1024` | `sr_policy_map` |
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
| `quotas.max_map_entries` | `131072` | Total declared keys across a controller’s maps. Zero selects the default. A negative value removes this quota. Each transaction still has a byte limit and a ceiling of 131072 items. |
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

Keep each declaration within the capacity of each headend map.
If the declaration exceeds that limit, vinberod rejects the headend write before writing any of its entries.
By then, a composition may already have withdrawn earlier routes and pruned service entries omitted from the new declaration.
Rejecting the write does not restore them.

If you lower `max_local_sids` and restart, a plugin may still hold more local SIDs than the new quota. Even for such a plugin, only declarations that increase the number it holds are rejected. Declarations that do not exceed what it holds are accepted: the same set, a smaller set, and also a set with names swapped. The plugin can shrink toward the quota, and removals when its scope narrows are not blocked. The number held appears in the `SIDS` column of `vinbero plugin cplane stats` as `held/quota`.

The `limits` values in effect at registration are saved with the registration. Restore after a restart uses the saved values, so a changed setting applies to plugins registered after the change. To apply it to an already registered plugin, register it again. Items not set in the configuration are not saved; they use the configuration at that time or the default. Native controllers are not subject to `max_module_bytes` and `max_memory_pages`, and `call_timeout_ms` is checked only when they call a host function and when processing returns, without stopping work in progress.

Set `max_memory_pages` per WASM instance.
The example above allows 128 MiB of linear memory (`2048` pages).
The default allows 64 MiB (`1024` pages), or 512 MiB across eight instances.
Check current, peak and maximum pages in [`MEM_PAGES`](cplane-plugin.md#operation) with `vinbero plugin cplane stats`.

Raising the limit reserves no memory and need not increase usage if the guest reuses memory.
A faulty plugin or an older SDK module whose GC cannot run during calls can exhaust the limit.
As linear memory grows on the daemon's Go heap, old and new buffers can overlap and RSS can rise by roughly three times the increase.
Registering the same name creates the replacement before closing the old instance, briefly allowing twice the linear memory and table space.

WebAssembly tables have a separate fixed limit of 1,048,576 entries per instance across all tables.
At eight bytes each on wazero's Go heap, that is 8 MiB plus spare capacity from `table.grow`.
SDK examples use one table of about 6,400–8,300 entries with Go or a few hundred with TinyGo.
If initial sizes exceed the total, registration fails with the limit in the error.
Otherwise the host distributes the remaining entries in table order, adding to each initial size up to its declared maximum, if any.
`table.grow` beyond that allocation fails and returns -1 to the guest.

Before compilation, the host rejects declarations exceeding these fixed limits and reports the limit.
It first rejects lengths and counts for sections, names and vectors of functions, elements or data that cannot fit in the module's bytes, because wazero would allocate before checking.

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
| `neighbor` | string | - | The neighbor's unicast IP address |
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
| `description` | string | — | Free text kept on the peer group and returned by `PeerGroupList` (`vinbero --json bgp peer-group list`). It is not copied to the members, whose status shows their own `description` |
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

Omitting both bounds for `classic` or `replace_csid` gives 16–65534.
For narrower functions the range ends one below the maximum and starts at 1 if 16 does not fit (only 1 for one bit).

[Earlier versions](usid.md#upgrade-from-an-earlier-version) used 16–65534 for both omission and two zeros.
To retain that range, set `function_auto_start: 16` and `function_auto_end: 65534`.
A `usid` locator warns at each startup if a function below the LIB band is in use.
It also warns if the range includes a node C-SID in the block.

Without bounds, new 16-bit `usid` allocations start at 0xE000.
Service SIDs recovered on first startup through graceful restart or `service_sids` in the state file retain their values and routes.
Manual assignments made later fail if automatic allocation at startup already claimed the value.

### `vrfs.*`

Declares VRF objects at boot (see [vrf.md](vrf.md) for the design). Runtime changes go through `vinbero vrf` / `VrfService`, and this section is additive. Removing an entry does not remove a kernel device that was already created; delete it explicitly with `vinbero vrf delete`.

| Key | Type | Description |
|---|---|---|
| `vrfs.default_deny` | bool | Apply `deny_action` to unclassified ingress ACs (default `false`) |
| `vrfs.deny_action` | string | Action under default-deny: `drop` (default) or `pass` |
| `vrfs.entries[].name` | string | VRF name. The reserved name `global` maps to vrf_id 0 (underlay); it can have ACs but not a kernel device |
| `vrfs.entries[].table_id` | uint32 | A non-zero value creates a kernel VRF device (an existing device is adopted). The FIB lookup target of End.DT4/DT6/DT46. The kernel-reserved 253 (default), 254 (main) and 255 (local) cannot be used; specifying one stops startup ([vrf.md](vrf.md#kernel-device-facet)) |
| `vrfs.entries[].members` | []string | Interfaces to enslave to the device. Requires `table_id` |
| `vrfs.entries[].enable_l3mdev_rule` | bool | Omitted: while the VRF has ACs, add the l3mdev ip rule at prio 1000 if it is missing. `true`: also add it when the device is created or adopted. `false`: do not add it, and log a warning while the VRF has ACs. Requires `table_id` ([vrf.md](vrf.md#l3mdev-rule)) |
| `vrfs.entries[].no_unreachable_default` | bool | Do not add the IPv4 / IPv6 `unreachable default` to the device's table. By default (false) it is added, so destinations not in the table stop there instead of going on to the main table. The value is applied at startup, taking precedence over the recorded state, and a changed value takes effect at the next startup (opting out removes the routes Vinbero added). Requires `table_id` |
| `vrfs.entries[].acs[].interface` | string | Ingress interface to classify into this VRF |
| `vrfs.entries[].acs[].vlan` | uint16 | VLAN ID (0..4095, 0 = untagged) |
| `vrfs.entries[].bridge.name` | string | Name of the L2 facet's bridge device. Delivery target of End.DT2/DT2M |
| `vrfs.entries[].bridge.bd_id` | uint32 | Bridge Domain ID (1..65535). This facet is the only source of the EVPN bridge domain; EVPN routes received by the same VRF's binding are installed into this bd |
| `vrfs.entries[].bridge.members` | []string | Interfaces to enslave to the bridge. An interface named for two devices ends in the last one, with a warning ([vrf.md](vrf.md#config)) |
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
Setting either key selects the file’s policy and removes the saved API policy from the state file.

An `irb` needs a `bridge` facet on the same entry with a `bd_id` of 1..65535, and two entries with the same `bd_id` and `anycast_mac` are refused. The gateway is attached at start after every VRF device and bridge exists, so the order of the entries does not matter, and removing the entry does not detach it (`vinbero vrf irb-detach`). A bridge that cannot carry a gateway, such as a CNI L2 network's or one with IPv6 off when the gateway has an `anycast_ipv6`, is logged and the rest of the node still starts; a gateway with only an IPv4 address attaches to a bridge with IPv6 off. A bridge domain with an IRB gateway runs its BUM in tc mode even when it is set to xdp ([bum_mode.md](bum_mode.md#bridge-features-lost-in-xdp-mode)).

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

vinberod takes no positional arguments. If there are extra words other than flags, it does not start and exits with an error. Flags after an extra word are not read, so if it started anyway, `vinberod --bgp-enabled false -c vinbero.yml` would enable BGP and use the configuration at the default path. Join the value of a boolean flag with `=`, as in `--bgp-enabled=false`. `help`, `--help` and `--version` only print and exit without starting the daemon.

Earlier versions started with the wrong configuration even when there were extra words. If a unit file or startup script still has extra words, the daemon no longer starts from this version on. Remove the word the error names, and if it is the value of a boolean flag, join it with `=`. Removing only `false` from `--bgp-enabled false` enables BGP.

Dynamic configuration that is not written in the YAML, such as SID functions, Headend, Bridge, VRF, FDB and plugins, is pushed to the daemon with the [`vinbero` CLI](getting_started.md) or over Connect RPC.

## HTTP limits and metrics

Keep RPC requests within 16 MiB both compressed and decompressed.
`PluginService` allows the larger of 64 MiB and twice the sum of `max_module_bytes` and `max_buffer_bytes` under `settings.cplane_plugins.limits` (defaults if omitted).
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
- BGP / Exporter: `vinbero_bgp_enabled`, `vinbero_bgp_peer_established{neighbor,peer_asn}`, `vinbero_bgp_peer_state_info{neighbor,peer_asn,state}`, `vinbero_bgp_export_prefixes{vrf}`, `vinbero_bgp_export_limit_reached{vrf}`, `vinbero_bgp_underlay_export_prefixes`, `vinbero_bgp_underlay_export_limit_reached`, `vinbero_bgp_evpn_export_macs{bd_id,vrf}`, `vinbero_bgp_evpn_export_rt3_advertised{bd_id,vrf}`, `vinbero_bgp_evpn_export_limit_reached{bd_id,vrf}`, `vinbero_bgp_evpn_export_ethernet_segments`
- Prober / control-plane plugins / scrape status: `vinbero_prober_enabled`, `vinbero_prober_path_up{group_id,path_index,dst}`, `vinbero_prober_path_rtt_seconds{group_id,path_index,dst}`, `vinbero_prober_path_transitions_total{group_id,path_index,dst}`, `vinbero_prober_path_miss_streak{group_id,path_index,dst}`, `vinbero_cplane_plugin_*`, `vinbero_scrape_success{subsystem}`
- Go / process runtime: `go_*`, `process_open_fds`, `process_resident_memory_bytes` and so on (the standard `prometheus/client_golang` collectors)

The following metrics cover BGP sessions and imported routes. A path imported into two VRFs counts twice in the VPN destination table. The table includes backup paths and paths awaiting a data plane write. Use the path counts to check imports, even when several paths share one forwarding entry.

| Metric | What to check |
| --- | --- |
| `vinbero_bgp_bfd_session_up{neighbor}` | Alert when a BFD-enabled neighbor stays at 0. An up session reports 1. |
| `vinbero_bgp_bfd_session_state_info{neighbor,state}` | The current local state has value 1. Check whether a session is stuck in `init`. |
| `vinbero_bgp_peer_received_paths{neighbor,peer_asn,family}` | Watch for a drop in Adj-RIB-In paths before import policy. Add-Paths can supply several paths per prefix. GoBGP reports 0 outside Established. |
| `vinbero_bgp_gr_active{neighbor,peer_asn,family}` | A value of 1 means the graceful restart helper is in GR or LLGR. Check how long recovery takes. |
| `vinbero_bgp_gr_phase_info{neighbor,peer_asn,family,phase}` | The current helper phase has value 1. Look for a transition from `stale` to `llgr_stale` before the return to `idle`. |
| `vinbero_bgp_llgr_stale_vpn_paths{family}` | Check how many paths in VPN destinations remain stale after recovery. The families are `vpnv4`, `vpnv6` and `evpn`. An RT5 path can inherit a stale gateway. |
| `vinbero_bgp_evpn_rt5_paths` | Check the RT5 path count in VPN destinations after a change to import route targets. |
| `vinbero_bgp_evpn_rt5_pending_gateway_paths` | A sustained increase means more RT5 paths have no matching RT2 gateway in any importing VRF. Each received path counts once. |
| `vinbero_bgp_evpn_irb_host_paths` | Check how many RT2 host paths reached VPN destinations through IRB. |
| `vinbero_bgp_evpn_irb_svi_neighbors` | Check how many SVI neighbours the applier records as installed. Compare with the kernel neighbour table if forwarding fails. |
