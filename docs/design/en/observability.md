# Observability and Prometheus Metrics

`vinberod` exposes Prometheus metrics over HTTP, emits structured logs to `stderr`, and provides live XDP / TC statistics through the `vinbero stats` CLI. This page documents the `/metrics` scrape architecture, all 43 `vinbero_*` metrics across every subsystem, practical Prometheus scrape and alert configurations, structured logging via `internal.logger`, and live packet triage with `vinbero stats` and `bpf-ninja`.

## 1. `/metrics` scrape architecture

The HTTP server configured by `internal.server.bind` (default `0.0.0.0:8080`, serving HTTP/1.1 and unencrypted HTTP/2) mounts three surfaces on the same listener: the Connect RPC API, the liveness endpoint `GET /health` (which returns `200 OK` with body `OK`), and the Prometheus exposition endpoint `GET /metrics`.

`metrics.NewHandler` (`pkg/metrics/collector.go`) constructs an isolated `prometheus.NewRegistry` rather than using the process-wide default registry, and registers three collectors:

- `collectors.NewGoCollector()` for Go runtime metrics (`go_goroutines`, `go_memstats_*`, `go_gc_*`, and related series)
- `collectors.NewProcessCollector(...)` for OS process metrics (`process_cpu_seconds_total`, `process_open_fds`, `process_resident_memory_bytes`, and related series)
- `metrics.NewCollector(src)` for Vinbero's own on-demand collector

The handler wraps that registry with `promhttp.HandlerFor(reg, promhttp.HandlerOpts{MaxRequestsInFlight: 4})`. At most four scrapes execute in parallel; a fifth concurrent request receives `503 Service Unavailable`.

Each scrape snapshots kernel BPF maps and control-plane state on demand instead of running a background polling loop. Querying GoBGP peer state (`BGPPeers.Peers`) uses an explicit `2s` context timeout (`scrapeTimeout = 2 * time.Second`) so a stalled BGP call cannot block the rest of the scrape. The HTTP server's read deadlines (`ReadHeaderTimeout` 10 seconds, `ReadTimeout` 5 minutes, `IdleTimeout` 2 minutes) also apply to `/health` and `/metrics`; see [configuration.md](configuration.md).

```mermaid
flowchart LR
    Prom["Prometheus"] -->|"GET /metrics"| HTTP["HTTP server (MaxRequestsInFlight: 4)"]
    HTTP --> Reg["Isolated Prometheus Registry"]
    Reg --> Go["Go and process collectors"]
    Reg --> VC["Vinbero Collector"]
    VC -->|"BPF maps"| DP["XDP/TC stats, slots, control maps"]
    VC -->|"2s timeout"| BGP["GoBGP peers, BFD, GR/LLGR"]
    VC --> Imp["Applier imports and exporters"]
    VC --> Prb["ECMP prober"]
    VC --> Cpl["Control-plane plugins"]
```

### Data-plane statistics gate (`settings.enable_stats`)

Data-plane packet and byte counters (`stats_map` and `slot_stats_*`) are gated by `settings.enable_stats` in `vinbero.yml`, which sets the eBPF `.rodata` constant `const volatile enable_stats` at program load time. With the default value `false`, the kernel BPF verifier eliminates counter writes as dead code, so the hot path incurs zero counter overhead and all `vinbero_xdp_*` packet and byte counters stay at `0`.

```yaml
settings:
  enable_stats: true
```

`vinbero_xdp_stats_enabled` exposes this startup setting as `1` or `0` so dashboards and alerts can distinguish "zero drops observed" from "data-plane statistics disabled".

### Subsystem scrape health (`vinbero_scrape_success`)

Scrape errors in one subsystem do not abort the entire `/metrics` response. Instead, `vinbero_scrape_success` reports per-subsystem collection status so Prometheus can alert on partial failures while still ingesting healthy series.

| Metric | Type | Labels | Description |
|---|---|---|---|
| `vinbero_scrape_success` | `gauge` | `subsystem` | Whether scraping a Vinbero metrics subsystem succeeded (`1`) or failed (`0`). |

The `subsystem` label takes up to four values:

- `xdp_stats`: reading `stats_map` via `ReadStats()`. On failure, `vinbero_xdp_packets_total` and `vinbero_xdp_bytes_total` are omitted for that scrape.
- `xdp_slot_stats`: reading all five `slot_stats_*` maps (`endpoint`, `headend_v4`, `headend_v6`, `headend_l2`, `service_return`). If one map type fails, that map type is skipped, the remaining map types are still emitted, and `vinbero_scrape_success{subsystem="xdp_slot_stats"}` is set to `0`.
- `bpf_maps`: counting live entries across the control BPF maps via `ReadMapUsage()`. When one map fails (for example, due to heavy concurrent FDB churn during map iteration), partial results for the remaining maps are still emitted while `vinbero_scrape_success{subsystem="bpf_maps"}` reports `0`.
- `bgp_peers`: querying GoBGP peer states within the `2s` timeout. Emitted only when `--bgp-enabled` is active. On error or timeout, per-peer session, BFD, and GR series are omitted while `vinbero_scrape_success{subsystem="bgp_peers"}` reports `0`; import and exporter metrics are still collected.

In-memory snapshots for VPN/EVPN imports, auto-advertise exporters, the ECMP prober, and control-plane plugins do not fail independently and do not emit `vinbero_scrape_success` series.

## 2. Prometheus metric reference

In addition to `vinbero_scrape_success` above and the standard Go (`go_*`) and process (`process_*`) collectors, Vinbero exposes 42 subsystem metrics (43 `vinbero_*` metrics in total) organized across six subsystems.

### Data plane and tail-call slots

These five metrics cover the `.rodata` gate, global XDP / TC counters, and per-slot tail-call invocation counters.

| Metric | Type | Labels | Description |
|---|---|---|---|
| `vinbero_xdp_stats_enabled` | `gauge` | none | Whether `settings.enable_stats` is enabled (`1` or `0`). |
| `vinbero_xdp_packets_total` | `counter` | `counter` | Total XDP / TC data-plane packets by counter name. |
| `vinbero_xdp_bytes_total` | `counter` | `counter` | Total XDP / TC data-plane bytes by counter name. |
| `vinbero_xdp_slot_packets_total` | `counter` | `map_type`, `slot`, `name` | Total packets invoked per tail-call `PROG_ARRAY` slot. |
| `vinbero_xdp_slot_bytes_total` | `counter` | `map_type`, `slot`, `name` | Total bytes invoked per tail-call `PROG_ARRAY` slot. |

Label and emission details:

- `counter` is the lowercase form of the 60 counter names in `StatsCounterName` (`pkg/bpf/maps.go`), such as `rx_packets`, `pass`, `drop`, `redirect`, `aborted`, `vrf_deny_drop`, `srh_invalid_drop`, and `decap_fib_drop`. See [troubleshooting.md](troubleshooting.md) for the complete cause and remediation guide for every drop and fallback counter.
- `map_type` identifies the tail-call `PROG_ARRAY`: `endpoint` (64 slots: built-in `0..31`, plugin `32..63`), `headend_v4` (32 slots: built-in `0..15`, plugin `16..31`), `headend_v6` (32 slots: built-in `0..15`, plugin `16..31`), `headend_l2` (32 slots: built-in `0..15`, plugin `16..31`), and `service_return` (8 built-in-only slots for `End.AS`, `End.AD`, `End.AM`).
- `name` is resolved in `resolveSlotLabel` (`pkg/metrics/collector.go`): if a dynamic XDP plugin is registered at `(map_type, slot)`, `name` is `plugin:<program_name>` (taking precedence); otherwise built-in slots resolve to formatted behavior names (`End`, `End.DT4`, `End.B6.Encaps`, `H.Encaps`, `H.Encaps.Red`, `End.AS`, and so on). Unassigned slots with zero packets (`Packets == 0` and empty `name`) are omitted to keep cardinality low; an unregistered slot that still holds non-zero packets from earlier traffic continues to appear with `name=""` until reset.
- Running `vinbero stats reset` or `vinbero stats slot reset` zeroes the underlying `PERCPU_ARRAY` maps. Prometheus `rate()` and `increase()` detect the counter reset automatically.

### BPF control map capacity

These two metrics report live occupancy and configured capacity (`max_entries`) across 21 Vinbero control BPF maps so operators can detect table exhaustion before insertions fail.

| Metric | Type | Labels | Description |
|---|---|---|---|
| `vinbero_bpf_map_entries` | `gauge` | `map` | Current number of live entries in a Vinbero control BPF map. |
| `vinbero_bpf_map_max_entries` | `gauge` | `map` | Configured maximum capacity (`max_entries`) of a Vinbero control BPF map. |

Monitored `map` names (`pkg/bpf/map_usage.go`): `sid_function_map`, `headend_v4_map`, `headend_v6_map`, `local_prefix_v4_map`, `local_prefix_v6_map`, `headend_l2_map`, `fdb_map`, `bd_peer_map`, `dx2v_map`, `sr_policy_map`, `sr_policy_lists_map`, `ecmp_group_map`, `ecmp_path_map`, `service_ingress_map`, `mup_uplink_v4_map`, `mup_uplink_v6_map`, `esi_map`, `ingress_vrf_map`, `bd_irb_gw_map`, `svi_to_bd_map`, and `sid_aux_map`.

Counting behavior to keep in mind:

- Hash and LPM trie maps are enumerated once per scrape using `BPF_MAP_GET_NEXT_KEY` with a walk bound of `4 * max_entries` steps. Under heavy concurrent key churn where the walk restarts repeatedly or sees more keys than `max_entries`, counting that map aborts with a churn error, setting `vinbero_scrape_success{subsystem="bpf_maps"}` to `0` while still reporting the other maps.
- `sid_aux_map` is an `ARRAY` map, so live entries are counted from non-empty owner tags in `aux_owner_map`, excluding reserved sentinel slot `0` ("no aux").
- `sr_policy_lists_map` reports `max_entries - 1` as its capacity to exclude the reserved replacement slot.
- To resize maps, adjust `settings.entries.*.capacity` in `vinbero.yml` (see [configuration.md](configuration.md)). Remember that changing capacities on pinned maps requires rebuilding the pins.

### BGP sessions, BFD, Graceful Restart, and VPN/EVPN imports

These 13 metrics track the in-process GoBGP speaker, per-peer session and BFD state, Graceful Restart (GR) and Long-Lived Graceful Restart (LLGR, RFC 9494) helper status, and VPN / EVPN route imports in the applier.

| Metric | Type | Labels | Description |
|---|---|---|---|
| `vinbero_bgp_enabled` | `gauge` | none | Whether the in-process BGP speaker (`--bgp-enabled`) is enabled (`1` or `0`). Always emitted. |
| `vinbero_bgp_peer_established` | `gauge` | `neighbor`, `peer_asn` | Whether a BGP peer session is in the `established` state (`1` or `0`). |
| `vinbero_bgp_peer_state_info` | `gauge` | `neighbor`, `peer_asn`, `state` | Info metric set to `1` for the peer's current BGP FSM state. |
| `vinbero_bgp_bfd_session_up` | `gauge` | `neighbor` | Whether the BFD session is `up` (`1` or `0`). Emitted only for BFD-enabled peers. |
| `vinbero_bgp_bfd_session_state_info` | `gauge` | `neighbor`, `state` | Info metric set to `1` for the current local BFD session state. Emitted only for BFD-enabled peers. |
| `vinbero_bgp_peer_received_paths` | `gauge` | `neighbor`, `peer_asn`, `family` | Adj-RIB-In paths before import policy, including stale paths retained during GR / LLGR. |
| `vinbero_bgp_gr_active` | `gauge` | `neighbor`, `peer_asn`, `family` | Whether the GR helper is retaining stale paths for that peer and family (`1` or `0`). |
| `vinbero_bgp_gr_phase_info` | `gauge` | `neighbor`, `peer_asn`, `family`, `phase` | Info metric set to `1` for the current GR helper phase. |
| `vinbero_bgp_llgr_stale_vpn_paths` | `gauge` | `family` | LLGR-stale paths held in VPN destinations, counted per importing VRF (`vpnv4`, `vpnv6`, `evpn`). |
| `vinbero_bgp_evpn_rt5_paths` | `gauge` | none | EVPN Type 5 paths held in VPN destinations, counted per importing VRF. |
| `vinbero_bgp_evpn_rt5_pending_gateway_paths` | `gauge` | none | Received EVPN Type 5 paths waiting for RT2 gateway resolution in every importing VRF. |
| `vinbero_bgp_evpn_irb_host_paths` | `gauge` | none | EVPN Type 2 IRB host paths held in VPN destinations, counted per importing VRF. |
| `vinbero_bgp_evpn_irb_svi_neighbors` | `gauge` | none | SVI neighbours recorded as installed by the EVPN applier. |

Label values and semantics:

- `state` on `vinbero_bgp_peer_state_info` uses lowercase GoBGP FSM state names: `unspecified`, `idle`, `connect`, `active`, `opensent`, `openconfirm`, and `established`. Pending unnumbered peers appear with their interface name as `neighbor` in state `active` (or `idle` when `admin_down: true`).
- `state` on `vinbero_bgp_bfd_session_state_info` uses lowercase local BFD states: `unspecified`, `up`, `down`, `admin_down`, and `init`. BFD series appear only for peers with `bfd.enabled: true` and an active BFD state report.
- `family` on `vinbero_bgp_peer_received_paths`, `vinbero_bgp_gr_active`, and `vinbero_bgp_gr_phase_info` uses Vinbero family names (`vpnv4`, `vpnv6`, `ipv4_unicast`, `ipv6_unicast`, `sr_policy_ipv6`, `evpn`, `mup_ipv4`, `mup_ipv6`, `ls`, and configured `opaque_families`). With ADD-PATH enabled, multiple paths for one prefix are counted separately.
- `phase` on `vinbero_bgp_gr_phase_info` is `idle` (normal operation, `vinbero_bgp_gr_active == 0`), `stale` (standard MP-GR retaining stale routes, `vinbero_bgp_gr_active == 1`), or `llgr_stale` (RFC 9494 LLGR retaining stale routes, `vinbero_bgp_gr_active == 1`).
- In the applier's VPN destination table (`vinbero_bgp_llgr_stale_vpn_paths`, `vinbero_bgp_evpn_rt5_paths`, `vinbero_bgp_evpn_irb_host_paths`), a path imported into two VRFs counts once per importing VRF, and the total includes backup paths and paths waiting for a data-plane write. An EVPN RT5 path can inherit `LLGR_STALE` status from a stale gateway. In contrast, `vinbero_bgp_evpn_rt5_pending_gateway_paths` counts each received RT5 path once when no importing VRF has resolved its RT2 gateway.
- Compare `vinbero_bgp_evpn_irb_svi_neighbors` against the Linux kernel neighbour table (`ip neigh show dev <bridge>`) when troubleshooting symmetric or asymmetric IRB forwarding.

### Auto-advertise exporters

These nine metrics monitor the L3VPN / underlay exporter (`bgp.global.auto_advertise: true`) and the EVPN exporter (`bgp.global.evpn_auto_advertise: true`). Series are emitted only when the corresponding exporter is active.

| Metric | Type | Labels | Description |
|---|---|---|---|
| `vinbero_bgp_export_prefixes` | `gauge` | `vrf` | Number of VRF prefixes currently auto-advertised as VPNv4, VPNv6, and EVPN RT5. |
| `vinbero_bgp_export_limit_reached` | `gauge` | `vrf` | Whether a VRF auto-advertise exporter has hit its `max_prefixes` limit (`1` or `0`). |
| `vinbero_bgp_underlay_export_prefixes` | `gauge` | none | Number of main-table IPv6 underlay prefixes currently auto-advertised. |
| `vinbero_bgp_underlay_export_limit_reached` | `gauge` | none | Whether the IPv6 underlay auto-advertise exporter has hit `underlay_max_prefixes` (`1` or `0`). |
| `vinbero_bgp_evpn_export_macs` | `gauge` | `bd_id`, `vrf` | Number of local MAC addresses currently auto-advertised as EVPN RT2 for a bridge domain. |
| `vinbero_bgp_evpn_export_rt3_advertised` | `gauge` | `bd_id`, `vrf` | Whether EVPN RT3 (Inclusive Multicast) is currently advertised for a bridge domain (`1` or `0`). |
| `vinbero_bgp_evpn_export_limit_reached` | `gauge` | `bd_id`, `vrf` | Whether an EVPN bridge-domain exporter has hit its `max_prefixes` limit (`1` or `0`). |
| `vinbero_bgp_evpn_export_ethernet_segments` | `gauge` | none | Number of local Ethernet Segments currently auto-advertised as EVPN RT4. |
| `vinbero_bgp_evpn_export_rt4_pending_withdrawals` | `gauge` | none | Number of EVPN RT4 withdrawals waiting for a retry. |

Operational notes:

- `vinbero_bgp_export_prefixes` sums both VPNv4 / VPNv6 and EVPN RT5 prefixes originated for that VRF; IRB-only VRFs without L3 redistribution are omitted from VRF export snapshots.
- `vinbero_bgp_underlay_export_prefixes` and `vinbero_bgp_underlay_export_limit_reached` appear only when `bgp.global.underlay_redistribute` is configured alongside `bgp.global.auto_advertise: true`.
- `vinbero_bgp_evpn_export_rt4_pending_withdrawals` tracks failed RT4 withdrawals (including old RDs of reconfigured or deleted Ethernet Segments) that are retried on subsequent FDB passes; a sustained non-zero value indicates BGP withdrawal failures that need log inspection.

### ECMP path prober

These five metrics monitor the active ICMPv6 echo self-prober for SRv6 ECMP path groups (`prober.enable: true`, requiring `--bgp-enabled` and a locally assigned probe source address; see [ecmp.md](ecmp.md)).

| Metric | Type | Labels | Description |
|---|---|---|---|
| `vinbero_prober_enabled` | `gauge` | none | Whether the active SRv6 ECMP path prober is enabled (`1` or `0`). Always emitted. |
| `vinbero_prober_path_up` | `gauge` | `group_id`, `path_index`, `dst` | Liveness of a probed ECMP path (`1` = up, `0` = down). |
| `vinbero_prober_path_rtt_seconds` | `gauge` | `group_id`, `path_index`, `dst` | Most recent probe round-trip time for an ECMP path in seconds. |
| `vinbero_prober_path_miss_streak` | `gauge` | `group_id`, `path_index`, `dst` | Consecutive missed probe replies for an ECMP path. |
| `vinbero_prober_path_transitions_total` | `counter` | `group_id`, `path_index`, `dst` | Total up/down liveness state transitions observed for an ECMP path. |

Label and emission details:

- `vinbero_prober_path_rtt_seconds` is emitted only for probeable paths that have received at least one reply. Paths that have never replied or are not probeable do not export an RTT sample.
- Unprobeable paths (such as plugin paths declared without a probe destination) still export `vinbero_prober_path_up` as `1`, `vinbero_prober_path_miss_streak` as `0`, and `vinbero_prober_path_transitions_total` as `0`, with `dst=""` when no destination address is set.

### Control-plane plugins

These eight metrics expose the health, resource inventory, event backlog drops, restarts, and WASM linear memory usage of running control-plane plugins (`--bgp-enabled`). See [cplane-plugin.md](cplane-plugin.md) and [plugin_status.md](plugin_status.md) for lifecycle details.

| Metric | Type | Labels | Description |
|---|---|---|---|
| `vinbero_cplane_plugin_alive` | `gauge` | `name`, `backend` | Whether a registered control-plane plugin is alive (`1`) or dead (`0`). |
| `vinbero_cplane_plugin_headend_entries` | `gauge` | `name`, `backend` | Number of headend forwarding entries currently held by the plugin. |
| `vinbero_cplane_plugin_advertised_routes` | `gauge` | `name`, `backend` | Number of BGP routes currently originated by the plugin. |
| `vinbero_cplane_plugin_local_sids` | `gauge` | `name`, `backend` | Number of local SIDs currently held by the plugin. |
| `vinbero_cplane_plugin_dropped_events_total` | `counter` | `name`, `backend` | Total event batches dropped because the plugin could not keep up. |
| `vinbero_cplane_plugin_quarantined_events_total` | `counter` | `name`, `backend` | Total events quarantined by the plugin. |
| `vinbero_cplane_plugin_restarts` | `gauge` | `name`, `backend` | Consecutive instance restarts or failure streak since the last healthy delivery. |
| `vinbero_cplane_plugin_memory_bytes` | `gauge` | `name`, `backend` | Current linear memory size in bytes for a WASM plugin (`0` for `native`). |

Important details:

- Every series carries `name` (the registration name) and `backend` (`wasm` or `native`).
- `vinbero_cplane_plugin_memory_bytes` multiplies the running instance's `MemoryPages` by the WebAssembly page size of `65536` bytes (64 KiB). Because WASM linear memory never shrinks, this reports the running instance's high-water mark; compare it against `settings.cplane_plugins.limits.max_memory_pages * 65536` (default `1024 * 65536` = 64 MiB). For `backend="native"`, the metric is always `0`.
- `vinbero_cplane_plugin_restarts` is a `gauge` rather than a `counter`: it reflects the current consecutive failure streak (instance restarts, tick failures, observation failures, or publication failures) since the last healthy delivery, and resets to `0` once healthy processing resumes. Once the restart limit is exceeded, `vinbero_cplane_plugin_alive` drops to `0`.
- Plugins that failed to restore at startup are not present in the running plugin registry and do not emit these metrics; check them with `vinbero plugin cplane stats` (see [plugin_status.md](plugin_status.md)).

## 3. Prometheus scrape configuration and alert rules

### Scrape configuration

Point Prometheus at each node's `internal.server.bind` address on `/metrics`. Keep `scrape_timeout` comfortably above the `2s` BGP peer query timeout plus BPF map walk time (for example, `10s`), and ensure no more than four scrapers poll the same `vinberod` instance simultaneously (`MaxRequestsInFlight: 4`).

```yaml
scrape_configs:
  - job_name: vinbero
    metrics_path: /metrics
    scrape_interval: 15s
    scrape_timeout: 10s
    static_configs:
      - targets:
          - 192.0.2.10:8080   # pe1 internal.server.bind
          - 192.0.2.11:8080   # pe2 internal.server.bind
```

Use `GET /health` for liveness probes (systemd watchdog helpers, Kubernetes probes, or load-balancer checks) so health checks do not trigger full BPF map walks.

### Recommended alert rules

Save the following rule group (for example, `vinbero-alerts.yml`) and reference it from `rule_files` in `prometheus.yml`. Tune `for` durations and drop-rate thresholds to match your network baseline.

```yaml
groups:
  - name: vinbero
    rules:
      - alert: VinberoScrapeSubsystemFailed
        expr: vinbero_scrape_success == 0
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Vinbero metrics subsystem scrape failed"
          description: "Subsystem {{ $labels.subsystem }} on {{ $labels.instance }} failed to scrape."

      - alert: VinberoBpfMapSaturationHigh
        expr: (vinbero_bpf_map_entries / (vinbero_bpf_map_max_entries > 0)) > 0.85
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "Vinbero BPF map occupancy above 85%"
          description: "Map {{ $labels.map }} on {{ $labels.instance }} is above 85% capacity."

      - alert: VinberoBgpPeerDown
        expr: vinbero_bgp_peer_established == 0
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "Vinbero BGP peer is not established"
          description: "BGP peer {{ $labels.neighbor }} (AS {{ $labels.peer_asn }}) on {{ $labels.instance }} is down."

      - alert: VinberoBgpBfdSessionDown
        expr: vinbero_bgp_bfd_session_up == 0
        for: 30s
        labels:
          severity: critical
        annotations:
          summary: "Vinbero BFD session is down"
          description: "BFD session to {{ $labels.neighbor }} on {{ $labels.instance }} is not up."

      - alert: VinberoBgpExportLimitReached
        expr: >-
          (vinbero_bgp_export_limit_reached == 1)
          or (vinbero_bgp_underlay_export_limit_reached == 1)
          or (vinbero_bgp_evpn_export_limit_reached == 1)
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "Vinbero auto-advertise prefix or MAC limit reached"
          description: "Auto-advertise export cap reached on {{ $labels.instance }}."

      - alert: VinberoEvpnRt5PendingGatewaySustained
        expr: vinbero_bgp_evpn_rt5_pending_gateway_paths > 0
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "EVPN RT5 paths stuck waiting for RT2 gateway resolution"
          description: "{{ $value }} RT5 paths on {{ $labels.instance }} have no resolved gateway."

      - alert: VinberoCplanePluginDead
        expr: vinbero_cplane_plugin_alive == 0
        for: 30s
        labels:
          severity: critical
        annotations:
          summary: "Vinbero control-plane plugin is dead"
          description: "Plugin {{ $labels.name }} ({{ $labels.backend }}) on {{ $labels.instance }} stopped after repeated failures."

      - alert: VinberoCplanePluginRestarting
        expr: vinbero_cplane_plugin_restarts > 0
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Vinbero control-plane plugin restart streak active"
          description: "Plugin {{ $labels.name }} ({{ $labels.backend }}) on {{ $labels.instance }} has {{ $value }} consecutive restarts."

      - alert: VinberoCplanePluginDroppedEvents
        expr: increase(vinbero_cplane_plugin_dropped_events_total[5m]) > 0
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Vinbero control-plane plugin is dropping event batches"
          description: "Plugin {{ $labels.name }} ({{ $labels.backend }}) on {{ $labels.instance }} dropped event batches."

      - alert: VinberoXdpDropRateHigh
        expr: >-
          rate(vinbero_xdp_packets_total{counter="drop"}[5m]) > 0
          and on(job, instance) vinbero_xdp_stats_enabled == 1
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Vinbero XDP data-plane drops detected"
          description: "XDP drop rate on {{ $labels.instance }} is {{ $value }} pps."
```

What each alert means and where to look first:

| Alert | Trigger condition | First check |
|---|---|---|
| `VinberoScrapeSubsystemFailed` | `vinbero_scrape_success == 0` for 2 minutes | Check `subsystem` label (`bgp_peers` timeout, `bpf_maps` FDB churn, or `xdp_*` map error) and `vinberod` logs. |
| `VinberoBpfMapSaturationHigh` | Map occupancy exceeds `85%` for 5 minutes | Check which map is filling (`fdb_map`, `headend_v4_map`, `sid_function_map`, etc.), verify `max_learned_macs` or route volume, and plan a capacity increase in [configuration.md](configuration.md). |
| `VinberoBgpPeerDown` | Peer not `established` for 1 minute | Run `vinbero bgp peer list` and check `vinbero_bgp_peer_state_info` and `vinbero_bgp_gr_phase_info`. |
| `VinberoBgpBfdSessionDown` | BFD session not `up` for 30 seconds | Run `vinbero bgp bfd list` and inspect `vinbero_bgp_bfd_session_state_info` (for example, stuck in `init` or `down`). |
| `VinberoBgpExportLimitReached` | VRF, underlay, or EVPN BD exporter at limit for 1 minute | Inspect `max_prefixes` / `underlay_max_prefixes` in `vinbero.yml` and check for route leaks or MAC storms. |
| `VinberoEvpnRt5PendingGatewaySustained` | Unresolved RT5 gateway paths for 5 minutes | Verify RT2 advertisement from the remote PE, EVPN import RTs, and `vinbero vrf-bgp list`. |
| `VinberoCplanePluginDead` | Plugin stopped (`alive == 0`) for 30 seconds | Run `vinbero plugin cplane stats --name <name>` and inspect logs before the stop (see [plugin_status.md](plugin_status.md)). |
| `VinberoCplanePluginRestarting` | `restarts > 0` for 2 minutes | Check for guest traps, `call_timeout_ms` overruns, or WASM OOM via `vinbero_cplane_plugin_memory_bytes`. |
| `VinberoCplanePluginDroppedEvents` | Event batch drops over 5 minutes | Check guest CPU / call duration and `vinbero plugin cplane stats` for delivery lag or `pending_declarations`. |
| `VinberoXdpDropRateHigh` | Non-zero XDP drop rate over 5 minutes | Break down by cause counter (`*_drop`) and look up the cause in [troubleshooting.md](troubleshooting.md). |

### Useful PromQL queries for investigation

```promql
# Top 5 XDP drop causes in packets per second
topk(5, rate(vinbero_xdp_packets_total{counter=~".*_drop"}[5m]) > 0)

# Tail-call traffic per slot (built-in and plugin)
sum by (instance, map_type, slot, name) (rate(vinbero_xdp_slot_packets_total[5m]))

# BPF control map utilization ratio (0.0 to 1.0)
vinbero_bpf_map_entries / (vinbero_bpf_map_max_entries > 0)

# ECMP paths currently marked down by the prober
vinbero_prober_path_up == 0

# WASM control-plane plugin linear memory in MiB
vinbero_cplane_plugin_memory_bytes{backend="wasm"} / (1024 * 1024)
```

## 4. Structured daemon logging (`internal.logger`)

`vinberod` builds a `zap` logger in `pkg/logger/logger.go` from the `internal.logger` block in `vinbero.yml` (`pkg/config/internal.go`). Logs are always written to `stderr`; there is no `output` key in `internal.logger`, so systemd `journald`, container log drivers, or a log shipper collect daemon output directly from standard error.

| Key | Type | Default | Description |
|---|---|---|---|
| `level` | enum | `info` | Minimum log level: `debug`, `info`, `warn` (`warning` is also accepted), or `error`. Invalid values fail startup. |
| `format` | enum | `text` | Output format: `text` or `json`. Any other value falls back to `text` and emits a warning regardless of `level`. |
| `no_color` | bool | `false` | Disable ANSI level colors in `text` format (recommended for `journald` and log files; ignored in `json` format). |
| `add_caller` | bool | `false` | Append short `file:line` caller location (`caller` field). Automatically enabled when `level` is `debug`. |

Both formats emit an RFC 3339 timestamp (`ts`), log level (`level`), component logger name (`logger`, such as `bgp_route`, `sid_function`, or `mup`), and message (`msg`). In `json` format, entries at `error` and above also include a `stacktrace` field; `text` format omits stack traces so each log entry remains a single line.

Recommended configuration for production log aggregation:

```yaml
internal:
  logger:
    level: info
    format: json
    no_color: true
    add_caller: false
```

When running under systemd with `format: json`, filter structured warnings and errors directly with `jq`:

```bash
journalctl -u vinberod -o cat --since "15 min ago" |
  jq 'select(.level == "warn" or .level == "error") | {ts, level, logger, msg}'
```

For the full YAML configuration reference, see [configuration.md](configuration.md).

## 5. Live packet triage with `vinbero stats` and `bpf-ninja`

Prometheus metrics tell you *when* and *which* subsystem degraded; `vinbero stats` and [bpf-ninja](https://github.com/takehaya/bpf-ninja) narrow a data-plane drop down to the exact counter, tail-call slot, and packet header.

1. Confirm `settings.enable_stats: true` is active (`vinbero_xdp_stats_enabled == 1`).
2. Snapshot global counters and per-slot execution counts with `vinbero stats`. Use `--type`, `--top`, `--plugin-only`, `--all`, and `--json` to focus on the active hook or custom XDP plugin slot (see [cli.md](cli.md) for all CLI flags).
3. Reset counters before sending a controlled reproduction packet so only the delta appears.
4. Look up the rising counter name in [troubleshooting.md](troubleshooting.md) to identify the exact drop or kernel-fallback condition and control-plane check.
5. Because Vinbero's hot path intentionally omits built-in ring-buffer packet tracing to keep latency and instruction counts minimal, attach `bpf-ninja` to the target interface or XDP / TC programs (`vinbero_main`, `tailcall_endpoint_*`, `tailcall_headend_*`, `vinbero_tc_ingress`) to inspect live packet headers alongside each program's return verdict (`XDP_DROP`, `XDP_PASS`, `XDP_REDIRECT`).

```bash
# Snapshot global XDP/TC counters and the busiest tail-call slots
vinbero stats show
vinbero stats slot show --top 10

# Inspect only plugin slots in endpoint or headend maps (JSON output)
vinbero --json stats slot show --type endpoint --plugin-only

# Zero counters before sending a minimal reproduction packet
vinbero stats reset
vinbero stats slot reset
```

Related documentation:

- [troubleshooting.md](troubleshooting.md): all 60 XDP / TC statistics counters, symptom-by-symptom diagnosis, and `bpf-ninja` steps
- [configuration.md](configuration.md): `internal.server.bind`, `internal.logger`, `settings.enable_stats`, `settings.entries.*.capacity`, and HTTP limits
- [cli.md](cli.md): full `vinbero` CLI command and flag reference (`stats`, `bgp`, `prober`, `plugin`)
- [cplane-plugin.md](cplane-plugin.md): control-plane plugin quotas, memory limits, and delivery lifecycle
- [plugin_status.md](plugin_status.md): reading `vinbero plugin cplane stats` and diagnosing stopped or unrestored plugins
- [ecmp.md](ecmp.md): ECMP path group liveness probing and fast reroute
