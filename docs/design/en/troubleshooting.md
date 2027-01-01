# Troubleshooting and statistics counters

This document covers control-plane and startup troubleshooting by symptom, followed by the XDP / TC statistics counters that explain why a packet was dropped or handed back to the kernel.

## 1. Troubleshooting by symptom

Check the `vinberod` startup output and daemon log first for control-plane errors and warnings. When sessions and bindings are up and traffic still fails, check `vinbero stats show` to identify the drop reason. Counters named in this table, such as `VRF_DENY_DROP` and `SLOT_EMPTY_DROP`, stay at 0 unless `settings.enable_stats: true` is set; see [section 2](#2-enabling-and-reading-the-statistics-counters).

| Symptom | Log line or check | Cause and fix |
|---|---|---|
| `vinberod` exits on configuration or flags | `invalid config: line N: unknown key ...` or `unexpected argument "..."` | `vinbero.yml` has an unknown key, an empty list item, or a fractional integer, or the command line contains an unexpected positional argument. Fix the named key, and write boolean flag values with `=`, such as `--bgp-enabled=false`. See [configuration.md](configuration.md). |
| `vinberod` exits on a lock or listen error | `another vinberod is running with the ...` or `start server: listen tcp ...` | Another `vinberod` uses the same `settings.state_path`, `settings.pin_maps.path`, or `internal.server.bind`. Stop the other process, or give each instance its own storage paths and listen address. See [persistence.md](persistence.md). |
| `vinberod` exits on pinned BPF maps | `pinned maps in ... do not match this build`, `aux_owner_map lacks the builtin owner tag`, or `hold Ethernet Segment peers in the flood [0, 32) range` | A `settings.entries.*.capacity` value changed, a build with a different map layout was installed, or stale pins remain. Restore the original capacity if only capacity changed. If you need to rebuild, plan a forwarding interruption and follow [rebuilding pinned maps](persistence.md#rebuilding-pinned-maps). |
| `vinberod` exits on `state.json`, VRFs, or XDP attach | `unknown field`, `table N is reserved by the kernel`, `link ... not a VRF device`, missing bridge `members`, or XDP attach `device or resource busy` | Check for kernel-reserved tables (253–255), conflicting device names, or missing interfaces. Detach foreign XDP programs with `ip link set dev <iface> xdp off`. See [persistence.md](persistence.md) and [vrf.md](vrf.md). |
| Kernel logs a warning on `vinberod` startup and `/proc/sys/kernel/tainted` includes 512 (`W`) | `verifier bug: REG INVARIANTS VIOLATION` in `dmesg`, once per boot | Vinbero v0.2.0 and v0.2.1 trigger this on Linux 6.17, 6.18 before 6.18.17, and 6.19 before 6.19.7. Forwarding works normally, but `kernel.panic_on_warn=1` halts the host; update Vinbero or use a kernel outside these ranges. |
| BGP session stays down (`vinbero bgp peer list`) | BGP RPCs return `FailedPrecondition`, no TCP 179 listener, or `VRF_DENY_DROP` rises | Start `vinberod` with `--bgp-enabled`, and set `bgp.global.listen_port: 179` for inbound sessions. Do not set `passive: true` on both ends. Add underlay routes to peer loopbacks with `src <next_hop>`, and under `vrfs.default_deny: true` register underlay ports as ACs of the `global` VRF. See [cni.md](cni.md) and [srv6_bgp.md](srv6_bgp.md). |
| BGP routes arrive, or local routes exist, without forwarding or advertisement | `not installed until the source locator is registered`, `VRF BGP binding has no access circuits`, `no free peer index`, or prefix / MAC limit log | Check Route Targets with `vinbero vrf-bgp list`; configuring even one export-only RT on a family ends default-allow for that family. Register customer ports with `vinbero vrf ac-add` and register `bgp.global.source_locator`. `redistribute static` exports only routes marked `proto static`. If export-limit metrics read 1, check `max_prefixes` and free peer indices. See [srv6_bgp.md](srv6_bgp.md) and [vrf.md](vrf.md). |
| In the [symmetric IRB example](srv6_bgp.md#routing-between-subnets-with-rt5-and-irb), `vinbero headend-v4 list --vrf blue` on PE 1 lacks the `/32` host route | `vinbero vrf irb-list` and `ip neigh show dev br200` on PE 2 | The SVI advertises only hosts learned dynamically via ARP; static neighbors are excluded. If the host is learned, verify IRB mode, L3 VRF, auto-advertise flags, and the L3 VRF export RT. |
| ECMP prober stays off (`vinbero prober status`) | `prober.enable requires --bgp-enabled` or `prober disabled: cannot resolve probe source` | Start with `--bgp-enabled`. Assign the probe source address (`bgp.global.next_hop`, or the base of `bgp.global.source_locator` when unset) to a local interface such as `lo` before startup because it is checked only at boot. See [configuration.md](configuration.md) and [ecmp.md](ecmp.md). |
| Unicast frames in a static L2VPN bridge domain keep flooding | `vinbero fdb list` shows no `remote` MACs behind a remote PE | Pass `--remote-src-addr <far-pe-src>` to `vinbero peer create` so `End.DT2` can match the outer source address and learn inner MACs. See [bridge_domain.md](bridge_domain.md). |
| XDP plugin does not run after restart, or a deleted SID prefix keeps dropping packets | `could not load a recorded XDP plugin again; its slot stays empty`, or `vinbero sid hold list` lists the prefix | Check `vinbero plugin list` and register the plugin again with `vinbero plugin register`; see [plugin-sdk.md](plugin-sdk.md). A deleted SID stays held and drops packets until `settings.sid_hold_time_sec` expires or `vinbero sid hold release <prefix>` releases it; see [configuration.md](configuration.md). |

### Checking an empty plugin slot

`vinbero plugin list` shows registered programs. For an empty slot, look up its `map_type` and `slot` in the startup log. Read `action` on the info message `configured empty plugin slot` (`auto` or `drop`) or the warning `empty plugin slot passes packets to Linux` (`linux`). Disregard records marked `ignoring`. The default is `auto` when no valid record applies. An `index` in a `settings.empty_plugin_slots` warning counts from zero.

`auto` cannot see a VRF behind a VLAN device, bridge or macvlan. Set [`drop` or `linux`](configuration.md#settingsempty_plugin_slots) to bypass the FIB check. The former discards the packet and the latter passes it to Linux without trying a covering headend.

Replace a live plugin by registering it again in the same slot without unregistering first.
Choose `drop` if the plugin must run, and choose `linux` only if every entry sharing the slot can safely use the host’s routes.

## 2. Enabling and reading the statistics counters

Set `settings.enable_stats: true` in `vinbero.yml` and start `vinberod`. `enable_stats` is defined as a `const volatile` variable in `.rodata`. With the default value (`false`), the kernel's BPF verifier removes the counter update paths as dead code when the BPF programs are loaded, so the counters cost nothing on the hot path and all of them read 0.

```yaml
settings:
  enable_stats: true
```

After startup, check the global counters and the per-slot counters.

```bash
# Global statistics (packets and bytes)
vinbero stats show

# Runs per tail-call slot (endpoint / headend_v4 / headend_v6 / headend_l2 / service_return)
vinbero stats slot show

# Reset the counters (to compare before and after reproducing a problem)
vinbero stats reset
vinbero stats slot reset
```

If `DROP` or `PASS` in `stats show` is going up, use the per-cause counters below to identify which path fired. The HTTP server also exposes global and per-slot counters in Prometheus format at `GET /metrics` as `vinbero_xdp_packets_total`, `vinbero_xdp_bytes_total`, `vinbero_xdp_slot_packets_total` and `vinbero_xdp_slot_bytes_total`. See [configuration.md](configuration.md).

See [C-SID packet counters](usid.md#c-sid-packet-counters) for zero NEXT arguments and service SID folding.

## 3. Statistics counters and what to do about them

### Overall actions

| Counter | Meaning |
|---|---|
| `RX_PACKETS` | All packets received by the XDP entry point (`vinbero_main`) |
| `PASS` | Packets passed to the kernel stack with `XDP_PASS` |
| `DROP` | Packets discarded with `XDP_DROP` |
| `REDIRECT` | Packets forwarded to an output interface with `XDP_REDIRECT` |
| `ABORTED` | Number of times `XDP_ABORTED` occurred (abnormal BPF execution) |

### Ingress VRF / parsing / SRH / Hop Limit

| Counter | Cause | What to check or do |
|---|---|---|
| `VRF_DENY_DROP` | Under `vrfs.default_deny: true`, a packet arrived on a port or VLAN that belongs to no VRF AC and was discarded | Check AC assignments with `vinbero vrf show`, and register underlay ports as ACs of the `global` VRF |
| `VLAN_UNMAPPED_DROP` | An unregistered VLAN tag arrived on a port belonging to a tenant VRF, or `End.DX2V` received an untagged or unmapped VLAN frame | Register the required VLANs with `vinbero vrf ac-add`, `vinbero hl2 create`, or `vinbero vt create` |
| `PKT_PARSE_DROP` | Discarded due to a short packet (including a truncated SRH or inner header at decap), an SRH that exceeds the IPv6 Payload Length or a segment list that exceeds Hdr Ext Len at L3 or L2 decap, missing required aux, failed `bpf_xdp_adjust_head`, invalid segment count, or failure to write the SID or headend dispatch context | Check the MTU and VLAN tag length of incoming frames, and verify the required aux and the tail-call context map |
| `SRH_INVALID_DROP` | SRH `Segments Left` out of range, insufficient `Hdr Ext Len`, an SRH extending beyond the frame or the IPv6 Payload Length in transit, failed PSP/USP SRH removal, or a `Segments Left` value rejected by `End.M.GTP6.E` / `End.M.GTP4.E`. The [NEXT-C-SID shift](usid.md) (uN, uT and uA with a non-zero Argument) does not look at the SRH | Check `Hdr Ext Len`, `Last Entry`, and `Segments Left` in the SRH built by the sender |
| `HOP_LIMIT_PASS` | XDP passed an expired packet to Linux for ICMPv6 Time Exceeded after a [NEXT-C-SID shift or REPLACE-C-SID advance](usid.md). This requires untagged ingress, no VRF binding, a nonlocal next SID, a FIB result of success or `NO_NEIGH` and an available token (50 packets/s per CPU, burst 8). Otherwise XDP counts `HOP_LIMIT_DROP` | Check IPv6 forwarding and the route to the updated destination. If traceroute still shows `*`, check ICMPv6 filters and rate limits. Classic SIDs and `uB6` drop expired packets silently |
| `HOP_LIMIT_DROP` | Hop Limit or TTL was 1 or less on a forwarded packet, including transit SIDs, decapsulated inner packets, Service Proxy return paths, EVPN IRB, and L3 headend packets matching `blackhole`, `unreachable`, `prohibit`, or `encap` routes in the ingress kernel table | Check for routing loops and verify the sender's initial Hop Limit or TTL. See [forwarding_model.md](forwarding_model.md) for full conditions |
| `SLOT_EMPTY_DROP` | An empty slot selected `drop`, or `auto` found a forwarding route for an initial SID or global L3 headend. This also counts empty L2 circuit, BD peer and IRB slots, including L3 fallback from asymmetric IRB | Check `vinbero plugin list` and the startup log for the program and `action`. Register the plugin again with `vinbero plugin register` if needed |
| `SEGMENTS_LEFT_DROP` | A terminating SID (`End.DX4` / `DX6` / `DT4` / `DT6` / `DT46` / `DX2` / `DX2V` / `DT2` / `DT2M`) received an SRH with `Segments Left > 0` and dropped it per RFC 8986. `End.M.GTP6.D` counts here a packet with `Segments Left > 0` that it does not convert and that would only bounce: it has no VLAN tag, and the kernel would send it out of the port it came in on, back to the MAC address it came from. `End.M.GTP6.D` converts GTP-U user packets (G-PDU) behind an SRH of up to 160 bytes. `End.M.GTP6.D.Di` converts nothing and applies the same rule to every payload except UDP. All other packets go to the kernel, so some loops are not stopped here and last until the Hop Limit runs out: loops of tagged packets, including priority-tagged ones (VLAN ID 0), loops through another interface, and loops through a next hop with a virtual router MAC address (VRRP, for example) | Check the segment list at the sending headend; the service SID must be the final segment. For `End.M.GTP6.D.Di`, make the SID an address of this node with `seg6_enabled` or give it a `seg6local` route, so that the kernel processes the SRH. To stop a loop that is not counted here, add a blackhole route for the locator on this node: XDP handles its SIDs before the kernel looks up the route, and the address or `seg6local` route of a SID is more specific. The same route is needed when a device that XDP cannot tell from the port owns the SID in another VRF or network namespace: an ipvlan device, a macvlan device in passthru mode, or a VLAN device whose tag the NIC removes before XDP ([RX VLAN offload](device_attach.md#rx-vlan-offload)) |

When an SRH is longer than the frame or the IPv6 Payload Length, or `Last Entry` puts the segment list past `Hdr Ext Len`, the counter depends on the decapsulation path.
Check `PKT_PARSE_DROP` for End.DT4/DT6/DT46, End.DX4/DX6 and End.DX2/DX2V/DT2/DT2M.
End.DT2M checks `Segments Left`, `Next Header` and the SRH length in that order, before split horizon and the DF check.
Even if every port would be excluded, the first failed check counts as `SEGMENTS_LEFT_DROP`, `DECAP_PROTO_DROP` or `PKT_PARSE_DROP`, respectively.
A SID with the USD flavor and End.DX4/DX6 with an adjacency count `SRH_INVALID_DROP`, End.M.GTP4.E and End.M.GTP6.E count `GTP_DROP`, and End.AS, End.AD and End.AM count `SERVICE_PROXY_DROP`.
End.M.GTP6.E with `Segments Left` 1 reads the gNB address from `SRH[0]` first, so there a segment list past `Hdr Ext Len`, or a frame that ends before `SRH[0]` does, counts `SRH_INVALID_DROP`.

### Headend outer encapsulation / ECMP

| Counter | Cause | What to check or do |
|---|---|---|
| `HOP_LIMIT_KERNEL` | An L3 headend (`H.Encaps` / `H.Insert` variants) handed a VLAN-tagged packet with TTL or Hop Limit of 1 or less to the kernel unchanged | Check for routing loops and verify the sender's initial TTL or Hop Limit. Create the AC's Linux VLAN device if the sender needs ICMP Time Exceeded replies |
| `ENCAP_FIB_DROP` | `bpf_fib_lookup` for the headend's outer IPv6 returned `blackhole`, `unreachable`, or `prohibit` (for the L2 headend and `End.AS` / `End.AD` return paths, all non-redirect FIB results count here, including missing routes and unresolved neighbours) | Check the underlay route with `ip -6 route get <SID>` |
| `ENCAP_NO_NEIGH_PASS` | For an L3 headend or `End.AM` return path, the outer IPv6 route exists but NDP is unresolved so the packet went to the kernel with `XDP_PASS`, or `End.M.GTP4.E` / `End.M.GTP6.E` handed gNB neighbor resolution to TC via `bpf_redirect_neigh` | Check next-hop neighbor state with `ip -6 neigh show`, or `ip neigh show` for an IPv4 gNB. If the counter keeps rising, verify L2 reachability |
| `ECMP_DEAD_DROP` | An entry referencing only an ECMP group could not resolve the group or path slot or all paths in a `fail_closed` plugin group were down. Other groups fall back to all paths when none are live | Check `vinbero prober status` and BGP route reception |

### Decap / adjacency / per-feature drops

| Counter | Cause | What to check or do |
|---|---|---|
| `DECAP_REDIRECT` | Post-decap FIB forwarding succeeded for `End.DT4` / `DT6` / `DT46` or `End.DX4` / `DX6` without a nexthop | Normal |
| `DECAP_FIB_DROP` | Post-decap inner FIB lookup returned `blackhole`, `unreachable`, or `prohibit` and the packet was discarded | Check VRF routes with `ip route show table <vrf_table>` |
| `DECAP_KERNEL` | Decapsulated packet passed to the kernel, including same-port turnaround and TC neighbor resolution fallback | Rises briefly during ARP / NDP resolution. If it keeps rising, check neighbour reachability and the inner destination (for example multicast or limited broadcast) |
| `DECAP_NOT_HANDED` | Post-decap lookup in the VRF table could not forward (`NOT_FWDED` and similar) or returned an error and discarded the packet | Check the VRF device's `forwarding` sysctl and route type |
| `DECAP_META_FAIL` | XDP metadata area could not be reserved when handing an unresolved VRF packet to TC, so the packet was discarded | Check NIC driver support for XDP headroom and metadata |
| `DECAP_TC_NEIGH` | A decapsulated or GTP-U packet handed to TC was transmitted via `bpf_redirect_neigh` | Normal neighbor-resolution fallback |
| `DECAP_PROTO_DROP` | The inner protocol does not match the SID. With or without an SRH, End.DT4 and End.DX4 take IPv4, End.DT6 and End.DX6 take IPv6, End.DT46 takes either, and End.DX2, End.DX2V, End.DT2 and End.DT2M take Ethernet. Without an SRH, the L2 decaps count an IPv4 or IPv6 payload here only when the packet would bounce, and hand it to the kernel otherwise. End, End.AN, End.T, End.X, uN, uT, uA, REPLACE-C-SID, End.B6, End.B6.Encaps (uB6 included), End.M.GTP6.D and End.M.GTP6.D.Di do the same with an IPv4, IPv6 or Ethernet payload when the SID has no segment left to advance and leaves the packet intact. This applies both without an SRH and with Segments Left 0. A packet bounces when it has no VLAN tag and the kernel would send it out of the port it came in on, back to the MAC address it came from | Verify that the sending headend's encapsulation mode matches the receiving SID's action and flavor (such as USD). The limits of the bounce check are the same as for `SEGMENTS_LEFT_DROP`. Non-tunnel traffic passed to Linux at Segments Left 0 or sent to plain End without an SRH can loop along covering routes until the Hop Limit expires. Install a blackhole route for the locator in the port’s table and keep more specific routes for reachable destinations |
| `ADJ_HANDED` / `ADJ_TC_NEIGH` | For `uA`, `End.X(REP)`, `End.X` USD, and `End.DX4` / `DX6` with a nexthop, an unresolved adjacency neighbor was handed to TC `bpf_redirect_neigh`; link-local nexthops are handed over on every packet, including `End.X` | Rises briefly during NDP resolution, or on every packet for link-local adjacencies |
| `ADJ_DROP` / `ADJ_META_FAIL` | The configured adjacency route could not be resolved, the nexthop is not forwardable in the data plane, or XDP metadata reservation failed | Check the route to the SID's `nexthop`, SID creation warnings in the log, and NIC metadata support |
| `USID_DROP` | For `uN` / `uA` / `uT`, the aux block length was invalid, LBS translation failed, the target was a held SID, `uT` FIB lookup failed, or local re-dispatch failed | Check the uSID prefix, block length, and VRF binding with `vinbero sid get --trigger-prefix <SID>` or `vinbero --json sid list` |
| `REPLACE_CSID_DROP` | For REPLACE-C-SID, aux settings were invalid, the container boundary was exceeded, or FIB lookup failed | Check the C-SID length (16 / 32 bit) and SRH container layout |
| `LOCAL_HANDOFF_DROP` | The next segment was a local SID on this node, but it was held for removal or tail-call handoff failed (exceeding the kernel's 33 tail-call limit per packet or hitting an empty slot) | Check the SID with `vinbero sid get --trigger-prefix <SID>` and inspect the segment list for excessive consecutive local SIDs |
| `GTP_DROP` | For GTP-U behaviors (`H.M.GTP4.D` / `GTP6.D` / `End.M.GTP6.D` / `GTP4.E` / `GTP6.E`), dropped due to invalid GTP-U length, insufficient outer IPv6 Payload Length, out-of-range `args_offset`, malformed inner protocol, or XDP metadata failure on TC handoff | Check the GTP-U packet format, outer IPv6 Payload Length, `args_offset` on the SID or headend, and NIC metadata support |
| `SERVICE_PROXY_DROP` | On the forward or return (`service_return`) path of `End.AS` / `End.AD` / `End.AM`, dropped because the cache was unlearned, the protocol mismatched, or aux was invalid; return-path outer FIB failures count in `ENCAP_FIB_DROP` / `ENCAP_NO_NEIGH_PASS` | Check `IFACE_IN`, `OIF`, and `INNER` in `vinbero sid list` and the service-side interface configuration |
| `REDIRECT_TC_HANDED` / `REDIRECT_TC_TX` | Redirects to devices that do not accept native XDP redirect (bridges, VLAN devices, etc.) handed to TC and transmitted by TC; see [forwarding_model.md](forwarding_model.md#redirects-to-devices-that-take-no-xdp-redirect) | Normal. `TX` can be lower than `HANDED` when GRO merges frames into one skb. `HANDED` rising while `TX` stays 0 points to missing TCX execution on ingress or a driver dropping XDP metadata |
| `REDIRECT_TC_META_FAIL` | Virtual-device redirect could not be handed to TC because the driver disallowed writing XDP metadata; native XDP drops the packet | Check NIC driver support for XDP metadata |
| `L2_HAIRPIN_DROP` | In an XDP-mode BD, the learned output port matched the input port, so the frame was discarded to prevent hairpinning | Check which interface learned each MAC with `vinbero fdb list` |
| `L2_NO_FLOOD_DROP` | `End.DT2` / `End.DT2M` needed to flood a frame in a BD with neither `bridge_name` nor an XDP-mode port map configured, so it discarded the frame | Set `bridge_name` on the SID or configure the BD in XDP mode with member ports so flood targets exist |

### L2VPN BUM / multi-homing

| Counter | Meaning |
|---|---|
| `SPLIT_HORIZON_TX` / `SPLIT_HORIZON_RX` | Copies skipped or received frames discarded by multi-homing split horizon. In a BD with per-port verdicts, `RX` also counts each port TC excludes from a flood |
| `NON_DF_DROP` | `End.DT2M` BUM frames discarded on a non-DF (Designated Forwarder) PE. In `rfc7432` mode, check `DF_STATUS`, origins, and rank with `vinbero es list` on each PE |
| `ES_FLOOD_HANDED` / `ES_FLOOD_TC_TX` | `End.DT2M` floods excluding specific segment ports handed to TC, and clones TC sent to the remaining ports; see [srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) |
| `ES_FLOOD_META_FAIL` | Per-port filtered floods that could not be handed to TC because the driver disallowed writing XDP metadata |
| `BUM_TC_COPY_DROP` / `BUM_TC_CLONE_FAIL` | TC-mode BUM copies dropped (out-of-range slot, GSO packet, insufficient headroom, unresolved outer route or neighbor) and failed `bpf_clone_redirect` clones. Bursts of `CLONE_FAIL` indicate per-CPU backlog overflow; see [bum_mode.md](bum_mode.md#statistics-counters) |
| `BUM_XDP_FLOOD` / `BUM_XDP_LOCAL_FLOOD` / `BUM_XDP_FALLBACK` | Number of XDP-mode BUM floods and fallbacks to the TC path |
| `BUM_EGRESS_TX` / `BUM_EGRESS_DROP` / `BUM_EGRESS_NO_NEIGH` | Remote-PE devmap egress copies that succeeded, failed, or hit an unresolved neighbor |
| `BUM_UPLINK_MISMATCH` / `BUM_PLAN_STALE` / `BUM_PLAN_SURPLUS` / `BUM_SHARED_BUFFER` / `BUM_XDP_META_FAIL` | XDP-mode BUM replication plan mismatches, detected shared buffers, and metadata reservation failures |

## 4. Use `bpf-ninja` to trace individual packets live

To keep hot-path latency and instruction counts as low as possible, Vinbero's data plane has no built-in per-packet tracing through ring buffers or perf events.

The statistics counters narrow the problem down to the drop reason that is going up. To follow the actual packet headers and the return value of each XDP / TC program and kernel function (`XDP_DROP` / `XDP_PASS` / `XDP_REDIRECT`) in real time, run [bpf-ninja](https://github.com/takehaya/bpf-ninja), a dedicated eBPF packet tracer, alongside them.

1. Use `vinbero stats show` and `vinbero stats slot show` to find which drop reason counter is rising and which slot ran.
2. Run `bpf-ninja` on the node and watch live the headers of the packets passing through the interface or the XDP / TC programs in question (`vinbero_main`, `tailcall_endpoint_*`, `tailcall_headend_*`, `tailcall_service_return_*`, `bum_remote_egress`, `vinbero_tc_ingress`), along with the verdict of each hook.
3. If needed, run `vinbero stats reset`, send a minimal packet that reproduces the problem, and match the counter increments against the `bpf-ninja` trace.
