# Troubleshooting and statistics counters

This document covers control-plane and startup troubleshooting by symptom, followed by the XDP / TC statistics counters that explain why a packet was dropped or handed back to the kernel.

## 1. Troubleshooting by symptom

Check the `vinberod` startup output or daemon log first for control-plane refusals and warnings; when sessions and bindings are up and traffic still fails, check `vinbero stats show` below. The counters this table names, such as `VRF_DENY_DROP` and `SLOT_EMPTY_DROP`, read 0 unless `settings.enable_stats: true` is set ([section 2](#2-enabling-and-reading-the-statistics-counters)).

| Symptom | Log line or check | Cause and fix |
|---|---|---|
| `vinberod` exits on configuration or flags | `invalid config: line N: unknown key ...` or `unexpected argument "..."` | `vinbero.yml` has an unknown key, an empty list item or a fractional integer, or the command line carries a positional word. Fix the named key, and write boolean flag values with `=`, as in `--bgp-enabled=false` ([configuration.md](configuration.md)) |
| `vinberod` exits on a lock or listen error | `another vinberod is running with the ...` or `start server: listen tcp ...` | Another `vinberod` uses the same `settings.state_path`, `settings.pin_maps.path` or `internal.server.bind`. Stop the other process, or give each instance its own `state_path`, `pin_maps.path`, `cplane_plugins.path` and `server.bind` ([persistence.md](persistence.md)) |
| `vinberod` exits on pinned BPF maps | `pinned maps in ... do not match this build`, `aux_owner_map lacks the builtin owner tag`, or `hold Ethernet Segment peers in the flood [0, 32) range` | A `settings.entries.*.capacity` was changed, a build with other map layouts was installed, `aux_owner_map` lost owner tags, or ES peers remain in flood slots 0–31. Put a changed capacity back first. For ownerless ES peers, start once with `--bgp-enabled`. If you need to rebuild, [plan a forwarding interruption and restore the pinned state](persistence.md#rebuilding-pinned-maps). |
| `vinberod` exits on `state.json`, VRFs or XDP attach | `unknown field`, `table N is reserved by the kernel`, `link ... not a VRF device`, missing bridge `members`, or XDP attach `device or resource busy` | Fix or remove unsupported records in `state.json`, avoid kernel-reserved tables 253–255 and conflicting device names, ensure configured interfaces exist, and detach foreign XDP programs with `ip link set dev <iface> xdp off` ([persistence.md](persistence.md), [vrf.md](vrf.md)) |
| The kernel logs a warning when `vinberod` starts, and `/proc/sys/kernel/tainted` includes 512 (`W`) | `verifier bug: REG INVARIANTS VIOLATION` in `dmesg`, once per boot | v0.2.0 and v0.2.1 cause it on Linux 6.17, 6.18 before 6.18.17 and 6.19 before 6.19.7. The programs load and forward correctly. Update Vinbero, or use a kernel outside these ranges. With `kernel.panic_on_warn=1` the warning stops the host, so do this before starting `vinberod` |
| BGP session stays down (`vinbero bgp peer list`) | BGP RPCs return `FailedPrecondition`, no TCP 179 listener, or `VRF_DENY_DROP` rises | Start `vinberod` with `--bgp-enabled`; when peers connect to this node, set `bgp.global.listen_port: 179` (default `-1` does not listen); avoid `passive: true` on both ends (under Graceful Restart, a passive peer also waits until the remote peer reconnects or `restart_time_sec` expires); add loopback routes with `src <next_hop>`; with `vrfs.default_deny: true`, register the underlay port as an AC of the `global` VRF ([cni.md](cni.md), [srv6_bgp.md](srv6_bgp.md)) |
| BGP routes arrive, or local routes exist, without forwarding or advertisement | `not installed until the source locator is registered`, `VRF BGP binding has no access circuits`, `EVPN route not installed: the bridge domain has no free peer index`, or `VRF prefix limit reached` / `bridge domain MAC limit reached` | Check `vinbero vrf-bgp list` (any RT on a family, export-only included, ends default-allow for that family); register customer ports with `vinbero vrf ac-add`; register `bgp.global.source_locator`; for `no free peer index`, the `error` field names the full range (32 flood indices for RT3, 64 unicast for RT2), and the route installs once an index of it frees; raise `max_prefixes` if `vinbero_bgp_export_limit_reached` or `vinbero_bgp_evpn_export_limit_reached` is 1; mark exported static routes with `proto static` ([srv6_bgp.md](srv6_bgp.md), [vrf.md](vrf.md)) |
| In the [symmetric IRB example](srv6_bgp.md#routing-between-subnets-with-rt5-and-irb), `vinbero headend-v4 list --vrf blue` on PE 1 lacks the host route `10.2.0.20/32` | On PE 2, check `BRIDGE` in `vinbero vrf irb-list` and the host IP and MAC in `ip neigh show dev br200`. | The SVI must learn the host through ARP. Static neighbours are excluded. If the host is present, check the mode, L3 VRF, both auto-advertise settings and the L3 VRF's export RT. |
| ECMP prober stays off (`vinbero prober status`) | `prober.enable requires --bgp-enabled` or `prober disabled: cannot resolve probe source` | Start with `--bgp-enabled`, with the probe source address (`bgp.global.next_hop` when set, otherwise the base of `bgp.global.source_locator`) already on a local interface such as `lo`. It is checked only at startup: assigned later, restart `vinberod` ([configuration.md](configuration.md), [ecmp.md](ecmp.md)) |
| Unicast frames in a static L2VPN bridge domain keep flooding | `vinbero fdb list` shows no `remote` MACs behind a peer added with `vinbero peer create` | Pass `--remote-src-addr <far-pe-src>` to `vinbero peer create` so End.DT2 matches the incoming outer source address and learns inner source MACs ([bridge_domain.md](bridge_domain.md)) |
| XDP plugin does not run after restart, or a deleted SID prefix still drops packets | `could not load a recorded XDP plugin again; its slot stays empty` (`SLOT_EMPTY_DROP`), or `vinbero sid hold list` lists the prefix | Check `vinbero plugin list` and register the plugin again with `vinbero plugin register` ([plugin-sdk.md](plugin-sdk.md)); a deleted SID's prefix stays held and drops packets until `settings.sid_hold_time_sec` expires or `vinbero sid hold release <prefix>` releases it ([configuration.md](configuration.md)) |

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

If `DROP` or `PASS` in `stats show` is going up, use the per-cause counters below to find which path fired. The HTTP server also exposes the global and per-slot counters in Prometheus format at `GET /metrics` ([configuration.md](configuration.md)), as `vinbero_xdp_packets_total{counter}`, `vinbero_xdp_bytes_total{counter}` and `vinbero_xdp_slot_packets_total{map_type,slot,name}`.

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
| `VRF_DENY_DROP` | With `vrfs.default_deny: true`, a packet arrived on a port/VLAN that belongs to no VRF's AC and was discarded | Check the AC configuration with `vinbero vrf show`. Register underlay ports as ACs of the `global` VRF |
| `VLAN_UNMAPPED_DROP` | An unregistered VLAN tag arrived on a port that belongs to a tenant VRF, or for End.DX2V the inner frame was untagged or its VLAN was not in the VLAN table | Register the VLANs you need with `vinbero vrf ac-add`, `vinbero hl2 create` or `vinbero vt create` |
| `PKT_PARSE_DROP` | Discarded because the packet was too short (including a truncated SRH or inner header at decap), a required aux was missing, `bpf_xdp_adjust_head` failed, the segment count was invalid, or a packet routed by EVPN IRB in XDP found no headend program | Check the MTU and VLAN tag length of the incoming frames, and the aux and headend slot of the SID / headend entry involved |
| `SRH_INVALID_DROP` | The SRH had `segments_left > first_segment + 1` (out of range, including for a reduced SRH) or too small an `hdrlen`, or removing the SRH for PSP/USP failed. Also a Segments Left that End.M.GTP6.E (0 or 1) or End.M.GTP4.E (0) does not take, or Segments Left 1 at End.M.GTP6.E with an SRH too short for SRH[0] | Check `Hdr Ext Len`, `Last Entry` and `Segments Left` in the SRH built by the sending node |
| `HOP_LIMIT_PASS` | XDP passed an expired packet to Linux after a [NEXT shift or REPLACE advance](usid.md) | Check IPv6 forwarding and the route to the updated DA. If traceroute still shows `*`, check ICMPv6 filters and rate limits. Classic SIDs and uB6 still drop expired packets silently |
| `HOP_LIMIT_DROP` | The Hop Limit / TTL was 1 or less at a C-SID that could not pass the packet to the kernel, at a transit SID (End / End.X / End.T / End.B6.Insert / End.B6.Encaps / End.AD / End.AM / End.M.GTP6.D), for the inner packet of End.X USD, for an inner packet that End.DT4/DT6/DT46, End.DX4/DX6 or USD looked up on the device the SID is bound to (a VRF device, for example), for a packet the service hands back on an End.AS or End.AD return circuit, for a packet an L3 headend would encapsulate whose route in the kernel's table for the ingress is a blackhole, unreachable or prohibit route (such as a VRF's unreachable default) or an encapsulating route, or for a packet routed by EVPN IRB in XDP | Look for a routing loop and check the initial Hop Limit / TTL at the sender |
| `SLOT_EMPTY_DROP` | A SID or an L3 headend entry names a plugin slot with no program (the plugin is not registered yet, or failed to load again at startup), and the kernel would have forwarded the packet as it arrived: outside its tunnel for a headend entry, back towards the route covering the SID for a SID. A packet the kernel does not forward (an address of this node, a route with a seg6local or seg6 encap of the kernel's own, a destination without a route, a port that does not forward) goes on as before: to the kernel, and for a SID's packet first to a covering headend entry of the global VRF. So does a packet of a headend entry in a tenant VRF, which the kernel routes in that VRF | Check the slot with `vinbero plugin list` and the startup log for a plugin that failed to load, and register it again with `vinbero plugin register` |
| `SEGMENTS_LEFT_DROP` | A SID that ends the segment list (End.DX4 / DX6 / DT4 / DT6 / DT46 / DX2 / DX2V / DT2 / DT2M) received a packet whose SRH still had Segments Left above 0, and discarded it as RFC 8986 requires. Passing it on would have the kernel forward it unchanged, or advance its segment list as if the SID were an End | Check the segment list built by the sending headend: the service SID must be its last segment |

### Headend outer encapsulation / ECMP

| Counter | Cause | What to check or do |
|---|---|---|
| `HOP_LIMIT_KERNEL` | An L3 headend (H.Encaps, H.Encaps.Red, H.Insert, H.Insert.Red) handed a VLAN-tagged packet whose TTL or Hop Limit was 1 or less to the kernel unchanged. The kernel answers it from the table of the port's VLAN device; on a `{port, vlan}` AC without a VLAN device it drops it as a frame for another host, counted only in the port's `rx_otherhost_dropped` | Look for a routing loop and check the initial TTL / Hop Limit at the sender. Create the AC's VLAN device if the sender should get an ICMP Time Exceeded |
| `ENCAP_FIB_DROP` | `bpf_fib_lookup` for the headend's outer IPv6 returned `blackhole` / `unreachable` / `prohibit` (for the L2 headend and the End.AS / End.AD return path, an unresolved neighbour counts here too) | Check the underlay route with `ip -6 route get <SID>` |
| `ENCAP_NO_NEIGH_PASS` | For an L3 headend or the End.AM return path, the outer IPv6 route exists but the neighbour (NDP) is unresolved, so the packet went to the kernel with `XDP_PASS` to trigger NDP resolution. Also End.M.GTP4.E / End.M.GTP6.E whose route to the gNB exists but whose neighbour (ARP / NDP) is unresolved: the packet went to TC with the lookup's answer, which sends it with `bpf_redirect_neigh` (counted in `DECAP_TC_NEIGH`) | Check the next hop state with `ip -6 neigh show` (`ip neigh show` for an IPv4 gNB). If the counter keeps rising, check L2 reachability |
| `ECMP_DEAD_DROP` | An entry that refers only to an ECMP group, with no segments of its own, could not resolve the group (the group is not in `ecmp_group_map`, or its path slot is missing; with no live paths the group fails open across all paths instead of dropping) | Check `vinbero prober status` and whether the BGP routes are being received |

### Decap / adjacency / per-feature drops

| Counter | Cause | What to check or do |
|---|---|---|
| `DECAP_REDIRECT` | FIB forwarding after decap succeeded for End.DT4/DT6/DT46 or End.DX4/DX6 without a nexthop (with one, the packet goes to its adjacency and the `ADJ_*` rows apply) | Normal |
| `DECAP_FIB_DROP` | The inner FIB lookup after decap hit `blackhole` / `unreachable` / `prohibit` and the packet was discarded | Check the routes in the VRF with `ip route show table <vrf_table>` |
| `DECAP_KERNEL` | The packet was passed to the kernel after decap (same port, or `NO_NEIGH` via TC) | Rises briefly during ARP/NDP resolution. If it keeps rising, check neighbour reachability and the inner destination (for example multicast or limited broadcast) |
| `DECAP_NOT_HANDED` | The lookup in the VRF table after decap could not forward (`NOT_FWDED` and so on) or returned an error, and the packet was discarded | Check the `forwarding` sysctl of the VRF device and the route type |
| `DECAP_META_FAIL` | On `NO_NEIGH` inside a VRF, the XDP metadata area could not be reserved and the packet was discarded | Check whether the NIC driver supports XDP headroom / metadata |
| `DECAP_TC_NEIGH` | A decapsulated packet handed to TC, or the GTP-U packet of End.M.GTP4.E / End.M.GTP6.E, was sent with `bpf_redirect_neigh` | Normal fallback for neighbour resolution |
| `DECAP_PROTO_DROP` | The inner protocol does not match the SID. With or without an SRH, End.DT4 and End.DX4 take IPv4, End.DT6 and End.DX6 take IPv6, End.DT46 takes either, and End.DX2, End.DX2V, End.DT2 and End.DT2M take Ethernet. Without an SRH, the L2 decaps hand an IPv4 or IPv6 payload the kernel would not forward (one for an address of this node) to the kernel instead. End, End.AN, End.T, End.X, uN, uT, uA, REPLACE-C-SID, End.B6, End.B6.Encaps (uB6 included), End.M.GTP6.D and End.M.GTP6.D.Di also count an IPv4, IPv6 or Ethernet payload here when the SID has no segment left to advance, leaves the packet intact and the kernel would forward it. This applies both without an SRH and with Segments Left 0. The check looks up the route on the port, not on the VLAN device of a tagged packet, so it can count a packet that the kernel would deliver locally through a table that VLAN device selects (one enslaved to a VRF, or named by an `iif` rule) | Check that the encap mode of the sending headend matches the receiver's SID action |
| `ADJ_HANDED` / `ADJ_TC_NEIGH` | For uA / End.X(REP) / End.X USD / End.DX4 and End.DX6 with a nexthop, an unresolved adjacency neighbour was handed to `bpf_redirect_neigh` in TC. Every packet to a link-local nexthop is handed over, End.X included | Rises briefly during NDP resolution; with a link-local adjacency, with every packet |
| `ADJ_DROP` / `ADJ_META_FAIL` | The route to the configured adjacency could not be resolved, or the XDP metadata could not be reserved, and the packet was discarded. A uA that shifts, End.X(REP) and USD put every packet here when their nexthop is one the data plane never forwards to (link-local without an interface, multicast, loopback), which the create accepted with a warning in the log | Check the route to the `nexthop` set on the SID, the create's warnings in the log, and the NIC's metadata support |
| `USID_DROP` | For uN / uA / uT, the block length in the aux was invalid, the LBS translation failed, the destination was a held SID, the FIB for uT was unresolved, or the local re-dispatch failed | Check the uSID prefix, block length and VRF binding with `vinbero sid get --trigger-prefix <SID>` or `vinbero --json sid list` |
| `REPLACE_CSID_DROP` | For REPLACE-CSID, the aux settings were invalid, the container boundary was exceeded, or the FIB was unresolved | Check the C-SID length (16/32 bit) and the SRH container layout |
| `LOCAL_HANDOFF_DROP` | The next segment was a SID of this node (after End, End.T, End.AN, REPLACE-CSID, End.M.GTP6.D, End.B6 or a service proxy's return), but the SID was held for removal, or the hand-off to its slot failed: the kernel's limit of 33 tail calls per packet, or a slot without a program | Check the SID with `vinbero sid get --trigger-prefix <SID>`, and the segment list for more local SIDs in a row than the limit |
| `GTP_DROP` | For H.M.GTP4.D / H.M.GTP6.D / End.M.GTP6.D / End.M.GTP4.E / End.M.GTP6.E, the GTP-U length was invalid, `args_offset` was out of range, or the inner protocol was malformed, and the packet was discarded. For End.M.GTP6.D, also, once the GTP-U header has been parsed, an outer IPv6 Payload Length that does not cover the SRH, the UDP and GTP-U headers and 20 bytes of an inner IPv4 packet or 40 of an inner IPv6 packet, or a frame shorter than that Payload Length. For H.M.GTP6.D and End.M.GTP6.D on GTP-U without an SRH, a frame shorter than the outer Payload Length, or a Payload Length that does not cover the UDP and GTP-U headers and the inner IP header. For End.M.GTP4.E / End.M.GTP6.E, also a packet to an unresolved gNB that could not be handed to TC because the driver did not allow writing XDP metadata | Check the GTP-U packet format, the outer IPv6 Payload Length and the `args_offset` of the SID/headend |
| `SERVICE_PROXY_DROP` | On the forward or return path (`service_return`) of End.AS / End.AD / End.AM, the cache was not yet learned, the protocol did not match, or the aux was invalid (outer FIB failures on the return path count as `ENCAP_FIB_DROP` / `ENCAP_NO_NEIGH_PASS`) | Check `IFACE_IN` / `OIF` / `INNER` in `vinbero sid list` and the configuration of the service-side interface |
| `REDIRECT_TC_HANDED` / `REDIRECT_TC_TX` | A redirect to a device that takes no XDP redirect (a bridge, a VLAN device, ...) was handed to tc, and tc sent it ([forwarding_model.md](forwarding_model.md#redirects-to-devices-that-take-no-xdp-redirect)) | Normal. `TX` can stay below `HANDED`, as GRO merges handed frames into one skb. `HANDED` growing while `TX` stays at 0 means tc does not run on the ingress port, a TCX program before it ends the chain, or the driver does not carry XDP metadata into the skb |
| `REDIRECT_TC_META_FAIL` | Such a redirect could not be handed to tc, as the driver did not allow writing XDP metadata; native XDP drops it | Check whether the NIC driver supports XDP metadata |
| `L2_HAIRPIN_DROP` | In an XDP-mode BD, the learned output port equaled the input port, so the frame was discarded to prevent hairpinning | Check which interface each MAC was learned on with `vinbero fdb list` |
| `L2_NO_FLOOD_DROP` | End.DT2 / End.DT2M had to flood a frame (its destination MAC is not in the FDB, or is behind a remote PE) in a BD with neither a bridge (`bridge_name`) nor an xdp-mode port map, and discarded it. Handed to the kernel, the tenant's frame would enter the stack of the uplink it arrived on | Set `bridge_name` on the SID, or put the BD in xdp mode with its ports, so that the frame has ports to be flooded to. Known unicast to a local FDB entry is not affected |

### L2VPN BUM / multi-homing

| Counter | Meaning |
|---|---|
| `SPLIT_HORIZON_TX` / `SPLIT_HORIZON_RX` | Number of copies skipped, or received frames discarded, by multi-homing split horizon. In a BD with a verdict per port, `RX` also counts each port tc leaves out of a flood |
| `NON_DF_DROP` | Number of DT2M BUM frames discarded on a non-DF (Designated Forwarder) PE. In a BD with a verdict per port, it also counts each port tc leaves out of a flood. In RFC mode check `DF_STATUS`, the origins, V, rank and role in `vinbero es list` on each PE. |
| `ES_FLOOD_HANDED` / `ES_FLOOD_TC_TX` | End.DT2M floods that leave out some ports of a segment handed to tc, and the clones tc sent to the remaining ports ([srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon)). `HANDED` growing while `TC_TX` does not means tc does not run on the ingress port, or the driver does not carry XDP metadata into the skb |
| `ES_FLOOD_META_FAIL` | Such a flood could not be handed to tc, as the driver did not allow writing XDP metadata. The frame is then sent or dropped by the verdict of the BD's segment for all of its ports, as before per-port verdicts |
| `BUM_TC_COPY_DROP` / `BUM_TC_CLONE_FAIL` | tc-mode BUM copies dropped on the copy device or back on their source AC (a BD or slot out of range, no peer or one the flood leaves out, a copy tc did not take, a GSO packet, too many tags, no room for the outer headers, no route or neighbour for the outer header), and clones `bpf_clone_redirect` did not make or deliver. `CLONE_FAIL` growing in bursts means the per-CPU backlog overflows ([bum_mode.md](bum_mode.md#statistics-counters)) |
| `BUM_XDP_FLOOD` / `BUM_XDP_LOCAL_FLOOD` / `BUM_XDP_FALLBACK` | Number of XDP-mode BUM floods, and of fallbacks to the TC path |
| `BUM_EGRESS_TX` / `BUM_EGRESS_DROP` / `BUM_EGRESS_NO_NEIGH` | Number of copies to remote PEs at devmap egress that succeeded, failed, or had an unresolved neighbour |
| `BUM_UPLINK_MISMATCH` / `BUM_PLAN_STALE` / `BUM_PLAN_SURPLUS` / `BUM_SHARED_BUFFER` / `BUM_XDP_META_FAIL` | Mismatches in the XDP-mode BUM replication plan, detected shared buffers, and failures to reserve metadata |

## 4. Use `bpf-ninja` to trace individual packets live

To keep hot-path latency and instruction counts as low as possible, Vinbero's data plane has no built-in per-packet tracing through ring buffers or perf events.

The statistics counters narrow the problem down to the drop reason that is going up. To follow the actual packet headers and the return value of each XDP / TC program and kernel function (`XDP_DROP` / `XDP_PASS` / `XDP_REDIRECT`) in real time, run [bpf-ninja](https://github.com/takehaya/bpf-ninja), a dedicated eBPF packet tracer, alongside them.

1. Use `vinbero stats show` and `vinbero stats slot show` to find which drop reason counter is rising and which slot ran.
2. Run `bpf-ninja` on the node and watch live the headers of the packets passing through the interface or the XDP / TC programs in question (`vinbero_main`, `tailcall_endpoint_*`, `tailcall_headend_*`, `vinbero_tc_ingress`), along with the verdict of each hook.
3. If needed, run `vinbero stats reset`, send a minimal packet that reproduces the problem, and match the counter increments against the `bpf-ninja` trace.
