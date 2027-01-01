# Changelog

## [0.2.3](https://github.com/takehaya/Vinbero/compare/v0.2.2...v0.2.3) (2027-01-01)


### 🐛 Bug Fixes

* **cplane:** cap the pause between lease wakeups at one second ([c84c786](https://github.com/takehaya/Vinbero/commit/c84c786c46f29ebb5cc35b090cd42b438a1108c8))
* **cplane:** pace lease wakeups by the cost of the last retry ([079c6c0](https://github.com/takehaya/Vinbero/commit/079c6c0da78f4d45d03545b7a529c93631b34632))
* **cplane:** retry inherited declarations and watch shared MUP gate leases ([a443e9d](https://github.com/takehaya/Vinbero/commit/a443e9d3250b48d90aeeb10621c85d3c014fbe80))
* **cplane:** wake waiting plugins when a headend lease is released ([d484ebf](https://github.com/takehaya/Vinbero/commit/d484ebf5f060447261558e0d9e27496f55eb5a40))
* **cplane:** wake waiting plugins when a headend lease is released ([756dc65](https://github.com/takehaya/Vinbero/commit/756dc65635ecf20b358b8f65f83625e34cf16984))
* **netlinkwatch:** keep a returning MAC through a late bridge expiry ([26eb8e2](https://github.com/takehaya/Vinbero/commit/26eb8e2f76776c86db5abe556a5cec3b6e5a9f5b))
* **netlinkwatch:** keep a returning MAC through a late bridge expiry ([6a35ffd](https://github.com/takehaya/Vinbero/commit/6a35ffd16d1b8ae19cb3604d2e58551bd759ab6f))

## [0.2.2](https://github.com/takehaya/Vinbero/compare/v0.2.1...v0.2.2) (2027-01-01)

A customer attached to two PEs now keeps receiving broadcasts when one of its links fails: the designated forwarder moves to the other PE.
Upgrade if you run EVPN on more than one PE, reuse a MAC across bridge domains or restore tenant ports after a restart.
This release also stops packets from bouncing straight back to the sender at End.M.GTP6.D and at the end of a segment list.

### Before you upgrade from 0.2.1

#### Restart and plugins

- **Build control-plane plugins first.** Building from source now requires Go 1.26.0 or later. The BGP path codec changed. Rebuild WASM plugins that use an input policy or read `BGPPath` with the 0.2.2 SDK. Other WASM plugins and native plugins need no build.
  If a plugin uses `gobgppath`, even indirectly, copy the GoBGP `replace` from Vinbero's `go.mod` into its `go.mod`. Without it, registration fails with `incompatible GoBGP`.
  Test the rebuilt module if you set `limits.max_module_bytes` below 4.1 MiB or `limits.call_timeout_ms` to 200 or less. ([Upgrade steps](https://github.com/takehaya/Vinbero/blob/v0.2.2/docs/design/en/cplane-plugin.md#upgrading-to-a-version-with-another-codec), [#772](https://github.com/takehaya/Vinbero/pull/772))
- **Keep the pins and the state file.** Version 0.2.2 reads the 0.2.1 state file and reuses the pinned control maps without migration if you keep the same capacities.
  Stop `vinberod`, [back up the state file and plugin directories](https://github.com/takehaya/Vinbero/blob/v0.2.2/docs/design/en/persistence.md#upgrading) and start the new binary with the original options.
  XDP plugins still use SDK 8 and register unchanged. Rebuild those that call `vinbero_l2_is_df` before switching to per-domain DF election. ([#755](https://github.com/takehaya/Vinbero/pull/755))
- **Register every control-plane plugin again right after the restart.** Native plugins stay unrestored because the GoBGP update changed their identity. Repeat the original command, for example `vinbero plugin cplane register --name bgp-observer`.
  Register rebuilt WASM modules with the same names, input policies, grants and configuration. Until then an unrestored plugin's pinned entries are not updated and its routes are not advertised. An old module that still starts but cannot read paths can remove routes it installed.
  Check `vinbero plugin cplane stats` for unrestored plugins and wait for `DELIVERY_IDLE` to read `true`. ([#772](https://github.com/takehaya/Vinbero/pull/772), [#800](https://github.com/takehaya/Vinbero/pull/800))
- **Check startup warnings.** `vinberod` keeps an L3 headend or flood peer that 0.2.1 left without an owner record and warns about it. BGP and plugins cannot replace such a headend. Check the VRF and prefix and delete it if it is obsolete. ([#770](https://github.com/takehaya/Vinbero/pull/770))

#### Tenant ports

- **Check `vinbero vrf show` after startup.** Startup no longer joins a saved port to its VRF or bridge if the port has another master, or has no master and an access circuit in another VRF. A repeated `vrf create` or `vrf bridge-attach` applies the same rule to saved members it does not name.
  The port is also removed from the saved members, so it stays out after later restarts and after a rollback. The warning gives the command to rejoin. `vrf show` lists the port until the next restart. ([#779](https://github.com/takehaya/Vinbero/pull/779), [#781](https://github.com/takehaya/Vinbero/pull/781))
- **Check access circuits after a port is renamed or replaced.** `device attach` restores VRF mappings before attaching XDP and can refuse a reused ifindex with a stale tenant mapping. It leaves the master alone and warns if a saved member has none. ([#773](https://github.com/takehaya/Vinbero/pull/773))

#### EVPN and BGP

- **RT4 now follows the link.** On a locally attached Ethernet Segment with an RD, EVPN auto-advertise and bridge circuits that carry its ESI, losing the last running bridge circuit withdraws the Type 4 route (RT4), also in `legacy` mode, so that peers elect another designated forwarder (DF). A 0.2.1 PE keeps advertising RT4 on link loss. Upgrade every PE that can become DF.
  A link change can replace a DF set by hand. Look for `replaced` under `DF_STATUS` in `es list`. To keep a manual choice across link changes, set `--df-link-tracking off` on every member. ([#782](https://github.com/takehaya/Vinbero/pull/782), [#790](https://github.com/takehaya/Vinbero/pull/790), [#799](https://github.com/takehaya/Vinbero/pull/799))
- **Separate L2 and L3 route targets.** To reuse a MAC across bridge domains of one L3 VRF, give each domain its own L2 targets, distinct from the L3 targets. A move in one domain then leaves the other's route and sequence number alone.
  A 0.2.1 PE can still withdraw its own MAC+IP route on a match through the shared L3 target. ([#800](https://github.com/takehaya/Vinbero/pull/800))
- **Import policy.** Global import policy now leaves locally originated routes alone, even with `default_action: reject`. Use export policy to keep them from neighbors. ([#773](https://github.com/takehaya/Vinbero/pull/773))
- **Extended communities.** Non-transitive extended communities are no longer sent to eBGP neighbors, including those an export policy adds. An `lb:` addition or replacement now sends transitive link bandwidth, which peers expecting only the non-transitive form ignore. `lb:` entries in sets and removals now match that form.
  Relayed routes now retain Color and EVPN flags. GoBGP sets Partial on unknown transitive attributes and clears host bits in EVPN Type 5 and MUP prefixes. ([#772](https://github.com/takehaya/Vinbero/pull/772))
- **Graceful restart alerts.** `vinbero_bgp_peer_received_paths` now includes stale paths retained during GR and LLGR while the peer is down. When a peer returns with a different router ID or ASN, GoBGP withdraws its old paths as soon as the session reaches Established. ([#772](https://github.com/takehaya/Vinbero/pull/772))

#### Forwarding and counters

- **End.M.GTP6.D with Segments Left above zero.** A packet that the SID does not convert is now dropped as `SEGMENTS_LEFT_DROP` when it would go straight back: it is untagged, and the route on the ingress port sends it back to the node it came from.
  This includes GTP-U behind an SRH longer than 160 bytes. End.M.GTP6.D.Di applies the rule to every payload except UDP. ([#776](https://github.com/takehaya/Vinbero/pull/776), [#778](https://github.com/takehaya/Vinbero/pull/778))
- **Segments Left zero.** A transit SID such as End now drops an IPv4, IPv6 or Ethernet tunnel payload that it leaves encapsulated as `DECAP_PROTO_DROP` when the packet would go straight back.
  Without an SRH, 0.2.1 dropped every such packet that had a next hop. Those that go elsewhere now reach Linux. Tagged packets and loops through another interface can still run to the Hop Limit. ([#771](https://github.com/takehaya/Vinbero/pull/771), [#780](https://github.com/takehaya/Vinbero/pull/780))
- **Segment lists and decapsulation.** End can advance through a received list longer than ten segments. An SRH extending past the frame or IPv6 payload now fails validation. ([#771](https://github.com/takehaya/Vinbero/pull/771))
- **Update drop alerts.** End.DT2M checks Segments Left, Next Header and SRH length before the split-horizon and DF filters and counts a failure as `SEGMENTS_LEFT_DROP`, `DECAP_PROTO_DROP` or `PKT_PARSE_DROP`. Without an SRH it filters only Ethernet.
  A wrong SRH Next Header at End.DT4, End.DT6, End.DX4 or End.DX6 now always counts as `DECAP_PROTO_DROP`, not `PKT_PARSE_DROP`. Empty L2 and IRB headend slots move from `PKT_PARSE_DROP` to `SLOT_EMPTY_DROP`. ([#771](https://github.com/takehaya/Vinbero/pull/771), [#784](https://github.com/takehaya/Vinbero/pull/784), [#796](https://github.com/takehaya/Vinbero/pull/796))

#### Commands and rollback

- **Check scripts that parse output.** With `--json`, `plugin list`, `plugin aux list` and `plugin cplane list` now print arrays. `plugin cplane stats` prints an object with `plugins` and `unrestored`. `--json device list` keeps the `devices` wrapper. Use `device list --json-array` for the array alone.
  `es list` adds DF, link and RT4 columns and prints one row per bridge domain in `rfc7432` mode. `hl2 list` adds `DF_ID`. `vrf show` adds `dropped_members` in JSON. `mup list` adds four columns and prints `-` for a missing SID. ([#759](https://github.com/takehaya/Vinbero/pull/759), [#787](https://github.com/takehaya/Vinbero/pull/787), [#755](https://github.com/takehaya/Vinbero/pull/755), [#779](https://github.com/takehaya/Vinbero/pull/779), [#782](https://github.com/takehaya/Vinbero/pull/782))
- **Use `plugin cplane unregister` to remove forwarding state.** `plugin cplane forget` now refuses an unrestored plugin that still owns headends. If cleanup fails, `--force` bypasses only that check. The headends can still forward traffic. ([#787](https://github.com/takehaya/Vinbero/pull/787))
- **Before going back to 0.2.1.** Version 0.2.1 refuses to start if the state file holds `df_election`, `df_link_tracking`, `auto_esi_routes` or `df_id`, or the configuration holds `bgp.global.evpn_df_wait` or `settings.empty_plugin_slots`.
  While 0.2.2 still runs, repeat `vinbero es create` with `--df-election legacy --df-link-tracking auto --auto-esi-routes=false` and `vinbero hl2 create` with `--df-id auto`, keeping the other arguments. Remove the two keys.
  After the restart register every control-plane plugin again, WASM plugins with modules built for 0.2.1. ([#755](https://github.com/takehaya/Vinbero/pull/755), [#777](https://github.com/takehaya/Vinbero/pull/777), [#782](https://github.com/takehaya/Vinbero/pull/782), [#794](https://github.com/takehaya/Vinbero/pull/794), [#792](https://github.com/takehaya/Vinbero/pull/792), [#772](https://github.com/takehaya/Vinbero/pull/772))

### What is new

- **DF failover on link loss.** `vinbero es create --df-link-tracking` sets the policy per segment. `auto`, the default, tracks `IFF_RUNNING` on the bridge circuits that carry the segment's ESI. The first bridge link back restores RT4.
  Deleting the last bridge circuit can bring RT4 back under `auto`. Use `on` to require a running bridge circuit. Point-to-point circuits do not count.
  One running circuit keeps RT4 for the whole segment, so another VLAN can still lose traffic. Check `TRACKED` in `es list`. ([#782](https://github.com/takehaya/Vinbero/pull/782), [#793](https://github.com/takehaya/Vinbero/pull/793), [#790](https://github.com/takehaya/Vinbero/pull/790))
- **A DF per bridge domain.** `vinbero es create --df-election rfc7432` elects a DF for each bridge domain. The default `legacy` rule picks the lowest IPv6 RT4 next hop for the whole segment.
  With `N` distinct RT4 origins in ascending address order, the PE at rank `V % N` (counting from zero) forwards remote broadcast, unknown unicast and multicast traffic. The service ID `V` defaults to the lowest access VLAN from 1 to 4094 on that segment in the domain. For untagged service, set the same `hl2 create --df-id` on all its circuits on every PE before switching.
  Upgrade all PEs first. Mixed rules or IDs can duplicate or suppress traffic. An attached segment needs a local IPv6 address and an RD, and `vinberod` refuses to start with it saved unless BGP and `bgp.global.evpn_auto_advertise` are enabled. Check `es list` for one DF per domain. ([#755](https://github.com/takehaya/Vinbero/pull/755))
- **DF wait.** `bgp.global.evpn_df_wait` (default `3s`) is how long an `rfc7432` PE stays non-DF after it advertises RT4. Set the same positive duration on all members. Values below `100ms` trigger a warning.
  A short wait risks duplicate delivery while RT4 propagates. A long wait leaves services without a DF on recovery. A PE that was alone in the last election can skip the wait on link return if it successfully withdrew RT4 and still sees no other origin. ([#794](https://github.com/takehaya/Vinbero/pull/794))
- **Automatic Ethernet A-D routes.** `vinbero es create --auto-esi-routes` advertises per-ES and per-EVI Type 1 routes and puts the learned circuit's ESI on eligible Type 2 routes. It defaults to off.
  Use a locally attached `ALL_ACTIVE` segment with a distinct IPv4-based RD per PE and matching circuit ESIs. Give each exporting domain its own RD and keep link tracking enabled. `vinberod` refuses to start with the option saved unless BGP and EVPN auto-advertise are enabled.
  Match `--local-pe` to the encapsulation source and set `bgp.global.next_hop` to a reachable IPv6 loopback outside the locator. Use at most 256 distinct export targets per segment.
  [Upgrade all members](https://github.com/takehaya/Vinbero/blob/v0.2.2/docs/design/en/srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) and withdraw overlapping manual routes first. Check `es list` for errors under `AUTO_ESI_ROUTES`. ([#777](https://github.com/takehaya/Vinbero/pull/777), [#789](https://github.com/takehaya/Vinbero/pull/789), [#783](https://github.com/takehaya/Vinbero/pull/783), [#796](https://github.com/takehaya/Vinbero/pull/796), [#804](https://github.com/takehaya/Vinbero/pull/804))
- **Empty XDP plugin slots.** `settings.empty_plugin_slots` sets what happens to a packet when its plugin slot has no program, per slot: `endpoint` 32–63, `headend_v4` and `headend_v6` 16–31. It applies to every VRF that uses the slot.
  The default `auto` keeps the ingress FIB check for SIDs and global L3 headends. Empty tenant L3 slots still pass to Linux. Use `drop` to require the plugin or `linux` to pass directly to Linux, which may forward without the tunnel. Empty L2, IRB and local SID handoff slots still drop packets. ([#792](https://github.com/takehaya/Vinbero/pull/792), [#798](https://github.com/takehaya/Vinbero/pull/798))

### Fixes worth knowing

- **MAC moves.** In tc mode a host returning to the same live bridge port can reclaim its MAC even when Linux sends no new learn notification. A sticky Type 2 route still prevents takeover.
  On a port outside an Ethernet Segment, the MAC-only route of a returning host is no longer refused when the other PE raised its sequence number during the move. ([#753](https://github.com/takehaya/Vinbero/pull/753), [#803](https://github.com/takehaya/Vinbero/pull/803))
- **Missing MAC routes.** The daemon now looks for missing Type 2 advertisements on locally attached all-active segments and restores them, even with automatic Ethernet A-D off. A conflicting route can block the repair. A 0.2.1 member can leave a connected host without a route. ([#777](https://github.com/takehaya/Vinbero/pull/777), [#783](https://github.com/takehaya/Vinbero/pull/783))
- **Bridge replacement.** A late delete can no longer remove a host learned on a replacement bridge in the same domain. A port's own MAC stops being advertised after it leaves the bridge. ([#768](https://github.com/takehaya/Vinbero/pull/768), [#775](https://github.com/takehaya/Vinbero/pull/775), [#788](https://github.com/takehaya/Vinbero/pull/788), [#797](https://github.com/takehaya/Vinbero/pull/797))
- **RT4 withdrawal.** The daemon retries failed withdrawals even after `es delete`. Check `vinbero_bgp_evpn_export_rt4_pending_withdrawals` and, for existing segments, `RT4_PENDING` in `es list`. ([#769](https://github.com/takehaya/Vinbero/pull/769), [#782](https://github.com/takehaya/Vinbero/pull/782))
- **Kernel warning.** Loading XDP avoids a verifier warning that could halt a host with `kernel.panic_on_warn=1` on Linux 6.17, 6.18 before 6.18.17 and 6.19 before 6.19.7. ([#757](https://github.com/takehaya/Vinbero/pull/757))
- **Also fixed.** Unicast changes reach the kernel during VPN replay. EVPN A-D and MUP routes refused at a tracking limit are requested again when space opens. A failed SR Policy update keeps the previous candidate and its route targets together.
  The CNI checks the host veth's recorded ifindex before it removes an L2 circuit. ([#762](https://github.com/takehaya/Vinbero/pull/762), [#785](https://github.com/takehaya/Vinbero/pull/785), [#764](https://github.com/takehaya/Vinbero/pull/764), [#756](https://github.com/takehaya/Vinbero/pull/756))

## [0.2.1](https://github.com/takehaya/Vinbero/compare/v0.2.0...v0.2.1) (2026-12-28)

Upgrade if your EVPN peers run FRR before 10.7: 0.2.0 sends them a route that closes the BGP session.
Data plane programs, map layouts, API, plugin SDK and state file are the same as in 0.2.0. Replace the binaries and restart `vinberod`.

### Fixes

- **EVPN with FRR before 10.7.** Type 3 routes now carry the IPv4 BGP router ID as tunnel identifier.
  These FRR versions accept only a four-byte value and close an internal BGP session on the IPv6 address that 0.2.0 sends.
  The router ID does not need to be reachable for flooding between Vinbero PEs, which use the service SID. ([#746](https://github.com/takehaya/Vinbero/pull/746))
- **BGP sessions that go down.** The embedded GoBGP no longer changes a peer's configuration while another part of the daemon reads it. ([#752](https://github.com/takehaya/Vinbero/pull/752))
- **Graceful restart.** New routes no longer wait while `vinberod` removes what the earlier run left behind. ([#747](https://github.com/takehaya/Vinbero/pull/747))
- **SIDs and VRF deletion.** A SID created while its VRF is deleted or its bridge detached can no longer point to a device that is gone. ([#747](https://github.com/takehaya/Vinbero/pull/747))
- **CNI while `vinberod` is down.** Deleting several pods at once no longer restarts the wait of about 10 seconds for the pods after them. ([#751](https://github.com/takehaya/Vinbero/pull/751))

### New metrics

`/metrics` now shows BFD session state, received paths per neighbor and family, graceful restart phase, stale VPN paths, EVPN Type 5 paths and those waiting for a gateway, IRB host paths and SVI neighbors.
The [configuration guide](https://github.com/takehaya/Vinbero/blob/v0.2.1/docs/design/en/configuration.md#http-limits-and-metrics) lists each metric with what to check. ([#748](https://github.com/takehaya/Vinbero/pull/748))

### Other changes

- `vinberod` logs a warning when the first segment of a local SR Policy cannot be an SRv6 node. The policy is still accepted. ([#747](https://github.com/takehaya/Vinbero/pull/747))
- An interoperability test covers EVPN IRB through an FRR route reflector while `vinberod` is killed and restarted.
  FRR releases through 10.7.1 drop the SRv6 service SID when they reflect EVPN routes, so the test runs FRR's development version. ([#746](https://github.com/takehaya/Vinbero/pull/746))

## [0.2.0](https://github.com/takehaya/Vinbero/compare/v0.1.1...v0.2.0) (2026-12-28)

You can now use overlapping customer prefixes on the same router, steer traffic through compressed SRv6 paths and route between EVPN subnets.
The daemon can keep forwarding during planned restarts and restore routes and peers that you added at runtime.

### Before you upgrade from 0.1.1

- **Plan an outage even with pinning off.**
  Drain traffic and record map entries, plugin registrations and runtime configuration. Save the 0.1.1 configuration and plugin objects for rollback.
  Stop vinberod and back up `settings.state_path` (normally `/var/lib/vinbero/state.json`). Leave it in place to restore VRFs and bridges.
  With `settings.pin_maps.enabled: true`, [rebuild the pinned maps](https://github.com/takehaya/Vinbero/blob/v0.2.0/docs/design/en/persistence.md#rebuilding-pinned-maps) with 0.2.0. Even empty 0.1.1 pins are incompatible as a set.
  The error may name map flags first. Automatic migration cannot add the VRF ID to IPv4 and IPv6 headend keys.
  With pinning off, start 0.2.0 directly. In both cases, replay manually installed SIDs, headends, peers, VLAN and static FDB entries.
- **Separate instances before starting either version.**
  Give each daemon its own `settings.state_path` and `settings.pin_maps.path`.
  Another 0.2.0 instance using the same paths can fail to acquire the locks. Even with pinning off, a successful start removes old control pins at that path.
- **Rebuild XDP plugins that declare the old headend maps.**
  The standard SDK 4 headers included both declarations, even for programs that never looked up a headend.
  Registration rejects the old key types or sizes. Recompile with SDK 8 and repeat `vinbero plugin register`.
  Use `headend_v4_key` or `headend_v6_key` with a big-endian VRF ID and add 32 to the prefix length.
  The IPv4 and IPv6 keys now occupy 12 and 24 bytes respectively. For full lookups use prefix lengths 64 and 160.
  Zero-initialize `struct headend_entry`, test `flags & HEADEND_FLAG_FLOOD_EXCLUDE` and check padding in structures embedding `headend_entry`, `sid_aux_entry`, `service_ingress_entry` or `tailcall_ctx`. These types now require four-byte alignment.
  Custom objects that omit the old declarations can still register if their maps and programs pass validation. The loader matches shared map flags to the running daemon.
  Use an XDP program section such as `SEC("xdp")`. Remove initial contents for shared maps, calls to `bpf_xdp_adjust_meta` and tail calls between endpoint and headend slots.
  Remove writes to read-only maps, including the now shared `sr_policy_map`. Even `settings.validate.ro_enforce: warn` cannot override kernel protection.
- **Check which interfaces carry SRv6.**
  Only the global VRF looks up local SIDs. Keep the SRv6 uplink in VRF 0 or map it explicitly with `vinbero vrf ac-add --vrf global --interface PORT`.
  On a port with an untagged tenant circuit, an unmatched VLAN can no longer fall through to the global XDP headend.
  Map each tag explicitly with `vinbero vrf ac-add --vrf NAME --interface PORT --vlan ID`.
- **Check EVPN imports before connecting peers.**
  With no EVPN route targets on any binding, received Type 5 prefixes and eligible Type 2 host routes now enter the global VRF.
  Set the intended import targets under `bgp.vrf_bindings[].families.evpn`. Even an export-only EVPN target ends the global fallback.
  For multihoming, automatic Type 4 routes now use the segment's `--local-pe` address as originator and next hop.
  If it differs from `bgp.global.next_hop`, check the designated forwarder on every PE after the upgrade.
- **Move manual headends into the correct VRF.**
  VRF membership alone does not select a tenant headend. For untagged tenant ingress, run `vinbero vrf ac-add --vrf NAME --interface PORT`.
  Tenant traffic no longer matches global headends. Add `--vrf NAME` to `vinbero hv4 create` or `vinbero hv6 create`.
  A more specific connected prefix or local address takes precedence over an aggregate. Install an exact operator entry to override it.
- **Check VRF routing.**
  Kernel tables 253–255 in configuration or saved VRF records stop startup. Move those VRFs to dedicated tables before upgrading and update `vrfs.entries[].table_id`.
  Omit `enable_l3mdev_rule` entirely on entries without a table, even if you previously set it to false.
  On kernels with table-specific FIB lookup, managed VRFs normally get an unreachable default. Misses can stop reaching the main table.
  Set `vrfs.entries[].no_unreachable_default: true` if you need that fallback.
  With a device and attachment circuits, vinberod now restores missing l3mdev rules unless you set `enable_l3mdev_rule: false`.
- **Check what comes back after a restart.**
  BGP still requires `--bgp-enabled`. Under `bgp.global`, `auto_advertise` for redistributed prefixes and `evpn_auto_advertise` for local EVPN routes still default to false.
  With BGP enabled, vinberod now restores saved manual announcements before connecting peers, independently of those switches.
  To retire a route, use its matching withdrawal command before shutdown, such as `vinbero bgp withdraw`, `vinbero mup delete` or `vinbero sr-policy delete`.
- **Check reflected SR Policies.**
  Advertisements without route targets now carry `NO_ADVERTISE`, so a route reflector will not relay them.
  On `vinbero bgp advertise-sr-policy` or `vinbero sr-policy create --advertise`, repeat `--route-target` with each intended headend's IPv4 BGP identifier. Receivers ignore targeted policies that exclude them.
- **Check your YAML.**
  All 18 sample files from 0.1.1 load. Unknown keys, duplicate bindings for one VRF and invalid route distinguishers or targets can now stop startup.
  Keep one nonempty YAML document, remove null list items and use whole numbers for integer fields. Top-level `x-` keys can hold anchors.
  Remove stray keys and combine families under one `bgp.vrf_bindings` entry per `vrf_name`.
  Remove leading zeros from numeric route targets. If you use a four-octet ASN, check that both peers expect the full value in targets such as `70000:100`.
  Use a unicast `neighbor` address and check `bgp.locators[].behavior` for misspellings. Replace locator prefixes that can produce IPv4-mapped SIDs.
  For `bgp.peers`, use a `hold_time_sec` of 3–65535 seconds (zero selects 90) and a shorter `keepalive_sec`.
  An omitted or zero keepalive now selects one third of the hold time. Set 30 explicitly if you need the old interval and the hold time exceeds 30.
- **Check scripts that create headends and GTP SIDs.**
  Unsupported modes and missing or invalid SRv6 segments now fail validation. Use a mode for the address family and supply IPv6 SIDs in `--segments` for encapsulation.
  Set `--args-offset` to 1–7 for `H_M_GTP4_D` and 1–11 for `H_M_GTP6_D` and `END_M_GTP6_D`. Zero would overwrite the locator.
  For `END_M_GTP4_E` and `END_M_GTP6_E`, keep the trigger prefix length at or below eight times the byte offset.
- **Update generated RPC clients.**
  Four fields now distinguish omission from an explicit value. Regenerate bindings and check presence when setting `Locator.function_auto_start`, `Locator.function_auto_end`, `Vrf.enable_l3mdev_rule` and `VrfPolicy.default_deny`.
  `SidFunctionGet` now returns `NotFound` for a covering match. Request the exact prefix and read `aux_index` for a daemon-allocated plugin aux.
- **Update CLI scripts.**
  The binaries remain `vinbero` and `vinberod`. The second column of `hv4 list` and `hv6 list` is now the VRF.
  For both headend commands, list and flush default to the global VRF. Use `--all-vrfs` for every VRF or `--vrf NAME` for one tenant.
  Keep unsigned 32-bit flag values in range and remove stray arguments. Use `--yes` only to confirm a flush. Explicit `--yes=false` now fails.
  For `fdb flush`, explicit `--bd-id 0` is refused. Omit the flag only when you intend to flush every bridge domain.
  On `vrf-bgp update`, route-target flags replace only the families and directions named. Use `--rt` separately from `--import-rts` and `--export-rts`.
  To turn off default deny, pass `vinbero vrf policy --default-deny=false`. Omitting the flag preserves the setting.

Use Linux 6.6 or later with root privileges for XDP and TCX, as described in [Getting Started](https://github.com/takehaya/Vinbero/blob/v0.2.0/docs/design/en/getting_started.md).
Without table-specific FIB lookup, vinberod warns and leaves VRF tables open.

### What is new

#### uSID and C-SID

- Use NEXT-C-SID with uN, uA, uT and terminal decapsulation, including the F4816 and F3232 formats ([#150](https://github.com/takehaya/Vinbero/pull/150), [#155](https://github.com/takehaya/Vinbero/pull/155), [#488](https://github.com/takehaya/Vinbero/pull/488)).
- Use REPLACE-C-SID with End, End.X and End.T, and pack compressed paths learned over BGP ([#159](https://github.com/takehaya/Vinbero/pull/159), [#180](https://github.com/takehaya/Vinbero/pull/180), [#499](https://github.com/takehaya/Vinbero/pull/499)).
- Swap locator blocks with End.LBS and End.XLBS or bind compressed SIDs to End.B6.Encaps policies ([#166](https://github.com/takehaya/Vinbero/pull/166), [#708](https://github.com/takehaya/Vinbero/pull/708)).
- Fit more hops into an SR Policy by packing containers and folding the service SID into the last container when it fits ([#690](https://github.com/takehaya/Vinbero/pull/690), [#693](https://github.com/takehaya/Vinbero/pull/693)).
- Allocate uSID functions from a locator, by default from 0xE000–0xFDFF for 16-bit functions. Set both `function_auto_start` and `function_auto_end` to choose a range ([#181](https://github.com/takehaya/Vinbero/pull/181), [#644](https://github.com/takehaya/Vinbero/pull/644)).

#### VRF and L3VPN

- Import VPN routes and look up IPv4 and IPv6 headends separately for each ingress VRF ([#215](https://github.com/takehaya/Vinbero/pull/215), [#217](https://github.com/takehaya/Vinbero/pull/217), [#221](https://github.com/takehaya/Vinbero/pull/221)).
- Exchange SID Structure information on L3VPN routes and derive MUP argument offsets from received SID structures ([#167](https://github.com/takehaya/Vinbero/pull/167), [#252](https://github.com/takehaya/Vinbero/pull/252)).

#### EVPN and IRB

- Exchange EVPN Type 5 IP prefixes and route between subnets using symmetric or asymmetric IRB, with ARP and ND suppression on SVIs ([#486](https://github.com/takehaya/Vinbero/pull/486), [#490](https://github.com/takehaya/Vinbero/pull/490), [#500](https://github.com/takehaya/Vinbero/pull/500), [#506](https://github.com/takehaya/Vinbero/pull/506)).
- Use NEXT-C-SID service SIDs and reduced L2 encapsulation for EVPN ([#489](https://github.com/takehaya/Vinbero/pull/489)).
- Replicate broadcast, unknown unicast and multicast traffic in XDP, including native mode and ECMP underlays ([#197](https://github.com/takehaya/Vinbero/pull/197), [#198](https://github.com/takehaya/Vinbero/pull/198), [#202](https://github.com/takehaya/Vinbero/pull/202)).
- Configure up to 32 flood slots per bridge domain, with separate slots for Type 2 peers ([#236](https://github.com/takehaya/Vinbero/pull/236), [#242](https://github.com/takehaya/Vinbero/pull/242)).

#### BGP

- Manage peers at runtime, use TCP-MD5 or TCP-AO key references and monitor sessions with BFD ([#487](https://github.com/takehaya/Vinbero/pull/487)).
- Configure unnumbered sessions, peer groups and dynamic neighbors ([#501](https://github.com/takehaya/Vinbero/pull/501)).
- Apply import and export policies and restore them before accepting sessions ([#492](https://github.com/takehaya/Vinbero/pull/492)).
- Spread flows across weighted segment lists in an SR Policy ([#743](https://github.com/takehaya/Vinbero/pull/743)).

#### Control-plane plugins

- Run native or WebAssembly controllers with explicit grants, JSON configuration and plugin-defined BGP families ([#137](https://github.com/takehaya/Vinbero/pull/137), [#191](https://github.com/takehaya/Vinbero/pull/191), [#195](https://github.com/takehaya/Vinbero/pull/195), [#300](https://github.com/takehaya/Vinbero/pull/300)).
- Declare local SIDs with arguments and move traffic to a replacement before retiring the old SID ([#297](https://github.com/takehaya/Vinbero/pull/297), [#430](https://github.com/takehaya/Vinbero/pull/430)).
- Build SR Policy candidates from BGP-LS routes and declare weighted or standby headend paths with probes ([#731](https://github.com/takehaya/Vinbero/pull/731), [#732](https://github.com/takehaya/Vinbero/pull/732), [#733](https://github.com/takehaya/Vinbero/pull/733), [#739](https://github.com/takehaya/Vinbero/pull/739)).
- Observe links, routes and peers, populate private XDP maps and share values with other controllers ([#734](https://github.com/takehaya/Vinbero/pull/734), [#737](https://github.com/takehaya/Vinbero/pull/737), [#738](https://github.com/takehaya/Vinbero/pull/738), [#742](https://github.com/takehaya/Vinbero/pull/742)).

#### XDP plugins and SDK

- Restore registered XDP programs at startup ([#323](https://github.com/takehaya/Vinbero/pull/323)).
- Consume a NEXT-C-SID in a plugin and pass the remaining container on ([#714](https://github.com/takehaya/Vinbero/pull/714)).

#### CNI

- Connect pods to L3VPN VRFs or L2 bridge domains, including pods with overlapping subnets in separate VRFs ([#201](https://github.com/takehaya/Vinbero/pull/201), [#222](https://github.com/takehaya/Vinbero/pull/222), [#243](https://github.com/takehaya/Vinbero/pull/243)).
- Log ADD, DEL and CHECK operations for each attachment ([#262](https://github.com/takehaya/Vinbero/pull/262)).

#### Restart and persistence

- Keep XDP and TC attached through a graceful restart and negotiate BGP graceful restart or long-lived graceful restart with peers ([#270](https://github.com/takehaya/Vinbero/pull/270), [#274](https://github.com/takehaya/Vinbero/pull/274), [#508](https://github.com/takehaya/Vinbero/pull/508)).
- Restore runtime devices, VRF IDs, attachment circuits, bindings, L2 circuits, locators, Ethernet Segments and ingress policy ([#196](https://github.com/takehaya/Vinbero/pull/196), [#208](https://github.com/takehaya/Vinbero/pull/208), [#226](https://github.com/takehaya/Vinbero/pull/226), [#231](https://github.com/takehaya/Vinbero/pull/231), [#235](https://github.com/takehaya/Vinbero/pull/235)).
- Recover service SIDs, local SR Policies, MUP routes and operator advertisements before peers reconnect ([#483](https://github.com/takehaya/Vinbero/pull/483), [#484](https://github.com/takehaya/Vinbero/pull/484)).

#### Metrics and operation

- Scrape Prometheus metrics and inspect counters for XDP drops and fallback decisions ([#481](https://github.com/takehaya/Vinbero/pull/481), [#482](https://github.com/takehaya/Vinbero/pull/482)).
- Hold removed SID addresses out of allocation, drop packets sent to them and inspect or release holds ([#386](https://github.com/takehaya/Vinbero/pull/386), [#393](https://github.com/takehaya/Vinbero/pull/393), [#399](https://github.com/takehaya/Vinbero/pull/399)).

#### Performance

- Recheck encapsulation next hops only for route changes that cover their destinations ([#389](https://github.com/takehaya/Vinbero/pull/389), [#396](https://github.com/takehaya/Vinbero/pull/396)).
- Find matching VRF bindings by import route target ([#528](https://github.com/takehaya/Vinbero/pull/528)).
- Refill a prefix quota without scanning the waiting routes. With 100,000 routes waiting and a one-prefix limit, median withdrawal and refill time fell from 774,887 to 2,078 ns in an in-memory benchmark ([#681](https://github.com/takehaya/Vinbero/pull/681)).

### Fixes worth knowing

- XDP spends a hop when advancing the segment list and when forwarding inner IP packets at the VPN edges. Low-TTL packets can now expire at a PE ([#149](https://github.com/takehaya/Vinbero/pull/149), [#601](https://github.com/takehaya/Vinbero/pull/601)).
- A default headend route leaves Neighbor Discovery, multicast and link-local traffic to the kernel ([#465](https://github.com/takehaya/Vinbero/pull/465)).
- End.M.GTP6.D writes the IPv6 payload length in network byte order on little-endian systems ([#513](https://github.com/takehaya/Vinbero/pull/513)).
- GTP session arguments go into the last SID, and IPv6 offsets 4–7 no longer wrap to 0–3 ([#245](https://github.com/takehaya/Vinbero/pull/245), [#519](https://github.com/takehaya/Vinbero/pull/519)).
- `vinbero fdb list` uses the daemon's clock for MAC age. With a 0.1.1 daemon the new CLI shows `-` when the age is unavailable ([#433](https://github.com/takehaya/Vinbero/pull/433)).
- If the RPC port is busy, vinberod now reports the error and stops at startup ([#436](https://github.com/takehaya/Vinbero/pull/436)).

### Going back to 0.1.1

1. Back up the current state and plugin directories separately. While 0.2.0 is running, withdraw REPLACE-C-SID routes, wait for peers to discard stale advertisements and verify that the wider service prefixes are gone.
2. Delete each `END_B6_ENCAPS_NEXT` and `END_B6_ENCAPS_REPLACE` SID using `vinbero sid delete --trigger-prefix PREFIX`.
   Unregister controllers with private map grants using `vinbero plugin cplane unregister --name NAME` before removing their XDP programs.
3. Follow steps 1–5 of [Rebuilding pinned maps](https://github.com/takehaya/Vinbero/blob/v0.2.0/docs/design/en/persistence.md#rebuilding-pinned-maps) with 0.2.0 for link cleanup.
   Set `settings.graceful_restart.enabled` and `settings.graceful_restart.long_lived.enabled` to false for the cleanup start.
   Verify that the old XDP and TCX links are gone, stop the temporary daemon and verify that no BUM pins remain before removing this instance's dedicated pin directory.
4. Restore the 0.1.1 configuration. Check the original `state.json` against current devices before restoring it. Restoring it loses later changes.
   Version 0.1.1 reads only VRFs and bridges and drops newer top-level records on its next save.
   Start 0.1.1 with fresh maps, register the original plugins and replay the entries and advertisements you still need.

## [0.1.1](https://github.com/takehaya/Vinbero/compare/v0.1.0...v0.1.1) (2026-08-17)


### 🎉 Features

* **api:** expose the ECMP path groups over RPC and vbctl ([#123](https://github.com/takehaya/Vinbero/issues/123)) ([bf01efa](https://github.com/takehaya/Vinbero/commit/bf01efa257e8dc258e49c879bda2ab323458aa1b))
* **bgp:** aggregate a VPN prefix's paths into one ECMP group ([#121](https://github.com/takehaya/Vinbero/issues/121)) ([135e362](https://github.com/takehaya/Vinbero/commit/135e362e297eb56fe761df8a7fa8b1b62df558e7))
* **bgp:** carry per-path identity on received routes ([#119](https://github.com/takehaya/Vinbero/issues/119)) ([ec61332](https://github.com/takehaya/Vinbero/commit/ec613324c27cf26db77e22be0327dc618089965d))
* **bpf:** End.AD dynamic proxy (service programming) ([#109](https://github.com/takehaya/Vinbero/issues/109)) ([f333baa](https://github.com/takehaya/Vinbero/commit/f333baabf1c381a2d989ca065199bb1e7b04ac72))
* **bpf:** End.AM masquerading proxy (service programming) ([#110](https://github.com/takehaya/Vinbero/issues/110)) ([30f1fed](https://github.com/takehaya/Vinbero/commit/30f1fed9c9547c4ef1a9a4663419c192f313cba6))
* **bpf:** End.AN for SR-aware services (service programming) ([#111](https://github.com/takehaya/Vinbero/issues/111)) ([e28e5db](https://github.com/takehaya/Vinbero/commit/e28e5dbcfb11fb0fab9fe8ed9a79f62f797a7e33))
* **bpf:** End.AS static proxy (service programming) ([#108](https://github.com/takehaya/Vinbero/issues/108)) ([91b5565](https://github.com/takehaya/Vinbero/commit/91b55652401e50bdbdf50f2cc0c2b26b038ae330))
* **bpf:** service programming return-path base (End.AS/AD/AM/AN groundwork) ([#107](https://github.com/takehaya/Vinbero/issues/107)) ([b851fa1](https://github.com/takehaya/Vinbero/commit/b851fa17d42fc2e6f71259dcd86299f71f1df053))
* **evpn:** decode RT1 Ethernet A-D routes ([#125](https://github.com/takehaya/Vinbero/issues/125)) ([8526d74](https://github.com/takehaya/Vinbero/commit/8526d745afd00d9797c61886a94704035022e913))
* **evpn:** RT1 aliasing で multi-homed segment を ECMP group に集約する ([#127](https://github.com/takehaya/Vinbero/issues/127)) ([005e1a5](https://github.com/takehaya/Vinbero/commit/005e1a56da7bc36aa6e089de10ae9324dc4d4093))
* **evpn:** RT1 Ethernet A-D を advertise し aliasing を interop 検証する ([#130](https://github.com/takehaya/Vinbero/issues/130)) ([12f11bb](https://github.com/takehaya/Vinbero/commit/12f11bbd0d95435b2647ba86a2d3a973ee412574))
* **fib:** install multipath kernel routes ([#122](https://github.com/takehaya/Vinbero/issues/122)) ([4077c9d](https://github.com/takehaya/Vinbero/commit/4077c9dbc952ad128e99a3fd01fb560bdc84cb66))
* **interop:** ecmp-2site シナリオで path group と prober を E2E 検証する ([#129](https://github.com/takehaya/Vinbero/issues/129)) ([fbb9a8a](https://github.com/takehaya/Vinbero/commit/fbb9a8a9f622d02efa8189417413422c25807a7f))
* **prober:** SR Policy transport を probe の journey に反映する ([#131](https://github.com/takehaya/Vinbero/issues/131)) ([1312f3f](https://github.com/takehaya/Vinbero/commit/1312f3fbd15abe314d2df4a91105684ffdecfdf4))
* **prober:** SRv6 self-probe で ECMP path の生死を検知し fast reroute する ([#128](https://github.com/takehaya/Vinbero/issues/128)) ([11f87a4](https://github.com/takehaya/Vinbero/commit/11f87a441c4a37bbfe35b7b6c37fb1f1783d6b76))
* **service-programming:** re-derive return-path outer flow label from inner flow ([#117](https://github.com/takehaya/Vinbero/issues/117)) ([55d1d7c](https://github.com/takehaya/Vinbero/commit/55d1d7cd251f164db0b57eaa12872e1a88c0259d))
* **srpolicy:** decode every weighted Segment List ([#124](https://github.com/takehaya/Vinbero/issues/124)) ([9a0be0c](https://github.com/takehaya/Vinbero/commit/9a0be0cc558d3b793ff66e629e81af1a8f784eab))
* **stats:** per-slot invocation counters for service-return behaviors ([#116](https://github.com/takehaya/Vinbero/issues/116)) ([b00a1b6](https://github.com/takehaya/Vinbero/commit/b00a1b6baf54935e0144595acb85a487e617ffc8))


### 🐛 Bug Fixes

* **bpf:** harden service programming (OCR review follow-up) ([#112](https://github.com/takehaya/Vinbero/issues/112)) ([f8f050f](https://github.com/takehaya/Vinbero/commit/f8f050f7a0ea76ad26b2e92b29ed5323a2a28c80))
* **bpf:** service programming return-path dataplane correctness (review follow-up 3) ([#114](https://github.com/takehaya/Vinbero/issues/114)) ([5337b5d](https://github.com/takehaya/Vinbero/commit/5337b5d2812ec7e82d84872d3b734026b032d32f))
* **interop:** l3vpn-2site の connected locator hack による RA 毒経路を除去する ([#132](https://github.com/takehaya/Vinbero/issues/132)) ([6b349ee](https://github.com/takehaya/Vinbero/commit/6b349ee07cfc4a3a3b29a9629badb7e83c5b4804))
* **sdk:** Go SDK の aux helper が使えない drift を直す ([#136](https://github.com/takehaya/Vinbero/issues/136)) ([e0b9f15](https://github.com/takehaya/Vinbero/commit/e0b9f15eac2188f66084035ac74b65234d6a5cf2))
* **server:** close proxy circuit lifecycle gaps from the review ([#113](https://github.com/takehaya/Vinbero/issues/113)) ([a888631](https://github.com/takehaya/Vinbero/commit/a88863109f23d7ed59129c5e8fddc39c23f47531))
* **srpolicy:** do not reuse policy ids a restart left referenced ([#120](https://github.com/takehaya/Vinbero/issues/120)) ([e63aa03](https://github.com/takehaya/Vinbero/commit/e63aa0311e1f20a68af351a2f9f27daf716aa11c))


### 📝 Documentation

* **readme:** scope the interop bullet to the CI scenarios ([#105](https://github.com/takehaya/Vinbero/issues/105)) ([748d637](https://github.com/takehaya/Vinbero/commit/748d63783e00a3c2e33030a891d67a72ab49dd22))


### 🔧 Miscellaneous Chores

* gitignore docs/plan so working notes cannot be committed ([#118](https://github.com/takehaya/Vinbero/issues/118)) ([b5fb952](https://github.com/takehaya/Vinbero/commit/b5fb952bb23172345a1870faf6c0206225b36012))

## [0.1.0](https://github.com/takehaya/Vinbero/compare/v0.0.10...v0.1.0) (2026-07-12)


### ⚠ BREAKING CHANGES

* **vrfbgp:** derive the EVPN bridge domain from the VRF bridge facet ([#98](https://github.com/takehaya/Vinbero/issues/98))

### 🎉 Features

* **bgp/evpn:** rescue early EVPN routes with an attach/bind-time loc-rib replay ([#99](https://github.com/takehaya/Vinbero/issues/99)) ([4dd96b3](https://github.com/takehaya/Vinbero/commit/4dd96b3c8807c5fe445d37e3bbd13cb9a2244a9c))
* **bpf/ecmp:** weighted ECMP path groups in the headend data plane ([#101](https://github.com/takehaya/Vinbero/issues/101)) ([54fab68](https://github.com/takehaya/Vinbero/commit/54fab689c7d198773eb090ae52876c9e58bc355b))
* **examples:** headend ECMP path-group netns example with fast-reroute demo ([#103](https://github.com/takehaya/Vinbero/issues/103)) ([84992ea](https://github.com/takehaya/Vinbero/commit/84992ea83bc7cf8f7a1a569a3f41eff16225a248))
* **vrf:** absorb the EVPN bridge-domain lifecycle into the VRF object ([#97](https://github.com/takehaya/Vinbero/issues/97)) ([7bbb672](https://github.com/takehaya/Vinbero/commit/7bbb6728850efa9808ed7b88e2b69855d7e464c3))
* **vrf:** absorb the kernel-VRF device lifecycle into the VRF object ([#95](https://github.com/takehaya/Vinbero/issues/95)) ([53f9cb2](https://github.com/takehaya/Vinbero/commit/53f9cb262a8e3b7fbce5edb3139f57575caa948d))
* **vrfbgp:** derive the EVPN bridge domain from the VRF bridge facet ([#98](https://github.com/takehaya/Vinbero/issues/98)) ([fdc0274](https://github.com/takehaya/Vinbero/commit/fdc0274ab08e5d9b9fe1aae8e1f6d81e55180726))


### 🐛 Bug Fixes

* **bpf/endpoint:** keep the End.B6 noinline boundary at five register args ([#102](https://github.com/takehaya/Vinbero/issues/102)) ([42b549b](https://github.com/takehaya/Vinbero/commit/42b549b9fdec68c88969137ea6b246d0c3915ecc))
* **netresource:** atomic state writes, error propagation, fail-closed reconcile ([#100](https://github.com/takehaya/Vinbero/issues/100)) ([21a02db](https://github.com/takehaya/Vinbero/commit/21a02db931d0cab778bcdeb249f11ecd93350006))

## [0.0.10](https://github.com/takehaya/Vinbero/compare/v0.0.9...v0.0.10) (2026-06-21)


### 🎉 Features

* **bgp/mup:** land v4src position extraction + uplink service instances into main ([#88](https://github.com/takehaya/Vinbero/issues/88) + [#89](https://github.com/takehaya/Vinbero/issues/89)) ([#90](https://github.com/takehaya/Vinbero/issues/90)) ([911ecad](https://github.com/takehaya/Vinbero/commit/911ecad4fe485fec2c1e830dc99f9afb86179391))
* **bgp/mup:** per-VRF GTP4 source-embed prefix, locator-derived SID Structure, ipv4_unicast family ([#86](https://github.com/takehaya/Vinbero/issues/86)) ([0e66a0a](https://github.com/takehaya/Vinbero/commit/0e66a0ac30caa03de06bf86aaf71b20e19454c18))
* **endpoint:** no-SRH dual-path End.M.GTP4.E / End.M.GTP6.E + macro ([#83](https://github.com/takehaya/Vinbero/issues/83)) ([b21b607](https://github.com/takehaya/Vinbero/commit/b21b607d95cc8e6c368607c3da5174608f2453c7))
* **vrf-bgp:** unified family-scoped binding with per-family RT/RD policy ([#85](https://github.com/takehaya/Vinbero/issues/85)) ([b5975ac](https://github.com/takehaya/Vinbero/commit/b5975ac3888c59066b20e7c7503a34cbc9d4ca82))
* **vrf:** promote VRF to a first-class object; fold ingress front door + MUP uplink in ([#94](https://github.com/takehaya/Vinbero/issues/94)) ([4b24119](https://github.com/takehaya/Vinbero/commit/4b2411979ce2fe156b3e541fd212c4d080569588))


### 🐛 Bug Fixes

* **bgp/mup:** pin gobgp fork tag carrying draft-01 T1ST framing + Prefix-SID behavior ([#82](https://github.com/takehaya/Vinbero/issues/82)) ([0d9407b](https://github.com/takehaya/Vinbero/commit/0d9407b664fe0b9b5062e1bb6ca7fcc66691d3ce))
* **interop-clab/mup-2site:** per-advertiser RDs, import-RT filter, RFC 9433 §6.6 source embed ([#87](https://github.com/takehaya/Vinbero/issues/87)) ([426300e](https://github.com/takehaya/Vinbero/commit/426300ee2986119b9c3d693bb346c671a51ebdd7))


### 🔧 Miscellaneous Chores

* **interop-clab:** move the license-restricted interop assets to a private overlay repo ([#92](https://github.com/takehaya/Vinbero/issues/92)) ([9e07595](https://github.com/takehaya/Vinbero/commit/9e07595216cbcb7e302174973cb8f7dcd26595d6))
* **interop-clab:** neutral overlay paths in .gitignore ([#93](https://github.com/takehaya/Vinbero/issues/93)) ([1ff91de](https://github.com/takehaya/Vinbero/commit/1ff91de02c5ff05eb81c5947f65e99c48fec29e4))

## [0.0.9](https://github.com/takehaya/Vinbero/compare/v0.0.8...v0.0.9) (2026-06-03)


### 🐛 Bug Fixes

* **release:** unify SDK staging and fix include/core packaging ([#80](https://github.com/takehaya/Vinbero/issues/80)) ([97670cb](https://github.com/takehaya/Vinbero/commit/97670cb9f4038ad32212a538f61c141f3082c370))


### 📝 Documentation

* **readme:** bump pinned install example to v0.0.8 ([#79](https://github.com/takehaya/Vinbero/issues/79)) ([2ba8a23](https://github.com/takehaya/Vinbero/commit/2ba8a237d41c945c80ae9af339eb8bb23c9e91d6))

## [0.0.8](https://github.com/takehaya/Vinbero/compare/v0.0.7...v0.0.8) (2026-06-03)


### 🐛 Bug Fixes

* **cli:** stamp vinbero CLI version from build ldflags ([#77](https://github.com/takehaya/Vinbero/issues/77)) ([2008036](https://github.com/takehaya/Vinbero/commit/200803693c02d4597acad1ce8e6d0eede106f3f2))

## [0.0.7](https://github.com/takehaya/Vinbero/compare/v0.0.6...v0.0.7) (2026-06-03)


### 🐛 Bug Fixes

* **release:** ship SDK tarball without binaries and verify goreleaser install ([#75](https://github.com/takehaya/Vinbero/issues/75)) ([278c9be](https://github.com/takehaya/Vinbero/commit/278c9be2843b7997f435a897ff69a262db2891c3))

## [0.0.6](https://github.com/takehaya/Vinbero/compare/v0.0.5...v0.0.6) (2026-06-03)


### 🐛 Bug Fixes

* **build:** pin goreleaser to v2.13.0 for Go 1.25 compatibility ([#73](https://github.com/takehaya/Vinbero/issues/73)) ([85a5c25](https://github.com/takehaya/Vinbero/commit/85a5c259ccc62a5d3dca7aa3d9b76713c6d4644f))

## [0.0.5](https://github.com/takehaya/Vinbero/compare/v0.0.4...v0.0.5) (2026-06-03)


### 🎉 Features

* **scripts:** add one-liner installer for prebuilt binaries ([#70](https://github.com/takehaya/Vinbero/issues/70)) ([bb5c1f5](https://github.com/takehaya/Vinbero/commit/bb5c1f54685b8d4757bd65d026a1d5d00912911c))


### 📝 Documentation

* **srv6-bgp:** quote Mermaid edge labels containing parens and slashes ([#71](https://github.com/takehaya/Vinbero/issues/71)) ([6499e00](https://github.com/takehaya/Vinbero/commit/6499e00506290c9aee4c47e6f9022ec00c82aa36))

## [0.0.4](https://github.com/takehaya/Vinbero/compare/v0.0.3...v0.0.4) (2026-06-03)


### 🎉 Features

* BGP SR Policy (SAFI 73) reception + color-based steering (Phase 1e-c) ([#41](https://github.com/takehaya/Vinbero/issues/41)) ([d274093](https://github.com/takehaya/Vinbero/commit/d2740930409eacff41a1663924443498116f6a99))
* **bgp:** advertise a local SR Policy into BGP via a per-policy flag ([#58](https://github.com/takehaya/Vinbero/issues/58)) ([5172274](https://github.com/takehaya/Vinbero/commit/51722749fad75ac227f0d0764a7737d46b9d0bbb))
* **bgp:** EVPN auto-advertise binding-axis + exporter hardening ([#55](https://github.com/takehaya/Vinbero/issues/55)) ([9ecd5b0](https://github.com/takehaya/Vinbero/commit/9ecd5b06cbe870c99feaab1e838efa1826eea1f2))
* **bgp:** EVPN RT2 auto-advertise (local MAC → RT2) ([#50](https://github.com/takehaya/Vinbero/issues/50)) ([8f79090](https://github.com/takehaya/Vinbero/commit/8f790900e99fa506d3dbbbe7b0b3606bacc2457c))
* **bgp:** EVPN RT3 (Inclusive Multicast / BUM) auto-advertise ([#54](https://github.com/takehaya/Vinbero/issues/54)) ([ccc2ee5](https://github.com/takehaya/Vinbero/commit/ccc2ee5030ee30212566b9d256d959adaf71d23a))
* **bgp:** EVPN RT4 (Ethernet Segment) auto-advertise ([#52](https://github.com/takehaya/Vinbero/issues/52)) ([a3a0163](https://github.com/takehaya/Vinbero/commit/a3a0163404a01eeb75020047a154036f4777223e))
* **bgp:** MupService CRUD to originate local BGP MUP routes (SAFI 85) ([#59](https://github.com/takehaya/Vinbero/issues/59)) ([7e51b90](https://github.com/takehaya/Vinbero/commit/7e51b90a156ce7c1595cb3b9f2b7148edb247eff))
* **bgp:** replay a bridge's existing FDB on enable for EVPN RT2 ([#53](https://github.com/takehaya/Vinbero/issues/53)) ([740725c](https://github.com/takehaya/Vinbero/commit/740725c80feae212686f968be6e79b1462f60811))
* **bgp:** RPC-driven VRF auto-advertise ([#49](https://github.com/takehaya/Vinbero/issues/49)) ([6c8bd1d](https://github.com/takehaya/Vinbero/commit/6c8bd1df009c9eaac0727712bb57315b94f3d156))
* **bgp:** unify advertise next-hop validation + per-service origination caps ([#60](https://github.com/takehaya/Vinbero/issues/60)) ([d8025ea](https://github.com/takehaya/Vinbero/commit/d8025ea496670e83abb0551af6278f07e7e48129))
* **bgp:** VRF-export driven automatic advertise (Phase 2a/2b) ([#48](https://github.com/takehaya/Vinbero/issues/48)) ([b21c1bf](https://github.com/takehaya/Vinbero/commit/b21c1bf2051f4e534e9e57e0aa91dcdd23b56c4f))
* EVPN over SRv6 (RFC 9252) — RT2/RT3/RT4 + multi-homing DF/split-horizon (Phase E1-E3) ([#44](https://github.com/takehaya/Vinbero/issues/44)) ([9d7bbed](https://github.com/takehaya/Vinbero/commit/9d7bbed457bb5733c8c430278991859655a08016))
* **headend:** plumb args_offset through Headendv6 so H.M.GTP6.D is usable; fix gtp6-encap ([#67](https://github.com/takehaya/Vinbero/issues/67)) ([fe270d0](https://github.com/takehaya/Vinbero/commit/fe270d0c2c8dcc297544ba53989a67f401c074e9))
* SRv6 MUP (RFC 9433 + draft-mpmz-bess-mup-safi) — BGP MUP SAFI 85 + GTP4/6 data plane + segment-discovery SID resolution ([#45](https://github.com/takehaya/Vinbero/issues/45)) ([9e0528f](https://github.com/takehaya/Vinbero/commit/9e0528fd610d3dd1d70b15979692b2a8ea79db48))


### 🐛 Bug Fixes

* **examples:** correct false-green FDB test, daemon leaks, and doc drift ([#69](https://github.com/takehaya/Vinbero/issues/69)) ([22a1112](https://github.com/takehaya/Vinbero/commit/22a1112505cb598463255b7f2eaabe93eac52691))
* **examples:** make gtp4-encap actually transform GTP-U-&gt;SRv6, add it to CI ([#65](https://github.com/takehaya/Vinbero/issues/65)) ([ae2ca8f](https://github.com/takehaya/Vinbero/commit/ae2ca8f9b0b908fa3e95286e1c57f3c230f2d0aa))
* **gobgp:** bound Session.Stop() so a wedged gobgp teardown can't hang ([#47](https://github.com/takehaya/Vinbero/issues/47)) ([682b264](https://github.com/takehaya/Vinbero/commit/682b26479b7ddb7ac8eb464ce8352ea6e525e14f))


### 📝 Documentation

* **examples:** refresh stale READMEs (netns + interop-clab) ([#62](https://github.com/takehaya/Vinbero/issues/62)) ([fb88467](https://github.com/takehaya/Vinbero/commit/fb884678d9c370f27ce9276272f56ec7f3ec6f53))
* **loadmap:** mark EVPN (RT2/3/4) as Supported ([#46](https://github.com/takehaya/Vinbero/issues/46)) ([4dfedef](https://github.com/takehaya/Vinbero/commit/4dfedef21a1b33cef8ac9cc4bb234befed31bcbf))
* **loadmap:** mark SR Policy (SAFI 73) as Supported ([#43](https://github.com/takehaya/Vinbero/issues/43)) ([1784e65](https://github.com/takehaya/Vinbero/commit/1784e65d76314b9d075bec5283455443c7b90188))


### ♻️ Code Refactoring

* **bgp:** idempotent EVPN EnableBD + shared next-hop validation ([#56](https://github.com/takehaya/Vinbero/issues/56)) ([e82d5fd](https://github.com/takehaya/Vinbero/commit/e82d5fd02a1ac1aaf58c1a3e829a14275bdc67c9))
* **bgp:** make L3VPN AddVRF idempotent on an unchanged re-bind ([#57](https://github.com/takehaya/Vinbero/issues/57)) ([30b2509](https://github.com/takehaya/Vinbero/commit/30b250908d83e31b1937118dfcc8baad6f03227d))
* **examples:** hoist test_ping_with_counter into common/test_utils.sh ([#64](https://github.com/takehaya/Vinbero/issues/64)) ([d94d6b2](https://github.com/takehaya/Vinbero/commit/d94d6b221e38ae12670dce76cd085c225a615015))

## [0.0.3](https://github.com/takehaya/Vinbero/compare/v0.0.2...v0.0.3) (2026-05-20)


### 🎉 Features

* **bgp:** integrate GoBGP for SRv6 service route exchange (Phase 1) ([#39](https://github.com/takehaya/Vinbero/issues/39)) ([00b521b](https://github.com/takehaya/Vinbero/commit/00b521b1b35d7fdc510d67f57f84312942d19860))
* **bpf:** scaffold L2 headend tail-call infrastructure (Phase 1) ([#29](https://github.com/takehaya/Vinbero/issues/29)) ([0ee3e5f](https://github.com/takehaya/Vinbero/commit/0ee3e5f573ae3c9150dc7fee8066cf65e61c9649))
* End.DT2M + EVPN multi-homing (RFC 7432/9252 Split-Horizon + DF) ([#22](https://github.com/takehaya/Vinbero/issues/22)) ([c00bcea](https://github.com/takehaya/Vinbero/commit/c00bcea7e4f9c83976473231d5b509c83ad15cb9))
* plugin SDK Phase 1c/1d — map classification + typed aux lifecycle ([#23](https://github.com/takehaya/Vinbero/issues/23)) ([8dc0f39](https://github.com/takehaya/Vinbero/commit/8dc0f392c7e019788ef7b0b69dab8f51c8c87b83))
* plugin SDK v2 + BTF-driven aux JSON + per-slot stats ([#21](https://github.com/takehaya/Vinbero/issues/21)) ([fa69f06](https://github.com/takehaya/Vinbero/commit/fa69f0606a033b49c6aba7b616cefed2391873a3))
* plugin SDK with static validator, VINBERO_PLUGIN macro, samples ([#19](https://github.com/takehaya/Vinbero/issues/19)) ([a372b7d](https://github.com/takehaya/Vinbero/commit/a372b7de900cbdbdcbdb09e403d01d544a8d2835))
* **sdk:** publish a goreleaser tarball alongside the binaries ([#24](https://github.com/takehaya/Vinbero/issues/24)) ([05decd7](https://github.com/takehaya/Vinbero/commit/05decd7c4ff2df732acd7e9a49b6595a89c09dd4))
* SRv6 L3VPN interop lab (containerlab) + RFC 9252 SID transposition fix ([#40](https://github.com/takehaya/Vinbero/issues/40)) ([bb7853e](https://github.com/takehaya/Vinbero/commit/bb7853e72d15eea85bdc5925faf6cecabd41736b))


### 🐛 Bug Fixes

* **bpf:** make src/core/srv6.h self-sufficient by including linux/in6.h ([#27](https://github.com/takehaya/Vinbero/issues/27)) ([a90767a](https://github.com/takehaya/Vinbero/commit/a90767ac6bf022247299e84d46deb48419f79c98))


### 🔧 Miscellaneous Chores

* land squashed [#25](https://github.com/takehaya/Vinbero/issues/25) and [#26](https://github.com/takehaya/Vinbero/issues/26) onto main ([#28](https://github.com/takehaya/Vinbero/issues/28)) ([70fcf1e](https://github.com/takehaya/Vinbero/commit/70fcf1e0917334e5eca2228b57c294c618d4dced))

## [0.0.2](https://github.com/takehaya/Vinbero/compare/v0.0.1...v0.0.2) (2026-04-16)


### 🎉 Features

* add config load ([019a566](https://github.com/takehaya/Vinbero/commit/019a56647e588c58bb7285bc768b9c10d2dc7104))
* add connectrpc and protobuf and mapping define ([21e2066](https://github.com/takehaya/Vinbero/commit/21e2066b8c66850436b8025d0742b88f03ba0246))
* add end behavior ([92e329d](https://github.com/takehaya/Vinbero/commit/92e329d6778e8d199fc6c29947e6de88d8d3c021))
* add end behavior ([a034107](https://github.com/takehaya/Vinbero/commit/a034107ef80caf481f81d9986a27ac5fc2490a9e))
* add NetworkResourceService and vinbero CLI ([5bc81b4](https://github.com/takehaya/Vinbero/commit/5bc81b41e231b1663a3112691282115518a0355b))
* add NetworkResourceService for VRF/Bridge management via API ([0c526e6](https://github.com/takehaya/Vinbero/commit/0c526e684f338074cb83fe72ca328b97a4d0a2c5))
* add vinbero CLI and rename daemon to vinberod ([a092ebb](https://github.com/takehaya/Vinbero/commit/a092ebb7ce86685003b20804152bd58069beefe6))
* base code ([8ed0582](https://github.com/takehaya/Vinbero/commit/8ed0582ecbfcd245a8dc1325b235743d35ed6fb3))
* implement End.B6.Insert/Encaps with Reduced SRH variants ([#13](https://github.com/takehaya/Vinbero/issues/13)) ([4d2fb36](https://github.com/takehaya/Vinbero/commit/4d2fb369232a780c77ebd01ed254a4ab6ddd0f43))
* implement End.DX2V VLAN cross-connect (RFC 8986 Sec.4.10) ([#18](https://github.com/takehaya/Vinbero/issues/18)) ([e524075](https://github.com/takehaya/Vinbero/commit/e5240750f2cd8d3c0e92eb3a59140a0515aa1310))
* implement End.X, End.T and SRv6 flavors (PSP/USP/USD) ([63fd6ee](https://github.com/takehaya/Vinbero/commit/63fd6eead2891b21c3b013036ceb81788ef15961))
* implement End.X, End.T and SRv6 flavors (PSP/USP/USD) ([493e1b2](https://github.com/takehaya/Vinbero/commit/493e1b29fbaebda89a2c0f9d87bf77e1c14a9d7e))
* implement GTP-U/SRv6 interworking functions (RFC 9433) ([#14](https://github.com/takehaya/Vinbero/issues/14)) ([3f8f310](https://github.com/takehaya/Vinbero/commit/3f8f3106a66c3f6077c31d755b69ed520e3202d6))
* pluggable XDP data plane with BPF tail call dispatch ([#16](https://github.com/takehaya/Vinbero/issues/16)) ([3ff411f](https://github.com/takehaya/Vinbero/commit/3ff411f44d5d0419657c5bf1a260ab62b8747827))
* support BUM traffic flooding via TC clone-to-self ([43e2cdf](https://github.com/takehaya/Vinbero/commit/43e2cdf594a924fd2d1562760d306d679580ffdc))
* support BUM traffic flooding via TC clone-to-self with VLAN materialization ([7caffba](https://github.com/takehaya/Vinbero/commit/7caffbab702cc3f3ba0a56cb21e172853fa58bec))
* support End.DT4/DT6/DT46, End.DT2 with Bridge Domain, FDB sync, and port VLAN ([5ac0478](https://github.com/takehaya/Vinbero/commit/5ac047830d010dd11e04e7ec9573e5c322d4897f))
* support end.dx4,dx6 ([1415d96](https://github.com/takehaya/Vinbero/commit/1415d96f930378478ea6a1bfca568cf5d3f48378))
* support H.Encaps.L2 and End.DX2 for L2VPN ([7e42331](https://github.com/takehaya/Vinbero/commit/7e42331c1025225885ac3fe66376d3655e5a52ef))
* support H.Encaps.L2 and End.DX2 for L2VPN ([44ca880](https://github.com/takehaya/Vinbero/commit/44ca880f8d277841fab575dcdad58df688a00879))
* support headend and closs connect L3 Behavior ([94292af](https://github.com/takehaya/Vinbero/commit/94292af6ce5766a5cd8e58397ba1dea590c60e6a))
* support headend prog ([609884f](https://github.com/takehaya/Vinbero/commit/609884fd25903c73c3639480c56bd895f7a36a50))


### 🐛 Bug Fixes

* add --version flag to vinbero CLI for test-runnable compatibility ([4cd7f84](https://github.com/takehaya/Vinbero/commit/4cd7f849704cddc60e44653bd2dca2cfde6c54bc))
* add onlink flag for VRF route install in end-t example ([4e6b7f6](https://github.com/takehaya/Vinbero/commit/4e6b7f625e6efc13bc1178f6ad0d10336a3ab324))
* address Copilot review feedback ([b30be21](https://github.com/takehaya/Vinbero/commit/b30be21cb3f9d844f9dd5ba43577e7d506ec784d))
* fix End.DT4/DT6 CI failures with VRF routing and rp_filter ([d79d729](https://github.com/takehaya/Vinbero/commit/d79d729d276cb7e08359d8af46a088fde142b8c5))
* match JSON indent format in headend-l2 test grep patterns ([030ee79](https://github.com/takehaya/Vinbero/commit/030ee79745dd6401a83e88cdbc243668b2afaac0))
* move --json flag before subcommand in end-dt2 test ([576592e](https://github.com/takehaya/Vinbero/commit/576592e083b7b71975ff1e59a0dac520803913cd))
* re-add IPv6 addresses after VRF enslave in end-t example ([18eda82](https://github.com/takehaya/Vinbero/commit/18eda82ce565e499e434a09a3b4906d3b51db765))
* restore direct H.Encaps.L2 for bd_id=0 (no Bridge Domain) ([1b9472e](https://github.com/takehaya/Vinbero/commit/1b9472e0ffdbedda058e940088e66ada6cc0ad95))
* update goreleaser to build both vinberod and vinbero CLI ([93423c1](https://github.com/takehaya/Vinbero/commit/93423c1bab8dcbc7ffe676ee06c1c221a8a3f838))
* upload both vinberod and vinbero binaries in CI ([983d5ab](https://github.com/takehaya/Vinbero/commit/983d5ab538e27c40ee6a69a617fde3ec4ffb359e))
* use route replace instead of add for VRF table routes in end-t example ([7c0dbf6](https://github.com/takehaya/Vinbero/commit/7c0dbf6e49dea82a6e0c33a7360e3535623a3151))


### 📝 Documentation

* add CLI section to top-level README ([5e8e62d](https://github.com/takehaya/Vinbero/commit/5e8e62d6007e61c3c9d38e28bf9d149f6e01b9d0))
* add l2l3vpn design ([0201f08](https://github.com/takehaya/Vinbero/commit/0201f0820b8aaffd86bbae864b85e2316636bf55))
* add missing READMEs and update all examples to use vinbero CLI ([70055bc](https://github.com/takehaya/Vinbero/commit/70055bc263f294f12a0fc1f1498c96d02a702c5f))
* remove tc_bum_forwarding.md from tracking ([6c949a4](https://github.com/takehaya/Vinbero/commit/6c949a4449784eca8bdf12beaa91d2cabe93db26))
* replace ASCII topology diagrams with mermaid in all READMEs ([02cbaec](https://github.com/takehaya/Vinbero/commit/02cbaec7921ca819b902601f019b417dda8f1ea3))
* rewrite BUM forwarding design doc to match final implementation ([a3830b6](https://github.com/takehaya/Vinbero/commit/a3830b6ccccadd9c42c62980416a7828011611db))
* update loadmap ([471ce43](https://github.com/takehaya/Vinbero/commit/471ce4377274fe2dba09a2a79fc9e0fe3ce8f0bc))
* update readme ([cab2214](https://github.com/takehaya/Vinbero/commit/cab221446ae3cae997c86261450da44c20776174))


### 🔧 Miscellaneous Chores

* add base bpf code ([1842641](https://github.com/takehaya/Vinbero/commit/1842641b92a02c6545f57036fe81b660af1dca94))
* add bpfload and close code ([83cfb1b](https://github.com/takehaya/Vinbero/commit/83cfb1bed6325ab8ebd210fe5c66d880218617ce))
* add headendv46 ([506f788](https://github.com/takehaya/Vinbero/commit/506f78831b76619b329c9032b25f338abc4d99e7))
* add load map ([f259dfc](https://github.com/takehaya/Vinbero/commit/f259dfca5dcb3d2b851186bfed33e90c413cc170))
* add logger pkg ([f10b392](https://github.com/takehaya/Vinbero/commit/f10b3926c1f9dd4fcfae8751ac73f894cba825c9))
* add update protobuf support ([36f7b8f](https://github.com/takehaya/Vinbero/commit/36f7b8f18931d84f4cd66cc9e9dc7b4d2feb4154))
* logo modify ([c4d39ca](https://github.com/takehaya/Vinbero/commit/c4d39ca94554097ccd215a554aaca8ab809a8db1))
* migrate logo and readme ([7606419](https://github.com/takehaya/Vinbero/commit/76064194fd45688a12b763d0c87e95bd66806010))
* modify load map ([#17](https://github.com/takehaya/Vinbero/issues/17)) ([8ac7474](https://github.com/takehaya/Vinbero/commit/8ac74742929e1630cdf8237b5905e5387ad039f2))
* replace curl with vinbero CLI in examples ([e76aa38](https://github.com/takehaya/Vinbero/commit/e76aa38441c15aec43289d35afe5cd6881805429))
* update go version ([eda87d5](https://github.com/takehaya/Vinbero/commit/eda87d530591fec46d0660918c8d3d7169d4042f))


### ♻️ Code Refactoring

* add cache and shurink v6 addr ([abe4728](https://github.com/takehaya/Vinbero/commit/abe4728af5bb9d2da3f391471c1044da0b7d7b73))
* apply make lint ([2f667cf](https://github.com/takehaya/Vinbero/commit/2f667cf27d4d82525c133884e4b876fbb43a7821))
* apply make lint ([1fde06b](https://github.com/takehaya/Vinbero/commit/1fde06b0c37451fe6eb6048c08801fbb53a34d17))
* data plane code restructuring, map optimization, and observability ([#15](https://github.com/takehaya/Vinbero/issues/15)) ([292aee1](https://github.com/takehaya/Vinbero/commit/292aee13d264ce7beb7aa42f3c6dd2b88496fb6d))
* modify loop type ([30f717d](https://github.com/takehaya/Vinbero/commit/30f717d5b349ac27a2121d67a511642e3ba6b31c))
* rename dmac CLI command to fdb ([5e0eab8](https://github.com/takehaya/Vinbero/commit/5e0eab8a105d268e8b511247d1c492aac4082976))
* rename headend ([c2b3772](https://github.com/takehaya/Vinbero/commit/c2b377229159a2efbacb4b3441d0ec23b12bc3d4))
* replace curl with vinbero CLI in all example test scripts ([12ca099](https://github.com/takehaya/Vinbero/commit/12ca09980fba253cfcb9e21276b69ff4aebc9252))
* unify test ci ([7a3d7c2](https://github.com/takehaya/Vinbero/commit/7a3d7c2352df98758ca9800f2737f4fa027ba0a6))
