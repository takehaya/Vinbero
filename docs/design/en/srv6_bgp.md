# SRv6 over BGP design

## Overview

This document explains the mental model of how Vinbero builds SRv6 services on top of its BGP control plane. It covers the concepts, how the data relates, and how Vinbero divides the work between components, and leaves out the list of implementation classes and functions.

BGP signals several SRv6 services, and this document treats them in a single framework. It currently covers these four:

- L3VPN (VPNv4/VPNv6): distinguishes routes by RD/RT and installs them
- color steering: binds the color carried on a route to an SR Policy path and forwards along it
- EVPN (L2VPN): distributes MACs by RD/RT and bridges sites over SRv6 service SIDs, multi-homing included
- SRv6 MUP (mobile user plane): distributes mobile GTP-U sessions over BGP and maps them onto the SRv6 GTP behaviors

The mental model of distinguishing by RD/RT and then installing is shared by all of them. MUP adds a mechanism in which session routes (T1ST/T2ST) resolve their SID from segment discovery routes (ISD/DSD); see [SRv6 MUP (mobile user plane)](#srv6-mup-mobile-user-plane) for details.

For the implementation sequences see [api_sequence.md](./api_sequence.md), and for the interop test setups see `examples/interop-clab/scenarios/`.

## L3VPN (VPNv4/VPNv6) overview

VPNv4/VPNv6 carries the closed IP networks of several customers over one physical network at the same time. Prefixes may overlap between customers, and the set of places each customer's routes are distributed to can be kept separate. These elements make that work:

- VRF: an independent routing table per customer.
- RD (route distinguisher): a namespace that makes overlapping prefixes unique in the shared BGP table. It does not decide which VRF a route goes into.
- RT (route target): a tag that marks which VPN a route belongs to. A VRF imports only routes that match its import RT, and the RTs decide the distribution shape, such as full mesh or hub-and-spoke.
- service SID: in SRv6 L3VPN, the egress PE identifies the VRF with an End.DT4 or End.DT6 service SID. The ingress PE encapsulates toward the service SID, and the egress PE decapsulates and hands the packet to the VRF.

## How VPNv4/v6 is built

Vinbero has an in-process BGP speaker, and PEs exchange VPNv4/VPNv6 routes with each other. L3VPN is mostly a matter of how one received VPN route is distinguished and how it is turned into data plane state.

### Distinguishing and installing received routes

1. The RD distinguishes identical prefixes in the shared BGP table. A withdrawal identifies a path by family, prefix, RD and source, even without RTs.
2. Import depends on the address family. Until a binding declares an RT for that family, routes go to global VRF 0. Even an export-only RT ends that default. The applier then installs the route in every matching import VRF except those a plugin has taken over. If no binding imports the family, the applier drops every VPN route it receives for that family.
3. For each destination VRF, the applier builds a path toward the End.DT4 or End.DT6 service SID. An update with no remaining import match or no usable SID removes the previous path, while other paths to that prefix can still forward.

### Writing RD and RT

RD and RT are both written as `administrator:number`. The syntax is the same in the config, the API and the CNI network configuration.

| Form | Example | Wire type | Number range |
|---|---|---|---|
| AS number 65535 or lower | `65000:100` | 2-octet AS | 0 to 4294967295 |
| AS number 65536 or higher | `70000:100` | 4-octet AS | 0 to 65535 |
| Dotted AS number (RFC 5396) | `1.4464:100` | 4-octet AS | 0 to 65535 |
| IPv4 address | `192.0.2.1:100` | IPv4 address | 0 to 65535 |

A value outside its range is rejected as an error instead of being truncated. If `bgp.vrf_bindings` in the config holds an invalid value, `vinberod` stops at startup, and the API rejects the request. Even an import RT that matches no route still counts as the binding declaring that family, which would drop every route of that family.

Normalization and validation follow these rules:

- Binding RTs reject leading zeros such as `65000:01`.
- RDs and RTs written outside a binding, such as route advertisements and plugin grants, drop leading zeros from the AS number and the assigned number.
- Leading zeros in an IPv4 address such as `192.00.2.1` are rejected everywhere.
- Dotted AS numbers are accepted as input, but bindings store them in decimal form. `1.4464:100` and `70000:100` are the same value, and listings show both as `70000:100`.
- Received route RDs and RTs are displayed in the same decimal form, and import RT matching uses this form.

The exception is a value that puts an AS of 65535 or lower in the 4-octet AS type. On the wire it is a different value from the 2-octet AS value `65000:100`, so it is shown as `0.65000:100` to tell them apart. To import routes from a peer that sends such a value, write the import RT in the `0.65000:100` form as well.

In a route policy, an `ext_community` defined set entry and the value of an `ext_community` action are written as `rt:` or `soo:` followed by one of the forms above, for example `rt:70000:100`. GoBGP treats a set entry and a `remove` value as a regular expression and compares it with the text form it prints, which formats 4-octet AS numbers as dotted (`1.4464:100`). Vinbero applies these matching and validation rules:

- Valid single-value entry: Vinbero passes GoBGP the formatted text anchored and with dots escaped so it matches only that value. `rt:70000:100` and `rt:1.4464:100` match the same route target, and the dot in `rt:1.1:200` does not match `101:200`.
- Regular expression entry: GoBGP compares it with the text of each community. IPv6 route targets travel in an attribute of their own and never match. In a regular expression, write a 4-octet AS dotted and escape the dot, as in `rt:^1\.4464:.*$`.
- Bare number entry (`rt:70000`): GoBGP reads this as its 32-bit community form, split into a 2-octet AS and a number (`1:4464`).
- Invalid single-value shape containing a dot: Vinbero leaves it as a regular expression for GoBGP, where a dot matches any character, so `rt:1.2.3:100` matches `10203:100`.
- Entry or `remove` value with no dot that cannot match any value: the API rejects it as an error. This covers digits with one colon that are not a valid value, such as an out-of-range number (`rt:70000:70000`) or an extra leading zero (`rt:065000:1`), and a bare number outside 32 bits (`rt:4294967296`). If the config file or `state.json` holds such an entry, `vinberod` loads it as written and logs one warning per set or policy at startup.
- `add` and `replace` values: these name a value directly rather than matching text, so leading zeros are dropped just as in RTs written outside a binding. Listings show entries as written.

An earlier version of `vinberod` rejects an `add` or `replace` value with a decimal AS above 65535 such as `rt:70000:100` and fails to start from a `state.json` that holds one, and a set entry `rt:70000:100` matches nothing there. Before downgrading to such a version, rewrite these values in dotted form (`rt:1.4464:100`).

An `ext_community` set condition and a `remove` action both consider only transitive extended communities. Non-transitive communities such as the route origin validation state stay on the route.

GoBGP does not send non-transitive extended communities to eBGP neighbors. It removes them after the export policy, including those the policy added, such as `valid`. iBGP neighbors receive them.

An `lb:` value of an `add` or `replace` action becomes a transitive link bandwidth community (type `0x00`), which eBGP neighbors receive as well. A neighbor that reads only the non-transitive form (type `0x40`) ignores it. `lb:` set entries and `remove` values match only the transitive form.

When upgrading from v0.2.1, account for changes to relayed routes as well.
GoBGP preserves the Color-Only bits in Color and the flags in Tunnel Color and EVPN Layer 2 Attributes, Multicast Flags and ARP/ND communities.
It sets the Partial bit on unknown transitive attributes and clears host bits in EVPN RT5 and MUP prefixes, including the bits after a T2ST TEID prefix.

### Implementation in Vinbero

Vinbero builds this distinguishing and installing out of the following components.

- BGP speaker: by default, gobgp running in-process. gobgp exchanges VPNv4/VPNv6 with peers and passes received routes to the route handler. The BGP speaker is a replaceable interface, and gobgp is its default implementation.
- route handler (applier): extracts the RD, prefix, service SID, RT and next hop of each received route.
- VRF-to-RT mapping: each VRF's RTs are registered beforehand through the config or RPC and kept in a map keyed by VRF name. Bindings registered over RPC are also saved in the state file and restored on restart before BGP sessions start; see [persistence.md](persistence.md#vrf-bgp-bindings). A binding can hold RTs and an import/export direction per family: `vpnv4`, `vpnv6`, `evpn`, `mup_ipv4`, and `mup_ipv6`.
- headend entries: the applier groups paths by VRF, family and prefix, and writes an LPM entry for the VRF and prefix. It uses H.Encaps.Red if the behavior is outside REPLACE-C-SID and the advertised SID Structure has block/node lengths of `32/16`, `48/16` or `32/32`, a function length of zero or the node length, and an argument length of zero.
  This includes classic locators advertised as `32/16/16/0`. Other service SIDs use H.Encaps. It records the VRFs of each path so that a withdrawal removes it from all of them. The data plane looks up only entries of the VRF that the ingress AC classified, so attach the tenant CE through an access circuit of that VRF; see [vrf.md](vrf.md#bindings-without-access-circuits).
- encap source: the outer source IPv6 address comes from the prefix of the configured local locator. Locators registered with `vinbero locator create` are saved in the state file and restored on restart before bindings are applied and BGP sessions start, so `bgp.global.source_locator` and a binding's `default_locator` resolve for the first route that arrives and the first auto-advertise; see [persistence.md](persistence.md#locator). Auto-advertise service SIDs (End.DT4 / DT6 / DT2 / DT2M) are saved in `service_sids` in the state file and reused across restarts with the same VRF or bridge domain and locator; see [persistence.md](persistence.md#auto-advertise-service-sids).

A BGP UPDATE implicitly replaces all attributes, so when a re-advertisement of a tracked NLRI arrives with unusable content, the applier removes the route just as it would for a withdraw.

- Re-advertisement whose service SID is no longer usable: this covers an empty SID (including values rejected by decode-time validation) or an address unreachable for a remote PE, such as `::`, loopback, link-local, multicast or IPv4-mapped. The applier removes the L3VPN headend entry, the EVPN RT2 FDB and bd_peer, the RT3 flood bd_peer, the per-EVI A-D aliasing contribution, or the MUP ISD/DSD path received from that neighbor, and then skips the update. When a MUP discovery path changes, sessions resolving from it are resolved again, and the discovery itself is removed when its last path disappears.
- Replacement across neighbors: for EVPN RT1/RT2/RT3 and MUP, a re-advertisement replaces only the earlier route received from the same neighbor. It replaces that route even when the next hop differs, and if routes from other neighbors exist, the applier switches to one of them. See the EVPN multi-neighbor section and the MUP route types section below.
- Re-advertisement whose RT no longer matches any import filter: removal applies to route types that have a filter, namely L3VPN, EVPN RT2/RT3, per-EVI A-D (on bridge-domain binding mismatch), and MUP T1ST/T2ST session routes. MUP discovery routes (ISD/DSD) deliberately bypass the import-RT filter for cross-VRF resolution, so an RT mismatch never removes them.

![RT 65000:200 selects VRF 3. The applier writes path 0, group 7 and then the prefix that refers to it.](vpn-route.svg)

Even a single path gets an ECMP group, written in the order path, group, then prefix.
The headend entry stores the group ID and a copy of the first path, including its service SID and steering information.
The owner has a separate entry in `headend_v4_owner_map`.
If the prefix write fails, the group can already be present when the applier retries.
Follow [a packet to 10.2.0.7](forwarding_model.md#the-forwarding-lookup-chain) through these maps in the opposite order.

The advertising direction uses the same BGP speaker and sends local prefixes out as routes with a service SID. Receiving and advertising share the same data model.

In the XDP data plane, the receiving side looks up a headend entry and applies H.Encaps, while the egress side decapsulates by service SID (End.DT4/DT6) and hands the packet to the VRF's table. BGP decides what to install, and XDP executes it fast.

### Re-evaluation when bindings or locators change

Whether a received route is imported is decided once, when the route arrives. gobgp's watch does not resend the same route, so when the inputs to that decision change later, the applier fetches the received VPN routes in gobgp's loc-rib again and re-evaluates them. The result is the same as if the routes had just arrived, so both imports and removals happen.

- Binding changes re-evaluate the loc-rib of every family whose import decision changed.
  - A family with no binding that holds `vpnv4` or `vpnv6` RTs of either direction is in default-allow mode and imports every received route. Creating, updating or deleting a binding, or adding or removing RTs or families, triggers re-evaluation whenever it changes the import decision for that family.
  - Adding import RTs brings in routes that were dropped before. Removing RTs or bindings deletes from the data plane the routes that no VRF imports any more. The first binding ends default-allow, moving routes from the global VRF to the VRFs that import them.
  - Changes that alter which VRF imports an RT, even if import eligibility overall does not change (such as adding an RT another VRF already imports or moving an RT to another VRF), trigger re-evaluation too. Routes leave VRFs that no longer import them and enter VRFs that now do. Changes that leave the decision unchanged, such as rebinding with identical content, do not re-evaluate.
  - Changes to the MUP families (`mup_ipv4` / `mup_ipv6`) re-evaluate the MUP loc-rib in the same way. Changes to the EVPN family re-evaluate the EVPN loc-rib and remove entries installed by RT2s, RT3s and per-EVI Ethernet A-D routes that no VRF's bridge domain imports any more.
  - Detaching a bridge re-evaluates EVPN too; see [vrf.md](vrf.md#bridge-facet). Adding an EVPN import RT to a VRF with a bridge facet reapplies the EVPN loc-rib to the receive path in the same way.
  - This re-evaluation is asynchronous, and the RPC does not wait for removals to finish. Right after an import RT is removed, routes can stay in that VRF briefly until the retry described below removes them.
- Registering the source locator writes deferred routes within that RPC.
  - The source of headend entries comes from the locator named by `bgp.global.source_locator`, so routes that arrive while this locator is missing cannot be written even when imported. The exception is GTP4 T1STs whose source is embedded through `mup_gtp4_source_prefix`. When a route cannot be written, a warning is logged once per prefix for L3VPN and once per session for MUP.
  - Registering this locator with `vinbero locator create` writes the tracked L3VPN routes and MUP session routes (T1ST/T2ST) within that RPC; for EVPN, the applier then fetches the loc-rib again and writes the routes. If writing a route fails, the failure is logged, the locator registration still succeeds, and the retry described below takes over.
- Re-registering the source locator with a different prefix rewrites existing entries within the registration RPC.
  - Peers do not need to resend routes. This covers L3VPN ECMP groups and triggers, EVPN RT2 (unicast) and RT3 (BUM) bd_peers, EVPN aliasing groups and ES peers, and MUP T1ST and T2ST.
  - EVPN bd_peers are rewritten at the same index, so FDB entries and BUM flood slots stay the same. MUP T2ST gates hold no source, so they are not rewritten. Rewriting an ECMP group resets its liveness bitmap, and the prober carries over the down state it had at re-registration.
  - Entries whose rewrite fails are rewritten by the retry described below. Until then, bd_peers keep the old source and aliasing segments fall back to per-PE forwarding.
  - bd_peer rewrites are batched per bridge domain so the BUM flood state is rebuilt only once for that BD. A `bd_peer_reverse_map` entry only holds an index and an ESI keyed by the remote PE's source and does not depend on the local source, so it is not rewritten.
  - Re-registering with the same prefix rewrites nothing. GTP4 T1ST entries that embed a per-VRF source through `mup_gtp4_source_prefix` do not use the locator, so they keep that source. Headend entries that a plugin declared without `src_addr` keep the source they had when declared and do not change until the plugin declares them again.
- Deleting the source locator keeps existing entries forwarding while deferring only new writes.
  - Entries already written keep forwarding with the source they hold, and a warning is logged once on deletion. First writes for arriving routes wait until the locator is registered again, except GTP4 T1STs with an embedded source.
  - Changes to entries already written do not wait and use the source the entry holds. A GTP4 T1ST whose embedded source goes away meanwhile uses the locator address it last saw, or the source it holds if it never saw one.
  - Members that leave an ECMP or aliasing group are removed at once, and MUP SID re-resolution and MACs newly learned behind an already written PE are applied as usual. Aliasing segments with no recorded source fall back to per-PE forwarding. Removals for withdrawn routes run even without a locator.

> Take care when you reduce bindings. When `vinbero vrf-bgp unbind`, `vrf-bgp rt remove`, `vrf-bgp family remove` or a similar command leaves no binding with `vpnv4` or `vpnv6` RTs, that family returns to default-allow and every received route enters the data plane. The result is the same as starting a node with no binding, and `vinberod` logs a warning once when this happens. EVPN L3 routes behave the same way when the last binding with EVPN RTs is removed; see [Installing received L3 routes](#installing-received-l3-routes-rt5--rt2-host-routes). If you only want to remove one tenant's routes, keep a binding with the import RTs of the tenants that stay instead of deleting the last binding.

Re-evaluation after a binding change runs asynchronously in a goroutine separate from the RPC, and the RPC does not wait for it to finish. The binding manager detects each binding change once regardless of which path made it, so a change that a later change reverted is still re-evaluated. Requests that arrive during a run are merged into the next run.

Routes dropped by re-evaluation and by the loc-rib re-fetches described below are logged as a count on one line rather than route by route. VPN and EVPN RT5 routes that no VRF imports are logged on one line, and EVPN RT1, RT2 and RT3 routes that no bridge domain imports are logged on another.

#### Retrying failed writes

When a write to or removal from the data plane fails during a re-fetch, a locator registration or received-route processing, the same goroutine retries it; unicast kernel routes are retried by a separate goroutine. Each retry performs only the work needed to recover from the failure.

- Rewriting and removing tracked state: this covers L3VPN ECMP groups, MUP sessions, EVPN bd_peer rewrites and aliasing segments, Ethernet Segment members in `esi_peer_map`, and SR Policy entries in `sr_policy_map`. Failures during received-route processing also land here, so only the step that rewrites tracked state runs again without reading the loc-rib. The removal of the previous run's VPN triggers and ECMP groups that the graceful restart sweep could not delete, and of the previous run's ECMP groups that a non-graceful start could not delete, also runs here.
  - A write or removal that keeps failing the same way is logged at error level once per entry (an L3VPN prefix, an SR Policy, a MUP session, or a lingering MUP uplink): at the first failure, when its error changes, or after the entry was written. Retries in between log at debug level, and each retry that still fails logs one line with the number of writes still failing.
  - Unremoved MUP uplinks owned by this daemon, left by a previous run or by a session that moved to another VRF, are retried by this step and on VRF binding changes rather than on every received MUP route or control-plane plugin batch.
- IPv4 and IPv6 unicast prefixes: when a kernel write or removal fails, the prefix becomes pending rewrite and is retried by the step that rewrites only unicast kernel routes. The same applies to the first write of a prefix with no kernel route yet and to the write after a plugin releases its claim on an IPv6 unicast route. At rewrite time, if a peer advertises a route, that route is written; otherwise the route is removed. A prefix stays pending until a write or removal succeeds, or, for a prefix written over a less preferred route after a transient failure (see [When IPv4 and IPv6 unicast routes arrive from several peers](#when-ipv4-and-ipv6-unicast-routes-arrive-from-several-peers)), until the more preferred routes are written or fail in a non-retried way.
  - While a route cannot be written, any existing route in the kernel is kept. gobgp does not resend unchanged routes, so deleting it could leave an advertised prefix without a route. Routes left behind by the previous run through graceful restart also stay for re-received prefixes until they can be written.
  - The retry count, the interval and the 5-minute cooldown are tracked separately from the other families. A route with an unreachable next hop can keep failing as long as the peer advertises it, and sharing the counter would stall L3VPN, MUP and EVPN retries too. Binding changes and locator registration do not rewrite unicast routes.
  - Failed rewrites are not logged per prefix. Each run logs one error line with the number of failures and the last error.
- EVPN RT2 and RT3: any failure to install, switch over or remove is retried within the tracked-state rewrite step, because gobgp does not resend the update. A bd_peer that could not be removed keeps its index reserved, and if a route with the same SID arrives again, the bd_peer is rewritten and reused. An RT2 behind a PE whose bd_peer is already written rewrites it only when its contents change (source, encapsulation mode, ESI or remote PE source) or when an earlier write failed, because each write takes a dozen map operations under the lock shared by all bd_peer writers.
  - A bd_peer whose write failed is also rewritten by the tracked-state rewrite step, so it does not wait for another RT2. That step writes the bd_peer and its `bd_peer_l2_ext_map` entry, while `bd_peer_reverse_map` is updated by settling the PE's entry; neither waits for the other. Both read the source from the current source locator, so a bd_peer whose rewrite for a moved locator failed is never overwritten with the old source. If a failed write removed the bd_peer and its pointing `bd_peer_reverse_map` entry, that entry is rewritten too.
- Reading the loc-rib fails: the whole re-fetch runs again.

Retry timing and limits follow these rules:

- Interval and attempt count: the interval starts at 1 second and doubles up to a maximum of 30 seconds. Each failure gets up to 6 retries (at 1, 2, 4, 8, 16 and 30 seconds, about 1 minute in total), and a write or removal that failed during received-route processing is redone once immediately before those. If failures remain, one error line logs the number of writes still failing and retrying pauses. This prevents persistent failures that waiting cannot fix, such as a bridge domain at its flood list limit, an entry owned by another owner or a full map, from making the applier re-read the loc-rib repeatedly.
- New requests and cooldown: a binding change or locator registration runs immediately without waiting for the retry delay, folds any pending retry into the run, and resets the count and interval. Failures during received-route processing do not reset the count; while retries are active, they join the next retry and preserve the delay and count. After retries pause, failure-triggered requests do not run immediately for 5 minutes so a persistently failing write does not restart retries on every received-route update. If tracked-state failures remain or a new one occurs during those 5 minutes, the tracked-state rewrite step runs once the 5 minutes expire, retrying removals for withdrawn routes as well. A binding change or locator registration triggers a retry immediately without waiting for the 5 minutes, except for unicast kernel routes.

Immediate resume when space frees up and loc-rib re-fetches after tracking limits work as follows:

- When an L3VPN group or trigger is removed, `vinberod` immediately retries writes waiting for space in `ecmp_group_map`, `headend_v4_map` or `headend_v6_map`.
  This includes EVPN RT5 and dual-TLV RT2 host routes. SR Policy deletions likewise wake writes waiting for space in `sr_policy_map` or `sr_policy_lists_map`. Prefixes waiting for the source locator, prefixes whose entries cannot be built, and prefixes whose write failed for another reason (such as a trigger refused because another owner holds the entry, for example an `hv4 create` for the same VRF and prefix) cannot succeed just because space freed up, so they do not count as waiting and remain on the normal retry schedule.
- Trigger owned by another owner and group deletion: when the last route of a prefix whose trigger another owner held all along is withdrawn, only its group is removed and the other owner's entry stays intact. Groups are deleted by withdrawing a prefix's last route and by the graceful restart sweep. A failed deletion triggers the same immediate rewrite because some entries may already have been deleted before the failure, though for a given entry after it was written this happens only once on the first failure. When deletion failed because another owner holds the entry, nothing was deleted, so the step does not run; failures inside the tracked-state rewrite step itself rely on its own retry schedule.
- Loc-rib re-fetch at tracking limits: when routes were dropped at the tracking limit ([ecmp.md](ecmp.md#l3vpn-path-aggregation)) or at the EVPN RT5 GW-IP resolution table limit and a withdraw frees a slot, the applier re-fetches that family's loc-rib immediately (`vpnv4` / `vpnv6` for L3VPN, `evpn` for EVPN RT5) because dropped routes are not recorded. At the destination limit, the re-fetch runs once room opens for all dropped routes or for 64 of them, or 10 seconds after the withdraw.
- EVPN RT5 GW-IP resolution table: this table holds up to 4096 RT5s with a gateway IP and up to 8192 paths of RT2s with a usable L3 SID imported by any VRF. RT2s whose IP no RT5 names are kept while space remains so a later RT5 finds its gateway immediately. When the table is full, an RT2 whose IP an RT5 names evicts an unreferenced RT2. An evicted RT2 or an unreferenced RT2 arriving at a full table is dropped without triggering a re-fetch so host withdrawals in a large fabric do not re-fetch the loc-rib on every withdraw. An RT5 that begins waiting for the IP of a dropped RT2 triggers an EVPN loc-rib re-fetch; after more than 8192 such IPs have been dropped, any waiting gateway IP triggers the re-fetch.
- Full-table notice and slot release: an RT2 whose IP an RT5 names is refused only when every path in the table is referenced by an RT5, and is re-fetched once a withdraw or a change in RT5 references frees a slot. A refusal of an RT5 or a referenced RT2 is logged once until room opens up.
- Timer handling when space frees up: while retries are active, the next retry runs immediately without waiting for the backoff delay and keeps the current count. Even during the 5-minute pause, the tracked-state rewrite step runs once, and if it fails the 5-minute pause restarts from then. A re-fetch triggered by a free slot can retry a failed loc-rib read. During the pause it also runs the tracked pass, but a failed write still waits for the original deadline. If the read keeps failing, Vinbero retries the family when the pause ends.
- EVPN RT1 and MUP share a timer. The first table to free a slot sets the wait for the batch. Each table starts at 10 seconds. If a replay still exceeds the same table's limit, its next wait doubles, up to 5 minutes. A replay that fits resets the wait to 10 seconds. If another replay covers a family before the timer fires, Vinbero skips that family when the batch comes due. Vinbero logs one count of routes refused at these limits per replay.

### When IPv4 and IPv6 unicast routes arrive from several peers

IPv4 and IPv6 unicast routes go into the kernel FIB. Routes are remembered per peer (per path with ADD-PATH), and one of them is chosen and written per prefix. Routes from several peers are not combined into multipath.

- Paths without `LLGR_STALE` take precedence. Ties go by lowest peer address and, within the same peer, lowest ADD-PATH path id first. Arrival order does not matter. LOCAL_PREF, AS_PATH and MED are not considered.
- If the kernel rejects the next hop of the chosen route, the next route is tried. When the next route is written, a warning is logged. When writing a more preferred route failed for a transient reason (a full socket buffer, a shortage of kernel memory, an interrupted or timed-out request, or a busy kernel), the prefix also stays pending rewrite over the route written, and the unicast kernel rewrite step tries the preferred routes again because kernel route changes alone would not trigger a retry. Other errors are not retried, as with a rejected next hop. While a write of such a prefix ends over the same route with the same errors, the warning is not logged again, and the error line of that step shows the last error.
- When the route in use is withdrawn, the prefix switches to one of the remaining routes. The kernel route is deleted only when the last route is withdrawn. If the most preferred route is still in use after a withdraw, nothing is written to the kernel unless the prefix is pending rewrite.
- When a plugin claims one of the routes, the other peers' routes for the same prefix stop reaching the applier as well, and the kernel route is deleted. When the claimed route goes away, one of the remaining routes is chosen and written again.

### Unicast next hops and kernel routes

The kernel accepts as the gateway of a route only an address on a directly connected network. When the BGP next hop lies behind another route, such as the loopback of an iBGP peer behind a router, `vinberod` resolves it: it looks the next hop up in the main table without `vinberod`'s own routes (protocol `bgp`, metric 986), and writes the route over the gateway and interface of the route it finds, or over all of them as a multipath route when that route has several. A route therefore never resolves over itself or over another BGP route that resolves over it.

- Conditions on the resolving route: `vinberod` picks the most specific prefix and, among routes for that prefix, the lowest metric, matching the kernel's selection rule. The following routes and next hops are excluded from resolution:
  - the default route, and non-forwarding routes (`blackhole`, `unreachable`, `prohibit` and the like)
  - routes with an encapsulation or an `onlink` next hop
  - routes over a nexthop object whose next hops the kernel does not expand (`net.ipv4.nexthop_compat_mode` set to 0)
  - multipath routes where any next hop falls into the categories above
  - routes with a source prefix or a TOS, and next hops that the kernel marks dead
  - link-local, zoned, or IPv4-mapped next hops
- Directly connected next hops: a next hop on a directly connected network is used as the gateway directly, so routes that the kernel already accepted are written as before.
- While a next hop does not resolve: `vinberod` passes it to the kernel as before and the kernel refuses it. The prefix uses another peer's route meanwhile if one can be written, and otherwise becomes pending rewrite; it is written once the next hop resolves, while any previously written route stays in place.
- Main table copy retention and initial listing follow these rules:
  - `vinberod` keeps a copy of the main table for a family (IPv4 or IPv6) only while it holds a path whose next hop of that family can be resolved, excluding link-local, zoned and IPv4-mapped next hops. It drops the copy five minutes after the last such path disappears so a returning session does not have to re-list the table.
  - The copy uses about 230 bytes of memory per route of that family in the main table, or about 220 MiB for a million routes.
  - The family is listed once when the copy starts. Initial routes arriving before that listing finishes are written as unresolved and rewritten after the listing completes. Kernel refusals during that window are not logged as errors and do not start pending-prefix retries.
  - Routes written after the listing share one log line. Any route the kernel still refuses then is logged with its prefix and retried like any other pending prefix. A prefix that used a less preferred path meanwhile gets its warning at that point if the kernel still refuses its preferred path. If a preferred path failed for a transient reason, it gets the warning at once and stays pending rewrite as described in [When IPv4 and IPv6 unicast routes arrive from several peers](#when-ipv4-and-ipv6-unicast-routes-arrive-from-several-peers).
- Main table copy updates and re-listing follow these rules:
  - The copy follows main table route events. When the routes to a network change, only prefixes whose next hop in that network resolves to different gateways are rewritten.
  - When an interface referenced by routes in the copy goes up or down, gains or loses carrier, or is deleted, the family is listed again, and once more a second later. While routes through a down or deleted interface remain in the copy, the family is listed every second for up to ten seconds because the kernel removes or revives such routes without a notification.
  - If a main table route (including `vinberod`'s own) is removed during a listing, the kernel's dump can skip another route, so the family is listed again after backoff delays growing from 1 to 30 seconds while removals continue. Under steady churn, a family is listed again at most every 30 seconds.
  - When an interface loses its last IPv4 address, the kernel silently removes IPv4 routes through it and marks matching multipath next hops dead, and silently revives them when an IPv4 address is added. On some kernel versions it also silently removes IPv4 routes whose preferred source was a deleted address. IPv6 routes remain when interface addresses are deleted.
  - Because of this, the IPv4 family is listed again, and once more a second later, whenever any of the following occurs. Deletions arriving during a listing are handled in a single re-listing, and deleting an address on a VRF interface whose routes live in another table triggers no listing.
    - An IPv4 address is deleted that is the preferred source of a route in the copy (other than the kernel's own connected route, which the kernel removes with a notification), or an IPv4 address is deleted before the copy is first filled.
    - An IPv4 address is deleted from an interface with routes in the copy and the interface has no IPv4 address left. A burst of deletions is checked once per interface, so removing a VIP from an uplink that keeps its own address triggers no listing.
    - An IPv4 address is added to an interface with a dead next hop in the copy, or added to an interface after such a deletion before the check or within ten seconds after a check found an address still present, since the address found may be the newly added one. A DHCP client's address lifetime refresh is reported like an addition and triggers the same check.
    - An IPv4 route through an interface that lost an IPv4 address enters the copy within ten seconds after the deletion, unless the check already confirmed a remaining address and none was added since.
  - Temporary discrepancies from known kernel behavior: routes silently removed by the kernel when a nexthop object is deleted remain in the copy until replaced or re-listed. When a program runs `ip route replace` to replace a route with one over a nexthop object already used by a later route of the same prefix and metric (for IPv4, differing only in a route metric such as MTU), the kernel replaces the first route of that metric while the copy replaces the route over the object, until the next listing. In IPv6, if a prefix has ECMP gateway routes at one metric and another route such as an on-link route is added between the first and the next, the kernel's dump skips that route; the copy lacks it until an event for that route or a listing after the ECMP routes disappear, so next hops in that prefix resolve over the ECMP routes instead of directly.
- Display and logging: `ip route show proto bgp metric 986` (`ip -6` for IPv6) shows the resolved gateways rather than the BGP next hop. The `unicast route installed` log line records both.

When an interface goes down, the kernel deletes the routes through it. If the BGP session continues over another interface, the peer does not resend the routes, so while BGP is enabled `vinberod` watches the main table for changes and rewrites them. This also covers `ipv6_unicast` received from neighbors added or updated at run time through `BgpPeerService`.

- When a `vinberod` route (protocol `bgp`, metric 986) disappears from the kernel, it is rewritten at once. If another peer's route has a reachable next hop, the prefix switches to that route. If none can be written, the prefix becomes pending rewrite. The same happens when another program deleted the route. Deletions of BGP routes with a different metric are ignored.
- When a route without a gateway, such as the connected route created when an address is added, is added to the main table under any protocol, prefixes whose next hop falls inside it and whose preferred route is missing from the kernel are written. This happens at once, even during the 5-minute wait, and prefixes that had switched to another route return to the preferred one.
- When monitoring is interrupted by a receive buffer overflow or similar error and then resumes, every prefix is compared with the kernel routes and missing ones are written. When the monitoring that keeps a copy of the main table is interrupted, that family is listed again, and only prefixes behind networks whose routes changed are re-checked.
- With `net.ipv6.route.skip_notify_on_dev_down` set to 1, the kernel does not report routes deleted because an interface went down; for IPv4 routes it never does. A prefix whose next hop is the gateway then does not switch to another peer's route, and is rewritten when its network becomes directly connected again. A prefix whose next hop was resolved switches when the post-down listing shows that its next hop no longer resolves, and is rewritten when the network of a written gateway becomes directly connected again or when a listing changes what its next hop resolves to.
- When only the carrier drops, the kernel does not delete routes. With `ignore_routes_with_linkdown` set, a next hop resolved over a route through that interface resolves over the next route that the kernel uses.
- If a route that the previous run left behind through graceful restart disappears before the peer resends its routes, it is not written until they are resent.

### Carrying the service SID (transposition)

A service SID may arrive with the transposition of RFC 9252 §4, in which part of the SID is transposed into the MPLS label field. Vinbero advertises the full 128-bit SID without transposition. The label is zero except on automatic segment routes that use Implicit NULL (see [Ethernet A-D](ecmp.md)). On receipt, Vinbero undoes the transposition and assembles the full SID before installing it. This way the ingress side encapsulates toward the correct full SID whatever allocation the egress PE uses for its service SIDs.

The transposed bits go into the high-order bits of the label field. By RFC 9252 §3.2.1, §5 and §6, the width of the label field depends on the route type:

- VPNv4 / VPNv6: the 20-bit label in the NLRI.
- EVPN: the whole 24-bit field. RT2 (Label1 for the L2 Service TLV, Label2 for the L3 Service TLV), per-EVI RT1 and RT5 use the MPLS Label in the NLRI, RT3 uses the label of the PMSI Tunnel attribute, and per-ES RT1 uses the label of the ESI Label extended community.

Transposition validation follows these rules:

- A SID whose transposition length exceeds the label field width, or whose transposition starts inside the locator (block and node), is invalid and is not used. Transposition covers only the function or argument, and rewriting part of the locator would also alter the source that an EVPN receiver derives.
- The SID Structure must satisfy `LBL + LNL + FL + AL ≤ 128` and `TO + TL ≤ 128` (offset TO and length TL in bits). With zero TL, TO must be zero. On an L3 Service TLV, TL cannot exceed FL. When folding a label back into a SID, the receiver also checks that the bits it replaces were zero on the wire.
- On routes with no label field (MUP other than ISD, opaque NLRIs, RT3 without a PMSI Tunnel attribute, per-ES RT1 without an ESI Label, and the L3 Service TLV of RT2 without Label2), a SID that signals transposition is invalid by RFC 9252 §7 because there is no place to carry the transposed bits and the SID cannot be assembled.
- For an EVPN SID whose SID Structure omits the locator length, the check treats the locator as /48, matching source derivation.
- MUP ISDs keep a transposed SID as received if its SID Structure passes validation. No label is folded in. They are not used to install sessions and are kept solely to prevent fallback to a shorter ISD, as described below.

When the Prefix-SID attribute holds more than one Service TLV of the route's type, only the first one is examined under RFC 9252 §7. L3 Service TLVs apply to VPN, MUP, EVPN RT5 and the RT2 L3 SID, while L2 Service TLVs apply to the other EVPN routes. If the first TLV has no usable SID, later TLVs are ignored and the route is treated as having no SID. The endpoint behavior and custom Sub-Sub-TLVs are also taken from the same Information Sub-TLV as the SID.

SIDs with an argument (a nonzero argument length in the SID Structure) follow these rules under RFC 9252 §3.2.1:

- Unknown endpoint behavior: because Vinbero cannot tell where the argument goes or what it means, it does not use the SID. The applier treats such a route like a route with no SID and removes what the same route installed before.
- Known behaviors: these are Vinbero's own behaviors (the codepoints plugins cannot claim) and the NEXT-CSID service behaviors uDX6 (`0x003C`) through uDT2M (`0x0044`) advertised by a uSID PE, which the applier handles like End.DX6 through End.DT2M. Routes whose behavior a plugin claimed go directly to that plugin and never reach the applier.
- IRB RT2 L3 Service SID: this SID carries its own behavior that does not decide route dispatch, so the applier treats a plugin-claimed codepoint there as unknown. A claim made or released later takes effect on such a SID only when the route is delivered again by a re-advertisement or an EVPN replay.
- EVPN arguments and split-horizon: Vinbero sends to such a SID with the advertised argument bits as-is and does not insert an ESI filtering argument. Its own split-horizon uses Local Bias (described below), so a remote PE on a shared Ethernet Segment that filters by argument receives none from Vinbero.
- Exceptions: behavior 0 (not signaled), Opaque (`0xFFFF`), and SIDs without an argument are exempt from this rule. MUP ISDs and T1ST's own SID are also exempt because deriving the downlink argument offset already rejects behaviors other than End.M.GTP4.E, End.M.GTP6.E, 0, and Opaque, and a rejected ISD stops fallback to a shorter ISD as described below.

### Advertisement and withdrawal

In the other direction, Vinbero can advertise local customer prefixes as VPN routes with a service SID. An advertised route is identified by the tuple of family, prefix and RD, and a withdrawal uses the same identification. VPNv4 and VPNv6 differ only in family and use the same mechanism.

VPN routes and IPv6 unicast routes are validated before they are handed to BGP. A route that fails validation is not advertised, and the RPC returns an error for that route alone.

- The family of a VPN route is `vpnv4` or `vpnv6`, nothing else.
- The prefix is written in the same address family as the family: IPv4 for VPNv4, IPv6 for VPNv6 and IPv6 unicast. IPv4-mapped notation such as `::ffff:10.0.0.0/120` is not accepted. The NLRI carries no information about the address family, so a mismatched prefix is read by the peer as a different prefix, or the UPDATE fails to parse and the session drops. The prefix in a withdrawal key is validated the same way and rejected on a mismatch.
- The service SID attached to a route is a global-scope IPv6 unicast address. IPv4, IPv4-mapped notation, `::`, loopback, link-local and multicast are not accepted. A zone does not go on the wire, so it is stripped before the check. The SIDs of MUP routes and opaque-family routes get the same check.
- Next hop: only values the receiver would not accept are rejected.
  - Rejected values are empty, multicast, IPv4 addresses in `0.0.0.0/8` other than `0.0.0.0` and in `240.0.0.0/4` (which receivers drop as invalid next hops), and `::` with a zone or `::ffff:0.0.0.0`, which GoBGP sends as the unspecified address instead of replacing with the session address.
  - IPv4-mapped notation is checked as an IPv4 address, and a zone is stripped before the check because it does not go on the wire. IPv4, loopback and link-local next hops are accepted, and GoBGP replaces `::` and `0.0.0.0` with the local address of each session. MUP routes receive the same check.
  - The next hops of auto-advertise, `MupService` and SR Policy remain limited to global-scope IPv6 unicast addresses. The next hop of an EVPN route given by `bgp advertise-evpn-*` or a plugin must be IPv6, neither IPv4-mapped nor `::`. A loopback, link-local or multicast next hop, which peers cannot send to, is advertised as given, and `vinberod` logs a warning at most once per route type and address.
- EVPN RT5 (`vinbero bgp advertise-evpn-prefix`):
  - A route with both a nonzero ESI and a GW IP address is refused. Each names the overlay index through which the prefix resolves, so RFC 9136 §3.2 forbids setting both at the same time and requires receivers to treat such a route as a withdraw.
  - A received RT5 carrying both is handed to the data plane and plugins as a withdraw. Vinbero retracts the earlier route from the same peer for the same NLRI (or path with ADD-PATH) and logs one warning per route. The route stays in the GoBGP RIB, so if it is the best path it is still advertised to other peers.
  - A prefix in IPv4-mapped notation (`::ffff:10.0.0.0/120` and the like) is refused just as for VPNv6: it would go out as an IPv6 prefix, and a Vinbero receiver that reads the address as IPv4 finds the length too long and reads no prefix. A prefix that masking would turn into a plain IPv6 prefix (`::ffff:10.0.0.1/0` becoming `::/0`) is checked in the form given.
  - A withdraw keyed by a mapped prefix only clears a record that an earlier version saved and startup did not advertise; it does not touch a BGP route, and is refused when no such record exists. Manual RT5 routes saved by an earlier version that are now refused are not advertised at startup: `vinberod` logs a warning and keeps them in the state file.

Advertisement works per VRF. auto-advertise watches the kernel table of the binding's VRF and sends routes with that VRF's RD, its export RTs and its End.DT4/DT6 SID. When two VRFs hold the same prefix, different RDs keep them separate routes in the advertisement, and the receiver puts them into separate VRFs by RT. If two VRFs get the same RD, routes for the same prefix merge into one in BGP, so use a different RD for each VRF.

On a REPLACE-CSID locator, the exporter installs the service prefix before advertising a route and withdraws the route before removing the prefix.

- Covered SIDs: VPNv4 and VPNv6, EVPN RT5, both SIDs of a symmetric IRB RT2, and the End.DT2U and End.DT2M SIDs of RT2 and RT3.
- Prefix length and argument length: the prefix length is `LBL + LNL + FL`. The advertised argument length is 128 minus that sum, as required for compression by [RFC 9800 Section 6.1](https://www.rfc-editor.org/rfc/rfc9800.html#section-6.1). NEXT-CSID and classic services keep their `/128` entries and zero argument length.

Operator advertisements do not install the service. Create the matching End.DT entry with an explicit function prefix before advertising. On advertisement and replay, Vinbero checks the exact function prefix and the four or eight possible container indices. If any index reaches another service, it advertises zero argument length. On restart, the exporter also checks pinned prefixes before taking them back, and if another entry shadows argument zero, it allocates a different SID. See [service SID upgrades and downgrades](persistence.md#auto-advertise-service-sids).

An operator route is saved in the state file and advertised again at startup. The exporter installs service SIDs before vinberod restores operator routes. Saved operator routes take priority over automatic RT1s and RT2s learned on circuits with `auto_esi_routes`. For other routes, when the exporter already advertises the same NLRI at that moment (a VPN route, a unicast route, RT2 and RT3 of a bridge domain, RT4 of an Ethernet Segment, or RT5 of a VRF), the saved route is left unrestored with a warning and stays unadvertised. Withdraw it with `bgp withdraw` (`bgp withdraw-evpn-*` for an EVPN route), or advertise it again once the exporter no longer holds the key.

A binding's `redistribute` advertises routes of the kernel protocols it names, and nothing else:

| keyword | kernel protocol |
|---|---|
| `connected` | kernel: the routes the kernel adds to the table for the addresses of the VRF's ports and VRF device |
| `static` | static: a route an operator or controller added with `ip route add ... proto static` |

Of those routes, the table below says which are advertised. The same filter applies to the underlay advertisement of the main table's IPv6 prefixes (`bgp.global.underlay_redistribute`) and to the advertisement of a VRF with a plugin's SID.

| route | advertised? | why |
|---|---|---|
| the subnet route of an address (`10.1.1.0/24`, `2001:db8:1::/64`) and the local route of the address itself (`10.1.1.1/32`, `2001:db8:1::1/128`), protocol kernel | yes | this is the `connected` case above |
| an IPv4 /32 on the VRF device or on a dummy device used as a loopback | yes | it has only the local route, so it is advertised through that route |
| a route of type broadcast, anycast or multicast: the broadcast address of an IPv4 subnet, the IPv6 subnet-router anycast addresses that the kernel adds on a host with forwarding enabled, and `ff00::/8` | no | it lies within the route of its subnet, or is multicast |
| a prefix within the IPv6 link-local range (`fe80::/10`), whatever its type and protocol, such as the `fe80::/64` and the local route of the link-local address that the kernel adds for each port | no | a receiving Vinbero hands these destinations to its own kernel before the headend lookup; see [forwarding_model.md](forwarding_model.md) |
| a prefix within the multicast ranges (`224.0.0.0/4`, `ff00::/8`) | no | handled before headend lookup like link-local |
| an IPv6 prefix within the IPv4-mapped range (`::ffff:0:0/96`) | no | the kernel gives it an IPv4 address with an IPv6 length, which is no valid prefix |
| IPv4 link-local unicast (`169.254.0.0/16`), such as a static route to `169.254.169.254/32` or a connected `169.254.10.0/30` | yes | Ordinary unicast rules apply. At the receiver, a [local prefix](vrf.md#connected-prefixes-and-own-addresses) takes precedence over a BGP import that covers it or matches it exactly. |
| a static blackhole route | yes | an operator advertises a prefix covered elsewhere or dropped here |
| a static default route (`0.0.0.0/0`, `::/0`) | yes | a PE sends the other PEs of the VPN a default; the underlay advertisement leaves out `::/0` |
| the `unreachable default` that Vinbero adds to a VRF table | no | uses protocol `boot`; see [vrf.md](vrf.md#kernel-device-facet) |
| a route added with `ip route add` without specifying a protocol | no | The default protocol is `boot`. To redistribute a manually added route with `static`, specify `proto static`. |

If several routes share a prefix, Vinbero advertises it as long as at least one route remains eligible. The legs of an IPv6 multipath route must share a protocol: the kernel lists such a route under one of them, so a leg whose protocol `redistribute` names goes unseen when the legs differ.

A binding holds RTs per family and direction. `vinbero vrf-bgp update` replaces only the families and directions that the RT flags name and keeps the saved values for the rest. Because `vrf-bgp bind` replaces the whole binding, use `update` to change only part of it.

- CLI flags: `--import-rts` replaces the import RTs of `vpnv4` and `vpnv6`, `--export-rts` replaces the export RTs of the same two families, and `--rt FAMILY:RT[:DIRECTION]` replaces that direction of that family, or both directions when omitted. Passing an empty value such as `--import-rts ""` deletes the RTs of that direction. `--rt` cannot be combined with `--import-rts` or `--export-rts`.
- API consistency check: the API rejects a request whose `import_rts` or `export_rts` disagree with `families` so those lists are never silently dropped. A binding read with `VrfBgpList` holds both, so you can edit only `families` and send it to `UpdateBinding` as-is while the read lists still equal the server's values. When resending a request after changing `families`, read the binding again or clear `import_rts` and `export_rts`. When removing every family, clear `import_rts` and `export_rts` as well, because in a request with empty `families` the remaining lists expand into `vpnv4` and `vpnv6` RTs.
- Concurrent updates: `update` reads the saved binding and sends the whole binding back, overwriting changes made in between by other operations. When concurrent updates are possible, use `vrf-bgp rt add` and `rt remove`.

Binding or updating an advertising VRF behaves as follows:

- Changes that re-enable the VRF: changing the RD, VRF ID, `default_locator` (on a VRF without a plugin's `endpoint_behavior`), export RTs, `redistribute` (to another non-empty set), `max_prefixes`, `endpoint_behavior`, `evpn_rt5`, or the VRF device withdraws the VRF's routes and advertises them again under the new binding.
- Re-registering `default_locator`: rebinding with the same settings after `default_locator` was deleted with `--force` and re-registered under the same name with a different prefix or layout re-enables the VRF in the same way. Its End.DT4/DT6/DT46 SIDs no longer belong to that locator, so they are deleted and replaced by SIDs from the current locator. Until that rebind, the VRF's routes keep the SID Structure and behavior of the locator their SIDs came from. A locator re-registered with the same prefix and layout takes the installed SIDs back, and the same bind keeps them. The SIDs of an L3 VRF without `redistribute` used by symmetric IRB bridge domains for MAC+IP RT2s are re-allocated in the same way on the next IRB sync.
- Removing `redistribute`: withdrawing `redistribute` withdraws the VRF's routes. While a bridge domain's symmetric IRB uses the VRF as its L3 VRF and the binding keeps its VRF ID, `default_locator` (or omits it), an L3 export RT, the same VRF device, and SIDs still belonging to its locator, the VRF keeps its End.DT4/DT6 SIDs (and End.DT46 with `evpn_rt5.use_dt46`) so MAC+IP RT2s continue referencing them, and restoring `redistribute` advertises the routes again with those SIDs. Otherwise its SIDs and their saved records are deleted, and the post-bind IRB sync allocates new ones.
- Pre-checks and rollback: changes rejected by pre-checks fail before anything is withdrawn, so the VRF continues advertising under its current binding and SIDs. Those reasons are: missing RD, missing or unregistered `default_locator` (without a plugin `endpoint_behavior`), `evpn_rt5` combined with a plugin `endpoint_behavior`, an unknown `redistribute` keyword, an unresolvable VRF device, a reserved routing table or one exported by another VRF, and an RD forbidden by the plugin codepoint rule below. Failures discovered only during execution (a SID that cannot be allocated or installed, or a failed table read) happen after withdrawal, so the previous binding is re-enabled with its saved SIDs.

A binding's `max_prefixes` limits the number of distinct local prefixes automatically advertised from an L3 VRF.
A prefix exported as both L3VPN and EVPN RT5 counts once.
Arrival order decides which prefixes fall within the limit. Prefixes held back by the limit are remembered, and when an advertised route is withdrawn and frees a slot, they are advertised in ascending prefix order. Underlay advertisement of main-table IPv6 prefixes applies `bgp.global.underlay_max_prefixes` in the same way.

A bridge domain has a separate `max_prefixes` limit on automatically advertised RT2 routes.
A MAC-only route and each MAC/IP route count separately. Advertising one MAC on its own, with IPv4 and with IPv6 takes three slots.

A prefix whose advertisement or withdrawal failed is retried on a timer. While another source, such as `vinbero bgp advertise-vpn` (`advertise-unicast` for the underlay) or a plugin, advertises the same route, BGP holds only one route and refuses the advertisement; once that route is withdrawn, the retry advertises the prefix. Such a refusal is logged once per route as a warning, with VPN and EVPN RT5 routes for the same prefix counted separately, and subsequent retries log at debug level until the route is advertised, leaves the table, or fails for another reason. Any other failure is logged as an error on every attempt.

This retry behavior applies to VPN, EVPN RT5 and underlay routes alike. The interval starts at 200 ms, doubles with each consecutive failure up to 10 seconds, and resets to 200 ms when nothing remains. A prefix that disappeared from the table is not advertised by the retry. Routes that could not be withdrawn on unbind or rebind are also retried until withdrawn.

A binding's `endpoint_behavior` decides where the service SID attached by auto-advertise comes from. The default value 0 selects an End.DT4 / End.DT6 SID allocated from `default_locator`. Values from `0x8000` to `0xFFFE` are behavior codepoints claimed by control plane plugins, advertising the VRF's routes with the plugin's SID; see [cplane-plugin.md](cplane-plugin.md#using-a-plugin-sid-for-a-vrfs-auto-advertise). Any other value, including non-integers such as fractions, is rejected when loading the config, running `vinbero vrf-bgp bind`, or restoring the state file. Write it in the config as a decimal or `0x`-prefixed integer.

- The exporter does not allocate End.DT4 / End.DT6 SIDs. `default_locator` is not needed and is ignored if present. `rd` is required.
- `rd` must not be shared with another VRF that has auto-advertise enabled. If a VRF with the same RD exists, the one enabled later is rejected: `vinbero vrf-bgp bind` returns an error for that VRF, and a binding in the config stops startup. Otherwise routes for the same prefix would name different SIDs under one key, and withdrawal when one VRF loses its SID would remove the other VRF's route as well. Bindings that do not use a plugin codepoint can share an RD, and as noted above their routes merge into one in BGP.
- The service SID is a local SID that the plugin claiming the codepoint allocated with `decap_vrf` set to that VRF and `argument_len` 0, and finished installing in the data plane. The endpoint slot the SID dispatches to must also hold the plugin's XDP program. The endpoint behavior in the Prefix-SID is the binding's codepoint, and the SID structure comes from the plugin SID's locator. VPNv4 and VPNv6 routes both go out with the same SID. Only families with export RTs are sent, so give export RTs only to the families that the plugin's data plane decapsulates.
- While no matching SID exists, no route of that VRF is advertised. This happens when no plugin claims the codepoint, when the plugin has not yet allocated a SID for the VRF, when the plugin has not declared again after a restart, or when two or more SIDs match. Every advertised route is withdrawn, and the VRF never falls back to the built-in SID. Meanwhile the VRF's kernel table is still followed, and as soon as a SID becomes usable, the routes in the table are advertised together. `vinberod` logs one info line if no SID exists when auto-advertise is enabled, and one warning line if the SID is lost while routes are advertised.
- When the SID changes to another value, every advertised route is sent again with the new SID. When a plugin releases its SID (by dropping it from its declaration, by being unregistered, or by an upgrade that narrows its scope) or when the XDP program of the endpoint slot is removed, the routes are withdrawn before removing the dispatch or program. If the withdrawal fails, removal is aborted with an error and both the SID and the program remain. An upgrade that gives up a claim is likewise aborted when withdrawal fails, and the previous plugin keeps running.
  - When a plugin is unregistered or an upgrade narrows scope and reduces SIDs, a failed withdrawal returns an error and leaves the plugin stopped, just like other cleanup failures. Because a stopped plugin's SID is not used for advertisement, retries withdraw the routes, and repeating the operation completes it.
  - Replacing the program of the endpoint slot with another program never leaves the slot empty, so routes are not withdrawn.
  - The withdrawals and aborts above apply when `vinberod` removes SIDs and programs. When a dispatch disappears outside plugin SID management, such as a direct map rewrite, nothing is withdrawn beforehand and removal cannot be stopped. On the next review trigger below, the exporter detects the missing dispatch and withdraws the routes, retrying on failure, while routes remain until then.
- A review runs when a plugin SID finishes installing in the data plane, right before a SID loses its dispatch, when an XDP program enters the endpoint slot and right before it is removed, when a codepoint claim changes (plugin registration, unregistration, or upgrade), and when a kernel route event arrives. Bindings and plugins produce the same result regardless of setup order.
- A VRF whose advertisement or withdrawal failed, a VRF where reading a map failed during the SID check (which withdraws its routes), and routes that could not be withdrawn when auto-advertise was disabled are retried on a timer. The interval starts at 200 ms, doubles with each consecutive failure up to 10 seconds, and resets to 200 ms when nothing remains. While any route remains unwithdrawn, removal of that VRF's SID is aborted as described above.
- `redistribute`, export RTs, withdrawal identification (family, prefix, RD) and `max_prefixes` work the same as with the built-in SID. When a SID becomes usable and routes are advertised together, they go out in ascending prefix order up to the limit.
- When a binding's `endpoint_behavior` changes, its auto-advertise is disabled and re-enabled. Advertised routes are withdrawn and sent again with the SID of the new behavior.

On the receiving side, routes with such a codepoint go to the plugin that claims it, and the built-in applier does not install them. See [cplane-plugin.md](cplane-plugin.md#behavior-claims).

### How auto-advertise follows the kernel table

Auto-advertise subscribes to route events before listing the watched kernel tables.
It processes additions as events arrive, subject to `max_prefixes` and the carrier check below.
Events queued during a listing wait until it finishes.

| Change | What Vinbero checks |
|---|---|
| A route is deleted or replaced by an ineligible route | After processing queued events, Vinbero lists the affected address family in that table. Only the affected prefixes are at risk of withdrawal. Another eligible route for the same prefix keeps it advertised. |
| A device goes down, disappears or loses carrier | Vinbero rereads the tables where it advertises a prefix through that link. The kernel can remove routes without sending a route event. |
| An IPv4 address or a nexthop object is deleted, or a link, address or nexthop subscription restarts | Vinbero rereads every watched table where it advertises a prefix. |
| An event is missed | Every minute a timer requests a check of all watched tables for missing routes and missing advertisements. |

Link, address and nexthop events that trigger these checks also request a follow-up after 1 to 2 seconds.
An IPv4 deletion event can arrive before the route disappears, so Vinbero also schedules a follow-up if the deleted prefix still appears.

Checks requested by events and timers can merge.
They share a wait of four times the previous check's duration, capped at 10 seconds.
Pending checks run early before resubscription, a listing retry or synchronization of a new binding.
The wait starts only after the previous check has finished reading its tables. On large tables, a withdrawal can therefore take longer than the figures above.

A missing prefix triggers a second listing across both address families.
Vinbero withdraws the prefix only if both listings miss it.
A failed listing withdraws nothing from that table and is [retried with backoff](vrf.md#neighbours-of-encap-next-hops).
Without strict netlink filtering, even a single-table request can scan all tables.

If the route subscription ends, Vinbero subscribes again and lists every watched table.
If it cannot decode a route event, it requests a full replay and a delayed check for withdrawals.
A message that another process sends to the route group changes no table, and Vinbero reads none again for it.
Adding a binding with `redistribute` at runtime starts a listing of its table in the background.
An unchanged rebind leaves that listing in effect.

Carrier loss can leave a route in the kernel without a working next hop.
Vinbero tracks link events and reads all links at startup and on resubscription.
An active port forwards IPv4 with `IFF_RUNNING` or `IFF_LOWER_UP` and IPv6 with `IFF_RUNNING`.
If no next hop forwards the route's address family, Vinbero holds back new advertisements through those ports.
It keeps existing advertisements for at least one second.
A subsequent check withdraws the prefix if no eligible route remains.
When forwarding resumes, Vinbero checks the affected tables for routes to advertise, including new ones.
A static route that the kernel removed when a device went down must be added again.

The following routes are exempt from the carrier check:

- local routes and host-scope routes
- routes without a next-hop device
- routes through a bridge, because a bridge can still reach remote hosts over IRB even when none of its local ports forward

The same rules apply to underlay IPv6 and routes advertised with a plugin SID.

### VPNv4 routes and Extended Next Hop Encoding

The VPNv4 routes of auto-advertise carry `bgp.global.next_hop`, an IPv6 address. A route advertised through the API keeps the next hop it names, and GoBGP replaces `::` and `0.0.0.0` with the local address of the session, which is an IPv6 address on an IPv6 session.

RFC 8950 Section 4 allows a route of an IPv4 family (VPNv4 included) to be sent with an IPv6 next hop only to a peer whose OPEN lists that family with next hop AFI IPv6 in capability code 5, Extended Next Hop Encoding. GoBGP does not send such routes to a peer that did not list the pair. The session reaches Established and the VPNv6 routes arrive, but the VPNv4 routes with an IPv6 next hop never reach the peer.

Configure the peer to send this capability.

- Vinbero and GoBGP: always send the pair for each configured IPv4 family, `ipv4_unicast` and `vpnv4`.
- FRR: sends the pairs for IPv4 unicast, IPv4 labeled unicast and VPNv4 only to an unnumbered neighbor given by interface or configured with `neighbor <peer> capability extended-nexthop`, and only on an IPv6 session. It does not send them by default to an IPv6 neighbor given by a global address, and never sends them on an IPv4 session. Peer with FRR over IPv6 to send VPNv4 routes with an IPv6 next hop.

When a session reaches Established, `vinberod` logs one warning listing the exchanged families for which the peer did not advertise the capability pair.

- Log format: the message starts with `BGP peer did not advertise the Extended Next Hop Encoding capability (RFC 8950) for these families`, with `peer` holding the peer's address (interface name and address for an unnumbered peer) and `families` listing the family names. It is logged once per transition to Established, not per route.
- Scope: the warning covers VPNv4 on any session (including an IPv4 session whose VPNv4 routes all carry an IPv4 next hop and are sent) and IPv4 unicast on an IPv6 session. IPv4 unicast on an IPv4 session is excluded because GoBGP sets the session's IPv4 address on eBGP routes and routes with an unspecified next hop. A route learned with a global IPv6 next hop and passed on unchanged to an iBGP peer over IPv4, or given an IPv6 next hop by an export policy, is still withheld without a warning.
- Counts: unsent routes are not counted in `advertised` under `family_counts` in `vinbero --json bgp peer get --neighbor <peer>`.

## IPv4 and IPv6 unicast routes

`vinberod` installs received `ipv4_unicast` and `ipv6_unicast` routes in the kernel main table.
Both families use the same path selection, recursive next-hop resolution, retries and sweep.
Only IPv6 unicast supports plugin claims and local unicast origination. The data plane looks up the outer IPv6 next hop in the kernel FIB.

The routes written carry protocol `bgp` and metric 986. `ip -6 route show proto bgp metric 986` lists them. Metric 986 in the main table is reserved for `vinberod`, which uses it to tell its own routes apart. Other BGP daemons such as FRR also use protocol `bgp`, so the protocol alone cannot tell them apart. The kernel keeps routes for the same prefix with different metrics as separate routes, so a route that another daemon or an operator put on the same prefix survives `vinberod` writing or deleting its own route as long as its metric is not 986.

- When a prefix has several routes, the kernel uses the one with the lowest metric. An IPv6 route added without a metric gets 1024, so the BGP route wins. When the BGP route is withdrawn, the remaining route takes over again. A route with a metric below 986 wins over the BGP route.
- Do not use metric 986 in the main table for routes of other programs. This holds for IPv4 and IPv6 alike, and whether or not the protocol is `bgp`. `vinberod` treats routes with protocol `bgp` as its own and deletes them. It may also replace routes of other protocols when it writes a route for the same prefix.
- Without `graceful_restart`, `vinberod` deletes its own routes when it stops.
  It lists the routes in the main table even if the netlink library cannot decode another program's route, such as a seg6 encapsulation with an HMAC.
  A listing can miss a route while another program changes the table, so `vinberod` repeats the listing until it finds no more of its own routes to delete.
  There are at most five listing attempts, each with up to five dumps if the kernel reports interruptions, for a maximum of 25 dumps.
  It also tries to delete every route it recorded in this run (installed, pending installation, or pending removal), even if no listing showed it.
  It tries each prefix once and logs a warning if the final listing fails.
  The next time `vinberod` starts with BGP enabled, it tries to remove any routes left behind by an incomplete listing, a crash or a failed removal before receiving new routes.
  How `graceful_restart` handles them is described in [persistence.md](persistence.md#graceful-restart).
- IPv6 routes written by versions from before metric 986 was added have metric 1024. They cannot be told apart from other programs' routes, so this version does not delete them. If they remain, they are used after the BGP route for the same prefix is withdrawn. Earlier versions leave routes behind when they crash, when the removal at stop does not finish, and when `graceful_restart` was in use. An unfinished removal is not always logged, so after upgrading from an earlier version, always check with `ip -6 route show proto bgp metric 1024` and delete by hand the routes the earlier version wrote.
- Running another BGP-enabled `vinberod` in the same netns as a `vinberod` that receives `ipv4_unicast` or `ipv6_unicast` is not supported. Nothing tells which `vinberod` a route belongs to, so starting or stopping one deletes the other's routes. This holds even if the other `vinberod` receives neither `ipv4_unicast` nor `ipv6_unicast`.

## Attaching path intent with color

The color extended community (RFC 9012) is a 32-bit tag that attaches to a route the intent of sending it over a particular path. A color on a VPN route means that traffic for that route should go onto the specified path instead of straight to the bare service SID.

A color only states an intent, namely which group of paths to use. The SR Policy holds the content of the path, the list of transport segments to pass through. A route with color 0 is not steered and goes straight to the service SID. A route with several color extended communities is steered by the highest color only. If no SR Policy has that color and the route's next hop as its endpoint, the route goes straight to the service SID, even when one of its lower colors has a policy. RFC 9256 Section 8.4.1 would instead take the highest color that has a valid policy.

## SR Policy

### Model

An SR Policy is a path definition, identified by `{color, endpoint}` (RFC 9256). The endpoint is where steering ends, the egress PE for L3VPN. The pair of color and endpoint is the key that binds colored routes to an SR Policy.

One SR Policy groups several candidate paths and selects one of them as active. A candidate path has:

- preference: higher is preferred, defaulting to 100 when omitted.
- origin: breaks preference ties in the order `LOCAL`, `BGP`, `PCEP`, `PLUGIN`.
- segment list: the list of transport segments (SRv6 SIDs) to pass through.

When carried over BGP under RFC 9830 (SAFI 73), a candidate is expressed by the NLRI `{distinguisher, color, endpoint}` and the Tunnel Encapsulation attribute. The distinguisher tells apart several originators for the same `{color, endpoint}`.

A candidate received over BGP may carry several Segment Lists. Validation and acceptance follow these rules:

- Valid lists: Vinbero uses a Segment List only when every segment in it is Type B (an SRv6 SID) and every SID is a global-scope IPv6 unicast address, excluding IPv4 SIDs, `::`, loopback, link-local, multicast and IPv4-mapped addresses. A list with weight 0 or with no segment is also invalid.
- Lists with unsupported segments: a list containing any segment other than Type B is invalid as a whole under RFC 9256 §5.1. It is never shortened to the remaining segments, because installing `<P1, adjacency, PE>` as `<P1, PE>` would take traffic off the intended path. Type A and Types C to H are SR-MPLS segments that name labels, nodes or adjacencies. Types I to K name IPv6 nodes or adjacencies under RFC 9831 and may carry an SRv6 SID, but without that SID only a topology database, which Vinbero does not have, could resolve them.
- Preservation in GoBGP and Vinbero: GoBGP validates the length of each segment and preserves any list containing a Type C to K or unassigned segment as an opaque sub-TLV. Vinbero rejects that list even if a Type I to K segment carries an SRv6 SID. The candidate's other valid lists and preference remain usable, and the BGP session stays up. A candidate left with no valid list is not selected, so the next candidate by preference takes over.
- Inspection and logging: for the path supplying each candidate, `SrPolicyList` reports every rejected list with its reason in `invalid_segment_lists`, shown in the `INVALID_LISTS` column of `vinbero sr-policy list`. `vinberod` logs rejected lists on a received path meant for this headend when the path first introduces or changes them, and again when re-announced after a withdrawal such as a peer drop without graceful restart. The V-flag of a segment, which requests SID verification, is not acted on, and a list of Type B segments only is used as before.

### Selecting the active path

For the same `{color, endpoint}`, a fresh candidate wins over a BGP candidate marked `LLGR_STALE` before preference is compared under RFC 9494 §4.4. When both candidates have the same freshness, Vinbero selects one active candidate under RFC 9256 §2.9 in this order:

1. highest preference
2. strongest origin
3. lowest originator
4. highest distinguisher

A candidate whose segment list is empty or too long to fit in forwarding is not selected, and neither is one meant for another headend. See [Intended headends](#intended-headends-route-targets-and-no_advertise).
Vinbero installs up to 16 lists per candidate, each with 1 to 9 packed 128-bit transport entries.
For plugin candidates, each usable list has 1 to 9 raw SIDs and no C-SID metadata.

The originator is the node that sent the candidate, compared as an AS number followed by an address. For a candidate learned over BGP, the AS number is the last AS in `AS_PATH`; if the last segment is an `AS_SET`, the lowest AS in it is used, and if no AS remains once confederation segments are excluded, the peer's AS is used. For the address, Vinbero takes the first present under RFC 9830 §2.1 in this order:

1. IPv4-address-format Route Origin community (lowest address when several exist)
2. `ORIGINATOR_ID`
3. peer's Router ID

Operator, BGP and [plugin](cplane-plugin.md) candidates compete in the same node-wide table.
A plugin can supply one candidate per `{color, endpoint}`.
The host assigns each plugin a distinguisher and keeps it across restarts.
Between plugin candidates at the same preference the higher distinguisher wins.
When the active candidate is withdrawn the applier selects the next eligible candidate.
The plugin host retries failed changes and reports them on `self`.
Declaring a candidate does not advertise it over BGP.

When several peers, such as redundant route reflectors, advertise the same NLRI, there is still one candidate. Routes are remembered per peer (per path with ADD-PATH), and one of them is chosen to supply the candidate's preference and segment list.

- The choice goes by routes meant for this headend whose segment list fits in forwarding first, then paths without `LLGR_STALE`, then lowest originator, lowest peer address and, within the same peer, lowest ADD-PATH path id. Arrival order does not matter. `LOCAL_PREF`, `AS_PATH` length and `MED` are not considered.
- When the route in use is withdrawn, or removed because the session with its peer dropped, the candidate switches to one of the remaining routes. A candidate disappears only when its last route is gone.

### Intended headends (route targets and NO_ADVERTISE)

An SR Policy advertisement indicates which headends it is for under RFC 9830 §4.1. Vinbero advertises it in one of two forms:

- With route targets (`--route-target` on `vinbero bgp advertise-sr-policy` and `vinbero sr-policy create` / `update`, `route_targets` in `BgpSrPolicy` and `SrPolicyDef`): each value is the BGP Identifier of an intended headend, sent as an IPv4-address-format Route Target extended community with Local Administrator 0. Route reflectors carry such a policy on to its headends. Repeat the option once per headend.
  A policy accepts up to 128 headend route targets.
- Without route targets: the advertisement carries the `NO_ADVERTISE` community. It is meant for the peers Vinbero sends it to directly, and receivers do not pass it on, so it does not cross a route reflector.

A receiver following RFC 9830 §4.2.1 treats an SR Policy with neither as malformed and ignores it. Earlier releases advertised SR Policies with neither, so a setup relaying Vinbero's SR Policies through a route reflector needs route targets naming the headends. After an upgrade, policies stored by an earlier release are re-advertised with `NO_ADVERTISE`, which the route reflector does not forward. Route targets on a local policy (`SrPolicyDef`) require `advertise`, because they apply only to advertisement; the local candidate is used on this node regardless.
Use `--segments` for a local policy with route targets. Weighted lists (`--list`, `SrPolicyDef.lists`) are local only and reject both `--advertise` and `--route-target`.

On receipt, a candidate path carrying Route Targets is meant for the headends named by its IPv4-address-format Route Targets; Route Targets in other formats name no headend. A candidate with Route Targets none of which matches this node's BGP Identifier (`bgp.global.router_id`) is meant for another headend. It is retained, and `SrPolicyList` (`vinbero --json sr-policy list`) exposes its `route_targets` and `not_for_this_headend`, but under RFC 9830 §4.2.2 it never becomes active and `vinbero sr-policy list` shows it as inactive. A candidate with neither route targets nor `NO_ADVERTISE`, though malformed under RFC 9830, is still accepted so SR Policies from senders on earlier releases keep working.

## Mental model of color binding (auto-steering)

The [srpce plugin](../../../sdk/examples/cplane-srpce/README.md) can calculate shortest paths from the topology received on `ls` (SAFI 71).
With a hex root ID it only logs the tree.
With JSON intents and an `sr_policy` grant it declares one candidate per color and endpoint, using the requested IGP or TE metric and excluding the specified administrative groups.
If no segment list can force the path, the plugin omits that candidate.
Without another active candidate, traffic goes straight to the service SID.

### Binding routes to SR Policies

A nonzero color and an IPv6 next hop identify an SR Policy by `{color, endpoint}`.
The endpoint must equal the route's next hop.
With color zero or an invalid or non-IPv6 next hop, the path can still forward directly to its service SID.

### policy_id as an indirection

An opaque number called `policy_id` sits between routes and SR Policies so neither points at the other directly. One `policy_id` is allocated per `{color, endpoint}` and written on the route side in the encap entry. The list of transport segments lives in the eBPF hash map `sr_policy_map`, keyed by `policy_id`. The mapping between `{color, endpoint}` and `policy_id`, along with the set of candidates, is held in the in-process SR Policy table, an in-memory map keyed by `{color, endpoint}`.

Each `sr_policy_map` hash entry holds the first installed list in input order. Byte 0 of the unused tenth slot marks a policy with several lists.
For [weighted selection](ecmp.md#weighted-segment-lists-in-sr-policy), `vinberod` writes the complete set to `sr_policy_lists_map` before setting the marker.
This LPM trie uses only `/32` keys. A packet reads the weights, SIDs and packing information from the same trie node.
The trie holds up to `settings.entries.sr_policy.capacity` policies (1,024 by default). The loader reserves an extra slot for replacements.
If the trie refuses the write, `vinberod` installs the first list without the marker and retries the others.
For one list or a withdrawal, it updates or removes the hash entry before deleting the trie entry. Routes keep the same policy ID.
Both maps are pinned when pinning is enabled. Existing hash pins work with an empty trie, and older versions ignore the marker.
Before downgrading, convert operator policies that use `lists` to the single-list form. Older versions reject `state.json` containing that field.

```mermaid
flowchart TD
    K["color 100 · PE2"] -->|ID| N["policy_id N"]
    N -->|VPN| H["S · policy_id N"]
    N -->|SR Policy| T["N → T1, T2"]
```

Routes and SR Policies may arrive in either order. If the route comes first, a `policy_id` is reserved; the table is still empty at that point, so forwarding falls back to the service SID. When the SR Policy arrives later, its transport goes into the same `policy_id`, and steering starts without rewriting the route. The reverse order converges on the same number.

A `policy_id` is reference-counted by the number of routes pointing at it. A `{color, endpoint}` with no routes and no candidates left is removed from the table, and its freed number goes back to a free-list slice for reuse by the next `{color, endpoint}`.

The applier retries unfinished writes and removals without waiting for another advertisement.
If the hash write fails, forwarding continues with the previous hash entry, or the bare service SID if there is none.
An existing marker already selects a successfully replaced trie entry, even if the hash update fails.
Once the marker or hash entry is gone, a failed trie deletion leaves an unused row. The next update, withdrawal or restart sweep cleans it up.
`SrPolicyCreate` accepts local policies waiting for a write. `vinbero sr-policy list` shows which lists are forwarding.
During graceful restart, entries from the previous run can still forward before the sweep without any candidate appearing active.

### Composition at forwarding time

At forwarding time the headend looks up the transport by `policy_id` and appends the route's service SID under RFC 9252 §8.
When the service SID fits in the last [C-SID container](usid.md), they share that entry.
Routes or policies retained in pinned maps without folding information still use separate entries.
On downgrade the older headend ignores the extra information.

A policy with space for a service SID carries a serial number in bytes 4 through 11 of the unused tenth slot.
On the hash path, only a potential match needs two more lookups to check that serial around the copy.
A classic End SID can have the same free bytes as a NEXT container, so the headend must pair the packing information with the right transport.
If the serial is missing or changes, or the copied block or free space fails validation, XDP sends the service SID as a separate entry.
A missing policy still sends the packet straight to the service SID.

The policy list shown by `vinbero sr-policy list` keeps the original SIDs.
On the wire, the [C-SID packer](usid.md) may fit more of them into one transport entry after an upgrade.
Each transport is written together with the free space in its last container, without rewriting routes.
Older readers ignore the three reserved bytes, and older writers leave them zero.
For the effect on liveness probes, see [ECMP](ecmp.md).

With transport SIDs `T1, T2` and service SID `S`, the packet visits `T1 → T2 → S`.
The outer destination starts at T1 and S decapsulates into the VRF.
If the policy is missing or the combined list would be too long, the headend sends directly to S.

## EVPN (L2VPN) over SRv6

### Overview

EVPN (RFC 7432) is an L2VPN that joins the L2 segments of several sites into one broadcast domain. Vinbero carries EVPN over SRv6 (RFC 9252 §6): it distributes customer MACs over BGP and bridges frames between sites over SRv6. There is no controller and no separate signaling; PEs exchange MACs, flood destinations and Ethernet Segments with each other over iBGP.

As with L3VPN, the RD makes routes unique and the RT decides where they are imported.
Bridging uses routes imported into a bridge domain (BD), and [routing with IRB](#routing-between-subnets-with-rt5-and-irb) uses routes imported into an L3 VRF.
The AFI/SAFI is L2VPN-EVPN (25/70).
The service SID goes in the L2 or L3 Service TLV of the Prefix-SID, and the receiver undoes transposition.

Give each bridge domain with auto-advertise its own RD, following RFC 7432 §7.9 which assigns one RD per MAC-VRF. Because an RT3 key consists only of the RD and Ethernet Tag 0, sharing one RD across two bridge domains makes the later-enabled BD's RT3 replace the earlier one, and remote PEs stop sending BUM to the earlier bridge domain.

When one of those bridge domains is disabled or moved to another RD, withdrawing its RT3 removes the other's too, so `vinberod` re-advertises the remaining BD's RT3. RT2s for the same MAC share one key as well, and those are not re-advertised. `vinberod` does not refuse such a bind: both stay enabled, and a warning (`EVPN bridge domains share an RD`) names the bridge domain enabled later and the one whose RD it shares.

### Route types and service SIDs

EVPN splits roles by route type. Vinbero handles these five:

- RT1 (Ethernet A-D): distributes collective claims about a multi-homed segment. The per-ES form (`Ethernet Tag = MAX-ET`) carries the mass withdraw signal and the Single-Active bit, and the per-EVI form carries the End.DT2U SID where aliasing traffic lands. For details see the EVPN RT1 section of [ecmp.md](./ecmp.md). Use `--auto-esi-routes` on an all-active segment or advertise both forms with `vinbero bgp advertise-evpn-ad`. `vinbero bgp advertise-evpn-ad` advertises one RT1 at a time. Run it once with `--per-es` and once with `--sid` and no `--per-es` for the per-EVI route.
- RT2 (MAC/IP advertisement): distributes the location of one customer MAC. It is bound to an End.DT2U service SID, and unicast frames for that MAC are encapsulated toward the SID.
- RT3 (Inclusive Multicast): distributes the flood destinations for broadcast, unknown unicast, and multicast (BUM) traffic. It is bound to an End.DT2M SID and signals Ingress Replication with the PMSI attribute. FRR before 10.7 accepts only a four-byte tunnel identifier for Ingress Replication, so Vinbero sends its IPv4 BGP router ID and keeps the IPv6 originating router address in the NLRI. RFC 7432 §11.2 requires a routable PE address for the identifier. On an IPv6-only network, an unrouted router ID does not affect flooding in either implementation: Vinbero uses the End.DT2M SID for SRv6, and FRR master takes the remote VTEP address from the RT3 NLRI.
- RT4 (Ethernet Segment): for multi-homing, distributes the fact that one customer is attached to several PEs. It carries no service SID; the ES-Import RT ties together the PEs attached to the same segment.
- RT5 (IP Prefix): advertises a VRF prefix as an L3 route. To advertise eligible redistributed prefixes as RT5, enable `evpn_rt5.enabled` and set at least one EVPN export RT on the binding. Auto-advertise includes the End.DT4 or End.DT6 SID for the address family, or End.DT46 if `evpn_rt5.use_dt46` is enabled and installed, and includes the router MAC only when `evpn_rt5.router_mac` is set. With `vinbero bgp advertise-evpn-prefix`, a nonzero `--gw-ip` can replace `--sid`, and the router MAC is optional here too. With a nonzero gateway IP, the receiver ignores any SID on the RT5. Each importing VRF needs an RT2 for the gateway IP with a usable L3 service SID.
  Gateway resolution uses only EVPN import RTs (or the default allow rule). The symmetric IRB fallback to `vpnv4` or `vpnv6` import RTs applies only to host routes. See [Installing received L3 routes](#installing-received-l3-routes-rt5--rt2-host-routes).

The receiving side derives the outer source of the advertising PE from the RT2 SID and uses it as the key for remote MAC learning (`bd_peer_reverse_map`). The outer source is the SID truncated to the locator length, taken from the sum of the locator block and locator node lengths in the SID Structure Sub-Sub-TLV or `/48` when omitted. For this reason Vinbero advertises RT2, per-EVI RT1, and RT3 SIDs with the same SID Structure.

- Where SID Structure comes from: auto-advertise populates the block, node and function lengths from the binding's `default_locator`, while `vinbero bgp` RPC advertisements use the locator that allocated the SID, or the longest registered locator containing the SID if no allocation was recorded. For End.DT2U and End.DT2M the argument length is zero on classic and NEXT-C-SID locators. REPLACE-C-SID uses `128 − (LBL + LNL + FL)` when the matching function-prefix entry is installed without a container-index collision.
- Outer source mismatch warning: the outer source Vinbero actually emits is the prefix of `bgp.global.source_locator`. If that address differs from the locator part of `default_locator`, it will not match the source the receiver derives, so `vinberod` logs a warning when enabling the bridge domain.

### Routing between subnets with RT5 and IRB

With Integrated Routing and Bridging (IRB), hosts in a bridge domain (BD) use the nearest PE as their default gateway to reach other subnets.
Advertising a subnet prefix in RT5 gives the other PE a route to the subnet before it learns any host MACs there.

#### One subnet on each of two PEs

Follow the [EVPN example](getting_started.md#example-bgp-l3vpn-and-evpn-setup) for the underlay, EVPN session, bridge and L2 headend circuit.
On PE 1, keep `evi-100` and replace its binding with the `bind` below.
On PE 2, create `evi-200` (bridge `br200`) instead of `evi-100`.
Use `--bd-id 200` for both `bridge-attach` and `hl2 create`, set `--src-addr` to PE 2's IPv6 address and use the `bind` below.

In `bgp.global` on each PE, set `source_locator` to its classic locator `LOC1` and `next_hop` to its reachable IPv6 address.
Enable `auto_advertise` and `evpn_auto_advertise`.
Share EVPN route target (RT) `65000:500` for L3 VRF `blue` across both PEs.
Use a separate RT per BD and a distinct RD per binding.

On PE 1, give host `10.1.0.10/24` the gateway `10.1.0.1`.

```bash
vinbero vrf create --name blue --table-id 500 --enable-l3mdev-rule
vinbero vrf-bgp bind --vrf blue --rd 65000:501 --default-locator LOC1 \
  --rt evpn:65000:500:both --redistribute connected --evpn-rt5
vinbero vrf-bgp bind --vrf evi-100 --rd 65000:101 --default-locator LOC1 \
  --rt evpn:65000:100:both
vinbero vrf irb-attach --vrf evi-100 --l3-vrf blue \
  --anycast-mac 02:00:00:00:01:01 --anycast-ipv4 10.1.0.1/24
```

On PE 2, give host `10.2.0.20/24` the gateway `10.2.0.1`.

```bash
vinbero vrf create --name blue --table-id 500 --enable-l3mdev-rule
vinbero vrf-bgp bind --vrf blue --rd 65000:502 --default-locator LOC1 \
  --rt evpn:65000:500:both --redistribute connected --evpn-rt5
vinbero vrf-bgp bind --vrf evi-200 --rd 65000:201 --default-locator LOC1 \
  --rt evpn:65000:200:both
vinbero vrf irb-attach --vrf evi-200 --l3-vrf blue \
  --anycast-mac 02:00:00:00:02:01 --anycast-ipv4 10.2.0.1/24
```

Ping the local gateway from each host, then run these checks on both PEs.

```bash
vinbero vrf irb-list
vinbero sid list
vinbero headend-v4 list --vrf blue
```

- Check `irb-list` for `L3_VRF` `blue` and the default `MODE` `symmetric`.
- Find the local End.DT4 SID for `blue` in `sid list`.
- In `headend-v4 list`, look for the other PE's End.DT4 SID in `SEGMENTS`. PE 1 gets `10.2.0.0/24` and the gateway `10.2.0.1/32` via RT5. Once PE 2 learns the host, PE 1 also gets `10.2.0.20/32` via RT2. On PE 2, check for `10.1.0.0/24`, `10.1.0.1/32` and `10.1.0.10/32`.

Finally, ping `10.2.0.20` from `10.1.0.10` to check both the forward and return paths.

The interop scenario [evpn-rt5-irb-2site](../../../examples/interop-clab/scenarios/evpn-rt5-irb-2site/README.md) runs these commands on two PEs and checks these lists and the pings, also before the hosts are learned, across a restart of `vinberod` and with asymmetric IRB on PE 1.

#### Prefix and host advertisements

With `--evpn-rt5` ([`evpn_rt5.enabled`](configuration.md#bgpvrf_bindings)), the PE advertises the routes selected by `redistribute` as RT5.
On PE 2, `connected` includes the gateway's own `10.2.0.1/32`.
The [rules for advertisement and withdrawal](#advertisement-and-withdrawal) apply to RT5 too.
A VRF can advertise RT5 without IRB.

The bridge serves as the switched virtual interface (SVI) in the L3 VRF.
When the SVI learns a host MAC and IP address, `evpn_auto_advertise` advertises the pair in an RT2.
With symmetric IRB, the RT2 carries the BD's End.DT2U SID and RT plus the L3 VRF's service SID and RT.
Adding `--evpn-rt5-dt46` to `--evpn-rt5` on the L3 VRF selects End.DT46.
The defaults are End.DT4 for IPv4 and End.DT6 for IPv6.
The Router's MAC comes from the BD's `anycast_mac`.
RT5 has a separate `router_mac` setting, so the RT5 in this example carries no router MAC.

To advertise hosts with symmetric IRB, also enable `bgp.global.auto_advertise`.
With a binding and an export RT for the L3 VRF, the PE can advertise hosts even when `redistribute` is empty, though it originates no RT5 in that case.
The receiving PE imports the RT2 IP as a `/32` for IPv4 or a `/128` for IPv6.
See [Installing received L3 routes](#installing-received-l3-routes-rt5--rt2-host-routes) for when VPN RTs can be used.

#### Restart and limitations

On restart, `vinberod` restores the gateway from the [IRB record](persistence.md#runtime-bgp-peers-policies-and-irbs).
A binding in the configuration file takes precedence over a [CLI binding](persistence.md#vrf-bgp-bindings) for the same VRF.
With BGP and both forms of auto-advertise enabled, `vinberod` reads the VRF routes and SVI neighbours again to rebuild the advertisements.
It prefers the saved service SIDs and allocates new ones if it cannot reuse them.

- For `irb-attach`, `--vrf` names the VRF with the bridge and `--l3-vrf` names the VRF with the kernel VRF device. Omit `--l3-vrf` if the same VRF has both. Neither can be `global`.
- Give the gateway a nonzero 48-bit unicast MAC and at least one IPv4 or IPv6 host address with its prefix length. A [bridge with the path to the host stack closed](vrf.md#bridge-facet) cannot carry a gateway.
- An L3 VRF with a plugin `endpoint_behavior` cannot enable RT5 auto-advertise or supply the L3 SID for symmetric IRB RT2s.
- With asymmetric IRB (`--mode asymmetric`), the MAC+IP RT2 carries the BD's SID and RT and no L3 SID. See [IRB forwarding](fdb_vrf.md#irb-forwarding) for why the ingress PE also needs the destination BD.

### Installing received routes (RT2 / RT3)

Received RT2 and RT3 routes reach the bridge domain through the same flow as L3VPN.

1. Distinguish by RD. With different RDs, the same MAC coexists as separate routes.
2. Use the RT to decide the VRF to import into, and get the bd from that VRF's bridge facet. A route is imported only when its RT matches a binding's import RT and the binding's VRF has a bridge facet; a binding without a facet fails closed and matches nothing. Unlike L3VPN, which installs into every matching VRF, if several bridged VRFs import the RT, the route goes only into the bridge domain of the VRF with the lowest name.
3. Install toward the service SID. For RT2, a bd_peer whose segment is the remote End.DT2U SID is created and `fdb_map[bd, MAC]` is pointed at that peer. From then on the XDP headend applies H.Encaps.L2 toward the SID to L2 frames for that MAC. For RT3, a flood bd_peer toward the remote End.DT2M SID is created and BUM traffic is replicated to it.

The RT2 ledger is keyed by `{RD, Ethernet Tag, MAC, IP}`, the same as the NLRI key. An RT2 with only a MAC and an RT2 that adds a host IP to the same MAC count as separate routes, and when one is withdrawn, `fdb_map[bd, MAC]` stays as long as the other exists. `fdb_map[bd, MAC]` belongs to the route whose advertisement changing that MAC's destination arrived last. When another route is withdrawn, the entry is not rewritten. When the active route itself is withdrawn, the entry is rewritten from the remaining route whose advertisement arrived last.

The RT3 ledger is keyed by `{RD, Ethernet Tag, originating router's IP}`. Even when several PEs use the same RD, there is one flood bd_peer per PE. When several RT3s in the same bd point at the same End.DT2M SID, they share one flood bd_peer, which is removed when the last RT3 goes away. If a PE re-advertises with a changed originating router IP while its earlier route remains, BUM is still replicated only once.

The RT-to-VRF mapping is registered beforehand through the config or RPC, and the VRF's bridge facet (`vrf bridge-attach`) is the only source of the bd. Routes that arrived and were dropped before the import side was complete are reapplied from a snapshot of the gobgp loc-rib when `VrfBridgeAttach` or `vrf-bgp bind` extends it, skipping routes the node itself advertised as local-origin. This runs asynchronously, just like [re-evaluation after a binding change](#re-evaluation-when-bindings-or-locators-change). The advertising direction uses the same data model and sends local customer MACs as RT2 with an End.DT2U SID and flood destinations as RT3 with an End.DT2M SID.

### Installing received L3 routes (RT5 / RT2 host routes)

An RT5 (IP Prefix) and the host route of a symmetric IRB Dual-TLV RT2 (carrying an IP address and an L3 service SID) are L3 routes. They are installed as headend entries of a VRF, like an L3VPN route, and need no bridge facet.

A VRF with a bridge facet and neither a kernel device nor ACs takes no host route; this is evaluated when a route arrives and when the EVPN loc-rib is re-evaluated. It still imports matching RT5s so that a VRF bound before getting its first device or AC can route those RT5s as soon as a device or AC is attached, with no re-evaluation needed.

- Default-allow boundaries and transitions follow these rules:
  - While no binding has an EVPN RT, every received RT5 and host route is installed in the global VRF, just as L3VPN routes are while no binding holds `vpnv4` or `vpnv6` RTs. The first binding with an EVPN RT ends this default, including a bridge-only L2 EVPN binding or a binding that only exports EVPN RTs. This keeps a PE that only bridges EVPN from installing every tenant's RT5s and host routes, including border leaf default routes, into its global VRF.
  - A symmetric IRB L3 VRF that takes host routes via `vpnv4` or `vpnv6` import RTs, as described below, does not end this default on its own.
  - When the default ends, routes in the global VRF move to the VRFs that import them and the rest are removed; when the last binding with an EVPN RT is unbound, they return to the global VRF. Both transitions re-evaluate the EVPN loc-rib and log a warning.
  - If every VRF with an EVPN import RT has a bridge facet only after the default ends, RT5s go to those VRFs (where no packet is looked up until a device or AC is attached) and the warning says so and names them. While the default is active, `vinberod` also logs a warning for the first route installed in the global VRF, once each time the default starts.
- RT5 destinations: an RT5 goes to every VRF whose binding lists one of its RTs as an EVPN import RT.
- Host route destinations follow these rules:
  - A host route goes to the same VRFs as RT5, and also to the L3 VRF of a symmetric IRB bridge domain whose binding has no EVPN import RT: that VRF imports IPv4 host routes by its `vpnv4` import RTs and IPv6 host routes by its `vpnv6` import RTs. This mirrors auto-advertise for a host behind such a bridge domain, which attaches the bridge domain's EVPN export RTs plus the L3 VRF's EVPN export RTs, or its `vpnv4` / `vpnv6` export RTs when it has none.
  - Two Vinbero PEs whose L3 VRFs are bound alike (either with EVPN RTs or with `vpnv4` / `vpnv6` RTs only) install each other's host routes for every bound IP family; an L3 VRF bound with `vpnv6` RTs only does not import IPv4 host routes. A VRF with neither an EVPN import RT nor a symmetric IRB facet routing into it imports no EVPN route by its `vpnv4` / `vpnv6` RTs. To import from a PE that attaches other RTs to RT2s, such as FRR's L3 VNI RTs, configure those RTs as EVPN import RTs on the L3 VRF.
- Re-evaluation and warnings follow these rules:
  - Attaching or detaching a symmetric IRB facet, or changing the `vpnv4` / `vpnv6` import RTs of its L3 VRF, re-evaluates the EVPN loc-rib when that L3 VRF imports host routes by `vpnv4` / `vpnv6` import RTs.
  - An RT2 with an L3 SID whose host route no routing VRF imports is logged as a warning once per RT set (not per route) and again after each EVPN loc-rib re-evaluation. A PE that only bridges the segment, with a bridge-only VRF importing the RT2 and no symmetric IRB configured, logs nothing.

### When EVPN routes arrive from several neighbors

With two route reflectors, routes for the same NLRI arrive once per neighbor. The applier remembers RT1 (per-ES and per-EVI), RT2 and RT3 routes per neighbor (per path with ADD-PATH), and counts RT4 per neighbor as well.

- For RT2 and RT3, one route per NLRI is chosen and applied to the data plane.
- Vinbero counts all tracked RT1 routes, up to 8,192 per-ES and 4,096 per-EVI NLRIs. If a table refuses a new NLRI at its limit, freeing a slot in that table schedules an EVPN replay. Vinbero batches these requests with MUP retries. As long as any per-ES route points at a PE, that PE is treated as attached to the segment, and among PEs referenced by per-EVI routes, the attached ones become aliasing members unless any PE's per-ES route sets Single-Active. See [ecmp.md](./ecmp.md).

Selection, failover and resource cleanup follow these rules:

- Prefer paths without `LLGR_STALE` within each group (RT2 paths over a withdrawn attachment come last, as described below). Ties go by lowest neighbor address and, within the same neighbor, lowest ADD-PATH path id first. Arrival order does not matter, and `LOCAL_PREF`, `AS_PATH` and `MED` are ignored.
- Failover and bd_peer replacement: when the chosen route is withdrawn, the NLRI switches to one of the remaining routes. The switch prepares a new bd_peer, rewrites the FDB entry for RT2, and only then removes the old bd_peer. If the chosen route's bd_peer cannot be prepared (for example because the bd_peer index range is full), the next route in order is tried; if none can be prepared, the old bd_peer is removed to free its index and the switch is retried. However, if an RT2 points at the same SID as the old bd_peer and rewriting that bd_peer fails, the old state is kept and retried by the tracked-state rewrite step so the MAC is not lost if the source locator is missing. The FDB entry, flood bd_peer and aliasing member are removed only when the last route is withdrawn; because gobgp does not resend remaining routes, the applier keeps them.
  Each BD has 32 flood indices (0–31), 32 ES aliasing indices (32–63) and 64 unicast indices (64–127).
- Cleaning up remote MACs on bd_peer removal: when removing a unicast (RT2) bd_peer that holds a `bd_peer_reverse_map` entry, remote MACs learned behind it are removed before its index is reused for another bd_peer. Removing a flood (RT3) bd_peer or an ES peer does not read the FDB. Multiple unicast bd_peers removed in one route event or tracked-state rewrite share a single FDB scan at the end, unless an index allocation in between forces an earlier scan. The shared allocator holds each removed unicast peer's index until the scan clears its learned MACs; if cleanup fails, the index stays unavailable to both the applier and plugins until a retry succeeds. When all remaining indexes are held, allocation reports a full range, and releasing an index triggers EVPN replay while plugins retry pending declarations on their own.
- Unusable routes: routes with unusable content (an RT matching no binding, an unusable SID, and similar) are not remembered, and any earlier route from that neighbor is discarded. When the import side expands, every route is reapplied from a loc-rib snapshot.
- When different RT2 NLRIs contribute to the same MAC in a BD, Vinbero first prefers a path without `LLGR_STALE`, even over a stale path with a higher sequence number.
  It then prefers the higher MAC Mobility sequence number, counting a missing community as zero.
  To break a tie, Vinbero checks the ESI of every RT2 contributing to that MAC in the BD, including routes that lost on freshness or sequence number.
  If all ESIs are the same (including all zero), the most recent advertisement wins.
  If any ESI differs, the tied route with the numerically lowest PE next hop wins, regardless of the route reflector's address.
  For example, suppose two fresh routes with ESI zero tie and a third route with a nonzero ESI arrives.
  Even if the third route loses because it has a lower sequence number or carries `LLGR_STALE`, its ESI makes Vinbero choose the lower next hop of the first two routes.
  Reselecting a path can therefore change `fdb_map[bd, MAC]` if the next hop changes.
  When the last different ESI disappears, arrival order decides ties again.
  Arrival order also breaks a tie between equal next hops and survives an import change that moves the bridge domain.
  Write completion, retries and receiving identical content from a different neighbor do not change this order.
  A route whose last advertisement targeted another bridge domain ranks behind all routes advertised for the domain where it remained via another path. Among those routes the lowest `{RD, Ethernet Tag, IP}` wins.
  A change to an unselected neighbor's RT leaves the order and bridge domain unchanged.
  Its sequence number and sticky flag still count across all neighbors (see MAC Mobility below).
- Per-ES A-D mass withdraw: takes effect when no per-ES route pointing at that PE and segment remains across any RD and neighbor. While the mass withdraw mark remains, Vinbero skips RT2 paths through that attachment unless an active aliasing group covers the BD and segment. In that case the paths rank after those through active attachments and forward via the surviving PEs. See the mass withdraw section of [ecmp.md](./ecmp.md).

### MAC Mobility

Under RFC 7432 §15, a host that moves from another PE to a port of this PE takes the place of the RT2 advertised by the remote PE.

With symmetric IRB, the PE advertises both the bridge domain's L2 route targets and the L3 VRF's route targets on a MAC+IP route.
GoBGP compares a peer's route with a local route for MAC mobility only when the MAC and Ethernet tag match and the peer advertises one of the local bridge domain's L2 targets.
A received route does not distinguish L2 targets from L3 targets. If the local PE uses a target for both, it counts that target as L2.
To use the same VRRP MAC on different segments in two VLANs of one L3 VRF, give each VLAN its own L2 targets and keep them separate from the VRF's L3 targets.
A move in one VLAN leaves the other VLAN's route and sequence number unchanged.

Upgrade every PE that originates these routes to a Vinbero build using GoBGP fork tag `v4.12.1-mup-draft01.3.g463bc5ff` or later.
An older PE still compares routes across the shared L3 target and can withdraw its own MAC+IP route during a rolling upgrade.
The new dependency in `go.mod` changes the identity of native control-plane plugins.
After restarting `vinberod`, register each native plugin again with its original flags.

- When a live tc bridge learn takes over a remote FDB entry, the applier restores the old entry if the local write fails.
  On a move, the takeover sequence is one above the maximum received or previously used here.
  GoBGP also checks the current routes for this MAC, tag and VPN on publication.
  On a plain port, GoBGP can raise the sequence only on the first attempt to advertise the MAC-only RT2 after a takeover.
  The PE keeps any increase for that learn without counting another move.
  If a temporary error or the bridge domain's `max_prefixes` limit prevents that advertisement, the PE retries with an ordinary add.
  If a peer has advanced the sequence in the meantime, GoBGP refuses the retry and the MAC-only route waits for the next takeover.
  Other PEs can still reach the host through its MAC+IP route or by flooding.
  With automatic segment export enabled, members of the same nonzero ESI reuse the highest sequence, leaving the community absent if all paths lack it.
  A peer advertising zero can represent another attachment even when this PE also advertises zero.
  - A replay of the bridge FDB after a resubscribe or bind never triggers a takeover because the bridge may still hold stale entries for hosts that moved away.
- If this PE has received a newer route from another PE but has yet to apply it, a route sent for a new neighbour entry or an IRB change can get a higher sequence number than the received route.
  On a plain port both PEs then withdraw their routes, while on a segment with automatic routes this PE keeps a MAC+IP route.
  Either case ends with the host's next frame.
- Linux can refresh a returning host's bridge entry without a notification, and known unicast to another PE can bypass the bridge altogether.
  In tc mode, including fallback, XDP reports a source MAC with a static remote entry on an AC outside any local Ethernet Segment or on a matching segment as described below.
  - For the watcher to act on the report, the AC port itself must be a member of the BD's bridge. For AC `{eth0, 100}`, put `eth0` in the bridge; using `eth0.100` as the bridge port is unsupported.
  - The watcher checks that the AC still belongs to the BD and that its port is up, learning, forwarding, unlocked and admits the VLAN. Bridge and port addresses and permanent, static, sticky or externally learned bridge entries are excluded.
  - The applier accepts the report only while a received RT2 still holds the static remote entry for the reported peer under this AS's EVPN owner.
- On a local Ethernet Segment, XDP sends a tc report for a static entry only if `--auto-esi-routes` is enabled and the remote entry has the circuit's nonzero ESI.
  The watcher records the reported port and VLAN. A nonzero VLAN identifies the exact circuit even on a port with several circuits in this BD.
  An untagged report records VLAN zero, so the port-only rule below applies.
  With the option off, ESI zero or a different ESI, taking over an RT2 on that segment still requires a live bridge learn.
- In an xdp-mode BD, XDP reports a local frame whose source is held by a received RT2. The applier decides whether to release the entry as it would for a bridge learn. A sticky RT2 or an operator entry stays in place.
- If the source has a dynamic remote entry learned from the core, XDP reports the frame on a plain circuit in xdp mode and on a segment with `--auto-esi-routes` in either mode.
  On that segment the watcher checks the circuit again and records its port and VLAN. In tc mode the bridge checks above also apply.
  The watcher can replace an unowned dynamic remote entry for the reported peer even if another frame from that peer refreshed it after the report.
  A different peer, a local learn or an intervening RT2 blocks that return.
  A queued report can outlive a change of segment on the same circuit. A queued tc report for a static entry can also take over a replacement RT2 from the same peer.
- Target convergence and rate limits: under normal load the first eligible frame triggers takeover within one second. Both modes share a limit of one held report per BD and MAC per second and 64 per CPU per second. If rate limiting or a full ring suppresses a report, a subsequent eligible frame or live bridge learn retries it; reconciliation alone cannot recover a missed observation.
- Access network requirements: the access network must be loop-free. On an all-active segment, the CE must bundle links to the PEs into one LAG, and both PEs must configure the same ESI on those circuits; otherwise each PE counts the host's frames as moves until the MAC is marked duplicate. A frame looping back through a forwarding AC can look like a returning host and cause a false move.
- A remote RT2 wins over a local FDB learn if it is sticky or has a higher sequence, subject to the shared segment rule below.
  At equal sequence, a non-sticky remote RT2 leaves the local learn in place even if the remote PE has the lower address.
  The applier keeps other routes in the ledger until it detects the loss of the local entry through bridge removal, ageing or a core learn.
  FDB reconciliation runs every `fdb_aging_seconds` seconds (300 by default, 30 when set to zero). See [bridge_domain.md](bridge_domain.md).
- A sticky RT2 from any neighbor prevents local takeover.
  A received RT2 on a locally attached segment leaves the local MAC in place, and a takeover on the same segment does not count as a move.
- Duplicate MAC detection: under RFC 7432 §15.1, a MAC that moves between a local port and another PE 5 times within 180 seconds is marked duplicate with a warning. A move counts only when its FDB write succeeds. A local observation that would be the fifth move is refused, counted, and marks the MAC duplicate so the received RT2 keeps the FDB entry until the local entry disappears or no RT2 remains; a re-advertised RT2 with another SID does not clear duplicate status. Moves within the last 180 seconds stay in history afterward, so moving again within that window re-triggers duplicate status immediately.
- Core-learned entries and restarts: a remote entry learned by the data plane from the core is replaced by a live bridge port learn, but not by a bridge FDB replay. When the applier sweeps learned MACs behind a removed bd_peer, any entry replaced by a local MAC after the listing stays intact. Sequence numbers are not saved across a `vinberod` restart, so after restart a local MAC is advertised with no sequence number and can be taken over by a received RT2 with a sequence number above 0 or marked sticky.
  If a restarted PE has no circuit on the segment in the bridge domain yet, hosts of the segment can be advertised with ESI zero until that circuit is added. Restore traffic only after that.

**Local advertisements at equal sequence**

[Section 15 of RFC 7432](https://www.rfc-editor.org/rfc/rfc7432.html#section-15) specifies the lowest PE IP address for a tie across different segments and calls for the losing PE to withdraw its route.
Vinbero does not withdraw its local RT2 on a sequence tie, regardless of the ESIs or PE addresses.
This holds when both routes omit the MAC Mobility community or both carry the same sequence number.
When a local route for the same MAC and a peer route tie for the highest sequence, GoBGP always reuses that number for an ordinary advertisement that omits the sequence.
It is about a MAC that the PE has as a local FDB entry. The MAC+IP route of a silent host, whose entry has aged out, is withdrawn when another PE's route becomes its FDB entry. [Multi-homing](#multi-homing-rt4--df-election--split-horizon) gives the details and an exception.
When the ESIs differ, GoBGP compares the peer's source address with the local path's unset source address, which sorts before every peer address.

Suppose two Vinbero PEs each learn the same MAC locally and advertise fresh, non-sticky RT2s with different RDs and equal sequences.
Both keep advertising and forwarding locally.
A third Vinbero PE has no local learn and receives only those two RT2s for the MAC.
The route with next hop `2001:db8::9` arrives before the one with next hop `2001:db8::10`.
If the ESIs differ, it selects `2001:db8::9`, the lower PE next hop.
If both ESIs are zero, it selects `2001:db8::10`, the later advertisement.

**RT2 selection in the FRR 10.4.1 source**

This comparison comes from reading [`bgp_path_info_cmp` in FRR 10.4.1](https://github.com/FRRouting/frr/blob/frr-10.4.1/bgpd/bgp_route.c#L848-L996).
We did not run FRR 10.4.1 for this comparison.
FRR 10.4.1 cannot [advertise an End.DT2U SID in the Prefix-SID attribute of an RT2](https://github.com/FRRouting/frr/blob/frr-10.4.1/bgpd/bgp_attr.c#L5243-L5294), so it cannot act as an SRv6 EVPN type-2 PE.

For the two ESI-zero routes above, the FRR 10.4.1 comparison would select [the lower IPv6 next hop](https://github.com/FRRouting/frr/blob/frr-10.4.1/bgpd/bgp_mpath.c#L110-L131), `2001:db8::9`.
For two paths with the same nonzero ESI, the FRR 10.4.1 code prefers a local path before comparing sequence numbers.
If the paths still tie on a locally attached segment, FRR 10.4.1 compares proxy flags before next hops and prefers the non-proxy path.

### multi-homing (RT4 / DF election / split-horizon)

When one customer hangs off two PEs (multi-homing), BUM can reach the customer twice, once from each PE, or BUM that one PE received can be sent back to the customer through the other PE and loop. The Designated Forwarder (DF) and split-horizon prevent this.

**DF failover on link loss**

Set `--local-attached` and `--rd` with EVPN auto-advertise enabled and give each bridge circuit the segment's ESI.
When the last running bridge circuit stops, vinberod immediately withdraws its RT4.
After peers receive the withdrawal, they elect a new DF among the remaining members.
A ready `rfc7432` peer recomputes the assignment for every service on the segment.
If this PE is the only member, there is no backup.
The first running circuit brings RT4 back immediately.
This works with or without automatic Ethernet A-D routes.

Choose the policy per segment with `vinbero es create --df-link-tracking`.
Omit the flag on update to keep the current setting.

| Policy | When vinberod advertises RT4 |
|---|---|
| `auto` (default, including upgrades) | While any known bridge circuit runs. Without bridge circuits, the configuration alone suffices. With `--auto-esi-routes`, a segment with no circuits waits for its first circuit. |
| `on` | Only while a bridge circuit runs, even during provisioning. |
| `off` | Whenever configured. Incompatible with `--auto-esi-routes`. |

A point-to-point circuit (BD 0) never counts as a bridge circuit.
With only point-to-point circuits, `auto` keeps RT4 even when they are down.
If you delete the last bridge circuit or destroy its interface, `auto` can advertise RT4 again and draw traffic back to a disconnected PE.
Use `on` if removing the circuit should also remove this PE from the election.
An operator RT4 advertised by hand without `--rd` on the segment gets no automatic failover.

Vinberod checks Linux `IFF_RUNNING` on the configured device, including a VLAN device if that is the circuit device.
Tags on the same device share its state.
An administrative shutdown or loss of carrier clears the running flag. Bridge forwarding state and VLAN membership do not enter the election.

If a link notification is missed, vinberod checks up to 64 interfaces each second in rotation while EVPN receives circuit updates.
It counts each interface with an ESI bridge circuit once, regardless of the number of VLANs, and stops polling when there are none.
For a stable set of N such interfaces, expect to detect a missed loss or recovery within about `ceil(N / 64)` seconds if lookups succeed and the watcher keeps up.
For example, 65 interfaces take two seconds per round.
An inconclusive lookup leaves the previous state in place. If reads keep failing, there is no upper bound on detection time.
A live XDP link lets the poll follow a missed rename or MAC change. Without that proof, an identity mismatch defers detection to the full link check.
If removing a deleted interface's circuits fails, the minute sweep retries the cleanup.
Vinberod still checks all links every minute and on resubscription.

If a link change triggers an RT4 advertisement or withdrawal that fails, vinberod retries it once after 100 ms if still needed.
Further attempts follow the regular one-second timer and FDB reconciliation.
Peer propagation and DF election take additional time.

If the initial circuit list or a circuit's link state is unreadable, vinberod falls back to configuration-driven RT4 and reports the reason in the log and `vinbero es list`.
It retries the list every second.
Use `TRACKED`, `REASON` and `RUNNING/TOTAL` to check coverage and `RT4_ADVERTISED` and `RT4_PENDING` to check publication.

**Choosing the DF wait**

`bgp.global.evpn_df_wait` applies to every `rfc7432` segment on the daemon. It defaults to `3s`.
Set the same positive duration on all members, for example `200ms`. Vinberod accepts values below `100ms` with a warning.
Use at least `100ms` as a starting point and allow for the time your slowest peer takes to receive and apply RT4, including any route reflectors.

On link recovery the PE has continued learning peer origins during the outage, so the wait only needs to cover propagation of the returning RT4.
A ready peer gives up the returning PE's services as soon as it applies that RT4.
If the wait is W and propagation takes d, a longer wait leaves those services without a DF for about W − d. A shorter wait risks two DFs for about d − W.
Repeated flaps faster than W can keep those services without a forwarder. Vinbero does not implement Service Carving Time (RFC 9722).
BGP provides no acknowledgment that a peer has applied RT4. In `legacy` mode, both PEs can forward while RT4 propagates. A broadcast can reach the CE twice, and a broadcast the CE sends through the returning PE can come back once.

On link recovery, a PE can skip the wait if it was the sole member in the last completed election when the link failed.
It must also have successfully withdrawn RT4 and still see no other RT4 origin for the segment when it re-advertises.
A reflected copy of its own origin counts only once.
If each PE lost its link while the other was already down, both can meet these conditions.
If they recover together, both can forward until they receive each other's RT4 and immediately recompute their ranks.

A new election at creation, startup, operator replacement or graceful restart still waits the full interval for discovery. The restart hold must also end.

**Limits**

- One surviving bridge circuit keeps RT4 for the whole segment. If one VLAN or BD loses its only circuit on its DF, remote BUM for that service is lost. Check `RUNNING/TOTAL` in `vinbero es list`. Vinbero does not negotiate AC-influenced DF election.
- A BD can apply one DF verdict to all its bridge ports. If an ESI circuit goes down, a port that still carries traffic can lose remote BUM when this PE stops being DF. This includes bridge members without a registered circuit and ACs whose VLAN does not match the traffic.
- In `legacy` mode, a disconnected PE can still list itself as DF. On recovery, BUM can be duplicated or reflected back to the CE while the new RT4 propagates.
- When link tracking withdraws or restores this PE’s own RT4, the PE retries a `legacy` election every second if an `esi_map` read or write fails.
  For each ESI, `vinberod` logs one warning when retries start and one info message when the election succeeds or retries are cancelled.
  A failed election on receipt of a peer’s RT4 still needs another event. A manual choice can leave the segment without a DF until the map recovers. If the returning PE fails to advertise RT4, two PEs can forward BUM until the next one-second advertisement retry succeeds.
- A link change that withdraws or restores any member's RT4 can replace a manual `legacy` DF. To keep a manual choice across link changes, set `--df-link-tracking off` on every member or omit `--rd` on every member and manage the segment without RT4. You give up automatic link failover in either case.
- A v0.2.1 member does not withdraw RT4 on its own link loss. Upgrade each potential DF.

**Automatic routes for an all-active segment**

Enable `bgp.global.evpn_auto_advertise` and create a locally attached segment with a non-reserved ESI and a Type 1 RD (IPv4 address and number).
Give this segment a different RD on each PE.
For example, with locator `2001:db8:1::/48` and `bgp.global.next_hop = 2001:db8:ffff::1`, run `vinbero es create --esi 03:02:00:00:00:00:01:00:00:01 --local-attached --local-pe 2001:db8:1:: --rd 10.0.0.1:7 --mode ALL_ACTIVE --auto-esi-routes`.
Use the same ESI on the attachment circuits (`hl2 create --esi`) and give each exporting bridge domain its own RD.
The option defaults to off. Omit it on update to keep the current value or pass `--auto-esi-routes=false` to clear it.

The CLI checks that vinberod supports the option before sending either explicit value.
If vinberod cannot read the circuit list at startup, it logs a warning and starts even with this option enabled.
Until the list is available, vinberod follows the RT4 configuration and may advertise learned MACs with ESI zero.
It retries every second and checks the routes again when the list becomes available.
Enabling the option on a running daemon also triggers a retry and fails if the list is still unavailable.
For recovery when export is disabled, see [Ethernet Segment persistence](persistence.md#ethernet-segment).
The initial check rejects duplicate EVI RDs on a segment, more than 256 distinct export targets or a required key held by another producer.
A later duplicate or overflow causes a segment-wide fallback to zero until the conflict clears.

A point-to-point circuit (BD 0) contributes no RT1.
For the exporting domains with running circuits, vinberod sends one per-ES RT1, then one per-EVI RT1 per domain, even before learning a MAC.
A non-DF also advertises these routes for unicast.
The PE uses the learned segment on MAC and MAC+IP RT2s once its own RT4 and a per-ES RT1 with the domain's route targets are in its local RIB.
A missing per-EVI RT1 prevents aliasing through this PE, but the direct RT2 can still carry the segment ESI.
A domain without per-ES coverage uses ESI zero.
If automatic publication fails, vinberod warns once and reports the reason in the `AUTO_ESI_ROUTES` column of `vinbero es list`.
Vinberod retries RT1 and failed RT2 rewrites on circuit changes and at each FDB pass, normally every 300 seconds or 30 seconds with zero ageing.
The check every five seconds only repairs missing MAC routes and looks after silent hosts: it gives way to the other members after a restart, tries the hosts left to another PE again and withdraws a host whose remote FDB entry lasts (see below).
The column also reports `no running circuit` until a circuit runs.
`es create` prints the warning on stderr and succeeds if the segment was created. Failure to advertise RT4 in `rfc7432` mode remains an error.
On opt-out or fallback, the PE replaces live RT2s with zero in place before retiring per-ES and then per-EVI RT1.
Failed replacements keep valid coverage for retry. Re-enabling cancels an unfinished opt-out.
If a per-EVI withdrawal fails, the PE reserves its service SID until the last route using it is withdrawn or replaced.
An ES RD change with the same source publishes each replacement before removing its predecessor.
Changing the source or rebinding a domain can leave a gap.
A VLAN move or lost notification can leave the old ESI until the next FDB pass, every `fdb_aging_seconds` (300 seconds by default, 30 seconds when set to zero).

The exporter decides once per MAC and domain, so the MAC route and all MAC+IP routes of a host carry the same ESI.
A host is on the circuit its local FDB entry names. Without a local entry it is still on the circuit of its last one, because an SVI neighbour outlives the entry and a change to ESI zero would look like a move: the other members would withdraw their routes.

| The host is on | Circuit up | Circuit down or out of the domain |
|----------------|------------|-----------------------------------|
| A segment with this option | Segment ESI, or zero without per-ES coverage | Not advertised |
| A port that may be on such a segment (see below) | ESI zero | Not advertised |
| No such segment | ESI zero | ESI zero |
| Unknown: no local entry, and not last seen on such a segment | ESI zero, unless another PE advertises the MAC in the same bridge domain | Same |

- VLAN zero in the FDB identifies only the port. It can mean an untagged circuit or a circuit whose VLAN is unknown.
  When a port has several circuits in the domain, `fdb create`, bridge learns and RT2 takeover through an xdp-mode report record VLAN zero.
  For these entries the host belongs to a segment only if every circuit on that port in the domain belongs to the same segment.
  Otherwise the host uses ESI zero and taking over a matching RT2 on the untagged circuit advances the sequence number.
  The repair described below follows the same rule.
  When XDP sees a frame on a circuit with a nonzero VLAN, it records the circuit in the learned entry. The ESI follows at the next FDB pass.
  Further untagged frames leave the ambiguity in place. A static port-only entry stays that way.
- Give the port the same circuits on every member. If one member mixes circuits, its ESI-zero routes can take the hosts over, and they are then reachable only through that member.
- A static entry (`fdb create`) follows the table too, so a host pinned on the segment keeps the segment ESI. Once its circuit is deleted or moved to another domain, the pinned host counts as being on no segment. `fdb create` and `fdb delete` take effect at the next FDB pass.
- An SVI neighbour is unknown when its FDB entry aged out before a restart, before the binding was removed and added again or before the option was enabled, and when `fdb_map` had no room for its MAC. It is advertised as without the option, because it may be a silent single-homed host. It may also be on the segment, so a PE with such a segment does not take it over from another PE that advertises it. Every five seconds it checks whether that PE still does, for at most 1,024 such hosts per run and in no fixed order. The first frame settles where the host is.
- GoBGP checks for a competing advertisement in the bridge domain and installs the unknown host’s route in one operation.
  A route that carries none of the local bridge domain's L2 targets cannot block this advertisement, even if it shares the L3 target and carries a segment ESI.
- If a withdrawal fails when a bridge domain is disabled, the route can stay in the session with its old attributes.
  When the domain is enabled again, a host whose circuit is known replaces the route.
  As long as the neighbour's circuit is unknown, GoBGP keeps refusing the advertisement until the daemon restarts.
- After a restart, the PE reads the SVI neighbours before its BGP sessions are up, so it cannot know yet that another member advertises an unknown host. The other PEs can then choose the restarted PE for that host. It floods the frames to its circuits, and they are lost if its link to the segment is down. The PE withdraws the route within about five seconds of installing the other member's route.
- If both members restart at once, neither knows where a silent host is. Both advertise it with ESI zero until the first FDB pass on either of them, which withdraws the route there. If the passes coincide, both routes go, and the host has no route until its next frame or neighbour event. This is the same without the option.
- After a move within the PE, the MAC+IP route keeps the old circuit until the first frame. After a link flap it returns without one.
- A remote FDB entry withdraws the host. The exception is a host last seen on such a segment, if the entry comes from a route with ESI zero and without a higher sequence number. That is no move but probably another member that has just restarted, so the host stays advertised. If the entry is still there after 15 to 20 seconds, the PE withdraws the host. When the host's own entry went without an event, as with `fdb delete`, that time starts at the next FDB pass or event of the host.
  If one remote entry replaces another before a worker run, FDB pass or event reveals the gap, the new entry gets only the time left on the first wait.
- If the SVI still has the neighbour and the remote entry carries the same nonzero ESI the PE remembers for the host's last circuit, the PE retries every five seconds under the same 1,024-host limit.
  The PE retries only while that circuit is up on the same segment, automatic routes are enabled and the segment's per-ES RT1 covers the bridge domain.
  When the other member withdraws and the entry disappears, the PE can advertise MAC+IP with the segment ESI without waiting for a frame or a neighbour event.
  A remote entry on another segment or with ESI zero ends these retries.
  If that entry disappears or `fdb create` replaces it, the next neighbour event can advertise the host again.
  Without the option, once an FDB pass sees the remote entry, the host still waits for a frame or a neighbour event after the entry disappears.
- After opt-out, or when a circuit leaves the segment, the ESI is zero. A host seen on the circuit before the change is still withdrawn when the circuit goes down or leaves the domain. This ends when its FDB entry ages out and the host is learned again.
- If a circuit is removed but its port stays in the bridge, a host learned there afterwards is on no segment. An entry that named only the port, for an untagged circuit or a port with several circuits, looks the same before and after the removal. Such a host stays withdrawn until its entry ages out and it is learned again. In tc mode the entry does not age out while the bridge keeps the MAC, that is, while the host sends frames.
- To end either state at once, take the port down and up. In tc mode, `bridge fdb del <mac> dev <port> master` does the same for one host. `vinbero fdb delete` is not enough. The bridge keeps its own entry and does not report the host again, and XDP can learn the host again before an FDB pass sees that the entry was gone.

The exporter warns once per bridge domain if a learned entry does not identify a circuit.
It remembers the circuit only of hosts last seen on such a segment, and at most 16,384 per domain that have neither an FDB entry nor a neighbour. Without the option it remembers nothing.

On equal sequences across different ESIs, GoBGP keeps the local route.
A Vinbero receiver choosing between remote segments prefers the lower next hop.

In either mode a unicast frame from the host can cross the core from one member to another.
End.DT2U keeps the receiving PE's dynamic local entry if the recorded port and VLAN identify a circuit on a segment with `--auto-esi-routes`, the outer source matches a member's RT4 next hop on that segment and the local entry is less than 30 seconds old.
End.DT2M applies the same rule when its BUM filter allows learning.
The frame leaves the timestamp unchanged, so both PEs can keep their RT2s without counting a move.

If the host moves to another circuit of that member, the first crossing frame at least 30 seconds after the last local learn can replace the entry.
A sender outside the segment can replace it immediately.
A host that sends through this PE less often than once every 30 seconds can still lose its local entry and have its RT2 withdrawn at the next FDB pass.
The same can happen if the RT4 next hop differs from the encapsulation source or a port-only entry on a shared port lacks the circuit's VLAN.
A local frame on an automatic segment can reclaim that core learn in either mode, even if the bridge already knows the MAC.

Checking for this option costs a lookup of the circuit extension and, on a segment, a lookup of the segment. XDP mode already looked up the extension.
With the option off, a local frame whose source was learned from the core took 146 ns before this change and 161 ns afterwards on a plain tc circuit.
On a segment the time rose from 143 to 190 ns in tc mode and from 288 to 316 ns in XDP mode.
These are the lowest mean times in five runs of 20,000 frames with `BPF_PROG_TEST_RUN` on one machine. On a segment in tc mode, repeated crossing traffic can keep a shared host on this path.

With VLAN zero, both endpoints check the untagged circuit in the same BD, if any.
A circuit on the same port in a different BD cannot keep the entry local.
Vinberod rebuilds the unpinned `headend_l2_ext_map` from circuits in `state.json` at every start.
A circuit kept only in the pinned `headend_l2_map` loses its segment association on restart. Recreate it with its ESI.

The interval starts at the last local FDB learn.
In tc mode the watcher can also refresh that timestamp when it replays the bridge FDB, for example after resubscribing to netlink.
Replaying a stale bridge entry can therefore delay a move beyond 30 seconds from the last local frame.

Losing or detaching the last running circuit in one domain removes its per-EVI route.
When the final exporting domain goes away the per-ES route goes first, so peers can remove this PE from all alias groups at once.
Even with a point-to-point circuit, the last running bridge circuit stopping triggers RT4 withdrawal.
Split horizon uses local bias. There is no Arg.FE2 filtering, circuit-specific DF election or single-active backup.

**Rolling upgrade**

Upgrade every PE on the segment before enabling the option on any of them.
Use a loop-free CE bundle and consistent DF election and split horizon settings.
Set `bgp.global.next_hop` (RT1 and RT2) to a reachable IPv6 address on the PE's loopback interface outside the locator prefix.
Set `--local-pe` (RT4) to the encapsulation source. BGP-installed headends use the base of `bgp.global.source_locator`.
The binding's `default_locator` must have the same base so receivers can identify the sender from its SID.
Preserve next hops through route reflectors.
When `--local-pe` differs from the base of `bgp.global.source_locator`, `es create --auto-esi-routes` and `es list` show a warning.
Vinberod logs it once per segment until the mismatch clears. A separate loopback for RT1 and RT2 does not trigger this warning.
While the mismatch lasts, crossing traffic can keep turning local entries remote. Local frames can then trigger repeated reports within the limits above.

When learning a remote MAC, End.DT2U and End.DT2M check only the RT4 next hop for segment membership.
If it differs from the outer source, either endpoint can learn the host as remote even when another member sent the frame.
Only the split-horizon check can fall back to `bd_peer_reverse_map`, which can identify only one shared segment per sender in a domain.
Qualify both traffic directions with other vendors first. This implementation relies on local bias.
During maintenance, drain overlapping manual advertisements, enable all members including backups and verify RT4, per-ES coverage, aliases and MAC routes at the receivers before restoring traffic.
Roll back all members together.
The option stays off by default. Each PE follows its local configuration and attachment.
RT4 and manual or stale A-D routes do not prove that a peer puts its ESI on RT2.
A partition can leave two DFs. Fence externally if duplicates are unacceptable.

Check duplicate MAC warnings before rollout.
Enabling the option preserves duplicate protection, so a host marked earlier can still have only one advertiser after all members opt in.
Rule out a loop or a real duplicate first.
During maintenance, stop traffic from that host and let its learns age out or drain its advertising circuits until the last received RT2 for the MAC is gone on each affected PE.
Allow 180 seconds from the last move for the history to expire, resume traffic and verify fresh learns and advertisements on each member.

When one member opts out or falls back to zero after an RD conflict or target overflow, it can become the only advertiser for every shared host.
The other members can still advertise A-D routes while their MAC and MAC+IP routes are suppressed.
If the member that opted out relearns the host, its higher-sequence ESI-zero RT2 can replace the other members' local entries in `fdb_map` with static remote entries.
Even if the Linux bridge still has the host, the repair pass cannot restore those advertisements.
If that PE loses its sessions, the host must send a frame that a surviving member learns before it can advertise the host again.
Disabling automatic Ethernet A-D leaves RT4 link tracking in effect unless you also set `--df-link-tracking off`.
If a receiver uses an alias to reach a PE with no local entry, End.DT2U can flood the unicast in that domain.
A live conflicting route can block recovery indefinitely, including during graceful restart or long-lived graceful restart.
After each pass vinberod waits five seconds before checking local export UUIDs again, including on segments with the option off.
Recovery requires a current claim, a local FDB entry that the rule above puts on a running circuit, and a locally attached all-active segment there.
The entry must be dynamic and unowned, or static while the segment has the option.
IP routes also require a current neighbour and ready IRB export.
GoBGP checks the MAC and tag against the configured L2 targets and those still present after import policy.
A removed L2 target can still block repair, but only the remaining L2 targets set the minimum sequence number.
A different wire ESI, sticky path or maximum sequence blocks repair.
Two routes with ESI zero can coexist with the local evidence above. Stale evidence can therefore displace an unrelated zero route.
After the last blocker leaves, allow the remainder of a pass, five seconds, one pass and propagation.
Policy, lost learns, overload or repeated errors can extend this window indefinitely.
Traffic can hit a failed PE until failure detection, and unknown unicast can flood or drop until a route returns.
A lost local FDB entry needs relearning.
Vinbero v0.2.1 and earlier cannot detect this withdrawal.
If the other PE loses its link, the older PE can leave a connected host without a MAC route.
Upgrading the other PE alone cannot restore that missing advertisement.
A Vinbero receiver, including v0.2.1, can forward directly to the RT2 advertiser before either RT1 arrives.
While the mass withdraw mark for that PE and segment remains, direct forwarding waits for the per-ES RT1 to return.
Aliasing also requires the per-EVI RT1.
Keep the DF election settings consistent across PEs.

**DF election**

PEs attached to the same Ethernet Segment (ES) exchange RT4s carrying its 10-byte ESI and ES-Import route target. Choose the election rule per segment with `vinbero es create --df-election legacy|rfc7432`. Omitting the option preserves the setting on an update, and both new segments and old state files default to `legacy`, which picks the lowest IPv6 RT4 next hop including the local source for the entire segment.

In `rfc7432` mode, each bridge domain (BD) on the segment elects its own DF. An attached segment requires BGP, EVPN auto-advertise, a local IPv6 source and an RD.

- Candidate list construction: the PE advertises DF Election algorithm 0 without capabilities and uses it even if the community is absent or duplicated; a peer requesting a different algorithm or capabilities logs a warning and falls back to algorithm 0. Each PE collects the distinct RT4 originating router addresses including its own and sorts them in ascending numerical order. For mixed families it logs a warning and places IPv4 before IPv6, matching zebra-rs. Split-horizon still matches the outer IPv6 source against next hops (which an IPv4 next hop cannot satisfy), so preserve the next hop across route reflectors.
- Modulo election and V selection: for N candidates, the PE at 0-based rank `V % N` forwards remote BUM after split-horizon under RFC 7432 §8.5 and RFC 8584. With two PEs, V=100 selects the first and V=101 selects the second, even if the segment has only one BD. V defaults to the lowest access VLAN from 1 to 4094 in that BD on that segment. For an untagged circuit, VLAN 4095, or a peer using VNI or EVI 70101, set `vinbero hl2 create --df-id` explicitly to the same value (1 through 4294967294) on every circuit in that pair on every Vinbero PE, or use automatic selection on all of them; `--df-id auto` clears an override, and omission preserves it. A conflicting or missing ID prevents creation or a switch to RFC mode. Because RT4 carries no V, compare the configured values across PEs.
- Migrating from `legacy` to `rfc7432` and status reporting: upgrade all PEs first, stage any explicit `--df-id` values in legacy mode, and rebuild plugins that call `vinbero_l2_is_df`. Then repeat the existing `es create` arguments with `--df-election rfc7432` on each PE in quick succession; during this transition remote BUM may temporarily duplicate or drop. For example, with V=101 and two PEs, both forward if the lower PE is on legacy, and neither forwards if the higher PE is on legacy.
  A cold attachment stays non-DF for the configured DF wait after successful RT4 advertisement.
  At startup, vinberod begins that wait after adding its BGP neighbors.
  If the RT4 push fails, `es create` returns an error and keeps the saved segment non-DF.
  Vinberod retries pending RT4 advertisements every second and on each FDB pass.
  The wait begins when RT4 succeeds.
  - In `es list`, `DF_STATUS` shows `RT4 not advertised` until a successful push, `waiting` during the default wait (for example, `waiting (200ms)` for a custom wait), `waiting for graceful restart` if the wait has elapsed and the restart hold continues, `map write failed` if the first map update fails (retrying every second until it succeeds), `ready` once the PE has installed its rank, and `held` only while the PE can still use the previous rank during graceful restart.
  - Verify with `vinbero es list` that all PEs agree on origins, N and V and elect exactly one DF per BD. Before downgrading, switch all PEs back to `--df-election legacy` and clear overrides with `--df-id auto`.

Only `legacy` mode accepts manual DF settings.

- Manual DF settings (`es create --df-pe` or `es df-set`) follow these rules:
  - A manual DF stays in effect only while the election holds no RT4 from another PE for that segment, such as on a PE whose BGP does not carry EVPN where self-election would make every PE a DF. The first RT4 from another PE hands control to the election, and withdrawing all remote RT4s elects this PE because the operator-configured PE may have gone down.
  - The manual DF returns on the next `es create`, `es df-set`, or restart, even if that PE is down. On a graceful restart that preserves the previous run's DF, it returns when the hold ends with no remote RT4 received since startup, or stays immediately if it was already in force during the previous run. When the retained DF is another PE, `vinberod` logs a warning because this PE will not forward BUM if that peer is down.
  - `es df-set` writes the DF into `esi_map` immediately. With remote RT4s present, the next RT4 update or withdrawal triggers a new election.
    If the `esi_map` lookup after `es create` or `es df-set` fails, the PE uses the local address it just wrote to identify other PEs with RT4s at the time the command completed.
    On a segment without an RD, if all other PEs had already withdrawn, the next election keeps the new manual choice. If a remote RT4 remained, the last peer's withdrawal elects the local PE.
    In `legacy` mode, when link tracking withdraws or restores this PE's RT4, this PE also runs the election. RT4 carries no manual DF choice, so recovery elects the lowest address even if every PE previously chose a different DF by hand.
  - Once an election replaces a manual DF, the manual choice no longer controls forwarding.
    If a later election picks the same PE, `es list` still shows `replaced <address>` in `DF_STATUS` and the elected PE in `DF_PE`.
    JSON gives the previous choice in `replaced_df_pe_src_addr`.
    Use `es df-set` to make a new choice, even for the same address, or `es df-clear` to clear it.
  - For each manual choice made while `vinberod` is running, the first election that moves the DF away from that address logs the ESI and both addresses once.
    If a command succeeds, its reply reports any replacement during the write and `vinberod` skips the replacement log.
    If the command fails, `vinberod` logs a replacement only if an election displaced the previous choice and the result survived rollback.
    Even if both the save and rollback fail, the operator’s uncommitted write alone does not count as an election.
    The state file retains the configured address.
    On restart, `vinberod` rebuilds the status from the election without logging a replacement for the restored choice.
  - A segment with an `rd` while EVPN auto-advertise is enabled is always left to the election at `es create`, at startup, and on every RT4, regardless of whether its RT4 actually went out, because peers elect from this PE's RT4. A restored segment with a non-routable `local_pe_src_addr` is not advertised: remote PEs elect without this PE, while this PE includes its own address and picks the lowest it knows, or writes no DF if its address is IPv4-mapped. Leave out `rd` where BGP sessions carry no EVPN so peers do not all elect themselves.
  - Manually advertised RT4s (`bgp advertise-evpn-es`) are not tracked for manual DF precedence, so do not set a manual DF on a segment advertised that way. `es create`, `es df-set`, `es df-clear` and `es list` report the DF currently in `esi_map` after election, while the state file preserves the operator-configured DF. During a save, `es list` shows the last committed segment even if `esi_map` already contains the pending change.
    If the command could not read the previous entry, the list shows the entry it reads from `esi_map` instead.
- `local_pe_src_addr` and RT4 advertisement validation follow these rules:
  - The RT4 that EVPN auto-advertise sends for a segment created with `es create` and an `rd` uses `local_pe_src_addr` as both the NLRI originating router IP and the next hop; `bgp.global.next_hop` is not used. The RT4 split-horizon check matches this next hop against the outer source as described above. Rewriting the next hop on a route reflector affects legacy DF election and split-horizon in both modes.
  - When `es create` changes `local_pe_src_addr`, with or without changing `rd`, the old RT4 is withdrawn before advertising the new one because the address is part of the NLRI and would otherwise remain a candidate on peers.
  - While the BGP speaker is enabled, `es create` for an attached segment rejects any `local_pe_src_addr` that is not a routable IPv6 address (IPv4, IPv4-mapped, `::`, loopback, link-local or multicast), because peers could not receive an RT4 for it and multiple PEs could become DF. In legacy mode, `--df-pe` and `es df-set` require a routable IPv6 address as well, and `es df-set` also rejects empty and `::`; use `es df-clear` to clear the DF.
  - Without BGP enabled, these checks do not apply and `es df-set` with empty or `::` clears the DF like `es df-clear`. A segment saved with a non-routable address while BGP was off or on an earlier version is still restored at startup, logging a warning if BGP is enabled so you can recreate it with a routable address. No RT4 is advertised for a non-routable `local_pe_src_addr` (and any previously advertised one is withdrawn), and a restored invalid manual DF remains until replaced by `es df-set`, `es df-clear`, or election.
- If EVPN auto-advertise fails to withdraw an RT4, peers may still elect this PE as DF.
  `vinberod` retries the withdrawal every second and on each FDB pass, even after `es delete`.
  A successful advertisement with the same ESI and RD cancels that retry.
  Withdrawals for older RDs continue.
  The warning identifies the ESI and RD once per pending withdrawal.
  The gauge `vinbero_bgp_evpn_export_rt4_pending_withdrawals` counts the withdrawals still pending.
- ESI validation (RFC 7432 §5): an ESI is 10 octets whose first octet is the type. `vinbero es create`, `bgp advertise-evpn-mac` / `advertise-evpn-es` / `advertise-evpn-ad`, `hl2 create` and `bd-peer create` all enforce the same check on `--esi` and return an error naming the invalid octet and expected layout without auto-correcting it.
  - type 0 (arbitrary): the remaining 9 octets can be anything; all zeros means single-homed.
  - type 1 (LACP): 6-octet system MAC, 2-octet port key, and final octet `0x00`.
  - type 2 (bridge protocol): 6-octet bridge MAC, 2-octet priority, and final octet `0x00`.
  - type 3 (MAC): 6-octet system MAC and 3-octet local discriminator, with no reserved octet.
  - type 4 (router ID): 4-octet router ID, 4-octet local discriminator, and final octet `0x00`.
  - type 5 (AS): 4-octet AS number, 4-octet local discriminator, and final octet `0x00`.
  - type 6 and above are undefined and rejected. For types 1, 2, 4 and 5 whose final octet is not `0x00`, a receiving GoBGP treats the UPDATE as malformed and drops the session, so rejecting them avoids taking down peer sessions; types 6 and above are rejected because RFC 7432 defines none.
- BUM suppression and circuit deletion order: when BUM arrives, only the DF forwards it to the customer and non-DFs block it toward that segment's ports via `es_rx_verdict` in [es_filter.h](../../../src/l2vpn/es_filter.h). A circuit (`hl2 create --esi`) gets DF filtering and receive split-horizon only while `esi_map` marks its segment attached. Running `es delete` or detaching the segment with `es create` while circuits still carry its ESI stops End.DT2M from excluding those circuits, causing duplicate BUM and loops, even though the transmit side still excludes same-ESI peers from the circuit's own ESI. Both calls succeed with a warning naming those circuits; always delete the circuits before deleting the segment.
- `es create --mode`: records the redundancy mode only and is not read by forwarding. `SINGLE_ACTIVE` forwards identically to `ALL_ACTIVE`: non-DF PEs suppress only BUM toward the segment while still forwarding known unicast in both directions, and `vinberod` logs a warning at `es create` and at startup. Automatic RT1 requires `ALL_ACTIVE`. Stop remote PE aliasing by manually advertising a per-ES RT1 with `--single-active` via `bgp advertise-evpn-ad`; see [ecmp.md](ecmp.md).
- Split-horizon (RFC 9252 Local Bias): keeps BUM received by one PE from being flooded back to the shared customer through another PE on the same ES, keyed by the remote PE's outer encap source address.
  - On the receiving side, End.DT2M blocks frames toward the ports of an attached ES in the BD whenever RT4 identifies the frame's outer source as a member of that ES. When RT4 membership does not decide it, the ESI in that PE's `bd_peer_reverse_map` entry does: if it matches any attached ES, End.DT2M blocks the frame from all segment ports in the BD because the entry stores only one ESI per PE. In a BD with per-port verdicts, however, if RT4 shows that PE as a member of that ESI's segment, RT4 alone decides every segment.
  - That `bd_peer_reverse_map` ESI is computed across all RT2s received from that PE and imported into the BD (including ones whose MAC's FDB entry another RT2 currently holds): it takes the lowest nonzero ESI if any exists, and 0 if all are single-homed, rather than using the last RT2 received. A PE that withdraws its multi-homed MACs while keeping single-homed MACs is therefore no longer blocked unless RT4 says otherwise, and a later single-homed RT2 does not clear an active ESI. A PE using multiple End.DT2U SIDs with the same outer source in one BD shares one entry computed over all of those SIDs' RT2s.
  - The peers of all those SIDs carry the same ESI in `bd_peer_l2_ext_map`, which plugins read via `vinbero_l2_dst_peer_esi`. When the ESI is 0, no entry is stored and `vinbero_l2_dst_peer_esi` outputs zeros and returns `-1`. The side entry disappears with its peer. When all RT2s for the referenced SID are withdrawn, the shared `bd_peer_reverse_map` entry is updated to point at another SID's peer that still has RT2s.
- Per-port filtering (RFC 7432 §8.3 / §8.5): DF and split-horizon exclude only the affected segment's ports rather than the entire BD.
  - When all ports of a BD belong to one segment, the frame gets a single BD-wide verdict. In a BD that mixes unattached ports with segment ports or spans multiple segments, the verdict is per AC device. A BD with no segment ports skips DF checks and applies BD-wide split-horizon drop when `bd_peer_reverse_map` matches an attached ES.
  - Frames excluding no port proceed to the bridge (or devmap in xdp mode) as usual, and frames excluding every port are dropped. A flood excluding some ports passes the sending PE address in XDP metadata to tc, where `vinbero_tc_ingress` clones the frame to each remaining AC device; this works the same in tc and xdp BUM modes. If the driver does not support XDP metadata, the BD falls back to a single BD-wide verdict. Bypassing bridge flood prevents leakage to excluded ports, though non-AC bridge ports and bridge features such as STP do not apply to these clones.
  - Known unicast to a device absent from the port table (such as a MAC learned on a VLAN device) is sent to tc as a partial-exclusion flood. Known unicast to an excluded port is dropped, and known unicast to any other port forwards as usual. A frame from a PE sharing a segment does not trigger remote MAC learning on this PE because the source host may be local on the shared segment.
  - The control plane builds `bd_es_port_map` from the BD's ACs for up to 32 devices and 8 segments per BD. The map holds 1,024 BDs by default (`settings.entries.headend_l2.capacity`). A BD whose ACs do not all share the same VLAN ID gets no table because tc clones keep the sending AC's tag rather than rewriting it; a BD without a table applies the verdict of its segment AC with the lowest `(ifindex, VLAN)` to the whole BD and logs a warning.
  - On the sending side, a flood peer configured with `bd-peer create --esi` is skipped when the ingress AC is on the same segment, declaring that all of that peer's BD ports belong to that segment. Because RT3 (IMET) carries no ESI, BGP-installed flood peers always receive copies and the receiver filters excluded ports.

![Two PEs receive a BUM frame. Only PE1 sends it to the shared CE on VLAN 100.](shared-segment.svg)

Here both PEs have converged in RFC 7432 mode and the sender is outside the segment.
RT3 supplies the two flood destinations.
With two candidates, VLAN 100 selects rank 0 (PE1).
On a second bridge domain with V = 101, PE2 would forward instead.

### DF election convergence (arrival order of RT4 and es create)

Vinbero records RT4 membership even before local attachment and elects only for an attached ESI.
An RT4 received before attachment counts when the wait expires.
The following limits apply independently to origin and next-hop tracking.

Membership tracking enforces limits so a flood of crafted RT4s cannot grow state without bound:

- Global limits: up to 32 member PEs per segment, and 256 segments and 8192 paths overall.
- Attached segments: segments attached to this PE are exempt from the global 256-segment and 8192-path caps and are limited only to 32 members and 8 paths per member across RDs and neighbors, without purging paths recorded before attachment. This prevents RT4s from unrelated segments from crowding out local election, while total attached segments are bounded by the 256 entries of `esi_map`.
- Replay after limit refusals: an RT4 refused at a limit is not retained. Once its segment is attached, the first read of `esi_map` that observes it (`es create` or the segment's next RT4) requests an EVPN replay to pull it in; election runs without it until that replay finishes. On an already attached segment, replay is requested when a withdraw frees a member slot or a path slot for a member at its limit, such as when a PE's old address is withdrawn after its new one was refused.
- `esi_peer_map` updates and cleanup: only members of attached segments are written to `esi_peer_map` for split-horizon, and `es delete` or detaching with `es create` removes them. An RT4 writes only its own segment's members plus any peers still waiting after an earlier failed write or removal across all segments, with failures retried under [Retrying failed writes](#retrying-failed-writes). A segment detached while the table is over the global limits is forgotten so repeated creation and deletion cannot grow the table indefinitely; recreating it replays its RT4s.

When graceful restart preserves a reusable entry, the hold rule depends on the election mode:

- In `rfc7432` mode the PE keeps its installed N and rank while collecting origins. The first EVPN End-of-RIB, the restart sweep or a segment replacement ends the hold. A ready segment can skip the configured DF wait if it stays attached in RFC mode with the same `local_pe_src_addr`. Entering RFC mode, reattaching or changing that address starts a new wait after a successful RT4 push. If link tracking withdraws RT4 during the hold, the PE clears its rank. It stays non-DF until the hold ends and the configured wait has elapsed since RT4 was advertised again.
- `legacy` mode (graceful restart with `pin_maps.enabled: true`): `esi_map` and `esi_peer_map` keep the previous run's DF and members until the first EVPN End-of-RIB from a peer, or until the restart sweep if none arrives. During the hold, retained members and the retained DF (unless it is the operator's recorded DF, which follows the normal operator DF rule) act as candidates alongside this PE and newly received RT4s, and retained members remain in `esi_peer_map`; a candidate whose RT4 arrives and is then withdrawn drops out. Ending the hold removes unrefreshed members and elects the DF from received RT4s; see [persistence.md](persistence.md#ethernet-segment). A cold start needs no hold because its DF is either the operator's setting or none, and none forwards just as self-DF does.

### Data plane responsibilities

After learning the source, XDP checks the destination MAC.
A gateway MAC enters IRB.
For a remote unicast, the FDB selects a peer and XDP encapsulates toward End.DT2U.
If that peer is missing, the kernel gets the frame.
For a local unicast, the bridge delivers it unless XDP serves the BD directly.
In that case XDP redirects to the learned port and drops a frame that would return to the ingress port.

A group address or FDB miss triggers [BUM forwarding](fdb_vrf.md#bum-forwarding) toward End.DT2M.
In tc mode, `vinbero_tc_ingress` encapsulates copies on the copy device.
XDP mode can replicate directly.
The sender applies split horizon before replication.
Before decap, the receiver uses the outer IPv6 source to check split horizon, then checks DF. It drops the frame if all ports are excluded. Otherwise, delivery after decap skips the ports in the exclusion mask.
For the interop test setups, see `examples/interop-clab/scenarios/evpn-2site` for RT2/RT3 and `evpn-multihoming` for RT4 DF and split-horizon.

## SRv6 MUP (mobile user plane)

### Overview

SRv6 MUP (RFC 9433, draft-mpmz-bess-mup-safi) is a service that maps mobile GTP-U sessions onto SRv6. In 5G, the segment between the gNB and the UPF (N3) runs over GTP-U; moving it onto SRv6 segments turns the core into a pure IPv6/SRv6 fabric and removes per-UE tunnel state from the intermediate core nodes.

There are three roles. The MUP Controller (MUP-C) distributes UE session state over BGP, the MUP Gateway (MUP-GW) interconnects with GTP-U on the access side, and the MUP Provider Edge (MUP-PE) delivers traffic to the DN on the data side. The AFI/SAFI pairs are 1/85 for IPv4 MUP and 2/85 for IPv6 MUP. As with L3VPN and EVPN, the RD makes routes unique, the RT decides VPN membership, and the SID travels in the Prefix-SID.

### Route types and directions

MUP splits roles by route type, and the route types pair up by direction.

- T1ST (session transformed type 1): a per-UE downlink session. It carries the UE prefix, TEID, QFI and gNB endpoint, and the MUP-PE consumes it.
- T2ST (session transformed type 2): an aggregate uplink session. It carries the endpoint and a variable-length TEID prefix, and the MUP-GW consumes it.
- ISD (interwork segment discovery): reachability of an interwork segment. The MUP-GW advertises it, and it is used to resolve the SID of T1ST. Some peers, including GoBGP v3.6 and v3.7, send the full address. GoBGP ignores extra octets after the prefix and sends only the octets needed for the prefix. Either form withdraws the same route, while a prefix shorter than its declared length is an error. GoBGP v3.6 and v3.7 cannot read the short form themselves: on receiving an ISD whose prefix is shorter than a whole address they disable MUP on the session, so keep such ISDs away from them with a policy. They also send the full address in a T1ST; when its UE prefix is shorter than a whole address, that form cannot be distinguished from the draft format and the TEID is misread, so configure such peers to send host prefixes.
- DSD (direct segment discovery): reachability of a direct segment, carrying the segment id of the MUP Extended Community. The MUP-PE advertises it, and it is used to resolve the SID of T2ST.

The pairs are T1ST + ISD for downlink and T2ST + DSD for uplink. T1ST carries the TEID as an exact value, while T2ST carries it as a variable-length prefix (`EndpointAddressLength` covers the endpoint and the significant bits of the TEID), so one route can aggregate a TEID range. That difference shapes the uplink data plane below.

A T1ST with TEID 0 is malformed.
Vinbero treats it as a withdrawal of the previous T1ST from the same path for that RD and UE prefix.
The TEID is outside the T1ST route key, so the withdrawal applies even if the previous TEID differed.
The same rule applies when GoBGP turns an update rejected by import policy into a withdrawal carrying the new TEID.
The SDK's MUP controller also ignores T1STs with TEID 0.

Vinbero tracks up to 1,024 ISDs, 1,024 DSDs, 4,096 T1STs and 4,096 T2STs.
IPv4 and IPv6 share each limit. If a table refuses a new key, Vinbero remembers the family of the refused route.
When a key leaves that table, Vinbero batches releases with EVPN RT1 retries and requests a replay of the affected families from the current loc-rib.
For example, removing an IPv4 ISD can trigger a replay of `mup_ipv6` if the table refused an IPv6 ISD.
A route withdrawn before replay stays absent. If a table fills up again and refuses a route during replay, the next capacity retry waits for another slot to open.
During a replay, Vinbero checks all sessions once after processing the ISD and DSD changes, even if reading the snapshot failed partway through.
A withdrawn T2ST frees its slot only after Vinbero removes its uplink entry.
`mup_uplink_v4_map` and `mup_uplink_v6_map` each hold 4,096 entries.

Vinbero keeps up to 32 paths per MUP route, one per peer and path ID.
It prefers paths without the `LLGR_STALE` community (RFC 9494), which marks paths retained under long-lived graceful restart.
It breaks ties by peer address and then path ID, regardless of arrival order.
The first path determines the T1ST/T2ST session or the ISD/DSD discovery route.

A withdrawal or a rejected update removes only the previous path from that source. A rejected update occurs in any of these cases:

- a T1ST with TEID 0
- an unusable gNB endpoint or an unusable discovery SID
- a session rejected by the RT filter below

If the session route's own Prefix-SID is unusable (such as `::`), Vinbero ignores it, resolves the SID only from ISD (T1ST) or DSD (T2ST) routes, and installs nothing while none matches.
If another path remains, Vinbero uses the best remaining path.
With two route reflectors, a withdrawal from one can therefore leave forwarding in place.
Vinbero removes the route when its last path disappears.
Paths outside the first 32 can return on a new advertisement or a replay of the local MUP routing table (Loc-RIB).

### Importing session routes

Vinbero checks the import RTs of T1ST and T2ST routes separately for `mup_ipv4` and `mup_ipv6`.
If several bindings match, the session goes to the VRF whose name comes first in lexical order.

A binding declares a family if it sets an import or export RT for that family.
Vinbero drops unmatched session paths only if a binding declares the family and `bgp.global.mup_default_allow` is off.
An export-only declaration can therefore block every session of that family if no binding imports it.
If no binding declares the family or `bgp.global.mup_default_allow` is on, unmatched sessions use global VRF 0.

ISD and DSD discovery routes bypass this filter because they resolve SIDs across VRFs.
Withdrawals also bypass it so that previously accepted paths can be removed.

### SID resolution (segment discovery)

L3VPN and EVPN carry the service SID in the route's own Prefix-SID, whereas MUP also lets session routes resolve their SID from segment discovery routes under RFC 9433 §3. The controller distributes only session state, and each gateway or PE looks up the SID in the other side's discovery routes.

- T1ST → ISD: the interwork SID is resolved by longest match against the ISD prefixes containing the gNB endpoint. Among ISDs of the same prefix length, a fresh route wins over one marked `LLGR_STALE` under RFC 9494 §4.4, followed by the lowest SID; a stale ISD of a longer prefix still wins over a fresh one of a shorter prefix because they are distinct routes. A T1ST whose gNB endpoint is the unspecified address or fails to parse installs no downlink and, like a withdraw, removes the session it replaces on the same path.
- T2ST → DSD: the direct SID is resolved from the DSD with the same segment id, preferring a fresh route over one marked `LLGR_STALE` and breaking ties by lowest SID.
  - A segment id is the Direct Segment Identifier of the MUP Extended Community in any of its three formats under draft-ietf-bess-mup-safi-01 §3.2: 2-octet AS, IPv4 address, or 4-octet AS. Two segment ids match only when both the sub-type and all six value octets match (§3.3.12), since the sub-type defines the format. DSDs and T2STs advertised by Vinbero use the 2-octet AS format only.
  - The MUP projection of the Go control-plane SDK (`sdk/go/cplane/mup`) reads all three formats and matches on sub-type and six octets via `DirectSegment.SubType`, `High` and `Low`. It differs from the applier in three cases: it accepts a 2-octet AS identifier of `0:0` as a valid segment (which the applier cannot distinguish from a missing identifier), and it rejects routes carrying two Direct Segment Identifiers or another MUP Extended Community sub-type such as Interwork Segment, whereas the applier takes the first Direct Segment Identifier and ignores the rest.
- Fallback: session routes may also carry their own Prefix-SID, which serves as a fallback when discovery cannot resolve one.

Resolution stays within the same VPN. Membership is decided by RT, as with L3VPN: a discovery route is a resolution candidate only when its RT list and the session route's RT list share at least one RT. The RD is a key that makes routes unique per advertiser rather than a VPN boundary, so resolution works even when routes of the same VPN arrive with different RDs in a cross-vendor setup. Routes of another VPN cannot steal the SID of other sessions by advertising a more specific prefix or the same segment id as long as their RTs do not overlap.

BGP does not guarantee arrival order, so when a discovery route arrives later, every session of the matching type is resolved again and deferred sessions are installed; when a discovery route is withdrawn, dependent sessions are removed. Resolution is deterministic: when ISD longest matches tie on length or DSD segment ids collide, the lowest SID wins so map iteration order never flaps the data plane.

### Wire format of advertisements

When advertising an ISD or DSD, the Prefix-SID carries both the SID and its endpoint behavior.

- ISD behavior: carries End.M.GTP4.E or End.M.GTP6.E. When a T1ST carries its own SID, it likewise carries End.M.GTP4.E or End.M.GTP6.E matching the family of the gNB endpoint (not the UE prefix), because some receivers check the behavior to decide whether downlink composition is possible.
- DSD behavior: carries the End.DT4, End.DT6 or End.DT46 of the SID function covering the SID by longest match. Without a matching SID function, the DSD carries End.DT4 or End.DT6 matching the family of its address and logs a warning naming the SID. A SID from a REPLACE-C-SID locator carries the REPLACE-C-SID flavor of that behavior under RFC 9800, just like a VPN route.
- SID Structure sub-sub-TLV (RFC 9252): when the SID belongs to a registered locator, Vinbero derives and attaches the SID Structure from that locator's layout so receivers tracking next hops by locator block do not treat the SID as unreachable. When several locator prefixes contain the SID, the structure comes from the allocating locator, or from the longest-matching locator if no allocation was recorded; it is omitted if no locator contains the SID.

SID Structure derivation and automatic re-advertisement follow these rules:

- ISD function and argument lengths: these come from the End.M.GTP4.E or End.M.GTP6.E function executing the SID rather than the locator, because the argument starts at `args_offset`, which may differ from the locator's function length. Vinbero looks up the longest-matching SID function, takes the locator block and node lengths from the locator, sets the function length to `args_offset * 8` minus the locator length, and sets the argument length to 72 for End.M.GTP4.E (IPv4 DA and Args.Mob.Session) or 40 for End.M.GTP6.E for Args.Mob.Session. For example, with a `32/16/16/64` locator and an End.M.GTP4.E `args_offset` of 7, the ISD advertises `32/16/8/72`.
- ISD fallback and warning: if no matching SID function exists, if its behavior differs from what the ISD expects (End.M.GTP4.E for an IPv4 prefix, End.M.GTP6.E for an IPv6 prefix), if the function length is 0 or less (receivers deriving argument offsets from SID Structure reject function length 0), or if the argument extends past 128 bits, the ISD falls back to the locator-derived structure and logs a warning naming the SID.
- T1ST, T2ST and DSD structure: T1ST and T2ST use the locator-derived structure. A DSD uses the same argument length rule as an operator VPN advertisement, remaining 0 unless the matching REPLACE-CSID service prefix is installed.
- Automatic re-advertisement triggers: when `sid create`, `sid delete`, `sid flush`, or `sid hold release` (`SidFunctionService`) modifies SID functions, when the SID hold sweep ends a hold (a held address hides shorter covering SID functions), or when `locator create` / `locator delete` modifies locators, Vinbero re-derives affected `mup create` and `bgp advertise-mup` ISDs and DSDs whose SID falls within the changed prefix and re-advertises any whose structure or behavior changed. A route restored after restart before its SID function is recreated (with `settings.pin_maps.enabled: false`) starts with the locator-derived structure and updates once the SID function is created. Routes untouched by the changed prefix are skipped. SID functions installed by other components, such as cplane plugins or VRF auto-advertise, do not trigger this; re-advertise affected routes manually with `mup update` or `bgp advertise-mup`.

The NLRI framing of T1ST differs between versions of draft-mpmz-bess-mup-safi. Vinbero decodes both the `-03` form with a source and the `-01` form without one, and sends advertisements without a source in the `-01` form (23 bytes with the trailing `SourceAddressLength` omitted) for interop with peers that speak only `-01`.

### Data plane responsibilities

The lookup keys are asymmetric between downlink and uplink, matching the information each session route carries.

- downlink (T1ST): for the UE prefix, the MUP-PE combines Args.Mob.Session (gNB, TEID, QFI) into the interwork SID and applies H.Encaps. On the receiving MUP-GW, End.M.GTP4.E reads gNB, TEID and QFI from the SID destination at run time and sends GTP-U to the gNB. Because the SID carries the session information, End.M.GTP4.E only needs to be set up once, independent of sessions. GTP6 works the same way: Args.Mob.Session carries only the TEID and QFI, and the gNB's IPv6 address comes from the aux settings on the End.M.GTP6.E side.
- uplink (T2ST): the MUP-GW dispatches in two stages. First, an H.M.GTP4.D_TEID gate placed on the endpoint marks GTP-U for translation; then a longest-match lookup of the GTP-U TEID in `mup_uplink_v4_map` (LPM) encapsulates toward the direct SID. T2ST carries the TEID as a variable-length prefix, so the map is an LPM rather than an exact HASH. On the receiving MUP-PE, End.DT4 delivers to the DN by the inner IP. GTP6 works the same way with H.M.GTP6.D_TEID and `mup_uplink_v6_map`.

The position where downlink writes the arguments (`args_offset`, in bytes from the start of the SID) is derived from the SID Structure that arrived with the interwork SID. When resolved through an ISD, the ISD's SID Structure and endpoint behavior are used; when falling back to the T1ST's own Prefix-SID, the T1ST's are used.

If the gNB endpoint is IPv4, the session is treated as GTP4 with 9 bytes of arguments (the gNB's IPv4 address followed by Args.Mob.Session) and a maximum offset of 7; if it is IPv6, it is treated as GTP6 with 5 bytes of Args.Mob.Session and a maximum offset of 11. The offset is the sum of the locator block, locator node and function lengths converted to bytes. Because some gateways omit the argument length, 0 is accepted: GTP4 `32/16/8/72` and `32/16/8/0` both yield offset 7, and GTP6 `32/16/16/64` yields offset 8. Without a SID Structure the offset defaults to 7, which operators keep aligned with the `args_offset` of End.M.GTP4.E / End.M.GTP6.E on the receiving side. In the following cases, the session's downlink is not installed, and any headend installed by an earlier advertisement is removed:

- the endpoint behavior is neither 0 (not signaled) nor Opaque (`0xFFFF`), and does not match the gNB's family (End.M.GTP4.E for IPv4, End.M.GTP6.E for IPv6)
- the SID Structure signals transposition, both locator block and locator node lengths are 0, or the function length is 0
- the function does not end on a byte boundary or exceeds the maximum offset above
- the argument length is nonzero and shorter than the arguments

Even when the ISD chosen by longest match is rejected, resolution does not switch to a shorter ISD or to the T1ST's own SID. Each time an ISD advertisement is received, the derived offset and its basis (the SID Structure lengths or the default of 7 without a SID Structure) are logged as one info line, `MUP ISD downlink args offset`; on rejection, the reason is logged as a warning once per advertisement. Even when a re-advertisement changes only the SID Structure, the downlink is recomposed with the new offset and reinstalled. This check follows the same rules as the SDK's `mup.ArgsOffset`.

Uplink state can be separated per VRF. It works as follows:

1. Declare an ingress access circuit (`{interface, VLAN}`) on the VRF with `vinbero vrf ac-add`. The VRF gets a `vrf_id` allocated by `vrf.Manager`.
2. The ingress front door looks up `ingress_vrf_map` by `{ifindex, vlan}` and puts the `vrf_id` in `tailcall_ctx.vrf_id`.
3. The F-TEID entries of T2STs whose import RT matched are installed with that `vrf_id` in the key, so several VRFs can use the same N3 endpoint address space and TEID space without colliding.
4. A gate is a headend entry too, so it is looked up in the ingress VRF. Gates are therefore placed in the session's VRF and reference-counted per `{VRF, endpoint}`; the same endpoint in a different VRF is a different gate.
5. The T1ST downlink is written into the session's VRF, keyed by `{VRF, UE prefix}`; attach the DN side through an AC of that VRF.

If the ingress VRF lacks the gate or the session, GTP-U passes through unchanged.
Vinbero does not look in another VRF.
The AC and BGP binding refer to the same VRF by name, but changing the binding leaves ingress classification intact.
The `examples/interop-clab/scenarios/mup-2site-multivrf` scenario separates two VPNs with identical `{endpoint, TEID}` pairs by ingress interface.

After an RT change or unbind, Vinbero applies the same import rules to existing sessions.
Removing the last declaration of a family moves unmatched sessions to the global VRF.
If a declaration remains and `bgp.global.mup_default_allow` is off, Vinbero removes sessions with no matching path.
Replaying the MUP Loc-RIB lets a later binding import routes already received.
When a session moves to a free entry, Vinbero normally writes the new entry before removing the old one.
If the session took over an entry at restart and has yet to rewrite it, Vinbero removes that entry first.

Several RDs can carry the same session, for example when two controllers advertise the same UE. The data plane key holds no RD, so only one of those sessions is installed:

| entry | key |
|---|---|
| T1ST downlink | `{VRF, UE prefix}` |
| T2ST uplink | `{VRF, endpoint, TEID, TEID prefix length}`; TEID bits past the prefix length do not count |
| owner of either entry | local AS number and session RD |

Two sessions with the same RD can also share a key, for example when their TEIDs differ only beyond the prefix length.
The first session installed normally keeps the entry.
A competing session waits, and a waiting T2ST holds no gate reference.
Vinbero logs the wait and a change of owner at info level.
Waiting does not count as a failed write.

A session is stale when all its remaining paths carry `LLGR_STALE`; otherwise it is fresh.
A stale session yields the entry to a fresh session with the same key if the fresh session can resolve its SID and has a usable outer source address.
The original session does not reclaim the entry just by becoming fresh again.

When a session is withdrawn, loses SID resolution, changes VRF or loses import eligibility, Vinbero immediately checks the other sessions for that key.
It gives the free entry to the first session it can install, in this order.

1. An installed session moving from another VRF comes before waiting sessions.
2. Within each group, fresh sessions come before stale ones.
3. To break ties, Vinbero compares the eight bytes of the RD (type, administrator, assigned number) under RFC 4364 §4.2.
   For example, `65100:2` precedes `65100:10` regardless of arrival order.
   Ties within one RD go by UE prefix text for T1ST or TEID for T2ST.

When a binding change moves several sessions, Vinbero checks sessions staying in their VRF first.
It then moves sessions with a free destination entry one at a time in the order above.
If the destination remains occupied, the moving session releases its old entry and waits.
In a cycle of moves, the holder of the first session's destination releases that entry and joins the wait.
To install again it needs a usable outer source, which a GTP4 downlink can obtain by embedding an IPv4 address as described below.
Vinbero retries failed writes and removals, so a failure can change which session gets the entry.

During graceful restart, an entry retained from the previous run reserves its key for its owner.
If several sessions of that owner share the key, the first replayed session that can write the entry takes it.
At the restart sweep, a replayed session with the same owner, key and VRF can take over the entry if its SID resolves.
It can do so even while waiting for a write to succeed or a source locator to become available.
The retained entry keeps forwarding until rewritten or removed.
The sweep removes unclaimed entries.
If removal fails, a T1ST of another RD waits for the retry. A T2ST of another RD tries to write the entry and logs a failed write until the removal succeeds.

For GTP4 downlink, the outer IPv6 source also carries the outer IPv4 source of the GTP-U under RFC 9433 §6.6. To enable the embedding:

1. Set `mup_gtp4_source_prefix` to an IPv6 prefix of `/96` or shorter on the binding whose `rd` matches the session's RD.
   The import RT may select a different VRF.
   If no binding or more than one binding has that RD, Vinbero silently disables embedding for that RD.
2. On the receiving MUP-GW, set `--gtp-v4-src-position` in `vinbero sid create` for End.M.GTP4.E to the prefix length in bits.
   BGP does not signal this position.
   For a fixed IPv4 source, use `--gtp-v4-src-addr` instead.

The address embedded after the prefix (the anchor) is chosen in this order:

1. The T1ST's Source Address, when it is an IPv4 global unicast address: draft-ietf-bess-mup-safi-01 makes the Source Address the source of the SRv6 header (§3.3.9), and for an IPv4 source §3.1.5.3 allows an implementation to build the IPv6 address from a configured prefix, as specified for the Source Address TLV.
2. Otherwise, consider T2STs with the same RD, an IPv4 endpoint and a TEID prefix covering the downlink TEID.
   Choose the longest matching TEID prefix.
   For equal lengths, prefer a fresh T2ST, then the lowest IPv4 address.
3. Without an anchor, use the source derived from the locator.

In 5G the gNB assigns the downlink TEID and the UPF assigns the uplink TEID.
To get the UPF's N3 address from a T2ST, the controller must advertise T2ST prefixes that cover the downlink TEIDs.
A T2ST with an unspecified endpoint (`0.0.0.0` or `::`) is logged and ignored for both uplink and anchor selection.
GTP6 always uses the locator-derived source.

A withdrawn T2ST stops supplying an anchor immediately, even if removing its uplink takes retries.
When a T2ST appears, disappears or changes freshness, Vinbero checks only the UE prefixes whose anchor address changes and the sessions competing for those prefixes.
A more specific anchor shields its downlinks from a change to a shorter prefix.
An unchanged T2ST refresh triggers no downlink checks.

Without a configured source prefix, the downlink uses the locator-derived source.
Changing the binding makes Vinbero update the installed downlinks of that RD to use the new prefix or return to the locator-derived source.

On the egress side, End.M.GTP4.E and End.M.GTP6.E accept, besides encap with an SRH, single-SID packets in the reduced encap that omits the SRH (RFC 8986 §4.1.1), for interop with senders that use H.Encaps reduced.

End.M.GTP6.E also works as the penultimate SID under RFC 9433 §6.5:

- Segments Left 1: GTP-U goes to the gNB in `SRH[0]`, whether the SRH includes the SID or omits it in a reduced SRH, so one SID serves any number of gNBs. The SID still requires `dst_addr`, which can be any address when used exclusively in this mode.
- Segments Left 0 or reduced encap: GTP-U goes to the SID's `dst_addr`. This Vinbero-specific form serves one gNB per SID and is what Vinbero's T1ST downlink emits using H.Encaps with the interwork SID as its only segment.
- Invalid Segments Left: packets with Segments Left 2 or more on End.M.GTP6.E, and packets with nonzero Segments Left on End.M.GTP4.E (the final SID under RFC 9433 §6.6, which reads the gNB from the arguments), are dropped and counted in `SRH_INVALID_DROP`.

The GTP-U/IPv6 that End.M.GTP6.E sends carries a UDP checksum of zero, which RFC 6935 and RFC 6936 allow for tunnels, so the gNB must accept zero-checksum UDP over IPv6: a plain Linux UDP socket drops it unless the `UDP_NO_CHECK6_RX` socket option is set. The checksum is not computed because it covers the whole inner packet. End.M.GTP4.E sends a zero checksum too, which UDP over IPv4 allows to any receiver.

On the ingress side, H.M.GTP4.D and H.M.GTP4.D_TEID convert only GTP-U/IPv4 packets that are not fragmented. An IPv4 fragment (More Fragments set or a nonzero Fragment Offset) goes to the kernel as it arrived: the first fragment holds only part of the inner packet, and a later one starts with bytes of the inner packet, which the UE chooses and can make look like a UDP and GTP-U header with any TEID. Keep the N3 MTU large enough that the gNB does not fragment GTP-U: the inner MTU plus 36 bytes (IPv4, UDP and GTP-U headers), or at least 44 with the PDU Session Container, plus extra bytes if the container carries optional fields. Over IPv6 a fragment carries a Fragment header, so H.M.GTP6.D does not parse it either.

These GTP-U conversions have four limits:

- H.M.GTP4.D does not embed the IPv4 source of the GTP-U packet (the gNB's address) into the outer IPv6 source; it uses the headend entry's `src_addr` instead. An End.M.GTP4.E reading the IPv4 source from the outer source (`gtp_v4_src_position`) would therefore receive bytes from `src_addr`, so configure the static `gtp_v4_src_addr`.
- A packet with a PDU Session Container followed by a second extension header (such as handover forwarding carrying a PDCP PDU number) is dropped and counted in `GTP_DROP`, because only the first extension header is read.
- End.M.GTP4.E and End.M.GTP6.E derive the T-PDU length from the frame length, so Ethernet padding is included in the outer IPv4 total length or IPv6 payload length, UDP length, and GTP-U length.
- End.M.GTP6.D converts an SRH of up to 160 bytes (9 segments and at most 8 bytes of TLVs); a longer SRH, including a full 10 segments, does not fit in the per-CPU `scratch_map`. Such a packet goes to the kernel unchanged with GTP-U still inside, or is dropped (`SEGMENTS_LEFT_DROP`) when the kernel would send it back where it came from.

For the interop test setup see `examples/interop-clab/scenarios/mup-2site`. It emulates MUP-C, MUP-GW, MUP-PE, a gNB and a DN; the controller advertises T1ST/T2ST without SIDs, each gateway/PE advertises ISD/DSD with SIDs, and the test verifies that GTP-U ⇄ SRv6 works in both directions through resolution alone. It also asserts that the downlink outer source embeds the UPF anchor with the per-VRF prefix, and that the TEID and QFI of the downlink GTP-U reaching the gNB equal the T1ST's values.

For IPv4, the GW looks up the F-TEID of a GTP-U packet from the gNB.
The direct SID takes the packet to End.DT4 on the PE for delivery to the data network.
An F-TEID miss passes the packet to the kernel.
For the UE prefix the PE encapsulates toward End.M.GTP4.E on the GW, which uses the session arguments to send GTP-U to the gNB.

```mermaid
sequenceDiagram
    participant G as MUP-GW
    participant P as MUP-PE
    G->>P: direct SID (End.DT4)
    P->>G: interwork SID (GTP4.E)
```

## Advertising direction

Besides receiving routes and SR Policies, Vinbero can advertise them. It can advertise local customer prefixes as VPN routes with a service SID, and locally defined SR Policies over SAFI 73. Advertised SR Policies are managed by `{distinguisher, color, endpoint}`, withdrawn with the same key, and carry route targets or `NO_ADVERTISE`; see [Intended headends](#intended-headends-route-targets-and-no_advertise). MUP can be advertised as well: MUP-C sends T1ST and T2ST, and MUP-GW and MUP-PE each send their own ISD and DSD.

Route management, withdrawal, and producer ownership follow these rules:

- NLRI withdrawal and producer ownership: every route this node originates, in any family, is withdrawn by its NLRI, which GoBGP locates without walking its RIB. The owner can withdraw the route even if GoBGP has already removed it. A route advertised by one producer cannot be taken over by another producer under a different key; that advertisement is rejected with an error.
- MUP route key management: keys by route type are `{RD, prefix}` for ISD, `{RD, address}` for DSD, `{RD, prefix}` for T1ST, and `{RD, endpoint, TEID, TEID prefix length}` for T2ST.
  - A T1ST's TEID is not part of its key, so advertising a new TEID for a prefix replaces the earlier route, and delete or withdraw ignores the TEID. A T1ST's RQI is stored with the route and shown by `vinbero --json mup list`, but is not advertised because the T1ST NLRI has no RQI field, so receiving PEs see 0.
  - A T2ST's TEID has its bits past the TEID prefix length cleared because the NLRI does not carry them, so two TEIDs differing only beyond the prefix length represent one route. If no T2ST matches a delete or withdraw key, Vinbero compares the unmasked TEID against stored TEIDs for the same RD and endpoint; a match at another TEID prefix length returns an error naming that length, and otherwise the call succeeds. Passing a full TEID with `--teid-len` omitted for a route created with a shorter length does not match, returning success while leaving the route intact, so pass the TEID and `--teid-len` as shown by `vinbero --json mup list`. This also applies to retries: if two T2STs share RD, endpoint and TEID with different lengths, repeating a successful delete returns an error while the other route remains.
- Automatic MUP route target tracking: a MUP route created without route targets (`mup create` and `bgp advertise-mup`) is advertised with the export RTs of the VRF binding matching its RD for that family (`mup_ipv4` / `mup_ipv6`), or with no route targets if zero or multiple bindings share that RD. When binding creation, RT changes, RD changes, or unbinds alter those export RTs, matching routes of that RD are re-advertised with the new RTs; routes that fail to re-advertise log a warning and keep their old RTs until the next binding change, route update, or restart. Explicit route targets on a route do not track the binding. `vinbero mup list` shows the TEID length, RQI, route targets and whether they come from a binding for each `MupService` route.
  With `--json`, these fields are `teid_len`, `rqi`, `route_targets` and `route_targets_derived`.
  To keep tracking binding RTs, pass the derived flag back through `MupUpdate` or omit `--route-targets` on `vinbero mup update`.
- EVPN producer separation: EVPN routes originated by this node have two writers, EVPN auto-advertise (`vinbero:export`) and the `bgp advertise-evpn-*` RPCs (`vinbero:operator`), separated by producer name just like VPN routes. Both can send RT1 through RT5. Automatic RT1 requires `--auto-esi-routes`. While one producer owns an EVPN key, the session refuses the other's advertisement and logs a warning if the other attempts to withdraw it.
  - An operator cannot withdraw a VPN, unicast or EVPN key owned by auto-advertise or a plugin; the RPC reports the owner in a per-key error even if GoBGP has already withdrawn the path. A withdraw succeeds when it removes the operator's own record or when nobody owns the key.
  - `bgp withdraw` accepts `evpn` and `mup_ipv4` / `mup_ipv6` keys, but leaves saved records behind: an EVPN route from `bgp advertise-evpn-*` comes back at the next startup, and MUP routes are never removed, with missing keys returning success and existing keys failing as owned by another producer. Use the matching `bgp withdraw-evpn-*` or `mup delete` instead.
  - Auto-advertise retries a refused RT2 on each pass and logs the refusal once per MAC, so it advertises automatically once the operator withdraws theirs. Re-advertising an RT3 or RT4 under the same key (`{RD, Ethernet Tag}` or `{RD, ESI}`) with a different next hop (the originating router IP in the NLRI) withdraws the old route before installing the replacement.
  - When GoBGP withdraws a local RT2 itself upon receiving a remote RT2 for the same MAC with another ESI and a higher MAC Mobility sequence number (RFC 7432 §15), the exporter's subsequent withdraw still succeeds, allowing auto-advertise to clear its state and re-advertise if the MAC is learned again.

## graceful restart

With `settings.graceful_restart.enabled` turned on, `vinberod` exchanges BGP Graceful Restart (RFC 4724) on each session and keeps forwarding during a restart for the graceful restart families. The default covers eight built-in families (`vpnv4`, `vpnv6`, `evpn`, `sr_policy_ipv6`, `mup_ipv4`, `mup_ipv6`, `ipv4_unicast`, `ipv6_unicast`) and any configured opaque families, unless `settings.graceful_restart.families` specifies a list. Include `ls` explicitly for BGP-LS. `settings.pin_maps.enabled: true` is required because forwarding state (headend entries, ECMP groups, EVPN entries, SIDs) stays in pinned maps. The data plane side is covered in [persistence.md](persistence.md#graceful-restart). This section describes VPNv4, VPNv6, IPv6 unicast and EVPN.

- Capability: each neighbor receives the Restart Time (`restart_time_sec`) and a per-family tuple for every graceful restart family configured on that neighbor. The peer deletes routes of other families as usual when the session closes.
- Long-lived graceful restart (LLGR): lets a peer that keeps forwarding during a restart (the helper) retain paths beyond the ordinary Restart Time under RFC 9494. Enable both `settings.graceful_restart.enabled` and `settings.graceful_restart.long_lived.enabled`. `settings.graceful_restart.long_lived.families` can restrict LLGR to a subset of the graceful restart families; naming a family outside the graceful restart list is an error.
  - `settings.graceful_restart.restart_time_sec` sets the Restart Time (1 to 4095 seconds, default 120), and `settings.graceful_restart.long_lived.restart_time_sec` sets the advertised Long-lived Stale Time from 1 to 16777215 seconds with a default of 3600. See [configuration.md](configuration.md#settingsgraceful_restart).
  - Only families that negotiated LLGR receive the extra retention time. When Restart Time expires, the helper withdraws paths marked `NO_LLGR` and may keep the remaining stale paths up to the advertised Long-lived Stale Time.
  - Vinbero prefers a usable fresh path over one marked `LLGR_STALE` for the same route, and treats any path carrying both `LLGR_STALE` and `NO_LLGR` as withdrawn.
- Stop (this node is the restarting speaker): auto-advertise does not withdraw routes, and sessions close without sending a NOTIFICATION. When the TCP connection closes, the helper marks this node's routes as stale and can keep using them for forwarding while it waits for the session to return. A crash closes TCP and has the same effect. Sessions that did not negotiate graceful restart receive a NOTIFICATION (Cease) as usual.
- Start: if the previous run's maps remain, OPEN sets the Restart State bit and each family's Forwarding State bit. GoBGP defers route selection and advertisement until it receives End-of-RIB from every neighbor or `restart_time_sec` elapses, then advertises its routes and End-of-RIB so the helper deletes unrefreshed stale routes.
  - Dynamic neighbors: a neighbor accepted through a `bgp.dynamic_neighbors` range is treated like a configured neighbor. If it connects within the eligibility window below, its OPEN carries both bits, and while the restart is active GoBGP waits for its End-of-RIB before advertising any family not yet sent to a session. A range neighbor that reconnects within that window is not waited for a second time so a flapping peer cannot stall advertisements. The deletion sweep for previous-run entries does not wait for range neighbors; see [persistence.md](persistence.md#graceful-restart).
  - Restart eligibility window: based on current configuration, a neighbor participates in the restart only within `hold_time_sec + restart_time_sec` after startup, plus `long_lived.restart_time_sec` when LLGR is enabled. A peer notices the dropped session within one Hold Time and retains routes for one Restart Time afterward, so nothing remains after that window. Within the window, OPEN carries both bits even after restart completion; neighbors connecting later (a delayed unnumbered link or late dynamic neighbor) get neither bit and are not waited for. Neighbors added at runtime via `vinbero bgp peer add` never participate. Families already advertised to any session also stop waiting for other neighbors so withdrawals are not delayed or dropped.
  - Startup route population and listen order: so routes from bindings using a plugin `endpoint_behavior` enter BGP before End-of-RIB, registered XDP plugins reload early at startup ([persistence.md](persistence.md#plugin-registration)) and plugins are restored before adding neighbors, waiting up to 5 seconds for their first declaration; otherwise End-of-RIB goes out first and forwarding briefly drops. Likewise, VRF and underlay auto-advertise (waiting up to 5 seconds and logging a warning if incomplete) and EVPN auto-advertise (RT3 and bridge FDB RT2s for startup bridge domains, plus Ethernet Segment routes restored from `state.json`) populate BGP before neighbors are added. TCP listening (`bgp.global.listen_port`) starts only after all neighbors are added, even without graceful restart: listening earlier lets GoBGP accept and immediately close connections from unadded neighbors, causing FRR to wait about 30 seconds before reconnecting and risking `restart_time_sec` expiry.
  - Caution for `passive: true` neighbors: this node never initiates connections to a `passive: true` neighbor after restart, relying on the peer to connect. Some helpers do not initiate connections while waiting for Restart Time; FRR 10.2.1 stops its connect timer in `PEER_STATUS_NSF_WAIT`, as seen in [`bgp_timer_set` in bgpd/bgp_fsm.c, `case Active`](https://github.com/FRRouting/frr/blob/frr-10.2.1/bgpd/bgp_fsm.c#L358-L379). That delays reconnection until Restart Time expires, letting the previous-run sweep delete entries before routes return. Put `passive` on the peer side when using graceful restart. When graceful restart is enabled, `vinberod` logs a startup warning for each passive neighbor (including via `peer_group`) whose effective families include a graceful restart family and for each configured or runtime dynamic neighbor range whose `peer_group` negotiates graceful restart.
- Received routes: entries written by the previous applier stay in place at startup rather than being deleted. As routes arrive on new sessions, matching entries are overwritten in place; once every neighbor sends End-of-RIB or `restart_time_sec` elapses after startup finishes, unrefreshed entries are deleted. For EVPN, re-received routes overwrite their FDB entry in place and their bd_peer at the same index; see [persistence.md](persistence.md#evpn-entries-under-graceful-restart). Neighbors are added only after the demux subscribes so GoBGP cannot deliver a cached End-of-RIB ahead of the routes preceding it.
- As a helper during ordinary graceful restart, Vinbero waits up to the advertised Restart Time for the session to return and can keep forwarding on the peer's paths while it waits.
  A restart alone does not give these paths lower preference.
  When the session returns, GoBGP stops the restart timer and keeps stale paths only for families with the Forwarding State bit set.
  When upgrading from v0.2.1, note that a returning peer with a different Router ID or ASN ends GR and LLGR as soon as the session reaches Established. GoBGP withdraws the old stale paths at that point.
  At End-of-RIB for each family, GoBGP withdraws any paths in that family that it did not receive again.
  If the session drops again before End-of-RIB arrives for that family, GoBGP first removes the paths still stale from the previous restart, even with Restart Time left (RFC 4724 Section 4.2).
  This also happens when only one side connects.
  Paths received again on the new session can go stale in turn.
  FRR acts as a helper by default.
  - Simultaneous connection collision: if both sides connect simultaneously on peer recovery and the peer's incoming connection arrives after this node's outbound session is established, GoBGP holds the incoming connection for up to 5 seconds. If the peer closes it within that window, GoBGP treats it as a connection collision (RFC 4271 Section 6.8) and preserves the session and stale routes; otherwise GoBGP assumes the peer restarted before the old TCP drop was detected (RFC 4724 Section 4.2), switches to the new connection, and deletes remaining stale routes from the earlier restart.

Before a second planned restart, check on each peer that it has received the expected routes again.
The session can reach Established while advertisements are still pending.
On a Vinbero peer, check `vinbero_bgp_gr_active` at `/metrics` for that neighbor and each family.
Wait until it returns to 0, since the received path count can include stale paths during recovery.
Then run `vinbero --json bgp peer get --neighbor <address>` with the restarting node's address and compare `received` in each entry of `family_counts` with the count before the restart.
Check individual routes that matter for forwarding, for example the BGP candidates in `vinbero sr-policy list`.

If a neighbor does not come up, its End-of-RIB is awaited until `restart_time_sec`. Meanwhile, advertising new routes to other neighbors is delayed while peers keep the previous routes. A neighbor with `admin_down: true` opens no session and is awaited neither before advertising nor before sweeping unrefreshed entries; if enabled within the eligibility window above, it joins the restart from then on like a newly added neighbor, without blocking the sweep.

## GoBGP MRT dumps

When rotating MRT dumps, the GoBGP fork used by Vinbero applies the Go time layout only to the last component of `mrt-dump.config.file-name`. For example, in `/var/log/bgp-20261225/20060102.dump`, the directory name `bgp-20261225` stays unchanged. A table dump without rotation also keeps the file name as written. This setting belongs to `gobgpd`. `vinberod` does not expose it.

## Future BGP SRv6 services

This document is the home for SRv6 over BGP, so services added later belong here too. Every service builds on the same mental model: distinguishing and installing by RD and RT, steering with color and SR Policy, and MUP's resolution through segment discovery. When adding a new service, cover at the same level of detail as the VPNv4/v6, EVPN and MUP sections what it distinguishes by RD and RT, what it binds to a service SID, and how Vinbero divides the work to install it.

## Referenced RFCs

| Specification | Scope |
|---|---|
| RFC 4724 | Graceful Restart Mechanism for BGP: restarting speaker and helper, End-of-RIB, Restart State and Forwarding State bits |
| RFC 9252 | BGP-based SRv6 services: L3VPN service SID and transposition, §6 EVPN and Local Bias, §8 steering |
| RFC 9256 | SR Policy architecture: candidate paths, §2.9 active path selection, protocol-origin |
| RFC 9830 | Advertising SR Policies in BGP: SAFI 73 NLRI, Tunnel Encap, Segment Type B |
| RFC 9012 | Tunnel Encapsulation attribute: §4.3 Color Extended Community |
| RFC 8986 | SRv6 Network Programming: End, End.DT4, End.DT6, End.DT2U, End.DT2M, H.Encaps |
| RFC 9831 | SR Policy segment type extensions: Types C to K, where any list containing one is not used |
| RFC 7432 | BGP MPLS-Based Ethernet VPN: EVPN route types RT2, RT3 and RT4 |
| RFC 8584 | EVPN default DF election: algorithm 0 used in `rfc7432` mode |
| RFC 9433 | SRv6 Mobile User Plane: End.M.GTP4.E, End.DT4, Args.Mob.Session and other GTP behaviors, §6.6 IPv4 source address embedding |
| draft-mpmz-bess-mup-safi | Signaling MUP routes (ISD, DSD, T1ST, T2ST) with BGP MUP SAFI (85) |
| draft-ietf-dmm-srv6-mobile-uplane and related drafts | SRv6 MUP architecture |
