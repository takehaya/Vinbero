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
- service SID: in SRv6 L3VPN, the VRF on the egress PE is identified by a service SID (End.DT4/DT6). The ingress PE encapsulates toward the service SID, and the egress PE decapsulates and hands the packet to the VRF.

## How VPNv4/v6 is built

Vinbero has an in-process BGP speaker, and PEs exchange VPNv4/VPNv6 routes with each other. L3VPN is mostly a matter of how one received VPN route is distinguished and how it is turned into data plane state.

### Distinguishing and installing received routes

A received VPN route is interpreted in this order.

1. Distinguish by RD. Prefixes can overlap in the shared BGP table, so the NLRI is held as the pair `RD:prefix`. With different RDs, the same prefix coexists as separate routes without colliding. The RD does not decide membership, so this step does not choose the VRF to import into.
2. Decide import by RT. A route is imported only when its RT matches the import RT of some registered VRF. Otherwise it is discarded. This RT check is what separates routes per customer.
3. Install as an encap toward the service SID. An imported route carries an SRv6 service SID (End.DT4/DT6). Vinbero turns it into one forwarding instruction, "encapsulate packets for this prefix toward the service SID", and places it in the data plane as a headend encap entry.

The RD makes routes unique and identifies withdrawals, and RT alone chooses the destination VRF. With this split, prefixes can overlap while routes stay separated per customer.

```mermaid
flowchart LR
    R["Received VPN route<br/>RD 65000:100<br/>10.2.0.0/24<br/>RT 65000:200<br/>service SID S"]
    Q{"RT matches the VRF's<br/>import RT?"}
    INST["install:<br/>10.2.0.0/24 → encap to S<br/>(headend entry)"]
    DROP["discard"]
    R --> Q
    Q -->|match| INST
    Q -->|no match| DROP
```

### Writing RD and RT

RD and RT are both written as `administrator:number`. The syntax is the same in the config, the API and the CNI network configuration.

| Form | Example | Wire type | Number range |
|---|---|---|---|
| AS number 65535 or lower | `65000:100` | 2-octet AS | 0 to 4294967295 |
| AS number 65536 or higher | `70000:100` | 4-octet AS | 0 to 65535 |
| Dotted AS number (RFC 5396) | `1.4464:100` | 4-octet AS | 0 to 65535 |
| IPv4 address | `192.0.2.1:100` | IPv4 address | 0 to 65535 |

A value outside its range is rejected as an error instead of being truncated. If `bgp.vrf_bindings` in the config holds an invalid value, vinberod stops at startup, and the API rejects the request, because an import RT that matches no route still counts as the binding declaring that family, so every route of that family would be dropped. Binding RTs also reject extra zeros such as `65000:01`. The RD, and RTs written outside a binding (route advertisement and plugin grants), are read with extra zeros dropped from the AS number and the number. An extra zero in an IPv4 address (`192.00.2.1`) is an error everywhere. The dotted form is accepted as input, but a binding keeps it in decimal form. `1.4464:100` and `70000:100` are the same value, and listings show both as `70000:100`. The RD and RT of received routes are shown in the same form, and import RTs are compared with them in this form.

The exception is a value that puts an AS of 65535 or lower in the 4-octet AS type. On the wire it is a different value from `65000:100` (2-octet AS type), so it is shown as `0.65000:100` to tell them apart. To import routes from a peer that sends such a value, write the import RT in this form too.

In a route policy, an `ext_community` defined set entry and the value of an `ext_community` action are written as `rt:` or `soo:` followed by a value in the forms above, for example `rt:70000:100`. GoBGP treats a set entry and a `remove` value as a regular expression and compares it with the text it prints a value in, which writes a 4-octet AS dotted (`1.4464:100`). An entry that names one value in the forms above therefore matches that value only: vinbero passes GoBGP the text of that value, anchored and with its dots escaped. `rt:70000:100` and `rt:1.4464:100` match the same route target, and the dot of `rt:1.1:200` does not match `101:200`. Any other entry is a regular expression and goes to GoBGP unchanged, compared with that text. In a regular expression, write a 4-octet AS dotted and escape the dot (`rt:^1\.4464:.*$`). An entry that is only a number (`rt:70000`) is GoBGP's 32-bit community form, read as a 2-octet AS and a number (`1:4464`). An entry that has the shape of one value but is not a valid one stays a regular expression, in which a dot matches any character (`rt:1.2.3:100` matches `10203:100`). The API rejects an entry or a `remove` value that has no dot and can match no value: digits and one colon that are not a valid value, such as a number out of range (`rt:70000:70000`) or an extra zero (`rt:065000:1`), and a bare number that does not fit 32 bits (`rt:4294967296`). If the config file or `state.json` holds such an entry, vinberod loads it as written and logs one warning per set or policy when it starts. An `add` or `replace` value names a value instead of matching text, so extra zeros in it are dropped, as in other RTs written outside a binding. Listings show entries as written. An earlier vinberod refuses an `add` or `replace` value with an AS above 65535 in decimal (`rt:70000:100`) and does not start from a `state.json` that holds one, and there a set entry `rt:70000:100` matches nothing again. Before going back to such a version, write these values in the dotted form (`rt:1.4464:100`).

An `ext_community` action with `remove` removes only matching transitive extended communities. Non-transitive communities such as the route origin validation state stay on the route.

### Implementation in Vinbero

Vinbero builds this distinguishing and installing out of the following components.

- BGP speaker: by default, gobgp running in-process. gobgp exchanges VPNv4/VPNv6 with peers and passes received routes to the route handler. The BGP speaker is a replaceable interface, and gobgp is its default implementation.
- route handler (applier): extracts the RD, prefix, service SID, RT and next hop of each received route.
- VRF-to-RT mapping: each VRF's RTs are registered beforehand through the config or RPC and kept in a map keyed by VRF name. Bindings registered over RPC are also saved in the state file, and on restart they are restored before BGP sessions start ([persistence.md](persistence.md#vrf-bgp-bindings)). A binding can hold RTs and an import/export direction per family (vpnv4 / vpnv6 / evpn / mup_ipv4 / mup_ipv6). The applier checks a route's RTs against the import RTs of that family and drops routes that match none of them.
- encap entry generation: a matching route becomes an H.Encaps headend entry (segments = [service SID]) and is written into the eBPF LPM trie keyed by {vrf_id, prefix} (the headend map) under the vrf_id of every VRF whose import RT matched. If several VRFs import one route, it goes into each of them. Each destination has one ECMP group per {VRF, family, prefix}, and only paths from different PEs (RDs) that go into the same VRF share a group. RT alone decides the VRF; the RD only tells paths apart. While no binding declares the family with RTs, the default is allow and routes are written to vrf_id 0 (the global VRF). An RT of either direction counts as a declaration, so a binding that only exports vpnv4 also ends the default for vpnv4, and if no binding imports that family, every received route of it is dropped. Writes carry an owner tag so that a later withdraw removes exactly the routes of that owner. A withdraw carries no RT, so the applier records which VRFs it installed each path into and removes the path from all of them. The data plane looks up only entries of the VRF that the ingress AC classified, so attach the tenant CE through an access circuit of that VRF ([vrf.md](vrf.md#bindings-without-access-circuits)).
- encap source: the outer source IPv6 address is taken from the prefix of the configured local locator. Locators registered with `vinbero locator create` are also saved in the state file and restored on restart before bindings are applied and BGP sessions start, so `bgp.global.source_locator` and a binding's `default_locator` resolve for the first route that arrives and the first auto-advertise ([persistence.md](persistence.md#locator)). The service SIDs of auto-advertise (End.DT4 / DT6 / DT2 / DT2M) are saved in `service_sids` in the state file and reused across restarts with the same VRF / bridge domain and locator ([persistence.md](persistence.md#auto-advertise-service-sids)).

A BGP UPDATE implicitly replaces all attributes, so when a re-advertisement of a tracked NLRI arrives with unusable content, the applier removes the route just as it would for a withdraw. A re-advertisement whose service SID is no longer usable (empty, including values rejected as invalid by decode-time validation, or an address no remote PE can be reached at: `::`, loopback, link-local, multicast or IPv4-mapped) is skipped after the applier removes the L3VPN headend entry, the EVPN RT2 FDB / bd_peer, the RT3 flood bd_peer, the per-EVI A-D aliasing contribution, or the MUP ISD/DSD path received from that neighbor (the sessions are resolved again when the path the discovery uses changes, and the discovery itself goes with its last path). For EVPN RT1/RT2/RT3, a re-advertisement replaces only the earlier route received from the same neighbor. It replaces that route even when the next hop differs, and if routes from other neighbors exist, the applier switches to one of them (see "When EVPN routes arrive from several neighbors" below). MUP routes are handled in the same way (see "Route types and directions" under SRv6 MUP). Removal on a re-advertisement whose RT no longer matches any import filter applies to the route types that have a filter: L3VPN, EVPN RT2/RT3 and per-EVI A-D (bridge-domain binding mismatch), and MUP session routes (T1ST/T2ST). MUP discovery routes (ISD/DSD) deliberately bypass the import-RT filter for cross-VRF resolution, so an RT mismatch never removes them.

```mermaid
flowchart LR
    PEER["BGP peer"]
    subgraph VB["Vinbero (control plane)"]
        SPK["BGP speaker<br/>(default: gobgp, in-process)"]
        APP["route handler (applier)"]
        VRFRT["VRF↔RT map<br/>VRF name → import/export RT"]
        LOC["locator<br/>encap source prefix"]
    end
    HM["headend map<br/>eBPF LPM trie ({vrf_id, prefix} key)<br/>+ owner tag"]
    XDP["XDP data plane<br/>H.Encaps / decap"]

    PEER -->|VPNv4/v6 UPDATE| SPK
    SPK -->|received route| APP
    APP <-->|RT match| VRFRT
    LOC -->|encap source| APP
    APP -->|write encap entry| HM
    HM -->|lookup| XDP
```

The advertising direction uses the same BGP speaker and sends local prefixes out as routes with a service SID. Receiving and advertising share the same data model.

In the XDP data plane, the receiving side looks up a headend entry and applies H.Encaps, and the egress side decapsulates by service SID (End.DT4/DT6) and hands the packet to the VRF's table. BGP decides what to install, and XDP executes it fast.

### Re-evaluation when bindings or locators change

Whether a received route is imported is decided once, when the route arrives. gobgp's watch does not resend the same route, so when the inputs to that decision change later, the applier fetches the received VPN routes in gobgp's loc-rib again and re-evaluates them. The result is the same as if the routes had just arrived, so both imports and removals happen.

- Binding changes: a family with no binding that holds vpnv4 / vpnv6 RTs of either direction imports every received route (default-allow). When creating, updating or deleting a binding, or adding or removing RTs or families, changes the import decision for that family, the routes are re-evaluated. More import RTs bring in routes that were dropped before. Fewer RTs or bindings remove from the data plane the routes that no VRF imports any more. The first binding ends default-allow, and routes that were in the global VRF move to the VRFs that import them. Changes that alter which VRF imports an RT, and not only whether it is imported, are re-evaluated too, for example adding an RT that another VRF already imports or moving an RT to another VRF. Routes leave the VRFs that no longer import them and enter the VRFs that now do. Changes that leave the decision as it was, such as binding again with the same content, are not re-evaluated. Changes to the MUP families (mup_ipv4 / mup_ipv6) re-evaluate the MUP loc-rib in the same way. Changes to the EVPN family re-evaluate the EVPN loc-rib, and remove the entries installed by RT2s, RT3s and per-EVI Ethernet A-D routes that no VRF's bridge domain takes any more. A bridge detach re-evaluates it too ([vrf.md](vrf.md#bridge-facet)). Adding an EVPN import RT to a VRF with a bridge facet reapplies the EVPN loc-rib to the receive path in the same way. The re-evaluation is asynchronous, and the RPC does not wait for the removal to finish. Right after an import RT is removed, routes can stay in that VRF for a while, until the retry described below removes them.
- Registering the source locator: the source of headend entries comes from the locator named by `bgp.global.source_locator`, so routes that arrive while this locator is missing cannot be written even when they are imported, except GTP4 T1STs whose source is embedded through `mup_gtp4_source_prefix` (a warning is logged once per prefix for L3VPN and once per session for MUP). Registering this locator with `vinbero locator create` writes them within that RPC. This covers the tracked L3VPN routes and the MUP session routes (T1ST/T2ST); for EVPN, the applier then fetches the loc-rib again and writes the routes. If writing a route fails, the failure is logged, the locator registration still succeeds, and the retry described below takes over.
- Registering the source locator again with a different prefix: entries already written get their source rewritten to the new prefix within the registration RPC as well. Peers do not need to resend routes. This covers the L3VPN ECMP groups and triggers, the EVPN RT2 (unicast) and RT3 (BUM) bd_peers, the EVPN aliasing groups and ES peers, and MUP T1ST and T2ST. EVPN bd_peers are rewritten at the same index, so FDB entries and BUM flood slots stay the same. MUP T2ST gates hold no source, so they are not rewritten. Rewriting an ECMP group resets its liveness bitmap, but the prober carries over the down state it had at the moment of re-registration. Entries whose rewrite fails are rewritten by the retry described below; until then, bd_peers keep the old source and aliasing segments fall back to per-PE forwarding. bd_peer rewrites are batched per bridge domain, and the BUM flood state is rebuilt only once for that BD. A bd_peer_reverse_map entry only holds an index and an ESI keyed by the remote PE's source and does not depend on the local source, so it is not rewritten. Registering again with the same prefix rewrites nothing. GTP4 T1ST entries that embed a per-VRF source through `mup_gtp4_source_prefix` do not use the locator, so they keep that source. Headend entries that a plugin declared without src_addr keep the source they had when declared and do not change until the plugin declares them again.
- Deleting the source locator: entries already written keep forwarding with the source they hold. A warning is logged once on deletion. New entries, meaning the first write for an arriving route, are not written until the locator is registered again; GTP4 T1STs with an embedded source do not wait. Changes to entries already written do not wait and are written with the source the entry holds. A GTP4 T1ST whose embed goes away meanwhile is written with the locator address it last saw, or, if it never saw one, with the source it holds. Members that leave an ECMP or aliasing group are removed at once, and MUP SID re-resolution and MACs newly learned behind an already written PE are applied as usual. Aliasing segments with no recorded source fall back to per-PE forwarding. Entries whose routes are gone are removed even without a locator.

> Take care when you reduce bindings. When `vinbero vrf-bgp unbind`, `vrf-bgp rt remove`, `vrf-bgp family remove` or a similar command leaves no binding with vpnv4 / vpnv6 RTs, that family returns to default-allow and every received route enters the data plane. The result is the same as starting a node with no binding. vinberod logs a warning once when this happens. EVPN L3 routes do the same when the last binding with EVPN RTs goes ([Installing received L3 routes](#installing-received-l3-routes-rt5--rt2-host-routes)). If you only want to remove one tenant's routes, keep a binding with the import RTs of the tenants that stay instead of deleting the last binding.

Re-evaluation after a binding change runs asynchronously in a goroutine separate from the RPC, and the RPC does not wait for it to finish. The binding manager detects each binding change once, whichever path made it, so a change that a later change reverted is still re-evaluated. Requests that arrive during a run are merged into the next run. Routes dropped by re-evaluation, and by the loc-rib re-fetches described below, are logged as a count on one line, not route by route: VPN and EVPN RT5 routes no VRF imports on one line, EVPN RT1, RT2 and RT3 routes no bridge domain imports on another.

#### Retrying failed writes

When a write to or removal from the data plane fails during a re-fetch, a locator registration or the processing of received routes, the same goroutine retries it (unicast kernel routes are retried by a separate goroutine). A retry does only what the failure needs.

- When writing or removing state the applier tracks fails (L3VPN ECMP groups, MUP sessions, EVPN bd_peer rewrites and aliasing segments, the Ethernet Segment members in esi_peer_map, SR Policy entries in sr_policy_map), only the step that rewrites the tracked state runs again. The loc-rib is not read again. Failures during received-route processing also land here, and so does the removal of the previous run's VPN triggers and ECMP groups that the graceful restart sweep could not delete, and of the previous run's ECMP groups that a start without graceful restart could not delete.
  - A write or removal that keeps failing the same way is logged at error level once for its entry (an L3VPN prefix, an SR Policy, a MUP session, a MUP uplink that could not be removed): at the first failure, and again when its error changes or after the entry was written. The retries in between log it at debug level, and each retry that still fails logs one line with the number of writes still failing.
  - The MUP uplinks this daemon owns that could not be removed (left by a previous run, or by a session that moved to another VRF) are removed again by this step, and when a VRF binding changes, not on each received MUP route or each control-plane plugin batch.
- When a kernel write or removal fails for an IPv6 unicast prefix, the prefix becomes pending rewrite and is rewritten by a step that rewrites only the unicast kernel routes. The same goes for the first write of a prefix that has no route in the kernel yet, and for the write after a plugin that claimed the route lets it go. At rewrite time, if some peer advertises a route, that route is written; if no peer does, the route is removed. A prefix stays pending until a write or removal succeeds, or, for a prefix written over a less preferred route after a transient failure (see [When IPv6 unicast routes arrive from several peers](#when-ipv6-unicast-routes-arrive-from-several-peers)), until the more preferred routes are written or fail in a way that is not retried.
  - While a route cannot be written, an earlier route in the kernel is kept. gobgp does not resend unchanged routes, so deleting it could leave an advertised prefix without a route. Routes that the previous run left behind through graceful restart also stay, for the prefixes received again, until they can be written.
  - The retry count, the interval and the 5 minutes after retries stop are counted separately from the other families. A route whose next hop is unreachable can keep failing as long as the peer advertises it, and counting it together with the rest would leave the L3VPN, MUP and EVPN retries stopped too. Binding changes and locator registration do not rewrite unicast routes.
  - Failed rewrites are not logged per prefix. Each run logs one error line with the number of failures and the last failure.
- For EVPN RT2 and RT3, a failure to install, switch over or remove is redone within the step that rewrites the tracked state, because gobgp does not send the next update. A bd_peer that could not be removed keeps its index reserved, and if a route with the same SID arrives again, the bd_peer is rewritten and reused. An RT2 behind a PE whose bd_peer is written already writes it again only when it changes what the bd_peer carries (the source, the encapsulation mode, the ESI or the remote PE's source), or when an earlier write of it failed: each write takes a dozen map operations under the lock that every writer of bd_peers shares. A bd_peer whose write failed is also written again by the step that rewrites the tracked state, so it does not wait for another RT2. That step writes the bd_peer and its `bd_peer_l2_ext_map` entry. The `bd_peer_reverse_map` entry is written by the settlement of the PE's entry, so neither waits for the other to finish. Both take the source from the current source locator, so a bd_peer whose rewrite for a moved locator failed is not written with the old source again. A failed write may have removed the bd_peer, and with it the `bd_peer_reverse_map` entry that pointed at it, so that entry is written again too.
- If the loc-rib cannot be read, the whole re-fetch runs again.

The retry interval starts at 1 second and doubles up to a maximum of 30 seconds. Each failure gets up to 6 retries (after 1, 2, 4, 8, 16 and 30 seconds, about 1 minute in total), and a write or removal that failed during received-route processing is redone once, without waiting, before those. If it still fails, one error line logs the number of writes still failing and retrying pauses. This keeps failures that waiting cannot fix, such as a bridge domain whose flood list is at its limit, an entry owned by another owner or a full map, from making the applier read the loc-rib over and over. A new request (a binding change or a locator registration) runs at once without waiting for the retry delay, takes the pending retry along with it, and starts the count and the interval over. Requests caused by a failed write during received-route processing do not start the count over. While retries continue, such a request joins the next retry, and the delay and the count carry on. After retries stop, requests caused by failures are not run at once for 5 minutes, so that a write that keeps failing does not restart the retries on every received-route update. If failures of tracked state remain, or a new one happens within those 5 minutes, the step that rewrites the tracked state is retried when the 5 minutes are up. Entries that no later update will reach, such as withdrawn routes, are removed again at this point. A binding change or a locator registration triggers a retry without waiting for the 5 minutes (except for unicast kernel routes).

When an L3VPN ECMP group or trigger is deleted while some L3VPN prefix (EVPN RT5 included) is waiting after a write that found a map full, the step that rewrites the tracked state runs at once. This way a prefix that could not be written because `ecmp_group_map` was full is written as soon as space frees up. Prefixes waiting for the source locator to be registered, prefixes whose entries cannot be built and prefixes whose write failed for another reason, such as a trigger refused because another owner holds the entry (an `hv4 create` for the same VRF and prefix), cannot be written even when space frees up, so they do not count as waiting. The retries above still retry them. When the last route of a prefix whose trigger another owner held all along is withdrawn, its group is removed and the other owner's entry is left as it is. Groups are deleted by the withdraw of a prefix's last route and by the graceful restart sweep. A failed deletion triggers the same step, because some entries may already have been deleted before the failure. For the same entry after it was written, though, this happens only once, on the first failure. When the deletion failed because another owner holds the entry, nothing was deleted, so the step does not run. And when the failure happens inside the step that rewrites the tracked state, that step's own retry takes over. Likewise, when routes were dropped at the tracking limit ([ecmp.md](ecmp.md#l3vpn-path-aggregation)) or at the limit of the EVPN RT5 GW-IP resolution table and a withdraw or similar frees a slot (at the destination limit, room for all the dropped routes or for 64 of them, or 10 seconds after the withdraw, see [ecmp.md](ecmp.md#l3vpn-path-aggregation)), the applier fetches the loc-rib of that family again at once (`vpnv4` / `vpnv6` for L3VPN, `evpn` for EVPN RT5). Dropped routes are not recorded, so without the re-fetch they would never be imported, even while they are still advertised. The GW-IP resolution table holds the RT5s with a gateway IP (up to 4096) and up to 8192 paths of RT2s with a usable L3 SID that some VRF imports. RT2s whose IP no RT5 names are kept while there is room, so that an RT5 that arrives later finds its gateway at once. When the table is full, an RT2 whose IP an RT5 names takes the place of one whose IP none names, and the RT2 that loses its place, or one whose IP none names that arrives at a full table, is dropped without a re-fetch: the host RT2s of a large fabric do not re-fetch the loc-rib at each host withdraw. An RT5 that starts to wait for the IP of an RT2 dropped this way (for any gateway IP, after more than 8192 such IPs) fetches the EVPN loc-rib again. An RT2 whose IP an RT5 names is refused only when every path in the table is of that kind, and is re-fetched once there is room again: after a withdraw, or after the RT5s that named the IP of another path stop naming it. A refusal of an RT5 or of such an RT2 is logged once, until there is room. While retries continue, the next retry runs without waiting for the delay, and the count carries on. Even within the 5 minutes after retries stop, the step that rewrites the tracked state runs once, and if it fails, the 5 minutes start over from then. The loc-rib re-fetch starts its count from zero, the same as a request from a binding change. If retries still stop because the loc-rib cannot be read, that family is fetched again when the 5 minutes are up.

### When IPv6 unicast routes arrive from several peers

IPv6 unicast routes go into the kernel FIB. Routes are remembered per peer (per path with ADD-PATH), and one of them is chosen and written per prefix. Routes from several peers are not combined into multipath.

- The choice goes by lowest peer address first and, within the same peer, lowest ADD-PATH path id first. Arrival order does not matter. LOCAL_PREF, AS_PATH and MED are not considered.
- If the kernel rejects the next hop of the chosen route, the next route is tried. When the next route is written, a warning is logged. When the write over a route preferred to the one written failed in a way that can pass (a full socket buffer, a shortage of kernel memory, an interrupted or timed-out request, or a busy kernel), the prefix also stays pending rewrite over the route written, and the step that rewrites the unicast kernel routes tries the preferred routes again, because no change of the kernel's routes would. Other errors are not retried, as with a rejected next hop. While a write of such a prefix ends over the same route with the same errors, the warning is not logged again, and the error line of that step shows the last error.
- When the route in use is withdrawn, the prefix switches to one of the remaining routes. The kernel route is deleted only when the last route is withdrawn. If the most preferred route is still in use after a withdraw, nothing is written to the kernel (a prefix pending rewrite is rewritten).
- When a plugin claims one of the routes, the other peers' routes for the same prefix stop reaching the applier as well, and the kernel route is deleted. When the claimed route goes away, one of the remaining routes is chosen and written again.

### Unicast next hops and kernel routes

The kernel accepts as the gateway of a route only an address on a directly connected network. When the BGP next hop lies behind another route, such as the loopback of an iBGP peer behind a router, vinberod resolves it: it looks the next hop up in the main table without vinberod's own routes (protocol `bgp`, metric 986), and writes the route over the gateway and interface of the route it finds, or over all of them as a multipath route when that route has several. So a route never resolves over itself or over another BGP route that resolves over it.

- The route found is the most specific one and, among the routes of its prefix, the one with the lowest metric, as the kernel chooses. A next hop is not resolved over the default route, over a route that does not forward (blackhole, unreachable, prohibit and the like), over a route with an encapsulation or an `onlink` next hop, or over a route over a nexthop object whose next hops the kernel does not spell out (`net.ipv4.nexthop_compat_mode` set to 0); a multipath route counts as such while one of its next hops is. Routes with a source prefix or a TOS and next hops that the kernel marks dead are not used. Link-local, zoned and IPv4-mapped next hops are not resolved.
- A next hop on a directly connected network is the gateway as before, so a route that the kernel took before is written as before.
- While a next hop does not resolve, it goes to the kernel as before, and the kernel refuses it. The prefix goes over another peer's route meanwhile if one can be written, and otherwise becomes pending rewrite; it is written once the next hop resolves. A route written before stays meanwhile.
- vinberod keeps a copy of the main table of a family (IPv4 or IPv6) only while it holds a path whose next hop of that family can be resolved (one that is not link-local, zoned or IPv4-mapped), and drops it five minutes after the last such path is gone, so that a session that comes back meanwhile does not have the table listed again. The copy takes about 230 bytes of memory per route of that family in the main table (about 220 MiB for a million routes), and the family is listed once when the copy starts. The first routes that arrive before that listing is done are written as if their next hops did not resolve, and are written again after it. The kernel refusing such a route then is not logged as an error and does not start the retries of pending prefixes; the routes written after the listing share one log line, and a route the kernel still refuses then is logged with its prefix and retried like any other prefix pending rewrite. A prefix that went over a less preferred path meanwhile gets its warning then, if the kernel still refuses the path it prefers. When the write over another path it prefers failed in a way that can pass, it gets the warning at once and stays pending rewrite as described in [When IPv6 unicast routes arrive from several peers](#when-ipv6-unicast-routes-arrive-from-several-peers).
- The copy follows the route events of the main table. When the routes to a network change, only the prefixes whose next hop in that network resolves to other gateways now are written again. When an interface that the copy has routes through is set up or down, gains or loses its carrier, or is deleted, the family is listed again, and once more a second later; while the copy still has a route through an interface set down or deleted, it is listed each second for up to ten seconds, since the kernel removes or revives such routes without a report. A listing during which a route of the main table is removed, vinberod's own included, is made again, after waits that grow from one to 30 seconds while removals go on, since the kernel's dump can then skip another route; under steady churn a family is listed again every 30 seconds. The kernel also removes without a report the IPv4 routes through an interface that loses its last IPv4 address, marks dead the next hops of a multipath route through it, and revives those, again without a report, when an IPv4 address is added to the interface; on some kernel versions it also removes the IPv4 routes whose preferred source was a deleted address. IPv6 routes stay when the addresses of an interface are deleted. So the IPv4 family is listed again, and once more a second later, when an IPv4 address is deleted that is the preferred source of a route of the copy, other than the kernel's own route to the address's network, which the kernel removes with a report, or is deleted before the copy is first filled; when an IPv4 address is deleted from an interface that the copy has routes through and the interface has no IPv4 address left (a burst of deletions is looked up once per interface, so removing a VIP from an uplink that keeps its own address lists nothing); when an IPv4 address is added to an interface that the copy has a dead next hop through; and when one is added to an interface after such a deletion, before the lookup or within ten seconds after a lookup found it still had an address, since the address found may be the one added. In each case, during a listing, the routes added meanwhile count too. An IPv4 route through an interface that lost an IPv4 address, taken into the copy within ten seconds after, has it listed again too, as after an interface is set down, unless the lookup found an address left and none was added since. A refresh of an address's lifetime, as a DHCP client makes, is reported like an addition and lists the family in the cases above as well. The deletion of another address, such as one on an interface of a VRF, whose routes are in another table, lists nothing, and the deletions that arrive during a listing are taken by one listing. Routes the kernel removes without a report because a nexthop object is deleted stay in the copy until they are replaced or the family is listed again. When a program replaces (`ip route replace`) a route by one over a nexthop object that a later route of the same prefix and metric already goes over (for IPv4, one that differs from it only in a route metric such as the MTU), the kernel replaces the first route of that metric but the copy the route over the object, until the family is listed again. A listing of IPv6 can leave out a route that the kernel still has: when a prefix has, at one metric, ECMP routes over gateways and another route added between the first of them and the next, such as a route on link, the kernel's dump skips that route, and from that listing on the copy lacks it, until an event of that route or a listing after the ECMP routes are gone; a next hop in that prefix is then resolved over the ECMP routes instead of being the gateway itself.
- `ip route show proto bgp metric 986` (`ip -6` for IPv6) shows the resolved gateways, not the BGP next hop. The log line `unicast route installed` has both.

When an interface goes down, the kernel deletes the routes through it. If the BGP session continues over another interface, the peer does not resend the routes, so while BGP is enabled vinberod watches the main table for changes and rewrites them. This also covers `ipv6_unicast` received from neighbors added or updated at run time through `BgpPeerService`.

- When a vinberod route (protocol `bgp`, metric 986) disappears from the kernel, it is rewritten at once. If another peer's route has a reachable next hop, the prefix switches to that route. If none can be written, the prefix becomes pending rewrite. The same happens when another program deleted the route. Deletions of BGP routes with a different metric are ignored.
- When a route without a gateway, such as the connected route created when an address is added, is added to the main table (whatever its protocol), the prefixes whose next hop falls inside it and whose preferred route is missing from the kernel are written. This happens at once, even during the 5-minute wait. Prefixes that had switched to another route return to the preferred one.
- When monitoring is interrupted (by a receive buffer overflow or the like) and then resumes, every prefix is compared with the kernel routes and the missing ones are written. When the monitoring that keeps a copy of the main table is interrupted, that family is listed again, and only the prefixes behind the networks whose routes differ are looked at.
- With `net.ipv6.route.skip_notify_on_dev_down` set to 1, the kernel does not report routes it deleted because an interface went down; for IPv4 routes it never does. A prefix whose next hop is the gateway then does not switch to another peer's route, and is rewritten when its network becomes directly connected again. A prefix whose next hop was resolved switches when the listing after the interface went down shows that its next hop no longer resolves, and is rewritten when the network of a gateway it was written over becomes directly connected again, or when a listing changes what its next hop resolves to.
- When only the carrier drops, the kernel does not delete routes. With `ignore_routes_with_linkdown` set, a next hop resolved over a route through that interface resolves over the next route that the kernel uses.
- If a route that the previous run left behind through graceful restart disappears before the peer resends its routes, it is not written until they are resent.

### Carrying the service SID (transposition)

A service SID may arrive with the transposition of RFC 9252 §4, in which part of the SID is transposed into the MPLS label field. Vinbero itself does not transpose and advertises label 0 with the 128-bit SID as it is. On receipt, Vinbero undoes the transposition and assembles the full SID before installing it. This way the ingress side encapsulates toward the correct full SID whatever allocation the egress PE uses for its service SIDs.

The transposed bits go into the high-order bits of the label field. The width of the label field depends on the route type (RFC 9252 §3.2.1, §5, §6).

- VPNv4 / VPNv6: the 20-bit label in the NLRI.
- EVPN: the whole 24-bit field. RT2 (Label1 for the L2 Service TLV, Label2 for the L3 Service TLV), per-EVI RT1 and RT5 use the MPLS Label in the NLRI, RT3 uses the label of the PMSI Tunnel attribute, and per-ES RT1 uses the label of the ESI Label extended community.

A SID whose transposition length exceeds this width, or whose transposition starts inside the locator (block and node), is invalid and is not used. Transposition covers the function or the argument, and for EVPN a transposition that rewrote part of the locator would also change the source the receiver derives. On routes with no label field (MUP and opaque NLRIs, RT3 without a PMSI Tunnel attribute, per-ES RT1 without an ESI Label, and the L3 Service TLV of RT2 without Label2), a SID that signals transposition is invalid, because there is no place to carry the transposed bits and the SID cannot be assembled (RFC 9252 §7). For an EVPN SID whose SID Structure has no locator length, the check treats the locator as /48, the same as when deriving the source. Only MUP ISDs keep the SID and the SID Structure as received. They are kept to stop the fallback to a shorter ISD (see below) and are not used to install sessions.

When the Prefix-SID attribute holds more than one Service TLV of the route's type (L3 for VPN, MUP, EVPN RT5 and the RT2 L3 SID; L2 for the other EVPN routes), only the first one is examined (RFC 9252 §7). If the first TLV has no usable SID, the SIDs of later TLVs are not used and the route is treated as having no SID. The endpoint behavior and custom Sub-Sub-TLVs are also taken from the same Information Sub-TLV as the SID.

When Vinbero does not know the endpoint behavior of a SID that has an argument (a nonzero argument length in the SID Structure), it does not use the SID (RFC 9252 §3.2.1), since it cannot tell where the argument goes or what it means. The applier treats such a route like a route with no SID and removes what the same route installed before. The known behaviors are Vinbero's own behaviors (the codepoints plugins cannot claim) and the NEXT-CSID service behaviors uDX6 (0x003C) through uDT2M (0x0044) that a uSID PE advertises, which the applier handles like End.DX6 through End.DT2M; routes with a behavior that a plugin claimed, which may be one of the latter, go to the plugin and never reach the applier. The L3 Service SID of an IRB RT2 has a behavior of its own, which does not decide where the route goes; a codepoint a plugin claimed is unknown to the applier there. A claim made or released later takes effect on such a SID only when the route is delivered again (a re-advertisement or an EVPN replay). Vinbero sends to such a SID with the argument bits it was advertised with and does not put an ESI filtering argument into them: its own split horizon is Local Bias (see below), and a remote PE of a shared Ethernet Segment that filters by that argument instead gets none from Vinbero. Behavior 0 (not signaled) and Opaque (0xFFFF) only hide the behavior, so this rule does not apply to them. A SID without an argument is used as before, even when its behavior is unknown. The rule does not apply to the SIDs of MUP ISDs and of T1ST itself: deriving the position of the downlink argument already rejects behaviors other than End.M.GTP4.E / End.M.GTP6.E (and 0 and Opaque), and a rejected ISD also stops the fallback to a shorter ISD (see below).

### Advertisement and withdrawal

In the other direction, Vinbero can advertise local customer prefixes as VPN routes with a service SID. An advertised route is identified by the tuple of family, prefix and RD, and a withdrawal uses the same identification. VPNv4 and VPNv6 differ only in family and use the same mechanism.

VPN routes and IPv6 unicast routes are validated before they are handed to BGP. A route that fails validation is not advertised, and the RPC returns an error for that route alone.

- The family of a VPN route is `vpnv4` or `vpnv6`, nothing else.
- The prefix is written in the same address family as the family: IPv4 for VPNv4, IPv6 for VPNv6 and IPv6 unicast. IPv4-mapped notation such as `::ffff:10.0.0.0/120` is not accepted. The NLRI carries no information about the address family, so a mismatched prefix is read by the peer as a different prefix, or the UPDATE fails to parse and the session drops. The prefix in a withdrawal key is validated the same way and rejected on a mismatch.
- The service SID attached to a route is a global-scope IPv6 unicast address. IPv4, IPv4-mapped notation, `::`, loopback, link-local and multicast are not accepted. A zone does not go on the wire, so it is stripped before the check. The SIDs of MUP routes and opaque-family routes get the same check.
- For the next hop, only values the receiver would not accept are rejected: empty, multicast, IPv4 addresses in `0.0.0.0/8` other than `0.0.0.0` and in `240.0.0.0/4` (the receiver drops the route as having an invalid next hop), and `::` with a zone and `::ffff:0.0.0.0` (GoBGP does not replace these with the session address and sends them as the unspecified address). IPv4-mapped notation is checked as an IPv4 address, and a zone is stripped before the check because it does not go on the wire. IPv4, loopback and link-local next hops are accepted. GoBGP replaces `::` and `0.0.0.0` with the local address of each session. MUP routes get the same check. The next hops of auto-advertise, `MupService` and SR Policy stay limited to global-scope IPv6 unicast addresses, as before. The next hop of an EVPN route given by `bgp advertise-evpn-*` or a plugin must be IPv6, not IPv4-mapped and not `::`; a loopback, link-local or multicast one, which peers cannot send to, is advertised as given, and vinberod logs a warning at most once per route type and address.
- An EVPN RT5 (`vinbero bgp advertise-evpn-prefix`) with both a non-zero ESI and a GW IP address is refused. Each names the overlay index the prefix resolves through; RFC 9136 §3.2 forbids both being non-zero at the same time and has the receiver treat such a route as a withdraw. A received RT5 that carries both is handed to the data plane and the plugins as a withdraw: Vinbero takes back the route the same peer sent earlier for the same NLRI (with ADD-PATH, the same path) and logs one warning per route. The route stays in the GoBGP RIB, so if it is the best path it is still advertised to other peers. A prefix in IPv4-mapped notation (`::ffff:10.0.0.0/120` and the like) is refused as for VPNv6: it would go out as an IPv6 prefix, and a Vinbero receiver, which reads the address as IPv4, finds the length too long and reads no prefix. A prefix that masking would turn into a plain IPv6 one (`::ffff:10.0.0.1/0` becomes `::/0`) is checked in the form given. A withdraw keyed by a mapped prefix only clears a record an earlier version saved and the start did not advertise; it does not touch a BGP route, and is refused when there is no such record. Manual RT5 routes saved by an earlier version that are now refused are not advertised at start: vinberod logs a warning and keeps them in the state file.

Advertisement works per VRF. auto-advertise watches the kernel table of the binding's VRF and sends routes with that VRF's RD, its export RTs and its End.DT4/DT6 SID. When two VRFs hold the same prefix, different RDs keep them separate routes in the advertisement, and the receiver puts them into separate VRFs by RT. If two VRFs get the same RD, routes for the same prefix merge into one in BGP, so use a different RD for each VRF.

On a REPLACE-CSID locator, the exporter installs the service prefix before advertising a route and withdraws the route before removing the prefix. This applies to VPNv4 and VPNv6, EVPN RT5, both SIDs of a symmetric IRB RT2, and the End.DT2U and End.DT2M SIDs of RT2 and RT3. The prefix length is LBL + LNL + FL. The advertised argument length is 128 minus that sum, as required for compression by [RFC 9800 Section 6.1](https://www.rfc-editor.org/rfc/rfc9800.html#section-6.1). NEXT-CSID and classic services keep their /128 entries and zero argument length.

Operator advertisements do not install the service. Create the matching End.DT entry with an explicit function prefix before advertising. On advertisement and replay Vinbero checks the exact function prefix and the four or eight possible container indices. If any index reaches another service, it advertises zero argument length. On restart the exporter also checks pinned prefixes before taking them back. If another entry shadows argument zero, it allocates a different SID. See [service SID upgrades and downgrades](persistence.md#auto-advertise-service-sids). An operator route is saved and advertised again at start. When the exporter already advertises the same NLRI at that moment (a VPN route, a unicast route, RT2 and RT3 of a bridge domain, RT4 of an Ethernet Segment, or RT5 of a VRF), the saved route is left unrestored with a warning and stays unadvertised: withdraw it with `bgp withdraw` (`bgp withdraw-evpn-*` for an EVPN route), or advertise it again once the exporter no longer holds the key.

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
| a prefix within the IPv6 link-local range (`fe80::/10`), whatever its type and protocol, such as the `fe80::/64` and the local route of the link-local address that the kernel adds for each port | no | a receiving Vinbero hands these destinations to its own kernel before the headend lookup ([forwarding_model.md](forwarding_model.md)) |
| a prefix within the multicast ranges (`224.0.0.0/4`, `ff00::/8`) | no | the same |
| an IPv6 prefix within the IPv4-mapped range (`::ffff:0:0/96`) | no | the kernel gives it an IPv4 address with an IPv6 length, which is no valid prefix |
| IPv4 link-local unicast (`169.254.0.0/16`), such as a static route to `169.254.169.254/32` or a connected `169.254.10.0/30` | yes | Ordinary unicast rules apply. At the receiver, a [local prefix](vrf.md#connected-prefixes-and-own-addresses) takes precedence over a BGP import that covers it or matches it exactly. |
| a static blackhole route | yes | an operator advertises a prefix covered elsewhere or dropped here |
| a static default route (`0.0.0.0/0`, `::/0`) | yes | a PE sends the other PEs of the VPN a default; the underlay advertisement leaves out `::/0` |
| the `unreachable default` that Vinbero adds to a VRF table | no | protocol boot ([vrf.md](vrf.md#kernel-device-facet)) |
| a route added with `ip route add` without specifying a protocol | no | The default protocol is `boot`. To redistribute a manually added route with `static`, specify `proto static`. |

If several routes share a prefix, Vinbero advertises it as long as at least one route remains eligible. The legs of an IPv6 multipath route must share a protocol: the kernel lists such a route under one of them, so a leg whose protocol `redistribute` names goes unseen when the legs differ.

A binding holds RTs per family and direction. `vinbero vrf-bgp update` replaces only the families and directions that the RT flags name and keeps the saved values for the rest. `--import-rts` replaces the import RTs of vpnv4 and vpnv6, `--export-rts` the export RTs of the same two families, and `--rt FAMILY:RT[:DIRECTION]` that direction of that family (both directions when omitted). Passing an empty value, as in `--import-rts ""`, deletes the RTs of that direction. `vrf-bgp bind` replaces the whole binding, so use `update` to change part of it. `--rt` cannot be combined with `--import-rts` / `--export-rts`. The API likewise rejects a request whose `import_rts` / `export_rts` disagree with `families`, so that those lists are never silently dropped. A binding read with `VrfBgpList` holds both, and you can change only `families` and send it to `UpdateBinding` as it is. When you remove every family, however, also empty `import_rts` / `export_rts`: in a request with empty `families`, the remaining lists expand into the vpnv4 and vpnv6 RTs. The lists as read are accepted only while they still equal the lists the server holds. When you resend a request whose `families` you changed, read the binding again or empty `import_rts` / `export_rts`. `update` reads the saved binding and then sends the whole binding, so changes that other operations made in between are overwritten. If changes can happen at the same time, use `vrf-bgp rt add` / `rt remove`.

A bind or update of a VRF that advertises enables the VRF again with the new binding when it changes the RD, the VRF ID, `default_locator` (of a VRF without a plugin's `endpoint_behavior`), the export RTs, `redistribute` (to another non-empty set), `max_prefixes`, `endpoint_behavior`, `evpn_rt5` or the VRF device: its routes are withdrawn and advertised again. The same holds for the same bind after `default_locator` was deleted with `--force` and registered again under its name with another prefix or layout: the VRF's End.DT4/DT6/DT46 SIDs are no longer SIDs of that locator, so they are deleted and SIDs of the locator as it is now are allocated. Until that bind, the VRF's routes keep the SID Structure and behavior of the locator their SIDs were cut from. A locator registered again with the same prefix and layout takes the installed SIDs back, and the same bind keeps them. The SIDs of an L3 VRF without `redistribute` that the symmetric IRB of bridge domains uses (for their MAC+IP RT2s) are allocated again in the same way when the IRB of those bridge domains is synced next. A bind or update that takes `redistribute` off withdraws the VRF's routes. While the symmetric IRB of a bridge domain uses the VRF as its L3 VRF, and the binding keeps its VRF ID, `default_locator` (or omits it) and an L3 export RT, on the same VRF device and with SIDs that are still its locator's, the VRF keeps its End.DT4/DT6 SIDs (and End.DT46 with `evpn_rt5.use_dt46`) and the MAC+IP RT2s go on naming them; otherwise its SIDs are deleted, and their saved records with them, and the IRB sync after the bind allocates others. Putting `redistribute` back advertises the routes again with the same SIDs. A change that cannot be enabled for a reason checked before that is refused before anything is withdrawn, and the VRF keeps advertising under its current binding with the same SIDs. Those reasons are: no RD, no `default_locator` or one that is not registered (for a VRF without a plugin's `endpoint_behavior`), `evpn_rt5` together with a plugin's `endpoint_behavior`, an unknown `redistribute` keyword, a VRF device that cannot be resolved or whose routing table is reserved or exported by another VRF, and an RD that the rule below for plugin codepoints forbids. A failure that only the attempt shows (a SID that cannot be allocated or installed, a table read that fails) still comes after the withdrawal; the previous binding is then enabled again with its saved SIDs.

A binding's `max_prefixes` limits the number of routes advertised from that VRF. The order in which routes arrive decides which prefixes fall within the limit. Prefixes that the limit held back are remembered, and when an advertised route is withdrawn and frees a slot, they are advertised in ascending prefix order. The underlay advertisement, which sends the IPv6 prefixes of the main table as IPv6 unicast, handles the `bgp.global.underlay_max_prefixes` limit the same way.

A prefix whose advertisement or withdrawal failed is retried on a timer. While another source, such as `vinbero bgp advertise-vpn` (`advertise-unicast` for the underlay) or a plugin, advertises the same route, BGP holds only one route, so the advertisement is refused. Once that route is withdrawn, the retry advertises the prefix. Such a refusal is logged once per route (the VPN and the EVPN RT5 route of a prefix count separately), as a warning, and the retries after it log it at debug level, until the route is advertised, the prefix leaves the table, or the advertisement fails for another reason. Any other failure is logged as an error at every attempt. This holds for the VPN, EVPN RT5 and underlay routes alike. The interval starts at 200 ms, doubles with each consecutive failure up to 10 seconds, and returns to 200 ms when nothing is left. A prefix that has disappeared from the table is not advertised by the retry. Routes that could not be withdrawn on unbind or rebind are also retried until they are withdrawn. Advertisement and withdrawal of underlay prefixes are retried the same way.

A binding's `endpoint_behavior` decides where the service SID that auto-advertise attaches to routes comes from. 0 (the default) means, as above, an End.DT4 / End.DT6 SID allocated from `default_locator`. Values from 0x8000 to 0xFFFE are behavior codepoints that control plane plugins claim, and the VRF's routes are advertised with the plugin's SID ([cplane-plugin.md](cplane-plugin.md#using-a-plugin-sid-for-a-vrfs-auto-advertise)). Any other value is rejected, whether it comes from loading the config, from `vinbero vrf-bgp bind` or from restoring the state file. In the config, write it as a decimal or `0x`-prefixed integer. Values that are not integers, such as fractions, are also rejected at load time.

- The exporter does not allocate End.DT4 / End.DT6 SIDs. `default_locator` is not needed and is ignored if present. `rd` is required.
- `rd` must not be shared with another VRF that has auto-advertise enabled. If a VRF with the same RD exists, the one enabled later is rejected (`vinbero vrf-bgp bind` returns an error for that VRF, and a binding in the config stops startup). Otherwise routes for the same prefix would name different SIDs under one key, and the withdrawal when one VRF loses its SID would remove the other VRF's route as well. Bindings that do not use a plugin codepoint can be enabled with the same RD; as the previous paragraph says, their routes merge into one in BGP.
- The service SID is a local SID that the plugin claiming the codepoint has allocated with `decap_vrf` set to that VRF and without an argument (`argument_len` 0), and has finished installing in the data plane. The endpoint slot the SID dispatches to must also hold the plugin's XDP program. The endpoint behavior in the Prefix-SID is the binding's codepoint, and the SID structure is that of the plugin SID's locator. VPNv4 and VPNv6 routes both go out with the same SID. Only families with export RTs are sent, so give export RTs only to the families that the plugin's data plane decapsulates.
- While no matching SID exists, not a single route of that VRF is advertised. This is the case when no plugin claims the codepoint, when the plugin has not yet allocated a SID for the VRF, when the plugin has not declared again after a restart, and when two or more SIDs match. Every advertised route is withdrawn. The VRF never falls back to the built-in SID. In the meantime the VRF's kernel table is still followed, and as soon as a SID becomes usable, the routes in the table are advertised together. vinberod logs one info line if no SID exists when auto-advertise is enabled, and one warning line if the SID is lost while routes are advertised.
- When the SID changes to another value, every advertised route is sent again with the new SID. When a plugin releases its SID (by dropping it from its declaration, by being unregistered, or by an upgrade that narrows its scope) and when the XDP program of the endpoint slot is removed, the routes are withdrawn before the dispatch or the program is removed. If the withdrawal fails, the removal is aborted with an error and both the SID and the program remain. An upgrade that gives up a claim is likewise aborted when the withdrawal fails, and the previous plugin keeps running. When a plugin is unregistered, or an upgrade narrows the scope and reduces the SIDs, a failed withdrawal makes the operation return an error and leaves the plugin stopped, as other cleanup failures do. A stopped plugin's SID is not used for advertisement, so the retry withdraws the routes. Running the same operation again completes it. Replacing the program of the endpoint slot with another program never leaves the slot empty, so the routes are not withdrawn. The withdrawals and aborts described so far apply when vinberod removes SIDs and programs. When a dispatch disappears without going through plugin SID management, for example because a map was rewritten directly, nothing is withdrawn beforehand and the removal cannot be stopped. The next time that VRF is reviewed (on any of the triggers below), the exporter confirms that the dispatch is gone and withdraws the routes, retrying if the withdrawal fails. Until then the routes stay.
- A review happens when a plugin SID has finished installing in the data plane, right before a SID loses its dispatch, when an XDP program goes into the endpoint slot and right before it is removed, when a codepoint claim changes (plugin registration, unregistration, upgrade), and when a kernel route event arrives. Bindings and plugins give the same result whichever is set up first.
- A VRF whose advertisement or withdrawal failed, a VRF where reading a map failed during the SID check (its routes are withdrawn in that case), and routes that could not be withdrawn when auto-advertise was disabled are retried on a timer. The interval starts at 200 ms, doubles with each consecutive failure up to 10 seconds, and returns to 200 ms when nothing is left. While some routes have not been withdrawn, removal of that VRF's SID is aborted as described above.
- `redistribute`, export RTs, the withdrawal identification (family, prefix, RD) and `max_prefixes` work the same as with the built-in SID. When a SID becomes usable and the routes are advertised together, they go out in ascending prefix order up to the limit.
- When a binding's `endpoint_behavior` changes, its auto-advertise is disabled and enabled again. The advertised routes are withdrawn and sent again with the SID of the new behavior.

On the receiving side, routes with such a codepoint go to the plugin that claims it, and the built-in applier does not install them ([cplane-plugin.md](cplane-plugin.md#behavior-claims)).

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

**Carrier loss** can leave a route in the kernel without a working next hop.
Vinbero tracks link events and reads all links at startup and on resubscription.
An active port forwards IPv4 with `IFF_RUNNING` or `IFF_LOWER_UP` and IPv6 with `IFF_RUNNING`.
If no next hop forwards the route's address family, Vinbero holds back new advertisements through those ports.
It keeps existing advertisements for at least one second.
A subsequent check withdraws the prefix if no eligible route remains.
When forwarding resumes, Vinbero checks the affected tables for routes to advertise, including new ones.
A static route that the kernel removed when a device went down must be added again.

Local routes, host-scope routes, routes without a next-hop device and routes through a bridge are exempt from the carrier check.
A bridge can still reach remote hosts over IRB when none of its local ports forward.
The same rules apply to underlay IPv6 and routes advertised with a plugin SID.

### VPNv4 routes and Extended Next Hop Encoding

The VPNv4 routes of auto-advertise carry `bgp.global.next_hop`, an IPv6 address. A route advertised through the API keeps the next hop it names, and GoBGP replaces `::` and `0.0.0.0` with the local address of the session, which is an IPv6 address on a session over IPv6. RFC 8950 section 4 allows a route of an IPv4 family (VPNv4 included) to be sent with an IPv6 next hop only to a peer whose OPEN lists that family with next hop AFI IPv6 in the Extended Next Hop Encoding capability (capability code 5). GoBGP does not send such routes to a peer that did not list the pair. The session reaches Established and the VPNv6 routes arrive, but the VPNv4 routes with an IPv6 next hop never reach the peer.

Configure the peer to send this capability.

- Vinbero and GoBGP always send the pair for each IPv4 family they are configured with (`ipv4_unicast` and `vpnv4`).
- FRR sends the pairs for IPv4 unicast, IPv4 labeled unicast and VPNv4 only to a neighbor given by interface (unnumbered) or configured with `neighbor <peer> capability extended-nexthop`, and only on a session over IPv6. It does not send them by default to an IPv6 neighbor given by a global address, and never on a session over IPv4: peer with FRR over IPv6 to receive VPNv4 routes with an IPv6 next hop.

When a session reaches Established, vinberod logs one warning that lists the families exchanged with the peer for which the peer did not list the pair. The message starts with `BGP peer did not advertise the Extended Next Hop Encoding capability (RFC 8950) for these families`, `peer` holds the peer's address (the interface name and the address for an unnumbered peer) and `families` the names of the families. It covers VPNv4 on any session, including one over IPv4 whose VPNv4 routes all have an IPv4 next hop and are sent, and IPv4 unicast on a session over IPv6. IPv4 unicast on a session over IPv4 is left out: GoBGP gives a learned route it sends to an eBGP peer, and a route with an unspecified next hop, the session's IPv4 address. A route learned with a global IPv6 next hop and passed on unchanged to an iBGP peer over IPv4, or given an IPv6 next hop by an export policy, is still withheld without a warning. The warning comes once each time the session reaches Established, not once per route. The routes not sent are not counted in `advertised` of `family_counts` in `vinbero --json bgp peer get --neighbor <peer>`.

## IPv6 unicast routes

Received `ipv6_unicast` routes are written to the kernel main table, because the data plane looks up the outer next hop of the encap in the kernel FIB.

The routes written carry protocol `bgp` and metric 986. `ip -6 route show proto bgp metric 986` lists them. Metric 986 in the main table is reserved for vinberod, which uses it to tell its own routes apart. Other BGP daemons such as FRR also use protocol `bgp`, so the protocol alone cannot tell them apart. The kernel keeps routes for the same prefix with different metrics as separate routes, so a route that another daemon or an operator put on the same prefix survives vinberod writing or deleting its own route, as long as its metric is not 986.

- When a prefix has several routes, the kernel uses the one with the lowest metric. An IPv6 route added without a metric gets 1024, so the BGP route wins. When the BGP route is withdrawn, the remaining route takes over again. A route with a metric below 986 wins over the BGP route.
- Do not use metric 986 in the main table for routes of other programs. This holds for IPv4 and IPv6 alike, and whether or not the protocol is `bgp`. vinberod treats routes with protocol `bgp` as its own and deletes them. It may also replace routes of other protocols when it writes a route for the same prefix.
- Without `graceful_restart`, vinberod deletes its own routes when it stops.
  It lists the routes in the main table even if the netlink library cannot decode another program's route, such as a seg6 encapsulation with an HMAC.
  A listing can miss a route while another program changes the table, so vinberod repeats the listing until it finds no more of its own routes to delete.
  There are at most five listing attempts, each with up to five dumps if the kernel reports interruptions, for a maximum of 25 dumps.
  It also tries to delete every route it recorded in this run (installed or pending installation or removal), even if no listing showed it.
  It tries each prefix once and logs a warning if the final listing fails.
  The next time vinberod starts with BGP enabled, it tries to remove any routes left behind by an incomplete listing, a crash or a failed removal before receiving new routes.
  How `graceful_restart` handles them is described in [persistence.md](persistence.md#graceful-restart).
- IPv6 routes written by versions from before metric 986 was added have metric 1024. They cannot be told apart from other programs' routes, so this version does not delete them. If they remain, they are used after the BGP route for the same prefix is withdrawn. Earlier versions leave routes behind when they crash, when the removal at stop does not finish, and when `graceful_restart` was in use. An unfinished removal is not always logged, so after upgrading from an earlier version, always check with `ip -6 route show proto bgp metric 1024` and delete by hand the routes the earlier version wrote.
- Running another BGP-enabled vinberod in the same netns as a vinberod that receives `ipv6_unicast` is not supported. Nothing tells which vinberod a route belongs to, so starting or stopping one deletes the other's routes. This holds even if the other vinberod does not receive `ipv6_unicast`.

## color: attaching an intent to a route

The color extended community (RFC 9012) is a 32-bit tag that attaches to a route the intent of sending it over a particular path. A color on a VPN route means that traffic for that route should go onto the specified path instead of straight to the bare service SID.

A color only states an intent, namely which group of paths to use. The SR Policy holds the content of the path, the list of transport segments to pass through. A route with color 0 is not steered and goes straight to the service SID. A route with several color extended communities is steered by the highest color only. If no SR Policy has that color and the route's next hop as its endpoint, the route goes straight to the service SID, even when one of its lower colors has a policy. RFC 9256 Section 8.4.1 would instead take the highest color that has a valid policy.

## SR Policy

### Model

An SR Policy is a path definition, identified by {color, endpoint} (RFC 9256). The endpoint is where steering ends, the egress PE for L3VPN. The pair of color and endpoint is the key that binds colored routes to an SR Policy.

One SR Policy groups several candidate paths and selects one of them as active. A candidate path has:

- preference: higher is preferred (100 when not specified).
- Origin breaks preference ties in the order LOCAL, BGP, PCEP, PLUGIN.
- segment list: the list of transport segments (SRv6 SIDs) to pass through.

When carried over BGP, a candidate is expressed by the NLRI {distinguisher, color, endpoint} and the Tunnel Encapsulation attribute (RFC 9830, SAFI 73). The distinguisher tells apart several originators for the same {color, endpoint}.

A candidate received over BGP may carry several Segment Lists. Vinbero uses a Segment List only when every segment in it is of Type B, an SRv6 SID, and that SID is a global-scope IPv6 unicast address (not an IPv4 SID, `::`, loopback, link-local, multicast or IPv4-mapped). A list with any other segment is invalid as a whole (RFC 9256 §5.1). It is never shortened to the segments that remain, because `<P1, adjacency, PE>` installed as `<P1, PE>` would take traffic off the path the sender asked for. A Type A segment is an SR-MPLS label, which an SRv6 headend cannot carry. Types C to H are SR-MPLS segments too: they name a node or adjacency and may carry its SR-MPLS SID. Types I to K name an IPv6 node or adjacency and may carry its SRv6 SID (RFC 9831). Without that SID, only a topology database, which Vinbero does not have, could resolve one. A list with weight 0, or with no segment, is invalid too. The candidate goes on with its other lists, and a candidate left with no valid list is not selected, so the next candidate by preference is. GoBGP checks the length of each segment. If a segment has Type C to K or an unassigned type, GoBGP preserves the whole list as an opaque sub-TLV. Vinbero rejects that list even if a Type I to K segment carries an SRv6 SID. The other lists and the preference remain available, and the BGP session stays up. For the path that supplies each candidate, `SrPolicyList` gives each refused list with the reason in `invalid_segment_lists` (the `INVALID_LISTS` column of `vinbero sr-policy list`). vinberod logs the refused lists of a received path meant for this headend when the path first brings them or changes them, and again when the path is announced anew after a withdrawal, such as after its peer went down without graceful restart. The V-flag of a segment, which asks for the SID to be verified, is not acted on. A list of Type B segments only is used as before.

### Selecting the active path

For the same {color, endpoint}, a fresh candidate wins over a BGP candidate marked `LLGR_STALE` before Vinbero compares preference (RFC 9494 §4.4).
Among candidates of the same freshness, Vinbero selects the highest preference, then the strongest origin, the lowest originator and finally the highest distinguisher (RFC 9256 §2.9). A candidate whose segment list is empty, or too long to fit in forwarding, is not selected, and neither is one meant for another headend ([Intended headends](#intended-headends-route-targets-and-no_advertise)).

The originator is the node that sent the candidate, a pair of an AS number and an address. The AS number is compared first, then the address. For a candidate learned over BGP, the AS number is the last AS in AS_PATH. If the last segment is an AS_SET, the lowest AS in it is used; if no AS remains once confederation segments are excluded, the peer's AS is used. For the address, the first one present among an IPv4-address-format Route Origin community, ORIGINATOR_ID and the peer's Router ID is used, in that order (RFC 9830 §2.1). With several Route Origin communities, the lowest address is used.

Operator, BGP and [plugin](cplane-plugin.md) candidates compete in the same node-wide table.
A plugin can supply one candidate per {color, endpoint}.
The host assigns each plugin a distinguisher and keeps it across restarts.
Between plugin candidates at the same preference the higher distinguisher wins.
When the active candidate is withdrawn the applier selects the next eligible candidate.
The plugin host retries failed changes and reports them on `self`.
Declaring a candidate does not advertise it over BGP.

When several peers (redundant route reflectors, for example) advertise the same NLRI, there is still one candidate. Routes are remembered per peer (per path with ADD-PATH), and one of them is chosen to supply the candidate's preference and segment list.

- The choice goes by routes meant for this headend whose segment list fits in forwarding first, then lowest originator, lowest peer address and, within the same peer, lowest ADD-PATH path id. Arrival order does not matter. LOCAL_PREF, AS_PATH length and MED are not considered.
- When the route in use is withdrawn, or removed because the session with its peer dropped, the candidate switches to one of the remaining routes. A candidate disappears only when its last route is gone.

### Intended headends (route targets and NO_ADVERTISE)

An SR Policy advertisement says which headends it is for (RFC 9830 §4.1). Vinbero advertises it in one of two forms:

- With route targets (`--route-target` on `vinbero bgp advertise-sr-policy` and `vinbero sr-policy create` / `update`, `route_targets` in `BgpSrPolicy` and `SrPolicyDef`), each value is the BGP Identifier of an intended headend, sent as an IPv4-address-format Route Target extended community with Local Administrator 0. Route reflectors carry such a policy on to its headends. The option is repeated once per headend.
- Without route targets, the advertisement carries the NO_ADVERTISE community. It is meant for the peers Vinbero sends it to directly; a receiver does not pass it on, so it does not get through a route reflector.

A receiver that follows RFC 9830 treats an SR Policy with neither as malformed and does not use it (§4.2.1). Earlier releases advertised SR Policies with neither. A setup that relays Vinbero's SR Policies through a route reflector therefore needs route targets naming the headends: after an upgrade, the policies the earlier release stored are advertised again with NO_ADVERTISE, which the route reflector does not pass on. Route targets on a local policy (`SrPolicyDef`) need `advertise`, because they describe only the advertisement; the local candidate is used on this node whatever they say.

On receipt, a candidate path that carries Route Targets is meant for the headends its IPv4-address-format Route Targets name; a Route Target of another format names none. A candidate with Route Targets none of which is this node's BGP Identifier (`bgp.global.router_id`) is meant for another headend. It is kept, and `SrPolicyList` (`vinbero --json sr-policy list`) shows it with its `route_targets` and `not_for_this_headend`, but it never becomes active (§4.2.2); the table of `vinbero sr-policy list` shows it as not active. A candidate with neither route targets nor NO_ADVERTISE, which RFC 9830 calls malformed, is still used, so that SR Policies from senders running an earlier release, which carried neither, keep working.

## Mental model of color binding (auto-steering)

The [srpce plugin](../../../sdk/examples/cplane-srpce/README.md) can calculate shortest paths from the topology received on `ls` (SAFI 71).
With a hex root ID it only logs the tree.
With JSON intents and an `sr_policy` grant it declares one candidate per color and endpoint, using the requested IGP or TE metric and excluding the specified administrative groups.
If no segment list can force the path, the plugin omits that candidate.
Without another active candidate, traffic goes straight to the service SID.

### Binding routes to SR Policies

When a received VPN route carries a color, {color, endpoint} is built from that color and the route's next hop, and the SR Policy with the same key is looked up. The endpoint must equal the route's next hop. SRv6 transport is IPv6, so the endpoint is IPv6 only. A route with an IPv4 next hop is not bound to an SR Policy and is forwarded straight to its service SID.

### policy_id as an indirection

An opaque number called policy_id sits between routes and SR Policies, so neither points at the other directly. One policy_id is allocated per {color, endpoint} and written on the route side (in the encap entry). The list of transport segments lives in an eBPF hash keyed by policy_id (sr_policy_map). The mapping between {color, endpoint} and policy_id, and the set of candidates, are held by the in-process SR Policy table (an in-memory map keyed by {color, endpoint}).

Each `sr_policy_map` hash entry holds the first installed list in input order. Byte 0 of the unused tenth slot marks a policy with several lists.
For [weighted selection](ecmp.md#weighted-segment-lists-in-sr-policy), vinberod writes the complete set to `sr_policy_lists_map` before setting the marker.
This LPM trie uses only /32 keys. A packet reads the weights, SIDs and packing information from the same trie node.
If the trie refuses the write, vinberod installs the first list without the marker and retries the others.
For one list or a withdrawal, it updates or removes the hash entry before deleting the trie entry. Routes keep the same policy ID.
Both maps are pinned when pinning is enabled. Existing hash pins work with an empty trie, and older versions ignore the marker.
Before downgrading, convert operator policies that use `lists` to the single-list form. Older versions reject `state.json` containing that field.

```mermaid
flowchart LR
    VR["Colored VPN route<br/>color=100, next hop=PE2<br/>service SID=S"]
    KEY["{color, endpoint}<br/>= {100, PE2}"]
    PID["policy_id = N"]
    HE["encap entry<br/>service SID=S<br/>policy_id=N"]
    POL["transport table<br/>policy_id N → [T1, T2]"]

    VR -->|build key from color and next hop| KEY
    KEY -->|allocate| PID
    PID -->|write on route side| HE
    KEY -->|SR Policy content| POL
```

Routes and SR Policies may arrive in either order. If the route comes first, a policy_id is reserved; the table is still empty at that point, so forwarding falls back to the service SID. When the SR Policy arrives later, its transport goes into the same policy_id, and steering starts without rewriting the route. The reverse order converges on the same number.

A policy_id is reference-counted by the number of routes pointing at it. A {color, endpoint} with no routes and no candidates left is removed from the table, and its freed number goes back to a free list (a slice) for reuse by the next {color, endpoint}.

The applier retries unfinished writes and removals without waiting for another advertisement.
If the hash write fails, forwarding continues with the previous hash entry, or the bare service SID if there is none.
An existing marker already selects a successfully replaced trie entry, even if the hash update fails.
Once the marker or hash entry is gone, a failed trie deletion leaves an unused row. The next update, withdrawal or restart sweep cleans it up.
`SrPolicyCreate` accepts local policies waiting for a write. `vinbero sr-policy list` shows which lists are forwarding.
During graceful restart, entries from the previous run can still forward before the sweep without any candidate appearing active.

### Composition at forwarding time

At forwarding time the headend looks up the transport by policy_id and appends the route's service SID (RFC 9252 §8).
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

```mermaid
flowchart LR
    T["transport (SR Policy)<br/>T1, T2"]
    S["service SID (route)<br/>S = End.DT4"]
    C["combined segment list<br/>T1, T2, S"]
    W["packet<br/>outer destination = T1 (first hop)<br/>finally decap to the VRF at S"]

    T --> C
    S --> C
    C --> W
```

The first transport hop becomes the packet's outer destination; the packet follows the segments one by one, reaches the service SID last, and is decapsulated into the VRF there. When the policy_id lookup finds no table entry (the SR Policy has not arrived, was withdrawn, or the combined list is too long), nothing is combined and forwarding falls back to going straight to the service SID.

## EVPN (L2VPN) over SRv6

### Overview

EVPN (RFC 7432) is an L2VPN that joins the L2 segments of several sites into one broadcast domain. Vinbero carries EVPN over SRv6 (RFC 9252 §6): it distributes customer MACs over BGP and bridges frames between sites over SRv6. There is no controller and no separate signaling; PEs exchange MACs, flood destinations and Ethernet Segments with each other over iBGP.

As with L3VPN, the RD makes routes unique and the RT decides where they are imported.
Bridging uses routes imported into a bridge domain (BD), and [routing with IRB](#routing-between-subnets-with-rt5-and-irb) uses routes imported into an L3 VRF.
The AFI/SAFI is L2VPN-EVPN (25/70).
The service SID goes in the L2 or L3 Service TLV of the Prefix-SID, and the receiver undoes transposition.

Give each bridge domain with auto-advertise an RD of its own (RFC 7432 Sec. 7.9 gives each MAC-VRF one RD). The key of an RT3 is only the RD and Ethernet Tag 0, so with one RD on two bridge domains the RT3 of the one enabled later replaces the other's. Remote PEs then stop sending BUM to the earlier bridge domain. When one of them is disabled or moved to another RD, the withdrawal of its RT3 takes the other's too, so vinberod advertises the other's RT3 again. RT2s for one MAC share one key too, and those are not advertised again. vinberod does not refuse such a bind: both stay enabled, and a warning (`EVPN bridge domains share an RD`) names the bridge domain enabled later and the one whose RD it shares.

### Route types and service SIDs

EVPN splits roles by route type. Vinbero handles these five:

- RT1 (Ethernet A-D): distributes collective claims about a multi-homed segment. The per-ES form (Ethernet Tag = MAX-ET) carries the mass withdraw signal and the Single-Active bit, and the per-EVI form carries the End.DT2U SID where aliasing traffic lands. For details see the EVPN RT1 section of [ecmp.md](./ecmp.md). `vinbero bgp advertise-evpn-ad` advertises them, sending per-ES and per-EVI as a pair.
- RT2 (MAC/IP advertisement): distributes the location of one customer MAC. It is bound to an End.DT2U service SID, and unicast frames for that MAC are encapsulated toward the SID.
- RT3 (Inclusive Multicast): distributes the flood destinations for BUM (broadcast / unknown-unicast / multicast). It is bound to an End.DT2M SID and signals Ingress Replication with the PMSI attribute. FRR before 10.7 accepts only a four-byte tunnel identifier for Ingress Replication, so Vinbero sends its IPv4 BGP router ID and keeps the IPv6 originating router address in the NLRI. RFC 7432 §11.2 requires a routable PE address for the identifier. On an IPv6-only network, an unrouted router ID does not affect flooding in either implementation: Vinbero uses the End.DT2M SID for SRv6, and FRR master takes the remote VTEP address from the RT3 NLRI.
- RT4 (Ethernet Segment): for multi-homing, distributes the fact that one customer is attached to several PEs. It carries no service SID; the ES-Import RT ties together the PEs attached to the same segment.
- RT5 (IP Prefix) advertises a VRF prefix as an L3 route.
  To advertise eligible redistributed prefixes as RT5, enable `evpn_rt5.enabled` and set at least one EVPN export RT on the binding.
  Auto-advertise includes the End.DT4 or End.DT6 SID for the address family.
  It uses End.DT46 if `evpn_rt5.use_dt46` is enabled and that SID is installed.
  It includes the router MAC only if `evpn_rt5.router_mac` is set.
  With `vinbero bgp advertise-evpn-prefix`, a nonzero `--gw-ip` can replace `--sid`.
  The router MAC is optional here too.
  To resolve that gateway, each importing VRF needs an RT2 for the gateway IP with a usable L3 service SID.
  See [Installing received L3 routes](#installing-received-l3-routes-rt5--rt2-host-routes).

```mermaid
flowchart LR
    RT2["RT2 MAC/IP"] --> DT2U["fdb_map[bd, MAC]<br/>→ bd_peer(End.DT2U SID)"]
    RT3["RT3 Inclusive Mc"] --> DT2M["bd_peer(End.DT2M SID)<br/>+ PMSI Ingress Replication"]
    RT4["RT4 Ethernet Segment"] --> ESI["write DF to esi_map<br/>(no service SID)"]
```

The receiving side derives the outer source of the advertising PE from the RT2 SID and uses it as the key for remote MAC learning (`bd_peer_reverse_map`). The outer source is the SID cut to the locator length. The length comes from the locator block and locator node of the SID Structure Sub-Sub-TLV, and is /48 when there is no SID Structure. For this reason Vinbero advertises RT2 SIDs with a SID Structure. RT1 (per-EVI) and RT3, which also carry SIDs, get the same SID Structure: Vinbero's receiving side uses only the RT2 outer source for this key, but the SID structure is the same whatever the route type. auto-advertise puts in the block, node and function lengths of the binding's `default_locator`; advertisements through the `vinbero bgp` RPCs put in those of the locator that allocated the SID, or of the longest registered locator containing the SID when no allocation was recorded. The argument length is 0, because End.DT2U and End.DT2M use no argument. The outer source Vinbero sends, however, is the prefix of `bgp.global.source_locator`, so if that prefix's address differs from the locator part of `default_locator`, it does not match the source the receiver derives. In that case a warning is logged when the bridge domain is enabled.

### Routing between subnets with RT5 and IRB

With **Integrated Routing and Bridging (IRB)**, hosts in a bridge domain (BD) use the nearest PE as their default gateway to reach other subnets.
Advertising a subnet prefix in **RT5** gives the other PE a route to the subnet before it learns any host MACs there.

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
With a binding and an export RT for the L3 VRF, the PE can advertise hosts even when `redistribute` is empty.
In that case it originates no RT5.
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

Received RT2/RT3 routes reach the bd through the same flow as L3VPN.

1. Distinguish by RD. With different RDs, the same MAC coexists as separate routes.
2. Use the RT to decide the VRF to import into, and get the bd from that VRF's bridge facet. A route is imported only when its RT matches a binding's import RT and the binding's VRF has a bridge facet (a binding without a facet fails closed and matches nothing). If several bridged VRFs import the RT, the route goes only into the bridge domain of the VRF with the lowest name (unlike L3VPN, which installs into every matching VRF).
3. Install toward the service SID. For RT2, a bd_peer whose segment is the remote End.DT2U SID is created and `fdb_map[bd, MAC]` is pointed at that peer. From then on the XDP headend applies H.Encaps.L2 toward the SID to L2 frames for that MAC. For RT3, a flood bd_peer toward the remote End.DT2M SID is created and BUM traffic is replicated to it.

The RT2 ledger is keyed by `{RD, Ethernet Tag, MAC, IP}`, the same as the NLRI key. An RT2 with only a MAC and an RT2 that adds a host IP to the same MAC count as separate routes, and when one is withdrawn, `fdb_map[bd, MAC]` stays as long as the other exists. `fdb_map[bd, MAC]` belongs to the route whose advertisement changing that MAC's destination arrived last. When another route is withdrawn, the entry is not rewritten. When that route itself is withdrawn, the entry is rewritten from the remaining route whose advertisement arrived last.

The RT3 ledger is keyed by `{RD, Ethernet Tag, originating router's IP}`. Even when several PEs use the same RD, there is one flood bd_peer per PE. When several RT3s in the same bd point at the same End.DT2M SID, they share one flood bd_peer, which is removed when the last RT3 goes away. If a PE re-advertises with a changed originating router IP while its earlier route remains, BUM is still replicated only once.

The RT-to-VRF mapping is registered beforehand through the config or RPC, and the VRF's bridge facet (vrf bridge-attach) is the only source of the bd. Routes that arrived and were dropped before the import side was complete are reapplied from a snapshot of the gobgp loc-rib when VrfBridgeAttach / vrf-bgp bind extends it (routes the node itself advertised are skipped as local-origin). This runs asynchronously, as the [re-evaluation after a binding change](#re-evaluation-when-bindings-or-locators-change) does. The advertising direction uses the same data model and sends local customer MACs as RT2 with an End.DT2U SID and flood destinations as RT3 with an End.DT2M SID.

```mermaid
flowchart LR
    PEER["BGP peer"]
    subgraph VB["Vinbero (control plane)"]
        SPK["BGP speaker<br/>(default: gobgp, in-process)"]
        APP["route handler (applier)"]
        BIND["VRF↔RT binding<br/>import RT → VRF → bd of the bridge facet"]
    end
    FDB["fdb_map[bd, MAC]<br/>→ bd_peer(End.DT2U SID)"]
    MC["bd_peer(End.DT2M SID)<br/>BUM flood"]
    DP["XDP / TC data plane<br/>H.Encaps.L2 / flood"]

    PEER -->|RT2 / RT3 UPDATE| SPK
    SPK -->|received route| APP
    APP <-->|RT match| BIND
    APP -->|RT2: install MAC| FDB
    APP -->|RT3: install flood destination| MC
    FDB --> DP
    MC --> DP
```

### Installing received L3 routes (RT5 / RT2 host routes)

An RT5 (IP Prefix) and the host route of an RT2 that carries an IP address and an L3 service SID (Dual-TLV, symmetric IRB) are L3 routes. They are installed as headend entries of a VRF, like an L3VPN route, and need no bridge facet. A VRF with a bridge facet and neither a kernel device nor ACs takes no host route; this is looked at when a route arrives and when the EVPN loc-rib is re-evaluated. It does take the RT5s it imports, though no packet is looked up in it yet: a VRF bound before it gets its first device or AC routes the RT5s received in between as soon as it gets one, with no re-evaluation.

- While no binding has an EVPN RT, every received RT5 and host route is installed in the global VRF, as an L3VPN route is while no binding holds vpnv4 / vpnv6 RTs. The first binding with an EVPN RT ends this default, also when it is the binding of an L2-only EVPN instance whose VRF has a bridge facet only. An EVPN RT of either direction counts, so a binding that only exports EVPN RTs ends this default too. A PE that only bridges EVPN thus does not install the RT5s and host routes of every tenant in its global VRF, a default route of a border leaf included. The L3 VRF of a symmetric IRB that takes host routes by vpnv4 / vpnv6 import RTs, as described below, does not end the default on its own. When the default ends, the routes in the global VRF move to the VRFs that import them and the others are removed; when the last binding with an EVPN RT is unbound, they return to the global VRF. Both times the EVPN loc-rib is re-evaluated and vinberod logs a warning. When after the end every VRF with an EVPN import RT has a bridge facet only, as when the binding of an L2-only EVI ended it, the RT5s go to those VRFs, where no packet is looked up until one gets a device or an AC, and the warning says so and names them. While the default is in effect, vinberod also logs a warning for the first route it installs in the global VRF, once each time the default begins.
- An RT5 goes to every VRF whose binding has one of its RTs as an EVPN import RT.
- A host route goes to the same VRFs, and also to the L3 VRF of a symmetric IRB bridge domain whose binding has no EVPN import RT: that VRF takes an IPv4 host route by its vpnv4 import RTs and an IPv6 host route by its vpnv6 import RTs. This is the rule auto-advertise follows for the RT2 of a host behind such a bridge domain, which carries the bridge domain's EVPN export RTs and the L3 VRF's EVPN export RTs or, when the L3 VRF has none, its vpnv4 and vpnv6 export RTs. Two Vinbero PEs whose L3 VRFs are bound alike, with EVPN RTs or with vpnv4 / vpnv6 RTs only, so install each other's host routes of each IP family whose family the L3 VRFs are bound with (an L3 VRF bound with vpnv6 RTs only takes no IPv4 host route by them). A VRF that is neither, with no EVPN import RT and no symmetric IRB facet routing into it, imports no EVPN route by its vpnv4 / vpnv6 RTs. To import from a PE that puts other RTs on its RT2s, as FRR does with the RTs of the L3 VNI, give the L3 VRF those RTs as EVPN import RTs.
- Attaching or detaching a symmetric IRB facet re-evaluates the EVPN loc-rib when its L3 VRF takes host routes by vpnv4 / vpnv6 import RTs, and so does a change of that VRF's vpnv4 / vpnv6 import RTs.
- An RT2 with an L3 SID whose host route no VRF that routes takes is logged as a warning once per set of RTs, not once per route, and again after each re-evaluation of the EVPN loc-rib. A PE that only bridges the segment (a bridge-only VRF imports the RT2, and no symmetric IRB is set up on the node) logs nothing.

### When EVPN routes arrive from several neighbors

With two route reflectors, routes for the same NLRI arrive once per neighbor. The applier remembers RT1 (per-ES and per-EVI), RT2 and RT3 routes per neighbor (per path with ADD-PATH). For RT2 and RT3, one route per NLRI is chosen and applied to the data plane. RT1 is not chosen; every route is counted. As long as any one per-ES route points at a PE, that PE is treated as attached to the segment, and among the PEs that per-EVI routes point at, the attached ones become aliasing members, unless a per-ES route of the segment from any PE says Single-Active (see [ecmp.md](./ecmp.md)). RT4 is also counted per neighbor.

- The choice goes by lowest neighbor address first and, within the same neighbor, lowest ADD-PATH path id first. Arrival order does not matter. LOCAL_PREF, AS_PATH and MED are not considered.
- When the chosen route is withdrawn, the NLRI switches to one of the remaining routes. The switch prepares a new bd_peer, rewrites the FDB entry for RT2, and only then removes the old bd_peer. While the chosen route's bd_peer cannot be prepared, for example because the bd_peer index is full, the next route in order is used. If no route's bd_peer can be prepared, the old bd_peer is removed to free its index and the switch is tried again. However, if the RT2 route points at the same SID as the old bd_peer and rewriting that bd_peer failed, the old state is kept and the step that rewrites the tracked state tries again. Removing the old bd_peer would require the source locator to rebuild it, and the MAC would be lost while there is no locator. The FDB entry, the flood bd_peer and the aliasing member are removed only when the last route is withdrawn. gobgp does not resend the remaining routes, so the applier remembers them. When a bd_peer is removed, the remote MACs that the data plane learned behind it are removed with it, before the applier gives its index to another bd_peer, so that known unicast does not reach the bd_peer that takes the same index. Only a unicast (RT2) bd_peer has such MACs, because only it has a `bd_peer_reverse_map` entry; removing a flood (RT3) bd_peer or an ES peer reads no FDB. The unicast bd_peers that one route event removes share one read of the FDB at the end of the event, and so do those that the step that rewrites the tracked state removes, at the end of that step, unless the event or the step takes a free index in between, which reads it first. The shared allocator holds each removed unicast peer’s index until the walk clears its learned MACs. If cleanup fails, the index stays unavailable to the applier and plugins until a retry succeeds. If all remaining indexes are held, allocation reports a full range. Releasing an index then triggers EVPN replay. Plugins retry their pending declarations on their own.
- Routes with unusable content (an RT that matches no binding, an unusable SID, and so on) are not remembered. The earlier route received from that neighbor is also discarded. When the import side is extended, every route is received again from a snapshot of the loc-rib.
- When RT2s for the same MAC exist in several NLRIs, their order is decided by the order in which the advertisements arrived; it does not change with the order of successful writes or of retries after failures. The order carries over when an import change moves the bridge domain. A route whose last advertisement was for a different bridge domain is ordered after every other route in a bridge domain where it remained through another path. Even while such a route holds the FDB entry, once routes advertised for that bridge domain are written, the entry moves to the last of them in order. A route with a higher MAC Mobility sequence number (RFC 7432 §15.1) comes after one with a lower number, whatever order they arrived in; the arrival order decides only between routes with the same number, and a route without the extended community has number 0. When the choice is only remade, or a route with the same content only arrives from another neighbor, `fdb_map[bd, MAC]` written by a route of another NLRI is not rewritten. A route from a neighbor that is not chosen does not change its order or its bridge domain, even if its RT changes to point at another bridge domain. Its MAC Mobility sequence number and sticky flag do count: an RT2 has the highest number of its routes from every neighbor (see MAC Mobility below). After a host moves to another PE, the MAC keeps pointing at the new PE even if the old PE's route switches between neighbors.
- The per-ES A-D mass withdraw takes effect when no per-ES route pointing at that PE and segment remains, whatever the RD and neighbor. Until the PE comes back, RT2 routes pointing at that PE and segment are not used, including those that were not chosen. For details see the mass withdraw section of [ecmp.md](./ecmp.md).

### MAC Mobility

A host that moves from another PE to a port of this PE takes the place of the RT2 that PE advertised (RFC 7432 §15).

- When the kernel bridge of a tc-mode BD reports a MAC learned on a port while a received RT2 holds its FDB entry, the applier removes that entry and the local entry is written in its place, with no RT2 written in between. If the local entry cannot be written, the RT2's entry is written back. EVPN auto-advertise then advertises the MAC with a MAC Mobility sequence number one above the larger of the highest number that the received RT2s for it carry and the highest number this PE advertised for the MAC before. The number of an RT2 is the highest of its routes from every neighbor, and an RT2 is sticky if one of them is. The number goes above those this PE advertised because GoBGP may still hold that RT2 until the next reconciliation withdraws it, and refuses a local RT2 with a lower number, or may have withdrawn it itself for a received RT2 with a higher number, and the exporter pushes the RT2 again only when its number changes. A MAC this PE did not take over is advertised without a MAC Mobility extended community; when GoBGP holds an RT2 for the MAC from another PE, it adds one with the highest number of those RT2s plus 1, or 0 when none of them carries the extended community. A replay of the bridge FDB after a resubscribe or a bind never triggers a takeover because the bridge may still hold a host that has moved away.
- A host can return to the same port before its bridge entry expires.
  Linux refreshes that entry silently, and known unicast to another PE may bypass the bridge altogether.
  In tc mode, including fallback to tc, XDP reports a source with a static remote entry only on an AC outside any local Ethernet Segment.
  The AC port itself must be a member of the BD's bridge for the watcher to act on the report.
  For AC `{eth0, 100}`, put `eth0` in the bridge. Using `eth0.100` as the bridge port is unsupported.
  The watcher checks that the AC still belongs to the BD and its port is up, learning, forwarding, unlocked and admits the VLAN.
  Bridge and port addresses and permanent, static, sticky or externally learned bridge entries are excluded.
  The applier accepts the report only while a received RT2 still holds the static remote entry for the reported peer under this AS's EVPN owner.
  A dynamic entry learned from the core still needs a live bridge notification or ageing in tc mode.
- On a local Ethernet Segment in tc mode, only a live bridge learning notification can trigger takeover of a received RT2.
  A silent refresh leaves the remote entry in place.
  An automatically advertised RT2 has a zero ESI, so a PE cannot distinguish traffic via the other PE on the same segment from a host move.
  Counting each such frame as a move could make the PEs take turns advertising the MAC until duplicate detection intervenes.
- In an xdp-mode BD, when a frame from a local port has a source MAC with a remote entry the XDP learner may not replace (a received RT2's, or one learned from the core), the data plane reports it, at most once a second per MAC and 64 times a second per CPU, and the MAC is taken over by the same steps as when the kernel bridge learns it: the local entry is written over one learned from the core, and a route's entry gives way through the applier as above. Where it does not (a sticky RT2, or an operator's entry, for example), the entry stays and a later frame can trigger another report. A remote entry learned from the core is not reported for a port on a segment: the host also reaches this PE through the segment's other PE, whose frames would make the entry remote again each time, so that entry stays remote as before.
- Under normal load the first eligible frame should trigger a takeover within one second.
  Both modes share a limit of one held report per BD and MAC per second and 64 per CPU per second.
  If a limit suppresses the report or the ring is full, another eligible frame or a live bridge learn can retry it.
  Reconciliation alone cannot recover a missed observation.
- The access network must be loop-free.
  On an all-active segment the CE must put the links to the PEs in one LAG.
  Set the same ESI on both circuits of such a LAG.
  Without it each PE counts the host's frames as a move, and the MAC ends up marked as a duplicate.
  A frame that loops back through a forwarding AC can look like a returning host and cause a false move.
- A received RT2 writes over a local MAC only if its sequence number is higher than the one this PE advertises for the MAC (0 for a MAC this PE did not take over), or if it is sticky. Otherwise it stays in the ledger without being written, and it is written when the local entry goes away: the bridge or ageing removes it, or the data plane learns the MAC again as remote from a frame that came through the core, which the next reconciliation (every 30 seconds, or every `fdb_aging_seconds`) notices. This also keeps a MAC that this PE learned on a segment it shares with the advertising PE: the RT2 of EVPN auto-advertise carries ESI 0, so the segment cannot be told from the route. When a received RT2 takes the MAC, the local RT2 is withdrawn at the next reconciliation (see [bridge_domain.md](./bridge_domain.md)).
- A local port never takes a MAC whose RT2 is sticky from any neighbor (RFC 7432 §15.2).
- An RT2 whose ESI is a segment this PE attaches is not a move, because the host is local to both PEs (RFC 7432 §14.1). It never writes over a local MAC, and taking the MAC from such an RT2 when it holds the FDB entry is not counted as a move. The takeover still raises the sequence number by 1, because GoBGP refuses a local RT2 whose number is not above that of every RT2 it holds for the MAC from another PE.
- A MAC that moves between a local port and another PE 5 times within 180 seconds is treated as a duplicate (RFC 7432 §15.1) and a warning is logged. A move counts once its FDB entry is written; a write that fails is not a move. A local observation that would be the fifth move is refused and counted, and makes the MAC a duplicate. The received RT2 then holds the FDB entry and a local port no longer takes the MAC, until the local entry goes away or no RT2 for the MAC is left. An RT2 that comes again with another SID does not end it. The moves of the last 180 seconds still count after that, so a MAC that moves again within them is a duplicate again at once.
- A remote entry that the data plane learned from a frame that came through the core is replaced by a MAC the bridge reports learning on a port, as a local entry is replaced by a remote one. The replay of the bridge FDB does not replace it, for the reason above. When the applier removes the learned MACs behind a bd_peer it removes, an entry that a local MAC replaced since it listed them stays.
- The sequence number is not saved across a restart of vinberod. After a restart, a local MAC is advertised without one of its own, as a MAC this PE did not take over, and a received RT2 takes it with a sequence number above 0 or when sticky.

### multi-homing (RT4 / DF election / split-horizon)

When one customer hangs off two PEs (multi-homing), BUM can reach the customer twice, once from each PE, or BUM that one PE received can be sent back to the customer through the other PE and loop. The Designated Forwarder (DF) and split-horizon prevent this.

PEs attached to the same Ethernet Segment (ES) exchange RT4s carrying its 10-byte ESI and ES-Import route target.
Choose the election rule per segment with `vinbero es create --df-election legacy|rfc7432`.
Omitting the option preserves the setting on an update.
Both new segments and old state files default to `legacy`, which picks the lowest IPv6 RT4 next hop including the local source for the entire segment.

In `rfc7432` mode each bridge domain (BD) on the segment elects its own DF.
An attached segment requires BGP, EVPN auto-advertise, a local IPv6 source and an RD.
The PE advertises DF Election algorithm 0 without capabilities and uses it even if the community is absent or duplicated.
A request for a different algorithm or capabilities produces a warning and falls back to algorithm 0.
The PE sorts the distinct RT4 originating router addresses including its own, in ascending numerical order.
For mixed families it warns and places IPv4 before IPv6, as zebra-rs does.
Split horizon still matches the outer IPv6 source against next hops, so preserve the next hop across route reflectors.
An IPv4 next hop cannot provide this match.

For N candidates, the PE at rank `V % N` starting at zero forwards remote BUM after split horizon (RFC 7432 §8.5 and RFC 8584).
With two PEs, V=100 selects the first and V=101 the second, even if the segment has only one BD.
V defaults to the lowest access VLAN from 1 to 4094 in that BD on that segment.
For an untagged circuit or VLAN 4095, set `vinbero hl2 create --df-id` explicitly.
For a peer using VNI or EVI 70101, set `--df-id 70101` on every circuit in the pair on every Vinbero PE.
Use the same explicit ID (1 through 4294967294) on all those circuits, or use automatic selection on all of them.
Omission preserves the override and `--df-id auto` clears it.
A conflicting or missing ID prevents creation or a switch to RFC mode.
RT4 carries no V, so compare the configured numbers across PEs.

Upgrade all PEs first and stage any explicit IDs in legacy mode.
Rebuild plugins that call `vinbero_l2_is_df`.
Repeat the existing `es create` arguments with `--df-election rfc7432` on each PE in quick succession.
During this window remote BUM may arrive twice or disappear.
For example, with V=101 and two PEs, both forward if the lower PE uses legacy, and neither forwards if the higher one uses legacy.
A cold attachment stays non-DF until three seconds after successful RT4 advertisement.
If the RT4 push fails, `es create` returns an error and keeps the saved segment non-DF. Correct the error and repeat the command.
In `es list`, `DF_STATUS` shows `RT4 not advertised` until a successful push and `waiting` during the three-second wait.
If the first map update fails, the status changes to `map write failed` and the PE retries every second until it succeeds.
The status is `ready` once the PE has installed its rank, or `held` while it uses the previous rank during graceful restart.
Check `vinbero es list` for the same origins, N and V and exactly one DF for each BD.
Before downgrading, switch all PEs back to `--df-election legacy` and clear any ID overrides with `--df-id auto`.

Only legacy mode accepts manual DF settings.

- A DF the operator gives with `es create --df-pe` or `es df-set` stays while the election has no RT4 of another PE for the segment, as on a PE whose BGP carries no EVPN: electing itself there would make every PE of the segment a DF.
  - The first RT4 of another PE hands the DF to the election. When those RT4s are withdrawn again, the election makes this PE the DF, because the operator's DF may be the PE that went away.
  - The operator's DF holds again after the next `es create` or `es df-set` of the segment, or a restart, even when it is a PE that is down. A graceful restart that keeps the previous run's DF (below) brings it back only when that hold ends and no RT4 of another PE was received since the restored segments were elected at start, unless the previous run left it in force: then it stays. The election takes over again when the RT4 of another PE arrives. When the DF kept this way is another PE, vinberod logs it at Warn: this PE forwards no BUM to the segment, so when that PE is down, no PE does.
  - `es df-set` writes the DF into `esi_map` at once. With RT4s of other PEs, the election writes over it at the segment's next RT4, and elects this PE when they are withdrawn.
  - A segment with an `rd` while EVPN auto-advertise is on is left to the election, as before: at `es create`, at start and on each RT4, even before this PE receives an RT4 itself. This PE advertises its RT4 and the PEs that receive it elect from it, so keeping another DF here could leave the segment with none. The rule goes by the `rd` and the setting, not by whether the RT4 went out: a segment restored with a `local_pe_src_addr` that is not routable (saved while BGP was off, or before `es create` refused one; see below) is not advertised: the other PEs elect without this PE, while this PE counts its own address too and elects the lowest one it knows (for `::1` that is itself), or writes no DF when its address is IPv4-mapped. `es df-set` on such a segment holds only until its next RT4, as before. Where the BGP sessions carry no EVPN, its RT4 reaches no PE and each PE elects itself; leave out `rd` there.
  - An RT4 advertised by hand (`bgp advertise-evpn-es`) is not taken into account: do not give a DF to a segment whose RT4 is advertised that way.
  - `es create`, `es df-set` and `es df-clear` answer with the DF that `esi_map` holds after the election, and `es list` shows it. The state file keeps the DF the operator gave.
- The RT4 that EVPN auto-advertise sends for a segment created with `es create` and an `rd` names the PE by the segment's `local_pe_src_addr`, both as the originating router's IP in the NLRI and as the next hop. The receiver takes the originating router's IP for RFC election. A route reflector that rewrites the next hop affects legacy election and split horizon in both modes. Set `local_pe_src_addr` to the outer source of the PE's encapsulated frames so receivers can match it against the next hop. `bgp.global.next_hop` is not used for RT4. When `es create` gives the segment another `local_pe_src_addr`, with or without another `rd`, the RT4 with the old address is withdrawn before the new one is advertised: the address is part of the NLRI, so the new RT4 does not replace the old one, and an old RT4 left up would stay a candidate at the peers. While the BGP speaker is on, `es create` of an attached segment refuses a `local_pe_src_addr` that is not a routable IPv6 address (IPv4, IPv4-mapped, `::`, loopback, link-local or multicast): no PE could name it in an RT4, so the other PEs would leave this PE out and two PEs could be the DF. In legacy mode a DF given with `es create --df-pe` or `es df-set` has to be such an address too, since a DF that is no PE's address can leave the segment with no PE forwarding BUM to it. `es df-set` also refuses an empty address and `::`, which in `esi_map` mean no DF (every PE forwards); `es df-clear` clears the DF. Without BGP nothing elects and no RT4 is sent: the static DF check compares the bytes only, so these checks do not apply, and `es df-set` with an empty address or `::` clears the DF as `es df-clear` does. A segment saved with such an address, while BGP was off or before these checks, is still restored at start. When the BGP speaker is on, vinberod logs at Warn at start, naming the segment and the field; create the segment again with a routable address: with such a `local_pe_src_addr` no RT4 is advertised for it and one already advertised is withdrawn, and a restored DF that is no PE's address stays until `es df-set`, `es df-clear` or the election replaces it.
- An ESI is 10 octets, and the first octet is the type (RFC 7432 §5). vinberod accepts only the forms below, and `--esi` of `vinbero es create`, `bgp advertise-evpn-mac` / `advertise-evpn-es` / `advertise-evpn-ad`, `hl2 create` and `bd-peer create` goes through the same check. Anything else returns an error; the value is never corrected to let it through. The error names the wrong octet and the octet layout of that type.
  - type 0 (arbitrary): the following 9 octets can be anything. All zeros means single-homed.
  - type 1 (LACP): 6-octet system MAC, 2-octet port key, and a last octet of 0x00.
  - type 2 (bridge protocol): 6-octet bridge MAC, 2-octet priority, and a last octet of 0x00.
  - type 3 (MAC): 6-octet system MAC and 3-octet local discriminator. No octet is reserved.
  - type 4 (router ID): 4-octet router ID, 4-octet local discriminator, and a last octet of 0x00.
  - type 5 (AS): 4-octet AS number, 4-octet local discriminator, and a last octet of 0x00.
  - type 6 and above have no definition and are not accepted.
  - For an ESI of type 1, 2, 4 or 5 whose last octet is not 0x00, a receiving GoBGP treats the UPDATE as malformed and drops the session. One wrong input therefore takes down the BGP sessions of the other nodes that receive the route. GoBGP's receiving side lets type 6 and above through, but RFC 7432 defines no such type, so vinberod does not advertise them.
- When BUM arrives, only the DF passes it to the customer and non-DFs do not send it to the ports of that segment (`es_rx_verdict` in the data plane, [es_filter.h](../../../src/l2vpn/es_filter.h)), so the customer no longer gets duplicates.
- A circuit (`hl2 create --esi`) gets the DF filter and the receive split-horizon only while `esi_map` has its segment as attached. After `es delete` of the segment, or an `es create` that makes it not attached, End.DT2M no longer leaves out the circuits that still carry its ESI: the PE forwards BUM from remote PEs to the CE whether or not it is the DF, and BUM that the CE sent through another PE of the segment comes back to the CE through this PE. The sending side still leaves out the peers on the same ESI, because it reads the circuit's ESI, not `esi_map`. Both calls succeed and vinberod logs a warning that names those circuits. Delete the circuits before the segment.
- `es create --mode` records the redundancy mode, and no forwarding reads it. `SINGLE_ACTIVE` forwards as `ALL_ACTIVE`: a non-DF PE stops only BUM toward the segment and still forwards known unicast in both directions. vinberod logs a warning for such a segment at `es create` and at startup. Vinbero advertises no RT1 itself, so remote PEs alias only to RT1s advertised by hand, and a per-ES RT1 with the Single-Active bit (`bgp advertise-evpn-ad --single-active`) stops them aliasing to the segment ([ecmp.md](ecmp.md)).
- split-horizon (RFC 9252 Local Bias) keeps BUM that one PE received from being flooded again to the shared customer through another PE of the same ES. The outer source of the received frame (the remote PE's encap source) is the key, and flooding toward that PE is suppressed.
  - On the receiving side, End.DT2M does not send a frame to the ports of an ES this PE attaches in the BD when the frame's outer source is a PE that RT4 shows to be a member of that ES. When the RT4 membership does not decide it, the ESI of that PE's `bd_peer_reverse_map` entry does: if it is an ES this PE attaches, End.DT2M sends the frame to the ports of no segment of the BD. The entry holds one ESI per PE and cannot tell which other segments that PE shares. In a BD with per-port verdicts, however, when RT4 shows that PE to be a member of the segment of that ESI, RT4 alone decides every segment. That ESI follows from all the RT2s of the PE that are imported into the bridge domain, counting one whose MAC's FDB entry another RT2 holds: the ESI of a segment if any of them has a non-zero ESI (the lowest value when they name several), and 0 when all of them are single-homed. The ESI of the RT2 received last is not used. A PE that has withdrawn all of its MACs on segments and has only single-homed MACs left is therefore not dropped by split-horizon, unless its RT4 membership decides otherwise, and a single-homed MAC that the PE advertises after one on a segment does not set the ESI back to 0. A PE that uses several End.DT2U SIDs with the same outer source in one bridge domain still has one entry, and its ESI follows from the RT2s of all of those SIDs. The peers of all of those SIDs carry that ESI in `bd_peer_l2_ext_map` too, which is the ESI a plugin reads with `vinbero_l2_dst_peer_esi`. When the ESI is 0 they have no entry there, so `vinbero_l2_dst_peer_esi` fills its output ESI with zeros and returns -1. When every RT2 of the SID the entry points at is withdrawn, the entry is written again to point at the peer of another SID that still has RT2s.
- The DF and split-horizon leave out only the ports of the segment, not the whole BD (RFC 7432 §8.3 / §8.5). When all the ports of a BD are on one segment, the frame gets one verdict as before and is dropped if it is left out. In a BD that mixes ports on no segment with ports on a segment, or that has ports on several segments, the verdict is per port. A port is the device of an AC. A BD with no port on a segment gets no DF check. Split-horizon drops the frame for the whole BD, as before, when the ESI of the sending PE's `bd_peer_reverse_map` entry is an ES this PE attaches.
  - A frame that leaves out nothing goes to the bridge (to the devmap in xdp mode) as before. A frame that leaves out every port is dropped. A flood that leaves out some ports is handed to tc with the sending PE's address in the XDP metadata, and `vinbero_tc_ingress` sends one clone to the device of each remaining port. When the driver allows no XDP metadata and the frame cannot be handed to tc, it gets one verdict for the whole BD, as in a BD without a table. This is the same in the tc and the xdp BUM modes. The bridge does not flood it, so the kernel bridge never floods to a port that must be left out. In exchange, the flood does not reach bridge ports that are not ACs, and bridge features such as STP do not apply to it. A known unicast to a device that is not in the table (such as a MAC the bridge learned on a VLAN device) is handed to tc as a flood that leaves out some ports. A frame from a PE that shares a segment does not teach this PE its source MAC as remote: that MAC may be a host on the segment, local here. A known unicast to a port left out is dropped, and one to another port is sent as before.
  - The control plane builds the port table (`bd_es_port_map`) from the BD's ACs. A table holds up to 32 devices and 8 segments. A BD whose ACs do not all have the same VLAN ID has no table either: the clones tc sends keep the tag of the sending AC, which is not the frame of a bridge that rewrites the tag. A BD without a table uses for the whole BD the verdict of the segment of its AC on a segment with the lowest (ifindex, VLAN), and a warning is logged.
  - On the sending side, a flood peer given an ESI with `bd-peer create --esi` is not copied to when the source AC is on the same segment. That ESI declares that all of the peer's ports in the BD are on that segment. RT3 (IMET) carries no ESI, so every flood peer made by BGP is copied to and the receiver decides which ports to leave out.

```mermaid
flowchart TB
    SRC["BUM (from remote PE)"]
    DF["End.DT2M (DF = pe1)"]
    NDF["End.DT2M (non-DF = pe2)"]
    CE["shared CE<br/>receives only once"]
    DROP["not sent to the segment's ports<br/>(es_rx_verdict)"]
    SRC -->|flood to both PEs via RT3| DF
    SRC -->|flood to both PEs via RT3| NDF
    DF -->|forward| CE
    NDF --> DROP
```

### DF election convergence (arrival order of RT4 and es create)

Vinbero records RT4 membership even before local attachment and elects only for an attached ESI.
An RT4 received before attachment counts when the wait expires.
The following limits apply independently to origin and next-hop tracking.

The membership has limits, so that a flood of crafted RT4s cannot grow it without bound: 32 member PEs per segment, and in all 256 segments and 8192 paths. A segment this PE attaches is not held to the last two, only to 32 members and to 8 paths per member (RDs and neighbors; paths recorded before it was attached are not removed), so RT4s of other segments that fill the table cannot keep its PEs out of the election; the segments this PE attaches are bounded by `esi_map` (256 entries). An RT4 refused at a limit is not kept. Once its segment is attached, the first read of `esi_map` that sees it so (es create's, or that of the segment's next RT4) asks for a replay of the EVPN routes, which takes it in; until that replay has run, the election runs without it. On a segment already attached, the replay is asked for when a path of that segment is withdrawn and frees room for the refused RT4 (a member slot, or a path of a member at its path limit), as when a PE's old address is withdrawn after its new one was refused. Only the members of attached segments are written to `esi_peer_map`, the map split-horizon reads, and es delete, or es create with the segment not attached, takes them out again. An RT4 writes only the members of its own segment and the peers still waiting after an earlier failed write or removal, of any segment, and a write or removal that fails is redone by the retry of tracked state ([Retrying failed writes](#retrying-failed-writes)), not left for the segment's next RT4. A segment detached so while the table is over the limits for other segments is forgotten, so that creating and deleting segments cannot grow the table without bound; creating it again replays its RT4s.

On graceful restart with a reusable entry, RFC mode holds the installed N and rank while collecting origins.
The first EVPN End-of-RIB or the restart sweep ends the hold and publishes the new result immediately.
Replacing a segment also ends the hold. A ready RFC attachment skips the wait only if it stays attached in RFC mode with the same `local_pe_src_addr`.
Entering RFC mode, reattaching or changing that address starts a new three-second wait after a successful RT4 push.
Legacy mode uses the following hold rule.

Under graceful restart with `pin_maps`, `esi_map` and `esi_peer_map` keep the DF and the members of the previous run, and election holds the segment until the first End-of-RIB for EVPN from a peer, or the restart sweep when none comes, since the RT4s are not all back before then. While it is held, the members that the previous run left, and the DF it left unless that is the operator's recorded DF (which the operator's rule then keeps as at any start), count as candidates beside this PE and the RT4s received, and those members stay in `esi_peer_map`; a candidate whose RT4 is received and then withdrawn drops out. The end of the hold removes the members that no RT4 brought back and elects the DF from the RT4s received ([persistence.md](persistence.md#ethernet-segment)). A cold start needs no such wait: its DF is the operator's or none, and none forwards as this PE being the DF does.

```mermaid
flowchart TB
    subgraph O1["RT4 first (before es create)"]
        direction TB
        A1["receive RT4"] --> A2["record in membership<br/>not attached, election deferred"]
        A2 --> A3["es create"] --> A4["ReelectDF"]
    end
    subgraph O2["es create first"]
        direction TB
        B1["es create"] --> B2["election<br/>(no members yet)"]
        B2 --> B3["receive RT4"] --> B4["election"]
    end
    A4 --> R["converge on the same DF<br/>write DF to esi_map"]
    B4 --> R
```

### Data plane responsibilities

The control plane decides what to install, and the eBPF/XDP data plane executes it fast. The XDP headend applies H.Encaps.L2 toward the End.DT2U SID to unicast frames, and End.DT2 / End.DT2M decapsulate and hand frames to the bridge domain. BUM is replicated to each flood destination with one TC clone per peer, which vinbero_tc_ingress encapsulates on the copy device ([BUM forwarding](fdb_vrf.md#bum-forwarding)). The sending PE applies split-horizon before it clones, and the receiving PE leaves out the ports of a segment by the DF and its split-horizon at End.DT2M. For the interop test setups see `examples/interop-clab/scenarios/evpn-2site` (RT2/RT3) and `evpn-multihoming` (RT4 DF + split-horizon).

```mermaid
flowchart LR
    F["customer frame (bd)"]
    Q{"destination MAC<br/>resolved in fdb_map?"}
    U["unicast<br/>H.Encaps.L2 to End.DT2U"]
    B["BUM<br/>replicate to all End.DT2M peers<br/>with one TC clone per peer"]
    EU["egress: decap with End.DT2 → bd"]
    EB["egress: decap with End.DT2M<br/>only DF forwards / split-horizon suppresses"]

    F --> Q
    Q -->|"resolved (unicast)"| U --> EU
    Q -->|"unresolved / BUM"| B --> EB
```

## SRv6 MUP (mobile user plane)

### Overview

SRv6 MUP (RFC 9433, draft-mpmz-bess-mup-safi) is a service that maps mobile GTP-U sessions onto SRv6. In 5G, the segment between the gNB and the UPF (N3) runs over GTP-U; moving it onto SRv6 segments turns the core into a pure IPv6/SRv6 fabric and removes per-UE tunnel state from the intermediate core nodes.

There are three roles. The MUP Controller (MUP-C) distributes UE session state over BGP, the MUP Gateway (MUP-GW) interconnects with GTP-U on the access side, and the MUP Provider Edge (MUP-PE) delivers traffic to the DN on the data side. The AFI/SAFI is MUP (1/85). As with L3VPN/EVPN, the RD makes routes unique, the RT decides VPN membership, and the SID travels in the Prefix-SID.

### Route types and directions

MUP splits roles by route type, and the route types pair up by direction.

- T1ST (session transformed type 1): a per-UE downlink session. It carries the UE prefix, TEID, QFI and gNB endpoint, and the MUP-PE consumes it.
- T2ST (session transformed type 2): an aggregate uplink session. It carries the endpoint and a variable-length TEID prefix, and the MUP-GW consumes it.
- ISD (interwork segment discovery): reachability of an interwork segment. The MUP-GW advertises it, and it is used to resolve the SID of T1ST. Some peers, including GoBGP v3.6 and v3.7, send the full address. GoBGP ignores extra octets after the prefix and sends only the octets needed for the prefix. Either form withdraws the same route. A prefix shorter than its declared length is an error. GoBGP v3.6 and v3.7 cannot read the short form themselves: on receiving an ISD whose prefix is shorter than a whole address they disable MUP on the session, so keep such ISDs away from them with a policy. They also send the full address in a T1ST. When its UE prefix is shorter than a whole address, that form cannot be told from the draft's, and the TEID is read wrongly, so have such a peer send host prefixes.
- DSD (direct segment discovery): reachability of a direct segment, carrying the segment id of the MUP Extended Community. The MUP-PE advertises it, and it is used to resolve the SID of T2ST.

The pairs are T1ST + ISD for downlink and T2ST + DSD for uplink. T1ST carries the TEID as an exact value, while T2ST carries it as a variable-length prefix (EndpointAddressLength covers the endpoint and the significant bits of the TEID), so one route can aggregate a TEID range. The uplink data plane is designed around this difference (see below).

A T1ST with TEID 0 is malformed.
Vinbero treats it as a withdrawal of the previous T1ST from the same path for that RD and UE prefix.
The TEID is outside the T1ST route key, so the withdrawal applies even if the previous TEID differed.
The same rule applies when GoBGP turns an update rejected by import policy into a withdrawal carrying the new TEID.
The SDK's MUP controller also ignores T1STs with TEID 0.

Vinbero keeps up to 32 paths per MUP route, one per peer and path ID.
It prefers paths without the `LLGR_STALE` community (RFC 9494), which marks paths retained under long-lived graceful restart.
It breaks ties by peer address and then path ID, regardless of arrival order.
The first path determines the session (T1ST, T2ST) or discovery route (ISD, DSD).

A withdrawal or a rejected update removes only the previous path from that source.
Examples include a T1ST with TEID 0, an unusable gNB endpoint, an unusable discovery SID or a session rejected by the RT filter below.
If the session route's own Prefix-SID is unusable (for example `::`), Vinbero ignores it. It then resolves the SID only from ISD (T1ST) or DSD (T2ST) routes and installs nothing while none matches.
If another path remains, Vinbero uses the best remaining path.
With two route reflectors, a withdrawal from one can therefore leave forwarding in place.
Vinbero removes the route when its last path disappears.
Paths outside the first 32 can return on a new advertisement or a replay of the local MUP routing table (Loc-RIB).

```mermaid
flowchart LR
    T1ST["T1ST (downlink)"] --> ISD["ISD (advertised by MUP-GW)<br/>SID resolved by endpoint"]
    T2ST["T2ST (uplink)"] --> DSD["DSD (advertised by MUP-PE)<br/>SID resolved by segment id"]
    ISD --> ENC["MUP-PE: H.Encaps<br/>to UE prefix (interwork SID)"]
    DSD --> FTE["MUP-GW: F-TEID lookup<br/>(direct SID)"]
```

### Importing session routes

Vinbero checks the import RTs of T1ST and T2ST routes separately for `mup_ipv4` and `mup_ipv6`.
If several bindings match, the session goes to the VRF whose name comes first in lexical order.

A binding **declares** a family if it sets an import or export RT for that family.
Vinbero drops unmatched session paths only if a binding declares the family and `bgp.global.mup_default_allow` is off.
An export-only declaration can therefore block every session of that family if no binding imports it.
If no binding declares the family or `bgp.global.mup_default_allow` is on, unmatched sessions use the global VRF (VRF ID 0).

ISD and DSD discovery routes bypass this filter because they resolve SIDs across VRFs.
Withdrawals also bypass it so that previously accepted paths can be removed.

### SID resolution (segment discovery)

L3VPN/EVPN carry the service SID in the route's own Prefix-SID, but MUP also lets session routes resolve their SID from segment discovery routes (RFC 9433 §3). The controller distributes only session state, and each gateway/PE looks up the SID in the other side's discovery routes.

- T1ST → ISD: the interwork SID is resolved by longest match against the ISD prefixes that contain the gNB endpoint. Of ISDs of the same prefix length, one without LLGR_STALE comes before a stale one (RFC 9494 §4.4), then the lowest SID; a stale ISD of a longer prefix still wins over a fresh one of a shorter prefix, since they are different routes. A T1ST whose gNB endpoint is the unspecified address or does not parse installs no downlink, and like a withdraw it removes the session it replaces on the same path.
- T2ST → DSD: the direct SID is resolved from the DSD with the same segment id. Of several DSDs with that segment id, one without LLGR_STALE comes before a stale one, then the lowest SID. A segment id is the Direct Segment Identifier of the MUP Extended Community in any of its three forms (draft-ietf-bess-mup-safi-01 §3.2: 2-octet AS, IPv4 address, 4-octet AS), and two segment ids are the same when both the sub-type and the six octets of the value match (§3.3.12), since the sub-type gives the format. The DSDs and T2STs Vinbero advertises carry the 2-octet AS form only. The MUP projection of the Go control-plane SDK (`sdk/go/cplane/mup`) reads all three forms and matches them by sub-type and six octets (`DirectSegment.SubType`, `High` and `Low`). It differs from the applier in three cases: it takes a 2-octet AS identifier of value 0:0 as a segment, which the applier cannot tell from a missing one, and it rejects a route that carries two Direct Segment Identifiers or another MUP Extended Community sub-type, such as an Interwork Segment one, where the applier takes the first Direct Segment Identifier and ignores the rest.
- A setup where session routes carry their own Prefix-SID is also possible; that SID is then the fallback when discovery cannot resolve one.

Resolution stays within the same VPN. Membership is decided by RT, as with L3VPN: a discovery route is a resolution candidate only when its RT list and the session route's RT list share at least one RT. The RD is a key that makes routes unique per advertiser, not a VPN boundary, so resolution works even when routes of the same VPN arrive with different RDs in a cross-vendor setup. Routes of another VPN cannot take the SID of other sessions by advertising a more specific prefix or the same segment id, as long as the RTs do not overlap.

BGP does not guarantee arrival order, so when a discovery route arrives later, every session of the matching type is resolved again and deferred sessions are installed; when a discovery route is withdrawn, the sessions that depend on it are removed. Resolution is implemented to be deterministic: when ISD longest matches tie on length and when DSD segment ids collide, the lowest SID is chosen, so that map iteration order does not make the data plane flap.

### Wire format of advertisements

When advertising an ISD/DSD, the Prefix-SID carries the endpoint behavior along with the SID: End.M.GTP4.E / End.M.GTP6.E for an ISD. For a DSD it is the End.DT4 / End.DT6 / End.DT46 of the SID function that covers the SID by longest match. Without such a SID function, the DSD carries End.DT4 / End.DT6 matching the family of its address, and a warning naming the SID is logged. A SID of a REPLACE-C-SID locator carries the REPLACE-C-SID flavor of that behavior (RFC 9800), as a VPN route does. When a T1ST carries its own SID, it carries End.M.GTP4.E / End.M.GTP6.E matching the family of the gNB endpoint, not of the UE prefix, because some receiving implementations look at the behavior to decide whether downlink composition is possible. When the SID belongs to a registered locator, the SID Structure sub-sub-TLV (RFC 9252) is derived from that locator's layout and carried too, because receiving implementations that track the next hop by the SID's locator block treat a SID of unknown structure as unreachable. When several locator prefixes contain the same SID, the structure is derived from the locator that allocated the SID, or from the longest-matching locator if no allocation was recorded; for a SID that belongs to no locator it is omitted.

For an ISD, the function and argument lengths are derived not from the locator but from the End.M.GTP4.E / End.M.GTP6.E that executes the SID, because the argument starts at the args_offset of that SID function, which need not equal the locator's function length. The SID function that covers the SID by longest match is looked up, and the locator block and locator node lengths are taken from the locator, the function length is args_offset×8 minus the locator length, and the argument length is 72 for End.M.GTP4.E (IPv4 DA and Args.Mob.Session) and 40 for End.M.GTP6.E (Args.Mob.Session). For example, with a 32/16/16/64 locator and an End.M.GTP4.E args_offset of 7, the ISD advertises 32/16/8/72. When there is no SID function, when its behavior differs from the ISD's behavior (End.M.GTP4.E for an IPv4 prefix, End.M.GTP6.E for an IPv6 prefix), when the function length comes out at 0 or less (the argument starts inside or right after the locator), or when the argument runs past the 128 bits of the SID, the ISD is advertised with the locator-derived structure and a warning naming the SID is logged. A function length of 0 is excluded because receivers that derive the argument position from the SID Structure reject that structure. T1ST and T2ST use the locator's structure. A DSD uses the same argument length as an operator VPN advertisement. It is zero unless the corresponding REPLACE-CSID service prefix is installed. When `sid create`, `sid delete`, `sid flush` or `sid hold release` (SidFunctionService) changes the SID functions, when the SID hold sweep ends a hold, or when `locator create` / `locator delete` changes the locators, the ISDs and DSDs of `mup create` and `bgp advertise-mup` whose SID the changed prefix contains are derived again, and those whose structure or behavior changed are advertised again (a held address hides the shorter SID functions that cover it, so its end can change the function that executes a SID). A route restored after a restart before its SID function was created again (with `settings.pin_maps.enabled: false`) goes out with the locator-derived structure at first and is corrected when the SID function is created. Routes whose SID the change does not touch are not visited. SID functions that other components install (cplane plugins, the auto-advertise of a VRF) do not start this; re-advertise such a route with `mup update` (or `bgp advertise-mup`) after changing its SID function.

The NLRI framing of T1ST differs between versions of draft-mpmz-bess-mup-safi. Vinbero decodes both the -03 form with a source and the -01 form without one, and sends advertisements without a source in the -01 form (23 bytes, with the trailing SourceAddressLength omitted), for interop with peers that speak only -01.

### Data plane responsibilities

The lookup keys are asymmetric between downlink and uplink, matching the information each session route carries.

- downlink (T1ST): for the UE prefix, the MUP-PE combines Args.Mob.Session (gNB, TEID, QFI) into the interwork SID and applies H.Encaps. On the receiving MUP-GW, End.M.GTP4.E reads gNB/TEID/QFI from the SID destination at run time and sends GTP-U to the gNB. The SID carries the session information, so End.M.GTP4.E needs to be set up only once, independent of sessions. GTP6 works the same way: Args.Mob.Session carries only the TEID and QFI, and the gNB's IPv6 address comes from the aux settings on the End.M.GTP6.E side.
- uplink (T2ST): the MUP-GW dispatches in two stages. First, an H.M.GTP4.D_TEID gate placed on the endpoint makes GTP-U recognized as subject to translation; then a longest-match lookup of the GTP-U TEID in mup_uplink_v4_map (LPM) encapsulates toward the direct SID. T2ST carries the TEID as a variable-length prefix, so the map is an LPM, not an exact HASH. On the receiving MUP-PE, End.DT4 delivers to the DN by the inner IP. GTP6 works the same way with H.M.GTP6.D_TEID and mup_uplink_v6_map.

The position where downlink writes the arguments (args offset, in bytes from the start of the SID) is derived from the SID Structure that arrived with the interwork SID. When resolved through an ISD, the ISD's SID Structure and endpoint behavior are used; when falling back to the T1ST's own Prefix-SID, the T1ST's are used. If the gNB endpoint is IPv4, the session is treated as GTP4 (9 bytes of arguments, the gNB's IPv4 address followed by Args.Mob.Session, offset up to 7), and if it is IPv6, as GTP6 (the 5 bytes of Args.Mob.Session, offset up to 11); the offset is the sum of the locator block, locator node and function lengths converted to bytes. For example, GTP4 32/16/8/72 and 32/16/8/0 both give offset 7, and GTP6 32/16/16/64 gives offset 8. An argument length of 0 is accepted because some gateways do not signal the argument length. Without a SID Structure the offset is 7, which operators keep in line with the args_offset of End.M.GTP4.E / End.M.GTP6.E on the receiving side. In the following cases, the session's downlink is not installed, and the headend installed by the earlier advertisement is removed:

- the endpoint behavior is something other than 0 (not signaled) and Opaque (0xFFFF) and is not the one for the gNB's family (End.M.GTP4.E for IPv4, End.M.GTP6.E for IPv6)
- the SID Structure signals transposition, the locator block and locator node lengths are both 0, or the function length is 0
- the function does not end on a byte boundary, or exceeds the maximum offset above
- the argument length is nonzero and shorter than the arguments

Even when the ISD chosen by longest match is rejected, resolution does not switch to a shorter ISD or to the T1ST's own SID. Each time an ISD advertisement is received, the derived offset and its basis (the SID Structure lengths, or the default of 7 without a SID Structure) are logged as one info line, `MUP ISD downlink args offset`; on rejection, the reason is logged as a warning once per advertisement. Even when a re-advertisement changes only the SID Structure, the downlink is recomposed with the new offset and installed again. This check follows the same rules as the SDK's `mup.ArgsOffset`.

Uplink state can be separated per VRF. It works as follows:

1. Declare an ingress access circuit ({interface, VLAN}) on the VRF with `vinbero vrf ac-add`. The VRF gets a vrf_id (allocated by `vrf.Manager`).
2. The ingress front door looks up `ingress_vrf_map` by {ifindex, vlan} and puts the vrf_id in `tailcall_ctx.vrf_id`.
3. The F-TEID entries of T2STs whose import RT matched are installed with that vrf_id in the key, so several VRFs can use the same N3 endpoint address space and TEID space without colliding.
4. A gate is a headend entry too, so it is looked up in the ingress VRF. Gates are therefore placed in the session's VRF and reference-counted per {VRF, endpoint}; the same endpoint in a different VRF is a different gate.
5. The T1ST downlink is written into the session's VRF, keyed by {VRF, UE prefix}; attach the DN side through an AC of that VRF.

If the ingress VRF lacks the gate or the session, GTP-U passes through unchanged.
Vinbero does not look in another VRF.
The AC and BGP binding refer to the same VRF by name, but changing the binding leaves ingress classification intact.
The `examples/interop-clab/scenarios/mup-2site-multivrf` scenario separates two VPNs with identical {endpoint, TEID} pairs by ingress interface.

After an RT change or unbind, Vinbero applies the same import rules to existing sessions.
Removing the last declaration of a family moves unmatched sessions to the global VRF.
If a declaration remains and `bgp.global.mup_default_allow` is off, Vinbero removes sessions with no matching path.
Replaying the MUP Loc-RIB lets a later binding import routes already received.
When a session moves to a free entry, Vinbero normally writes the new entry before removing the old one.
If the session took over an entry at restart and has yet to rewrite it, Vinbero removes that entry first.

Several RDs can carry the same session, for example when two controllers advertise the same UE. The data plane key holds no RD, so only one of those sessions is installed:

| entry | key |
|---|---|
| T1ST downlink | {VRF, UE prefix} |
| T2ST uplink | {VRF, endpoint, TEID, TEID prefix length}; TEID bits past the prefix length do not count |
| owner of either entry | local AS number and session RD |

Two sessions with the same RD can also share a key, for example when their TEIDs differ only beyond the prefix length.
The first session installed normally keeps the entry.
A competing session waits, and a waiting T2ST holds no gate reference.
Vinbero logs the wait and a change of owner at info level.
Waiting does not count as a failed write.

A session is **stale** when all its remaining paths carry `LLGR_STALE`.
Otherwise it is **fresh**.
A stale session yields the entry to a fresh session with the same key if the fresh session can resolve its SID and has a usable outer source address.
The original session does not reclaim the entry just by becoming fresh again.

When a session is withdrawn, loses SID resolution, changes VRF or loses import eligibility, Vinbero immediately checks the other sessions for that key.
It gives the free entry to the first session it can install, in this order.

1. An installed session moving from another VRF comes before waiting sessions.
2. Within each group, fresh sessions come before stale ones.
3. To break ties, Vinbero compares the eight bytes of the RD (type, administrator, assigned number, RFC 4364 §4.2).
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

For GTP4 downlink, the outer IPv6 source also carries the outer IPv4 source of the GTP-U (RFC 9433 §6.6). To enable the embedding:

1. Set `mup_gtp4_source_prefix` to an IPv6 prefix of /96 or shorter on the binding whose `rd` matches the session's RD.
   The import RT may select a different VRF.
   If no binding or more than one binding has that RD, Vinbero silently disables embedding for that RD.
2. On the receiving MUP-GW, set `--gtp-v4-src-position` in `vinbero sid create` for End.M.GTP4.E to the prefix length in bits.
   BGP does not signal this position.
   For a fixed IPv4 source, use `--gtp-v4-src-addr` instead.

The address embedded after the prefix (the anchor) is chosen in this order:

1. The T1ST's Source Address, when it is an IPv4 global unicast address: draft-ietf-bess-mup-safi-01 makes the Source Address the source of the SRv6 header (§3.3.9), and for an IPv4 source it lets an implementation build the IPv6 address from a configured prefix (§3.1.5.3, written for the Source Address TLV).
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

On the egress side, End.M.GTP4.E / End.M.GTP6.E accept, besides encap with an SRH, single-SID packets in the reduced encap that omits the SRH (RFC 8986 §4.1.1), for interop with senders that use H.Encaps reduced.

End.M.GTP6.E also takes the form RFC 9433 §6.5 gives it, as the penultimate SID: with Segments Left 1, the GTP-U goes to the gNB in SRH[0], whether the SRH also holds the SID or leaves it out (a reduced SRH), so one SID serves any number of gNBs. The SID still requires `dst_addr`; a SID that only takes this form can give any address there. With Segments Left 0 or the reduced encap, the gNB is the SID's `dst_addr`; this form is Vinbero's own and serves one gNB per SID, and it is the one Vinbero's T1ST downlink sends (H.Encaps with the interwork SID as its only segment). A packet with Segments Left 2 or more is dropped and counted in `SRH_INVALID_DROP`, as is an End.M.GTP4.E packet with Segments Left other than 0 (RFC 9433 §6.6): End.M.GTP4.E is the last SID, and its gNB comes from the arguments.

The GTP-U/IPv6 that End.M.GTP6.E sends carries a UDP checksum of zero, which RFC 6935 and RFC 6936 allow for tunnels, so the gNB must accept zero-checksum UDP over IPv6: a plain Linux UDP socket drops it unless the `UDP_NO_CHECK6_RX` socket option is set. The checksum is not computed because it covers the whole inner packet. End.M.GTP4.E sends a zero checksum too, which UDP over IPv4 allows to any receiver.

On the ingress side, H.M.GTP4.D and H.M.GTP4.D_TEID convert only GTP-U/IPv4 packets that are not fragmented. An IPv4 fragment (More Fragments set or a nonzero Fragment Offset) goes to the kernel as it arrived: the first fragment holds only part of the inner packet, and a later one starts with bytes of the inner packet, which the UE chooses and can make look like a UDP and GTP-U header with any TEID. Keep the N3 MTU large enough that the gNB does not fragment GTP-U: the inner MTU plus 36 bytes (IPv4, UDP and GTP-U headers), or at least 44 with the PDU Session Container (more when the container carries optional fields). Over IPv6 a fragment carries a Fragment header, so H.M.GTP6.D does not parse it either.

These GTP-U conversions have four limits. H.M.GTP4.D does not put the IPv4 source of the GTP-U packet (the gNB's address) into the outer IPv6 source; it uses the headend entry's `src_addr` as the outer source, so an End.M.GTP4.E that reads the IPv4 source from the outer source (`gtp_v4_src_position`) gets those bytes of `src_addr` instead of the gNB's address: give it the static `gtp_v4_src_addr`. A packet with a PDU Session Container followed by a second extension header, as handover forwarding sends with the PDCP PDU number, is dropped and counted in `GTP_DROP`, because only the first extension header is read. End.M.GTP4.E and End.M.GTP6.E take the T-PDU length from the frame, so Ethernet padding is counted in the outer IPv4 total length or IPv6 payload length, the UDP length and the GTP-U length. End.M.GTP6.D converts an SRH of up to 160 bytes (9 segments and at most 8 bytes of TLVs); a longer SRH, the full 10 segments among them, does not fit the per-CPU `scratch_map` and goes to the kernel unchanged, with the GTP-U still inside.

For the interop test setup see `examples/interop-clab/scenarios/mup-2site`. It emulates MUP-C, MUP-GW, MUP-PE, a gNB and a DN; the controller advertises T1ST/T2ST without SIDs, each gateway/PE advertises ISD/DSD with SIDs, and the test verifies that GTP-U ⇄ SRv6 works in both directions through resolution alone. It also asserts that the downlink outer source embeds the UPF anchor with the per-VRF prefix, and that the TEID and QFI of the downlink GTP-U reaching the gNB equal the T1ST's values.

```mermaid
flowchart LR
    UP["uplink: gNB GTP-U"] --> GW["MUP-GW<br/>gate + F-TEID lookup"]
    GW -->|SRv6 with direct SID| PE["MUP-PE<br/>End.DT4 → DN"]
    DN["downlink: DN → UE prefix"] --> PE2["MUP-PE<br/>H.Encaps (interwork SID)"]
    PE2 -->|SRv6 with Args.Mob.Session| GW2["MUP-GW<br/>End.M.GTP4.E → gNB GTP-U"]
```

## Advertising direction

Besides receiving routes and SR Policies, Vinbero can advertise them. It can advertise local customer prefixes as VPN routes with a service SID, and locally defined SR Policies over SAFI 73. Advertised SR Policies are managed by {distinguisher, color, endpoint}, and withdrawals use the same key. Each carries route targets or NO_ADVERTISE ([Intended headends](#intended-headends-route-targets-and-no_advertise)). MUP can be advertised as well: MUP-C sends T1ST/T2ST, and MUP-GW/MUP-PE each send their own ISD/DSD. Every route this node originates, of any family, is withdrawn by its NLRI, which GoBGP finds without walking its RIB. The owner can withdraw the route even if GoBGP has already removed it. A route one producer advertises cannot be taken over by another producer under another key either; the advertisement is refused with an error. MUP routes are managed by their route type and NLRI key ({RD, prefix} for ISD, {RD, address} for DSD, {RD, prefix} for T1ST, {RD, endpoint, TEID, TEID prefix length} for T2ST). A T1ST's TEID is not part of its key, so advertising a new TEID for a prefix replaces the earlier route, and a delete or withdraw ignores the TEID. A T1ST's RQI is kept with the route and shown by `mup list`, but it is not advertised: the T1ST NLRI has no RQI field, so a receiving PE uses 0. A T2ST's TEID has its bits past the TEID prefix length cleared, so two TEIDs that differ only there are one route, since the NLRI does not carry those bits. If no T2ST matches that key, a delete or withdraw compares each item's TEID before masking with the stored TEIDs for the same RD and endpoint. A match at another TEID prefix length returns an error naming that length. Otherwise the item succeeds. A TEID given with bits past its prefix length and another `--teid-len`, such as the full TEID with no `--teid-len` for a route created with a shorter one, does not match the route: the delete succeeds without removing it. Give the TEID as `mup list` shows it, with the route's `--teid-len`. This check also applies to retries. For example, if two T2STs have the same RD, endpoint and TEID but different lengths, repeating a successful delete returns an error while the other route remains. A MUP route given without route targets (`mup create` and `bgp advertise-mup`) is advertised with the export RTs that the VRF binding of its RD has for the route's family (mup_ipv4 / mup_ipv6). When no binding has the RD, or two bindings have it, the route carries no route target. When a bind, an RT change, an RD change or an unbind changes these export RTs, the matching routes of that RD are advertised again with the new RTs. A route whose re-advertisement fails is logged as a warning and keeps its earlier RTs until that binding's RD or MUP export RTs change again, the route is updated, or vinberod restarts. Route targets given with a route are used as they are and do not follow the binding. `mup list` returns the route targets a route carries and sets `route_targets_derived` on those taken from the binding. A route sent to `mup update` with `route_targets_derived` set takes its route targets from the binding again, so sending the list back as it is keeps the route following the binding.

The EVPN routes this node originates have two writers, EVPN auto-advertise and the `bgp advertise-evpn-*` RPCs, and the session keeps them apart by producer name (`vinbero:export` and `vinbero:operator`), as it does for the VPN routes of auto-advertise and the RPCs. Auto-advertise sends RT2, RT3, RT4 and RT5. The RPCs also send RT1. While one producer owns an EVPN key, the session refuses the other's advertisement of the same route and logs a warning if the other tries to withdraw it. An operator cannot withdraw a VPN, unicast or EVPN key owned by auto-advertise or a plugin. The RPC reports the owner in a per-key error even if GoBGP has already withdrawn the path. A withdraw succeeds if it removes the operator's own record or if nobody owns the key. `bgp withdraw` also takes an `evpn` or `mup_ipv4` / `mup_ipv6` key, but it leaves the record the advertisement saved: an EVPN route from `bgp advertise-evpn-*` comes back from that record at the next start, and never removes a MUP route: a key that names none reports success, and one that names a route is refused as another producer's. Withdraw those routes with the matching `bgp withdraw-evpn-*` or `mup delete`. Auto-advertise tries a refused RT2 again at each pass and logs the refusal once per MAC, so its route goes out once the operator withdraws theirs. An RT3 or RT4 advertised again under the same key ({RD, Ethernet Tag} or {RD, ESI}) with another next hop, which is the originating router's IP in the NLRI, replaces the earlier route, which is withdrawn first. EVPN routes, like those of every family, are withdrawn by their NLRI. GoBGP withdraws a local RT2 itself when it receives an RT2 for the same MAC with another ESI and a higher MAC Mobility sequence number (RFC 7432 §15), and the exporter's subsequent withdraw succeeds, so auto-advertise forgets it and advertises the MAC again once it is learned again.

## graceful restart

With `settings.graceful_restart.enabled` turned on, vinberod exchanges BGP Graceful Restart (RFC 4724) on each session and keeps forwarding during a restart for the graceful restart families. These are the built-in families (`vpnv4`, `vpnv6`, `evpn`, `sr_policy_ipv6`, `mup_ipv4`, `mup_ipv6`, `ipv4_unicast`, `ipv6_unicast`) and the configured opaque families, or the subset that `settings.graceful_restart.families` lists. This section describes VPNv4 / VPNv6, IPv6 unicast and EVPN. `settings.pin_maps.enabled` is required, because the forwarding state (headend entries, ECMP groups, EVPN entries, SIDs) stays in the pinned maps. The data plane side is covered in [persistence.md](persistence.md#graceful-restart).

- Capability: each neighbor is sent the Restart Time (`restart_time_sec`) and a per-family tuple for each graceful restart family that is configured on that neighbor. The peer deletes the routes of the other families as usual when the session closes.
- **Long-lived graceful restart (LLGR)** lets a peer that keeps forwarding during a restart (the **helper**) retain paths beyond the ordinary Restart Time (RFC 9494).
  Set `settings.graceful_restart.enabled` and `settings.graceful_restart.long_lived.enabled` to enable LLGR.
  `settings.graceful_restart.long_lived.families` can restrict LLGR to a subset of the graceful restart families.
  A family outside the configured graceful restart list is an error.
  - `settings.graceful_restart.restart_time_sec` sets the Restart Time (1 to 4095 seconds, default 120).
    `settings.graceful_restart.long_lived.restart_time_sec` sets the advertised Long-lived Stale Time (1 to 16777215 seconds, default 3600).
    See [configuration.md](configuration.md#settingsgraceful_restart).
  - Only families that negotiated LLGR get the extra time.
    When Restart Time expires, the helper withdraws paths marked `NO_LLGR`.
    It may keep the other stale paths for up to the advertised Long-lived Stale Time.
  - Vinbero prefers a usable fresh path over one marked `LLGR_STALE` for the same route.
    It treats a path carrying both `LLGR_STALE` and `NO_LLGR` as withdrawn.
- Stop (this node is the restarting speaker): auto-advertise does not withdraw routes, and sessions close without sending a NOTIFICATION. The peer (the helper) sees the TCP connection close, keeps this node's routes as stale for the Restart Time, and keeps using them for forwarding. A crash also closes TCP, so it has the same effect. Sessions that did not exchange graceful restart are sent a NOTIFICATION (Cease) as before.
- Start: if the previous run's maps remain, the Restart State bit in OPEN and the Forwarding State bit of each family are set. GoBGP holds back advertising this node's routes until it has received End-of-RIB from every neighbor or `restart_time_sec` has passed (selection deferral), and then sends the routes and End-of-RIB. The peer then deletes the stale routes it did not receive again.
  - A neighbor accepted through a range of `bgp.dynamic_neighbors` is treated like a configured neighbor: if it connects within the time given in the next item, its OPEN carries both bits, and while the restart is not over, GoBGP also waits for its End-of-RIB before it advertises a family that no session has received yet. A range neighbor that connects again in that time is not waited for again, so a neighbor that keeps reconnecting cannot hold the advertisements back. The deletion of the previous run's entries does not wait for range neighbors ([persistence.md](persistence.md#graceful-restart)).
  - A neighbor takes part in the restart only within its `hold_time_sec` plus `restart_time_sec` after startup (plus `long_lived.restart_time_sec` with long-lived graceful restart). A peer notices that the previous session has gone a Hold Time later at most, and keeps this node's routes stale for the Restart Time from then, so after that time there is nothing left to keep. Within that time the neighbor's OPEN carries both bits even when the restart is over or the neighbor is not waited for, since its peer may still keep this node's routes. A neighbor added or connecting later (an unnumbered neighbor whose link comes up late, a dynamic neighbor that connects late) gets neither bit and is not waited for. A neighbor added with `vinbero bgp peer add` while vinberod runs never takes part. The times are the ones configured now; a previous run with longer ones is not covered. Nor is any neighbor waited for in a family whose routes have already been sent to a session: holding the family back then would delay its withdrawals to that session, and the advertisement at the end of the wait sends only the current routes, so those withdrawals would never be sent.
  - Routes of a binding whose `endpoint_behavior` names a plugin codepoint enter BGP after the plugin declares its SID again and an XDP program is in that SID's endpoint slot. Registered XDP plugins are loaded again at the beginning of startup ([persistence.md](persistence.md#plugin-registration)), and plugins are restored before neighbors are added and their first declaration is awaited for up to 5 seconds, so these routes enter BGP before End-of-RIB. If a plugin misses the wait, or an XDP plugin could not be loaded again, End-of-RIB goes out first. The peer deletes those routes and then receives them again, and forwarding to them stops in between.
  - For this reason neighbors are added only after auto-advertise has put the startup routes of the VRFs (and the underlay routes) into BGP. If neighbors were added first, End-of-RIB could reach a neighbor that connects right away before those routes, and the peer would delete the routes and then receive them again, stopping forwarding to them in between. The wait is up to 5 seconds; if it does not finish, a warning is logged and the neighbors are added anyway. This happens, for example, when reading the kernel route table keeps failing, and the forwarding interruption described above can then occur. EVPN auto-advertise also puts its routes into BGP before the neighbors are added: RT3 and the RT2s of the MACs in the bridge's FDB for the bridge domains enabled at startup, and the routes of the Ethernet Segments restored from `state.json`.
  - TCP listening (`bgp.global.listen_port`) starts after every neighbor has been added. The kernel refuses connections that arrive earlier (ECONNREFUSED), and the peer reconnects at its connect retry interval. If listening started first, GoBGP would accept a connection from a neighbor not yet added and close it right away. FRR then does not reconnect for about 30 seconds, so `restart_time_sec` can run out first. When that happens, the entries that the previous applier wrote from that neighbor's routes are deleted just before the routes are received again, and forwarding to those routes stops. Listening starts after neighbors are added even on startups that do not use graceful restart.
  - This node does not connect to a `passive: true` neighbor even after a restart, so the session comes back only when the peer connects. If graceful restart families (see Capability above) are configured on that neighbor, the peer waits for this node's restart as a helper. Some helpers do not connect on their own while they wait (for the Restart Time this node announced). FRR 10.2.1 has been confirmed not to connect in this state: while waiting (`PEER_STATUS_NSF_WAIT`), FRR stops its connect timer, as for a passive neighbor ([`bgp_timer_set` in bgpd/bgp_fsm.c, `case Active`](https://github.com/FRRouting/frr/blob/frr-10.2.1/bgpd/bgp_fsm.c#L358-L379)). The session with such a peer does not come back until the Restart Time has passed. If this node restarted without changing `restart_time_sec`, that is about when this node's own `restart_time_sec` runs out. If routes arrive later than that, the entries that the previous applier wrote from that neighbor's routes are deleted first, and forwarding stops until the routes are received again. When you use graceful restart with such peers, put `passive` on the peer's side, not on this node. When graceful restart is enabled, vinberod logs a warning line at every startup for each such `passive` neighbor, also when its `passive` or its families come from its `peer_group`, and for each `bgp.dynamic_neighbors` range whose `peer_group` negotiates graceful restart for one of its families: this node never connects to a range neighbor.
- Received routes: the entries that the previous applier wrote are kept at startup instead of being deleted. When routes arrive on the new sessions, the same entries are written again, and once End-of-RIB has arrived from every neighbor, or `restart_time_sec` has passed since startup finished, the entries not received again are deleted. For EVPN, a route received again rewrites its FDB entry in place and its bridge domain peer at the same index ([persistence.md](persistence.md#evpn-entries-under-graceful-restart)). End-of-RIB arrives on the same subscription as the routes and is counted after the applier has written the routes before it. For this reason neighbors are added after the demux has subscribed (GoBGP hands over an End-of-RIB it had received at subscription time before it resends the routes that preceded it).
- As a graceful restart helper, Vinbero keeps forwarding on the peer's paths during the ordinary Restart Time.
  A restart alone does not give these paths lower preference.
  When the peer returns and sends End-of-RIB, GoBGP withdraws paths it did not receive again.
  FRR acts as a helper by default.
  - If both sides connect at the same time when the peer comes back, a connection from the peer can arrive after the session has been established on the connection this node opened. GoBGP holds that connection for up to 5 seconds; if the peer closes it in that time, GoBGP treats it as a connection collision (RFC 4271 Section 6.8) and keeps the session and the stale routes. If the peer does not close it, GoBGP assumes that the peer restarted before this node noticed that the old TCP connection had gone (RFC 4724 Section 4.2) and switches the session to the new connection. Routes still stale from the previous restart are deleted at that point.

If a neighbor does not come up, its End-of-RIB is awaited until `restart_time_sec`. Meanwhile, advertising new routes to the other neighbors is delayed too, while the peers keep the previous routes. A neighbor with `admin_down: true` is not awaited, neither for this node's advertisements nor before the entries not received again are deleted: it opens no session. If it is enabled within the time above, it takes part in the restart from then on, like a neighbor added then; the deletion of the entries still does not wait for it.

## GoBGP MRT dumps

When rotating MRT dumps, the GoBGP fork used by Vinbero applies the Go time layout only to the last component of `mrt-dump.config.file-name`. For example, in `/var/log/bgp-20261225/20060102.dump`, the directory name `bgp-20261225` stays unchanged. A table dump without rotation also keeps the file name as written. This setting belongs to `gobgpd`. `vinberod` does not expose it.

## Future BGP SRv6 services

This document is the home for SRv6 over BGP, so services added later go here too. All of them build on the same mental model as the rest of this document: distinguishing and installing by RD/RT, steering with color and SR Policy, and MUP's resolution through segment discovery. When you add a service, write at the same level of detail as the VPNv4/v6, EVPN and MUP sections what it distinguishes by RD/RT, what it binds to a service SID, and how Vinbero divides the work to install it.

## Referenced RFCs

- RFC 4724: Graceful Restart Mechanism for BGP (restarting speaker and helper, End-of-RIB, Restart State / Forwarding State bits)
- RFC 9252: BGP-based SRv6 services (L3VPN service SID and transposition, §6 EVPN and Local Bias, §8 steering)
- RFC 9256: SR Policy architecture (candidate paths, §2.9 active path selection, protocol-origin)
- RFC 9830: Advertising SR Policies in BGP (SAFI 73 NLRI, Tunnel Encap, Segment Type B)
- RFC 9012: Tunnel Encapsulation attribute (§4.3 Color Extended Community)
- RFC 8986: SRv6 Network Programming (End / End.DT4 / End.DT6 / End.DT2U / End.DT2M / H.Encaps)
- RFC 9831: SR Policy segment type extensions (Types C to K; a list with one is not used)
- RFC 7432: BGP MPLS-Based Ethernet VPN (EVPN route types RT2/RT3/RT4)
- RFC 8584: EVPN default DF election (algorithm 0 in rfc7432 mode)
- RFC 9433: SRv6 Mobile User Plane (End.M.GTP4.E / End.DT4 / Args.Mob.Session and the other GTP behaviors, §6.6 IPv4 source address embedding)
- draft-mpmz-bess-mup-safi: signaling MUP routes (ISD/DSD/T1ST/T2ST) with the BGP MUP SAFI (85)
- draft-ietf-dmm-srv6-mobile-uplane and related drafts: SRv6 MUP architecture
