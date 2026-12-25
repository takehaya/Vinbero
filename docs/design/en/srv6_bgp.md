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

### Implementation in Vinbero

Vinbero builds this distinguishing and installing out of the following components.

- BGP speaker: by default, gobgp running in-process. gobgp exchanges VPNv4/VPNv6 with peers and passes received routes to the route handler. The BGP speaker is a replaceable interface, and gobgp is its default implementation.
- route handler (applier): extracts the RD, prefix, service SID, RT and next hop of each received route.
- VRF-to-RT mapping: each VRF's RTs are registered beforehand through the config or RPC and kept in a map keyed by VRF name. Bindings registered over RPC are also saved in the state file, and on restart they are restored before BGP sessions start ([persistence.md](persistence.md#vrf-bgp-bindings)). A binding can hold RTs and an import/export direction per family (vpnv4 / vpnv6 / evpn / mup_ipv4 / mup_ipv6). The applier checks a route's RTs against the import RTs of that family and drops routes that match none of them.
- encap entry generation: a matching route becomes an H.Encaps headend entry (segments = [service SID]) and is written into the eBPF LPM trie keyed by {vrf_id, prefix} (the headend map) under the vrf_id of every VRF whose import RT matched. If several VRFs import one route, it goes into each of them. Each destination has one ECMP group per {VRF, family, prefix}, and only paths from different PEs (RDs) that go into the same VRF share a group. RT alone decides the VRF; the RD only tells paths apart. While no binding declares the family with RTs, the default is allow and routes are written to vrf_id 0 (the global VRF). Writes carry an owner tag so that a later withdraw removes exactly the routes of that owner. A withdraw carries no RT, so the applier records which VRFs it installed each path into and removes the path from all of them. The data plane looks up only entries of the VRF that the ingress AC classified, so attach the tenant CE through an access circuit of that VRF ([vrf.md](vrf.md#bindings-without-access-circuits)).
- encap source: the outer source IPv6 address is taken from the prefix of the configured local locator. Locators registered with `vinbero locator create` are also saved in the state file and restored on restart before bindings are applied and BGP sessions start, so `bgp.global.source_locator` and a binding's `default_locator` resolve for the first route that arrives and the first auto-advertise ([persistence.md](persistence.md#locator)). The service SIDs of auto-advertise (End.DT4 / DT6 / DT2 / DT2M) are saved in `service_sids` in the state file and reused across restarts with the same VRF / bridge domain and locator ([persistence.md](persistence.md#auto-advertise-service-sids)).

A BGP UPDATE implicitly replaces all attributes, so when a re-advertisement of a tracked NLRI arrives with unusable content, the applier removes the route just as it would for a withdraw. A re-advertisement whose service SID is no longer usable (empty, or a non-routable value such as all-zero `::`, including values rejected as invalid by decode-time validation) is skipped after the applier removes the L3VPN headend entry, the EVPN RT2 FDB / bd_peer, the RT3 flood bd_peer, the per-EVI A-D aliasing contribution, or the MUP ISD/DSD discovery and the sessions resolved through it. For EVPN RT1/RT2/RT3, a re-advertisement replaces only the earlier route received from the same neighbor. It replaces that route even when the next hop differs, and if routes from other neighbors exist, the applier switches to one of them (see "When EVPN routes arrive from several neighbors" below). MUP routes are handled in the same way (see "Route types and directions" under SRv6 MUP). Removal on a re-advertisement whose RT no longer matches any import filter applies to the route types that have a filter: L3VPN, EVPN RT2/RT3 and per-EVI A-D (bridge-domain binding mismatch), and MUP session routes (T1ST/T2ST). MUP discovery routes (ISD/DSD) deliberately bypass the import-RT filter for cross-VRF resolution, so an RT mismatch never removes them.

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

- Binding changes: a family with no binding that holds vpnv4 / vpnv6 RTs imports every received route (default-allow). When creating, updating or deleting a binding, or adding or removing RTs or families, changes the import decision for that family, the routes are re-evaluated. More import RTs bring in routes that were dropped before. Fewer RTs or bindings remove from the data plane the routes that no VRF imports any more. The first binding ends default-allow, and routes that were in the global VRF move to the VRFs that import them. Changes that alter which VRF imports an RT, and not only whether it is imported, are re-evaluated too, for example adding an RT that another VRF already imports or moving an RT to another VRF. Routes leave the VRFs that no longer import them and enter the VRFs that now do. Changes that leave the decision as it was, such as binding again with the same content, are not re-evaluated. Changes to the MUP families (mup_ipv4 / mup_ipv6) re-evaluate the MUP loc-rib in the same way. Changes to the EVPN family re-evaluate the EVPN loc-rib, and remove the entries installed by RT2s, RT3s and per-EVI Ethernet A-D routes that no VRF's bridge domain takes any more. A bridge detach re-evaluates it too ([vrf.md](vrf.md#bridge-facet)). Adding an EVPN import RT to a VRF with a bridge facet also reapplies the EVPN loc-rib to the receive path within the RPC. The re-evaluation is asynchronous, and the RPC does not wait for the removal to finish. Right after an import RT is removed, routes can stay in that VRF for a while, until the retry described below removes them.
- Registering the source locator: the source of headend entries comes from the locator named by `bgp.global.source_locator`, so routes that arrive while this locator is missing cannot be written even when they are imported, except GTP4 T1STs whose source is embedded through `mup_gtp4_source_prefix` (a warning is logged once per prefix for L3VPN and once per session for MUP). Registering this locator with `vinbero locator create` writes them within that RPC. This covers the tracked L3VPN routes and the MUP session routes (T1ST/T2ST); for EVPN, the applier then fetches the loc-rib again and writes the routes. If writing a route fails, the failure is logged, the locator registration still succeeds, and the retry described below takes over.
- Registering the source locator again with a different prefix: entries already written get their source rewritten to the new prefix within the registration RPC as well. Peers do not need to resend routes. This covers the L3VPN ECMP groups and triggers, the EVPN RT2 (unicast) and RT3 (BUM) bd_peers, the EVPN aliasing groups and ES peers, and MUP T1ST and T2ST. EVPN bd_peers are rewritten at the same index, so FDB entries and BUM flood slots stay the same. MUP T2ST gates hold no source, so they are not rewritten. Rewriting an ECMP group resets its liveness bitmap, but the prober carries over the down state it had at the moment of re-registration. Entries whose rewrite fails are rewritten by the retry described below; until then, bd_peers keep the old source and aliasing segments fall back to per-PE forwarding. bd_peer rewrites are batched per bridge domain, and the BUM flood state is rebuilt only once for that BD. A bd_peer_reverse_map entry only holds an index and an ESI keyed by the remote PE's source and does not depend on the local source, so it is not rewritten. Registering again with the same prefix rewrites nothing. GTP4 T1ST entries that embed a per-VRF source through `mup_gtp4_source_prefix` do not use the locator, so they keep that source. Headend entries that a plugin declared without src_addr keep the source they had when declared and do not change until the plugin declares them again.
- Deleting the source locator: entries already written keep forwarding with the source they hold. A warning is logged once on deletion. New entries, meaning the first write for an arriving route, are not written until the locator is registered again; GTP4 T1STs with an embedded source do not wait. Changes to entries already written do not wait and are written with the source the entry holds. A GTP4 T1ST whose embed goes away meanwhile is written with the locator address it last saw, or, if it never saw one, with the source it holds. Members that leave an ECMP or aliasing group are removed at once, and MUP SID re-resolution and MACs newly learned behind an already written PE are applied as usual. Aliasing segments with no recorded source fall back to per-PE forwarding. Entries whose routes are gone are removed even without a locator.

> Take care when you reduce bindings. When `vinbero vrf-bgp unbind`, `vrf-bgp rt remove`, `vrf-bgp family remove` or a similar command leaves no binding with vpnv4 / vpnv6 RTs, that family returns to default-allow and every received route enters the data plane. The result is the same as starting a node with no binding. vinberod logs a warning once when this happens. If you only want to remove one tenant's routes, keep a binding with the import RTs of the tenants that stay instead of deleting the last binding.

Re-evaluation after a binding change runs asynchronously in a goroutine separate from the RPC, and the RPC does not wait for it to finish. The binding manager detects each binding change once, whichever path made it, so a change that a later change reverted is still re-evaluated. Requests that arrive during a run are merged into the next run. Routes dropped by re-evaluation are logged as a count on one line, not route by route.

#### Retrying failed writes

When a write to or removal from the data plane fails during a re-fetch, a locator registration or the processing of received routes, the same goroutine retries it (unicast kernel routes are retried by a separate goroutine). A retry does only what the failure needs.

- When writing or removing state the applier tracks fails (L3VPN ECMP groups, MUP sessions, EVPN bd_peer rewrites and aliasing segments, SR Policy entries in sr_policy_map), only the step that rewrites the tracked state runs again. The loc-rib is not read again. Failures during received-route processing also land here, and so does the removal of the previous run's VPN triggers and ECMP groups that the graceful restart sweep could not delete.
- When a kernel write or removal fails for an IPv6 unicast prefix, the prefix becomes pending rewrite and is rewritten by a step that rewrites only the unicast kernel routes. The same goes for the first write of a prefix that has no route in the kernel yet, and for the write after a plugin that claimed the route lets it go. At rewrite time, if some peer advertises a route, that route is written; if no peer does, the route is removed. A prefix stays pending until a write or removal succeeds.
  - While a route cannot be written, an earlier route in the kernel is kept. gobgp does not resend unchanged routes, so deleting it could leave an advertised prefix without a route. Routes that the previous run left behind through graceful restart also stay, for the prefixes received again, until they can be written.
  - The retry count, the interval and the 5 minutes after retries stop are counted separately from the other families. A route whose next hop is unreachable can keep failing as long as the peer advertises it, and counting it together with the rest would leave the L3VPN, MUP and EVPN retries stopped too. Binding changes and locator registration do not rewrite unicast routes.
  - Failed rewrites are not logged per prefix. Each run logs one error line with the number of failures and the last failure.
- For EVPN RT2 and RT3, a failure to install, switch over or remove is redone within the step that rewrites the tracked state, because gobgp does not send the next update. A bd_peer that could not be removed keeps its index reserved, and if a route with the same SID arrives again, the bd_peer is rewritten and reused.
- If the loc-rib cannot be read, the whole re-fetch runs again.

The retry interval starts at 1 second and doubles up to a maximum of 30 seconds. Each failure gets up to 6 retries (after 1, 2, 4, 8, 16 and 30 seconds, about 1 minute in total), and a write or removal that failed during received-route processing is redone once, without waiting, before those. If it still fails, one error line logs the number of writes still failing and retrying pauses. This keeps failures that waiting cannot fix, such as a bridge domain whose flood list is at its limit, an entry owned by another owner or a full map, from making the applier read the loc-rib over and over. A new request (a binding change or a locator registration) runs at once without waiting for the retry delay, takes the pending retry along with it, and starts the count and the interval over. Requests caused by a failed write during received-route processing do not start the count over. While retries continue, such a request joins the next retry, and the delay and the count carry on. After retries stop, requests caused by failures are not run at once for 5 minutes, so that a write that keeps failing does not restart the retries on every received-route update. If failures of tracked state remain, or a new one happens within those 5 minutes, the step that rewrites the tracked state is retried when the 5 minutes are up. Entries that no later update will reach, such as withdrawn routes, are removed again at this point. A binding change or a locator registration triggers a retry without waiting for the 5 minutes (except for unicast kernel routes).

When an L3VPN ECMP group or trigger is deleted while some L3VPN prefix (EVPN RT5 included) is waiting after a failed write, the step that rewrites the tracked state runs at once. This way a prefix that could not be written because `ecmp_group_map` was full is written as soon as space frees up. Prefixes waiting for the source locator to be registered and prefixes whose entries cannot be built cannot be written even when space frees up, so they do not count as waiting. Groups are deleted by the withdraw of a prefix's last route and by the graceful restart sweep. A failed deletion triggers the same step, because some entries may already have been deleted before the failure. For the same entry after it was written, though, this happens only once, on the first failure. When the deletion failed because another owner holds the entry, nothing was deleted, so the step does not run. And when the failure happens inside the step that rewrites the tracked state, that step's own retry takes over. Likewise, when routes were dropped at the tracking limit ([ecmp.md](ecmp.md#l3vpn-path-aggregation)) or at the limit of the EVPN RT5 GW-IP resolution table and a withdraw or similar frees a slot, the applier fetches the loc-rib of that family again at once (`vpnv4` / `vpnv6` for L3VPN, `evpn` for EVPN RT5). Dropped routes are not recorded, so without the re-fetch they would never be imported, even while they are still advertised. While retries continue, the next retry runs without waiting for the delay, and the count carries on. Even within the 5 minutes after retries stop, the step that rewrites the tracked state runs once, and if it fails, the 5 minutes start over from then. The loc-rib re-fetch starts its count from zero, the same as a request from a binding change. If retries still stop because the loc-rib cannot be read, that family is fetched again when the 5 minutes are up.

### When IPv6 unicast routes arrive from several peers

IPv6 unicast routes go into the kernel FIB. Routes are remembered per peer (per path with ADD-PATH), and one of them is chosen and written per prefix. Routes from several peers are not combined into multipath.

- The choice goes by lowest peer address first and, within the same peer, lowest ADD-PATH path id first. Arrival order does not matter. LOCAL_PREF, AS_PATH and MED are not considered.
- If the kernel rejects the next hop of the chosen route, the next route is tried. When the next route is written, a warning is logged.
- When the route in use is withdrawn, the prefix switches to one of the remaining routes. The kernel route is deleted only when the last route is withdrawn. If the most preferred route is still in use after a withdraw, nothing is written to the kernel (a prefix pending rewrite is rewritten).
- When a plugin claims one of the routes, the other peers' routes for the same prefix stop reaching the applier as well, and the kernel route is deleted. When the claimed route goes away, one of the remaining routes is chosen and written again.

### IPv6 unicast next hops and kernel routes

The BGP next hop becomes the gateway of the kernel route as it is. The kernel accepts only gateways on a directly connected network, so a route whose next hop lies behind another route, such as the loopback of an iBGP peer behind a router, cannot be written. Nothing resolves a next hop to a directly connected gateway.

When an interface goes down, the kernel deletes the routes through it. If the BGP session continues over another interface, the peer does not resend the routes, so while BGP is enabled vinberod watches the main table for changes and rewrites them. This also covers `ipv6_unicast` received from neighbors added or updated at run time through `BgpPeerService`.

- When a vinberod route (protocol `bgp`, metric 986) disappears from the kernel, it is rewritten at once. If another peer's route has a reachable next hop, the prefix switches to that route. If none can be written, the prefix becomes pending rewrite. The same happens when another program deleted the route. Deletions of BGP routes with a different metric are ignored.
- When a route without a gateway, such as the connected route created when an address is added, is added to the main table (whatever its protocol), the prefixes whose next hop falls inside it and whose preferred route is missing from the kernel are written. This happens at once, even during the 5-minute wait. Prefixes that had switched to another route return to the preferred one.
- When monitoring is interrupted (by a receive buffer overflow or the like) and then resumes, every prefix is compared with the kernel routes and the missing ones are written.
- With `net.ipv6.route.skip_notify_on_dev_down` set to 1, the kernel does not report routes it deleted because an interface went down. In that case the prefix does not switch to another peer's route and is rewritten when its network becomes directly connected again.
- When only the carrier drops, the kernel does not delete routes.
- If a route that the previous run left behind through graceful restart disappears before the peer resends its routes, it is not written until they are resent.

### Carrying the service SID (transposition)

A service SID may arrive with the transposition of RFC 9252 §4, in which part of the SID is transposed into the MPLS label field. Vinbero itself does not transpose and advertises label 0 with the 128-bit SID as it is. On receipt, Vinbero undoes the transposition and assembles the full SID before installing it. This way the ingress side encapsulates toward the correct full SID whatever allocation the egress PE uses for its service SIDs.

The transposed bits go into the high-order bits of the label field. The width of the label field depends on the route type (RFC 9252 §3.2.1, §5, §6).

- VPNv4 / VPNv6: the 20-bit label in the NLRI.
- EVPN: the whole 24-bit field. RT2 (Label1 for the L2 Service TLV, Label2 for the L3 Service TLV), per-EVI RT1 and RT5 use the MPLS Label in the NLRI, RT3 uses the label of the PMSI Tunnel attribute, and per-ES RT1 uses the label of the ESI Label extended community.

A SID whose transposition length exceeds this width, or whose transposition starts inside the locator (block and node), is invalid and is not used. Transposition covers the function or the argument, and for EVPN a transposition that rewrote part of the locator would also change the source the receiver derives. On routes with no label field (MUP and opaque NLRIs, RT3 without a PMSI Tunnel attribute, per-ES RT1 without an ESI Label, and the L3 Service TLV of RT2 without Label2), a SID that signals transposition is invalid, because there is no place to carry the transposed bits and the SID cannot be assembled (RFC 9252 §7). For an EVPN SID whose SID Structure has no locator length, the check treats the locator as /48, the same as when deriving the source. Only MUP ISDs keep the SID and the SID Structure as received. They are kept to stop the fallback to a shorter ISD (see below) and are not used to install sessions.

When the Prefix-SID attribute holds more than one Service TLV of the route's type (L3 for VPN, MUP, EVPN RT5 and the RT2 L3 SID; L2 for the other EVPN routes), only the first one is examined (RFC 9252 §7). If the first TLV has no usable SID, the SIDs of later TLVs are not used and the route is treated as having no SID. The endpoint behavior and custom Sub-Sub-TLVs are also taken from the same Information Sub-TLV as the SID.

When Vinbero does not know the endpoint behavior of a SID that has an argument (a nonzero argument length in the SID Structure), it does not use the SID (RFC 9252 §3.2.1), since it cannot tell where the argument goes or what it means. The applier treats such a route like a route with no SID and removes what the same route installed before. The known behaviors are Vinbero's own behaviors (the codepoints plugins cannot claim); routes with a behavior that a plugin claimed never reach the applier and go to the plugin. Behavior 0 (not signaled) and Opaque (0xFFFF) only hide the behavior, so this rule does not apply to them. A SID without an argument is used as before, even when its behavior is unknown. The rule does not apply to the SIDs of MUP ISDs and of T1ST itself: deriving the position of the downlink argument already rejects behaviors other than End.M.GTP4.E / End.M.GTP6.E (and 0 and Opaque), and a rejected ISD also stops the fallback to a shorter ISD (see below).

### Advertisement and withdrawal

In the other direction, Vinbero can advertise local customer prefixes as VPN routes with a service SID. An advertised route is identified by the tuple of family, prefix and RD, and a withdrawal uses the same identification. VPNv4 and VPNv6 differ only in family and use the same mechanism.

VPN routes and IPv6 unicast routes are validated before they are handed to BGP. A route that fails validation is not advertised, and the RPC returns an error for that route alone.

- The family of a VPN route is `vpnv4` or `vpnv6`, nothing else.
- The prefix is written in the same address family as the family: IPv4 for VPNv4, IPv6 for VPNv6 and IPv6 unicast. IPv4-mapped notation such as `::ffff:10.0.0.0/120` is not accepted. The NLRI carries no information about the address family, so a mismatched prefix is read by the peer as a different prefix, or the UPDATE fails to parse and the session drops. The prefix in a withdrawal key is validated the same way and rejected on a mismatch.
- The service SID attached to a route is a global-scope IPv6 unicast address. IPv4, IPv4-mapped notation, `::`, loopback, link-local and multicast are not accepted. A zone does not go on the wire, so it is stripped before the check. The SIDs of MUP routes and opaque-family routes get the same check.
- For the next hop, only values the receiver would not accept are rejected: empty, multicast, IPv4 addresses in `0.0.0.0/8` other than `0.0.0.0` and in `240.0.0.0/4` (the receiver drops the route as having an invalid next hop), and `::` with a zone and `::ffff:0.0.0.0` (GoBGP does not replace these with the session address and sends them as the unspecified address). IPv4-mapped notation is checked as an IPv4 address, and a zone is stripped before the check because it does not go on the wire. IPv4, loopback and link-local next hops are accepted. GoBGP replaces `::` and `0.0.0.0` with the local address of each session. MUP routes get the same check. The next hops of auto-advertise, `MupService` and SR Policy stay limited to global-scope IPv6 unicast addresses, as before.

Advertisement works per VRF. auto-advertise watches the kernel table of the binding's VRF and sends routes with that VRF's RD, its export RTs and its End.DT4/DT6 SID. When two VRFs hold the same prefix, different RDs keep them separate routes in the advertisement, and the receiver puts them into separate VRFs by RT. If two VRFs get the same RD, routes for the same prefix merge into one in BGP, so use a different RD for each VRF.

A binding's `redistribute` advertises routes of protocol kernel with `connected` and routes of protocol static with `static`. Of the routes the kernel adds to the table for the addresses of the VRF's ports and VRF device, `connected` advertises the subnet routes (such as `10.1.1.0/24` and `2001:db8:1::/64`) and the local routes of the addresses themselves (such as `10.1.1.1/32` and `2001:db8:1::1/128`). An IPv4 /32 on the VRF device or on a dummy device used as a loopback has only a local route, so it is advertised through that route. Routes of type broadcast, anycast and multicast are not advertised: the route of a subnet's IPv4 broadcast address, the routes of the IPv6 subnet-router anycast addresses that the kernel adds on a host with forwarding enabled, and the route of `ff00::/8`. Nor is a prefix that lies within the IPv6 link-local range (`fe80::/10`) or the multicast ranges (`224.0.0.0/4`, `ff00::/8`), whatever its type and protocol, such as the `fe80::/64` and the local route of the link-local address that the kernel adds for each port. Nor is an IPv6 prefix within the IPv4-mapped range (`::ffff:0:0/96`). None of these is a destination that needs a route of its own: a broadcast or anycast address lies within the route of its subnet, and a receiving Vinbero hands packets to IPv6 link-local and multicast addresses to its own kernel before the headend lookup ([forwarding_model.md](forwarding_model.md)), so these routes would only take up `max_prefixes` and entries in the receivers' tables. A prefix within the IPv4 link-local range (`169.254.0.0/16`) is advertised like any other unicast prefix, such as a static route to `169.254.169.254/32` or the subnet of a `169.254.10.1/30` address on a tunnel: the headend encapsulates packets to these destinations like other unicast ([forwarding_model.md](forwarding_model.md)), and the kernel adds no route within this range on its own. The route of the broadcast address of such a subnet is left out by its type. A static blackhole route is advertised. The advertisement of a VRF with a plugin's SID and the underlay advertisement of the main table's IPv6 prefixes (`bgp.global.underlay_redistribute`) leave out the same routes. When a prefix has both a route that is advertised and one that is left out, the prefix is advertised only while a route that is advertised remains.

A binding holds RTs per family and direction. `vinbero vrf-bgp update` replaces only the families and directions that the RT flags name and keeps the saved values for the rest. `--import-rts` replaces the import RTs of vpnv4 and vpnv6, `--export-rts` the export RTs of the same two families, and `--rt FAMILY:RT[:DIRECTION]` that direction of that family (both directions when omitted). Passing an empty value, as in `--import-rts ""`, deletes the RTs of that direction. `vrf-bgp bind` replaces the whole binding, so use `update` to change part of it. `--rt` cannot be combined with `--import-rts` / `--export-rts`. The API likewise rejects a request whose `import_rts` / `export_rts` disagree with `families`, so that those lists are never silently dropped. A binding read with `VrfBgpList` holds both, and you can change only `families` and send it to `UpdateBinding` as it is. When you remove every family, however, also empty `import_rts` / `export_rts`: in a request with empty `families`, the remaining lists expand into the vpnv4 and vpnv6 RTs. The lists as read are accepted only while they still equal the lists the server holds. When you resend a request whose `families` you changed, read the binding again or empty `import_rts` / `export_rts`. `update` reads the saved binding and then sends the whole binding, so changes that other operations made in between are overwritten. If changes can happen at the same time, use `vrf-bgp rt add` / `rt remove`.

A bind or update of a VRF that advertises enables the VRF again with the new binding when it changes the RD, the VRF ID, `default_locator` (of a VRF without a plugin's `endpoint_behavior`), the export RTs, `redistribute` (to another non-empty set), `max_prefixes`, `endpoint_behavior`, `evpn_rt5` or the VRF device: its routes are withdrawn and advertised again. A change that cannot be enabled for a reason checked before that is refused before anything is withdrawn, and the VRF keeps advertising under its current binding with the same SIDs. Those reasons are: no RD, no `default_locator` or one that is not registered (for a VRF without a plugin's `endpoint_behavior`), `evpn_rt5` together with a plugin's `endpoint_behavior`, an unknown `redistribute` keyword, a VRF device that cannot be resolved or whose routing table is reserved or exported by another VRF, and an RD that the rule below for plugin codepoints forbids. A failure that only the attempt shows (a SID that cannot be allocated or installed, a table read that fails) still comes after the withdrawal; the previous binding is then enabled again with its saved SIDs.

A binding's `max_prefixes` limits the number of routes advertised from that VRF. The order in which routes arrive decides which prefixes fall within the limit. Prefixes that the limit held back are remembered, and when an advertised route is withdrawn and frees a slot, they are advertised in ascending prefix order. The underlay advertisement, which sends the IPv6 prefixes of the main table as IPv6 unicast, handles the `bgp.global.underlay_max_prefixes` limit the same way.

A prefix whose advertisement or withdrawal failed is retried on a timer. While another source, such as `vinbero bgp advertise-vpn` (`advertise-unicast` for the underlay) or a plugin, advertises the same route, BGP holds only one route, so the advertisement is refused. Once that route is withdrawn, the retry advertises the prefix. The interval starts at 200 ms, doubles with each consecutive failure up to 10 seconds, and returns to 200 ms when nothing is left. A prefix that has disappeared from the table is not advertised by the retry. Routes that could not be withdrawn on unbind or rebind are also retried until they are withdrawn. Advertisement and withdrawal of underlay prefixes are retried the same way.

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

auto-advertise subscribes to kernel route events first and then reads the existing routes in the binding's table with a separate request and advertises them. When the subscription ends (on a receive buffer overflow or the like), it subscribes again with the same backoff and logging as the encap next-hop keeper ([vrf.md](vrf.md#neighbours-of-encap-next-hops)) and reads the table again. It first withdraws the advertised prefixes that have disappeared from the table and then advertises the routes added in the meantime, so that `max_prefixes` slots free up first. When reading the table fails, including when the kernel interrupts the dump, it reads again with the same backoff as for resubscribing and logs the warning `netlink listing incomplete; retrying` only when the error changes. The table of a VRF bound at run time is read the same way, by the same goroutine that receives the events, and read again with the same backoff on failure. If that VRF is bound again with changes that affect its advertisement before the read finishes, the result of the earlier read is discarded and the table is read again with the new binding's `redistribute`. Routes of protocols that only the earlier binding redistributed are not advertised. When an RTM_DELROUTE arrives, auto-advertise first handles the route events already queued behind it, then reads the table in the address family of the removed routes, and withdraws the prefix of a removed route only when no route that is advertised (a route of a redistributed protocol that the type and prefix conditions above do not leave out) is left for it. When an RTM_NEWROUTE (NLM_F_REPLACE) replaces a route of an advertised prefix with one that is not advertised (of a protocol not redistributed, or of a type left out), the table is read the same way, as if the replaced route were removed, because the kernel sends no RTM_DELROUTE for it. A prefix that keeps a route is handed to the advertisement again as present, and one withdrawn before is handed to it again as removed, so either is reviewed like after any other kernel route event (a plugin is asked for its SID again). Other prefixes that the read misses are left to their own events. The kernel keeps forwarding on another route of the same prefix (one with a higher metric, or the remaining next hops of an IPv6 multipath route) and sends no event for that route. The kernel can send an IPv4 RTM_DELROUTE before it takes the route out of the table, so when the prefix is kept, the tables with advertised prefixes through the links of the removed route are read again one to two seconds later. Whenever a read of a table misses an advertised prefix that it would withdraw, the table is read once more, and the prefix is withdrawn only if that read misses it too, because a dump of a table that changes while it is read can skip a route. That second read takes both address families: when the kernel cannot fit the first route of a one-family dump in its first buffer, the dump ends empty without an error, while a dump of both families fails (as on Linux 7.0), and a failed read withdraws nothing. What such a pass advertises comes from the second read only. When the read after an RTM_DELROUTE fails, the prefixes stay advertised, and the table is read again with the same backoff, which withdraws those whose route is gone. The kernel deletes some IPv4 routes without sending RTM_DELROUTE: those of a device that is deleted (for example the /32 of a veth that disappeared together with a pod's netns) or set down, those through a device that lost its last IPv4 address, and those that use a deleted nexthop object or a nexthop object of a device that lost carrier. Depending on the kernel version, the routes whose preferred source was a deleted address are deleted the same way. A static route does not come back when its device is set up again. auto-advertise therefore also subscribes to link, address and nexthop events. When a link is deleted, reported down or reported without carrier, it reads again the tables with advertised prefixes through that link. When an IPv4 address or a nexthop object is deleted, and each time one of these subscriptions restarts, it reads again every table with advertised prefixes. Either way it withdraws the advertised prefixes that are gone from the table. It reads the same tables again one to two seconds later, because the kernel sends these events before it deletes the routes, and because a route added just before the event can arrive on the route subscription after the event and be advertised again. These passes only withdraw; the remaining routes are not advertised again. Every table is also read once a minute. This read withdraws the prefixes of routes whose deletion no event showed in time, and advertises again the prefixes the table holds that are not advertised, such as one withdrawn because two reads both skipped its route. Each of these passes (after an RTM_DELROUTE, after a link, address or nexthop event, one to two seconds later, and once a minute) reads whole tables, so its cost grows with the size of the table. After such a pass, the next one therefore waits until four times as long as the pass took has passed (at most 10 seconds), and the removals and reads asked for meanwhile are handled together in it; other route events are handled as they come. While a pass takes under 2.5 seconds, the passes that wait their turn thus take at most a fifth of the time of the goroutine that receives the route events, which keeps receiving them while it waits. A withdrawal can be delayed by that wait, and a read due one to two seconds after a link, address or nexthop event runs only once the wait after the first read is over, or is done by the first read when the wait delays that one past it. The wait follows the last pass, whichever tables it read, so it is negligible only while the tables these passes read are small; a removal in a small table waits as long as a pass over a large one asks for. Before a resubscription, a resync after a failed read, or the read of a VRF bound at run time, the pass that is waiting runs at once, so that its withdrawals keep the order of their events within each table. If that pass cannot read a table, the read that follows withdraws the prefixes gone from that table in no particular order. Such a pass comes on top of that share and does not shorten the wait of the next one. Requests that read a table are sent from a socket with strict checking (`NETLINK_GET_STRICT_CHK`), so the kernel returns only the routes of that table. A kernel that does not accept strict checking returns the routes of every table, and vinberod discards those of the other tables. A read skips the routes of another family and cloned routes by their header, and decodes the rest without their encapsulation, so a route that the netlink library cannot decode as a whole (for example one with an SRv6 encapsulation that carries an HMAC TLV) does not make the read of its table fail. A route of the table read with an attribute that overruns its message or is too short for what it carries (a device, metric or table number, a via, a multipath next hop), which the kernel does not send, does. The route subscription drops an event that the library cannot decode and reports an error instead, so on that error every table is read as after a resubscription, which hands every prefix the table holds to the advertisement again so that it is reviewed as on a route event, and read once more one to two seconds later to withdraw what is gone. Both reads wait their turn behind the wait above, and when it puts off the first one past the time of the second, that one read does both.

## IPv6 unicast routes

Received `ipv6_unicast` routes are written to the kernel main table, because the data plane looks up the outer next hop of the encap in the kernel FIB.

The routes written carry protocol `bgp` and metric 986. `ip -6 route show proto bgp metric 986` lists them. Metric 986 in the main table is reserved for vinberod, which uses it to tell its own routes apart. Other BGP daemons such as FRR also use protocol `bgp`, so the protocol alone cannot tell them apart. The kernel keeps routes for the same prefix with different metrics as separate routes, so a route that another daemon or an operator put on the same prefix survives vinberod writing or deleting its own route, as long as its metric is not 986.

- When a prefix has several routes, the kernel uses the one with the lowest metric. An IPv6 route added without a metric gets 1024, so the BGP route wins. When the BGP route is withdrawn, the remaining route takes over again. A route with a metric below 986 wins over the BGP route.
- Do not use metric 986 in the main table for routes of other programs. This holds for IPv4 and IPv6 alike, and whether or not the protocol is `bgp`. vinberod treats routes with protocol `bgp` as its own and deletes them. It may also replace routes of other protocols when it writes a route for the same prefix.
- Without `graceful_restart`, vinberod deletes its own routes when it stops. Routes left behind by a crash or a failed removal are deleted the next time vinberod starts with BGP enabled, before it receives any routes. How `graceful_restart` handles them is described in [persistence.md](persistence.md#graceful-restart).
- IPv6 routes written by versions from before metric 986 was added have metric 1024. They cannot be told apart from other programs' routes, so this version does not delete them. If they remain, they are used after the BGP route for the same prefix is withdrawn. Earlier versions leave routes behind when they crash, when the removal at stop does not finish, and when `graceful_restart` was in use. An unfinished removal is not always logged, so after upgrading from an earlier version, always check with `ip -6 route show proto bgp metric 1024` and delete by hand the routes the earlier version wrote.
- Running another BGP-enabled vinberod in the same netns as a vinberod that receives `ipv6_unicast` is not supported. Nothing tells which vinberod a route belongs to, so starting or stopping one deletes the other's routes. This holds even if the other vinberod does not receive `ipv6_unicast`.

## color: attaching an intent to a route

The color extended community (RFC 9012) is a 32-bit tag that attaches to a route the intent of sending it over a particular path. A color on a VPN route means that traffic for that route should go onto the specified path instead of straight to the bare service SID.

A color only states an intent, namely which group of paths to use. The SR Policy holds the content of the path, the list of transport segments to pass through. A route with color 0 is not steered and goes straight to the service SID.

## SR Policy

### Model

An SR Policy is a path definition, identified by {color, endpoint} (RFC 9256). The endpoint is where steering ends, the egress PE for L3VPN. The pair of color and endpoint is the key that binds colored routes to an SR Policy.

One SR Policy groups several candidate paths and selects one of them as active. A candidate path has:

- preference: higher is preferred (100 when not specified).
- origin: where it came from (local, defined by the operator; learned over BGP; PCEP), in the order of strength local > BGP > PCEP.
- segment list: the list of transport segments (SRv6 SIDs) to pass through.

When carried over BGP, a candidate is expressed by the NLRI {distinguisher, color, endpoint} and the Tunnel Encapsulation attribute (RFC 9830, SAFI 73). The distinguisher tells apart several originators for the same {color, endpoint}.

### Selecting the active path

When the same {color, endpoint} has several candidates, one is selected as active by highest preference first, then strongest origin, then lowest originator, and finally highest distinguisher (RFC 9256 §2.9). A candidate whose segment list is empty, or too long to fit in forwarding, is not selected.

The originator is the node that sent the candidate, a pair of an AS number and an address. The AS number is compared first, then the address. For a candidate learned over BGP, the AS number is the last AS in AS_PATH. If the last segment is an AS_SET, the lowest AS in it is used; if no AS remains once confederation segments are excluded, the peer's AS is used. For the address, the first one present among an IPv4-address-format Route Origin community, ORIGINATOR_ID and the peer's Router ID is used, in that order (RFC 9830 §2.1). With several Route Origin communities, the lowest address is used.

SR Policies defined locally by the operator and SR Policies learned over BGP compete in the same {color, endpoint} table, and the same rules choose the active one.

When several peers (redundant route reflectors, for example) advertise the same NLRI, there is still one candidate. Routes are remembered per peer (per path with ADD-PATH), and one of them is chosen to supply the candidate's preference and segment list.

- The choice goes by routes whose segment list fits in forwarding first, then lowest originator, lowest peer address and, within the same peer, lowest ADD-PATH path id. Arrival order does not matter. LOCAL_PREF, AS_PATH length and MED are not considered.
- When the route in use is withdrawn, or removed because the session with its peer dropped, the candidate switches to one of the remaining routes. A candidate disappears only when its last route is gone.

## Mental model of color binding (auto-steering)

### Binding routes to SR Policies

When a received VPN route carries a color, {color, endpoint} is built from that color and the route's next hop, and the SR Policy with the same key is looked up. The endpoint must equal the route's next hop. SRv6 transport is IPv6, so the endpoint is IPv6 only. A route with an IPv4 next hop is not bound to an SR Policy and is forwarded straight to its service SID.

### policy_id as an indirection

An opaque number called policy_id sits between routes and SR Policies, so neither points at the other directly. One policy_id is allocated per {color, endpoint} and written on the route side (in the encap entry). The list of transport segments lives in an eBPF hash keyed by policy_id (sr_policy_map). The mapping between {color, endpoint} and policy_id, and the set of candidates, are held by the in-process SR Policy table (an in-memory map keyed by {color, endpoint}).

Thanks to this indirection, a change in an SR Policy's content only rewrites one table, and the change reaches every route pointing at that policy_id at once. Route-side entries are left alone.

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

When sr_policy_map refuses a write (when it is full, for example), the SR Policy stays in the table and the routes keep what the map holds: the earlier transport, or no entry, which sends them straight to the service SID. A failed removal likewise leaves the old transport in place. The applier writes or removes the entry again in the retry of tracked state described above, without another advertisement of the policy. When the removal of another SR Policy's entry, or of the previous run's entries by the graceful restart sweep, frees room while a write waits, that retry runs at once, as it does for ECMP groups, even within the 5 minutes after retries stopped. `SrPolicyCreate` still succeeds for a local SR Policy whose write was refused. `SrPolicyList` (`vinbero sr-policy list`) marks as active only the candidate whose transport is in sr_policy_map: a policy whose first write was refused shows no active candidate, and while the write of a newly selected candidate is refused, the candidate whose transport the map still holds stays active. Under graceful restart, the transport the previous run left under the policy's policy_id stays until the sweep, like the other entries of the previous run; no candidate is shown active for it meanwhile, because this run has not written it. Once the sweep has removed it, the routes go straight to the service SID, the way their probes go, until the write goes through.

### Composition at forwarding time

Transport and service SID are combined only at forwarding time. If there is a policy_id, the transport table is looked up and the route's own service SID is appended to the end of the transport segment list. That combined list is the segment list that goes on the packet (RFC 9252 §8).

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

As with L3VPN, the RD makes routes unique and the RT decides where they are imported. The only difference is that routes are imported into a bridge domain (bd) instead of a VRF. The AFI/SAFI is L2VPN-EVPN (25/70), and the service SID goes in the L2 Service TLV of the Prefix-SID, as with L3VPN. Transposition is undone on receipt.

### Route types and service SIDs

EVPN splits roles by route type. Vinbero handles these four:

- RT1 (Ethernet A-D): distributes collective claims about a multi-homed segment. The per-ES form (Ethernet Tag = MAX-ET) carries the mass withdraw signal and the Single-Active bit, and the per-EVI form carries the End.DT2U SID where aliasing traffic lands. For details see the EVPN RT1 section of [ecmp.md](./ecmp.md). `vinbero bgp advertise-evpn-ad` advertises them, sending per-ES and per-EVI as a pair.
- RT2 (MAC/IP advertisement): distributes the location of one customer MAC. It is bound to an End.DT2U service SID, and unicast frames for that MAC are encapsulated toward the SID.
- RT3 (Inclusive Multicast): distributes the flood destinations for BUM (broadcast / unknown-unicast / multicast). It is bound to an End.DT2M SID and signals Ingress Replication with the PMSI attribute.
- RT4 (Ethernet Segment): for multi-homing, distributes the fact that one customer is attached to several PEs. It carries no service SID; the ES-Import RT ties together the PEs attached to the same segment.

```mermaid
flowchart LR
    RT2["RT2 MAC/IP"] --> DT2U["fdb_map[bd, MAC]<br/>→ bd_peer(End.DT2U SID)"]
    RT3["RT3 Inclusive Mc"] --> DT2M["bd_peer(End.DT2M SID)<br/>+ PMSI Ingress Replication"]
    RT4["RT4 Ethernet Segment"] --> ESI["write DF to esi_map<br/>(no service SID)"]
```

The receiving side derives the outer source of the advertising PE from the RT2 SID and uses it as the key for remote MAC learning (`bd_peer_reverse_map`). The outer source is the SID cut to the locator length. The length comes from the locator block and locator node of the SID Structure Sub-Sub-TLV, and is /48 when there is no SID Structure. For this reason Vinbero advertises RT2 SIDs with a SID Structure. RT1 (per-EVI) and RT3, which also carry SIDs, get the same SID Structure: Vinbero's receiving side uses only the RT2 outer source for this key, but the SID structure is the same whatever the route type. auto-advertise puts in the block, node and function lengths of the binding's `default_locator`; advertisements through the `vinbero bgp` RPCs put in those of the locator that allocated the SID, or of the longest registered locator containing the SID when no allocation was recorded. The argument length is 0, because End.DT2U and End.DT2M use no argument. The outer source Vinbero sends, however, is the prefix of `bgp.global.source_locator`, so if that prefix's address differs from the locator part of `default_locator`, it does not match the source the receiver derives. In that case a warning is logged when the bridge domain is enabled.

### Installing received routes (RT2 / RT3)

Received RT2/RT3 routes reach the bd through the same flow as L3VPN.

1. Distinguish by RD. With different RDs, the same MAC coexists as separate routes.
2. Use the RT to decide the VRF to import into, and get the bd from that VRF's bridge facet. A route is imported only when its RT matches a binding's import RT and the binding's VRF has a bridge facet (a binding without a facet fails closed and matches nothing).
3. Install toward the service SID. For RT2, a bd_peer whose segment is the remote End.DT2U SID is created and `fdb_map[bd, MAC]` is pointed at that peer. From then on the XDP headend applies H.Encaps.L2 toward the SID to L2 frames for that MAC. For RT3, a flood bd_peer toward the remote End.DT2M SID is created and BUM traffic is replicated to it.

The RT2 ledger is keyed by `{RD, Ethernet Tag, MAC, IP}`, the same as the NLRI key. An RT2 with only a MAC and an RT2 that adds a host IP to the same MAC count as separate routes, and when one is withdrawn, `fdb_map[bd, MAC]` stays as long as the other exists. `fdb_map[bd, MAC]` belongs to the route whose advertisement changing that MAC's destination arrived last. When another route is withdrawn, the entry is not rewritten. When that route itself is withdrawn, the entry is rewritten from the remaining route whose advertisement arrived last.

The RT3 ledger is keyed by `{RD, Ethernet Tag, originating router's IP}`. Even when several PEs use the same RD, there is one flood bd_peer per PE. When several RT3s in the same bd point at the same End.DT2M SID, they share one flood bd_peer, which is removed when the last RT3 goes away. If a PE re-advertises with a changed originating router IP while its earlier route remains, BUM is still replicated only once.

The RT-to-VRF mapping is registered beforehand through the config or RPC, and the VRF's bridge facet (vrf bridge-attach) is the only source of the bd. Routes that arrived and were dropped before the import side was complete are reapplied from a snapshot of the gobgp loc-rib when VrfBridgeAttach / vrf-bgp bind extends it (routes the node itself advertised are skipped as local-origin). The advertising direction uses the same data model and sends local customer MACs as RT2 with an End.DT2U SID and flood destinations as RT3 with an End.DT2M SID.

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

### When EVPN routes arrive from several neighbors

With two route reflectors, routes for the same NLRI arrive once per neighbor. The applier remembers RT1 (per-ES and per-EVI), RT2 and RT3 routes per neighbor (per path with ADD-PATH). For RT2 and RT3, one route per NLRI is chosen and applied to the data plane. RT1 is not chosen; every route is counted. As long as any one per-ES route points at a PE, that PE is treated as attached to the segment, and among the PEs that per-EVI routes point at, the attached ones become aliasing members, unless a per-ES route of the segment from any PE says Single-Active (see [ecmp.md](./ecmp.md)). RT4 is also counted per neighbor.

- The choice goes by lowest neighbor address first and, within the same neighbor, lowest ADD-PATH path id first. Arrival order does not matter. LOCAL_PREF, AS_PATH and MED are not considered.
- When the chosen route is withdrawn, the NLRI switches to one of the remaining routes. The switch prepares a new bd_peer, rewrites the FDB entry for RT2, and only then removes the old bd_peer. While the chosen route's bd_peer cannot be prepared, for example because the bd_peer index is full, the next route in order is used. If no route's bd_peer can be prepared, the old bd_peer is removed to free its index and the switch is tried again. However, if the RT2 route points at the same SID as the old bd_peer and rewriting that bd_peer failed, the old state is kept and the step that rewrites the tracked state tries again. Removing the old bd_peer would require the source locator to rebuild it, and the MAC would be lost while there is no locator. The FDB entry, the flood bd_peer and the aliasing member are removed only when the last route is withdrawn. gobgp does not resend the remaining routes, so the applier remembers them. When a bd_peer is removed, the remote MACs that the data plane learned behind it are removed with it, before its index is given to another bd_peer, so that known unicast does not reach the bd_peer that takes the same index.
- Routes with unusable content (an RT that matches no binding, an unusable SID, and so on) are not remembered. The earlier route received from that neighbor is also discarded. When the import side is extended, every route is received again from a snapshot of the loc-rib.
- When RT2s for the same MAC exist in several NLRIs, their order is decided by the order in which the advertisements arrived; it does not change with the order of successful writes or of retries after failures. The order carries over when an import change moves the bridge domain. A route whose last advertisement was for a different bridge domain is ordered after every other route in a bridge domain where it remained through another path. Even while such a route holds the FDB entry, once routes advertised for that bridge domain are written, the entry moves to the last of them in order. A route with a higher MAC Mobility sequence number (RFC 7432 §15.1) comes after one with a lower number, whatever order they arrived in; the arrival order decides only between routes with the same number, and a route without the extended community has number 0. When the choice is only remade, or a route with the same content only arrives from another neighbor, `fdb_map[bd, MAC]` written by a route of another NLRI is not rewritten. A route from a neighbor that is not chosen does not change its order or its bridge domain, even if its RT changes to point at another bridge domain. Its MAC Mobility sequence number and sticky flag do count: an RT2 has the highest number of its routes from every neighbor (see MAC Mobility below). After a host moves to another PE, the MAC keeps pointing at the new PE even if the old PE's route switches between neighbors.
- The per-ES A-D mass withdraw takes effect when no per-ES route pointing at that PE and segment remains, whatever the RD and neighbor. Until the PE comes back, RT2 routes pointing at that PE and segment are not used, including those that were not chosen. For details see the mass withdraw section of [ecmp.md](./ecmp.md).

### MAC Mobility

A host that moves from another PE to a port of this PE takes the place of the RT2 that PE advertised (RFC 7432 §15).

- When the kernel bridge of a tc-mode BD reports a MAC learned on a port while a received RT2 holds its FDB entry, the applier removes that entry and the local entry is written in its place, with no RT2 written in between. If the local entry cannot be written, the RT2's entry is written back. EVPN auto-advertise then advertises the MAC with a MAC Mobility sequence number one above the larger of the highest number that the received RT2s for it carry and the highest number this PE advertised for the MAC before. The number of an RT2 is the highest of its routes from every neighbor, and an RT2 is sticky if one of them is. The number goes above those this PE advertised because GoBGP may still hold that RT2 until the next reconciliation withdraws it, and refuses a local RT2 with a lower number, or may have withdrawn it itself for a received RT2 with a higher number, and the exporter pushes the RT2 again only when its number changes. A MAC this PE did not take over is advertised without a MAC Mobility extended community; when GoBGP holds an RT2 for the MAC from another PE, it adds one with the highest number of those RT2s plus 1, or 0 when none of them carries the extended community. Only a live bridge notification does this; the replay of the bridge FDB after a resubscribe or a bind does not, because the bridge may still hold a host that has since moved away. In an xdp-mode BD the data plane does not report a frame from a MAC whose entry it may not replace, so such a MAC becomes local only once the remote entry is gone.
- A received RT2 writes over a local MAC only if its sequence number is higher than the one this PE advertises for the MAC (0 for a MAC this PE did not take over), or if it is sticky. Otherwise it stays in the ledger without being written, and it is written when the local entry goes away: the bridge or ageing removes it, or the data plane learns the MAC again as remote from a frame that came through the core, which the next reconciliation (every 30 seconds, or every `fdb_aging_seconds`) notices. This also keeps a MAC that this PE learned on a segment it shares with the advertising PE: the RT2 of EVPN auto-advertise carries ESI 0, so the segment cannot be told from the route. When a received RT2 takes the MAC, the local RT2 is withdrawn at the next reconciliation (see [bridge_domain.md](./bridge_domain.md)).
- A local port never takes a MAC whose RT2 is sticky from any neighbor (RFC 7432 §15.2).
- An RT2 whose ESI is a segment this PE attaches is not a move, because the host is local to both PEs (RFC 7432 §14.1). It never writes over a local MAC, and taking the MAC from such an RT2 when it holds the FDB entry is not counted as a move. The takeover still raises the sequence number by 1, because GoBGP refuses a local RT2 whose number is not above that of every RT2 it holds for the MAC from another PE.
- A MAC that moves between a local port and another PE 5 times within 180 seconds is treated as a duplicate (RFC 7432 §15.1) and a warning is logged. A move counts once its FDB entry is written; a write that fails is not a move. A local observation that would be the fifth move is refused and counted, and makes the MAC a duplicate. The received RT2 then holds the FDB entry and a local port no longer takes the MAC, until the local entry goes away or no RT2 for the MAC is left. An RT2 that comes again with another SID does not end it. The moves of the last 180 seconds still count after that, so a MAC that moves again within them is a duplicate again at once.
- A remote entry that the data plane learned from a frame that came through the core is replaced by a MAC the bridge reports learning on a port, as a local entry is replaced by a remote one. The replay of the bridge FDB does not replace it, for the reason above. When the applier removes the learned MACs behind a bd_peer it removes, an entry that a local MAC replaced since it listed them stays.
- The sequence number is not saved across a restart of vinberod. After a restart, a local MAC is advertised without one of its own, as a MAC this PE did not take over, and a received RT2 takes it with a sequence number above 0 or when sticky.

### multi-homing (RT4 / DF election / split-horizon)

When one customer hangs off two PEs (multi-homing), BUM can reach the customer twice, once from each PE, or BUM that one PE received can be sent back to the customer through the other PE and loop. The Designated Forwarder (DF) and split-horizon prevent this.

- An Ethernet Segment (ES) is identified by an ESI (a 10-byte identifier), and the PEs attached to the same ES advertise RT4 with the ES-Import RT to each other. Each PE takes itself and the originating PEs of the received RT4s as the candidate set and runs the RFC 8584 default DF election (sort the candidates by encap source, index = ETag mod N) on its own. ELAN uses ETag 0, so the PE with the lowest encap source becomes DF. Every PE reaches the same result from the same membership, so no arbitration is needed to agree.
- The RT4 that EVPN auto-advertise sends for a segment created with `es create` and an `rd` names the PE by the segment's `local_pe_src_addr`, both as the originating router's IP in the NLRI and as the next hop. That is the address the PE puts in its own candidate set and the address a receiver takes from the RT4, so every PE orders the same addresses, as long as the next hop reaches the receivers unchanged (a route reflector or policy that rewrites the next hop of EVPN routes breaks this). `local_pe_src_addr` is meant to be the outer source of the PE's encapsulated frames, as its API description says; set it so, because a receiver also uses the RT4 address as that PE's outer source for split-horizon. `bgp.global.next_hop` is not used for RT4. When `es create` gives the segment another `local_pe_src_addr`, with or without another `rd`, the RT4 with the old address is withdrawn before the new one is advertised: the address is part of the NLRI, so the new RT4 does not replace the old one, and an old RT4 left up would stay a candidate at the peers. If `local_pe_src_addr` is not a routable IPv6 address (loopback, link-local, multicast or IPv4-mapped; `es create` refuses `::` itself), no RT4 is advertised and one already advertised is withdrawn.
- An ESI is 10 octets, and the first octet is the type (RFC 7432 §5). vinberod accepts only the forms below, and `--esi` of `vinbero es create`, `bgp advertise-evpn-mac` / `advertise-evpn-es` / `advertise-evpn-ad`, `hl2 create` and `bd-peer create` goes through the same check. Anything else returns an error; the value is never corrected to let it through. The error names the wrong octet and the octet layout of that type.
  - type 0 (arbitrary): the following 9 octets can be anything. All zeros means single-homed.
  - type 1 (LACP): 6-octet system MAC, 2-octet port key, and a last octet of 0x00.
  - type 2 (bridge protocol): 6-octet bridge MAC, 2-octet priority, and a last octet of 0x00.
  - type 3 (MAC): 6-octet system MAC and 3-octet local discriminator. No octet is reserved.
  - type 4 (router ID): 4-octet router ID, 4-octet local discriminator, and a last octet of 0x00.
  - type 5 (AS): 4-octet AS number, 4-octet local discriminator, and a last octet of 0x00.
  - type 6 and above have no definition and are not accepted.
  - For an ESI of type 1, 2, 4 or 5 whose last octet is not 0x00, a receiving GoBGP treats the UPDATE as malformed and drops the session. One wrong input therefore takes down the BGP sessions of the other nodes that receive the route. GoBGP's receiving side lets type 6 and above through, but RFC 7432 defines no such type, so vinberod does not advertise them.
- When BUM arrives, only the DF passes it to the customer and non-DFs drop it (dt2m_non_df_drop in the data plane), so the customer no longer gets duplicates.
- split-horizon (RFC 9252 Local Bias) keeps BUM that one PE received from being flooded again to the shared customer through another PE of the same ES. The outer source of the received frame (the remote PE's encap source) is the key, and flooding toward that PE is suppressed.
  - On the receiving side, End.DT2M drops a frame whose outer source is a PE that RT4 shows to be a member of an ES this PE attaches in the BD. When the RT4 membership does not decide it, the ESI of that PE's `bd_peer_reverse_map` entry does. That ESI follows from all the RT2s of the PE that are imported into the bridge domain, counting one whose MAC's FDB entry another RT2 holds: the ESI of a segment if any of them has a non-zero ESI (the lowest value when they name several), and 0 when all of them are single-homed. The ESI of the RT2 received last is not used. A PE that has withdrawn all of its MACs on segments and has only single-homed MACs left is therefore not dropped by split-horizon, unless its RT4 membership decides otherwise, and a single-homed MAC that the PE advertises after one on a segment does not set the ESI back to 0. A PE that uses several End.DT2U SIDs with the same outer source in one bridge domain still has one entry, and its ESI follows from the RT2s of all of those SIDs. The peers of all of those SIDs carry that ESI in `bd_peer_l2_ext_map` too, which is the ESI a plugin reads with `vinbero_l2_dst_peer_esi`. When the ESI is 0 they have no entry there, so `vinbero_l2_dst_peer_esi` fills its output ESI with zeros and returns -1. When every RT2 of the SID the entry points at is withdrawn, the entry is written again to point at the peer of another SID that still has RT2s.

```mermaid
flowchart TB
    SRC["BUM (from remote PE)"]
    DF["End.DT2M (DF = pe1)"]
    NDF["End.DT2M (non-DF = pe2)"]
    CE["shared CE<br/>receives only once"]
    DROP["drop<br/>(dt2m_non_df_drop)"]
    SRC -->|flood to both PEs via RT3| DF
    SRC -->|flood to both PEs via RT3| NDF
    DF -->|forward| CE
    NDF --> DROP
```

### DF election convergence (arrival order of RT4 and es create)

DF election writes only for ESIs whose local attachment the operator has declared (es create), so that a spoofed RT4 cannot create a phantom ES. The arrival order of RT4 and es create is not fixed, though. So the membership (the set of PEs learned from RT4) is always recorded whether or not a local attachment exists, and es create triggers the election again. An RT4 that comes before es create stays in the membership (unless it was refused at a limit, see below), so the correct DF is chosen as soon as the local attachment is declared. In the reverse order, the election run on RT4 receipt converges, so both orders settle on the same DF, as long as no RT4 of the segment is refused at the limits below. Past the limit of 32 members, which ones are kept depends on the order in which they arrive.

The membership has limits, so that a flood of crafted RT4s cannot grow it without bound: 32 member PEs per segment, and in all 256 segments and 8192 paths. A segment this PE attaches is not held to the last two, only to 32 members and to 8 paths per member (RDs and neighbors; paths recorded before it was attached are not removed), so RT4s of other segments that fill the table cannot keep its PEs out of the election; the segments this PE attaches are bounded by `esi_map` (256 entries). An RT4 refused at a limit is not kept. Once its segment is attached, the first read of `esi_map` that sees it so (es create's, or that of the segment's next RT4) asks for a replay of the EVPN routes, which takes it in; until that replay has run, the election runs without it. On a segment already attached, the replay is asked for when a path of that segment is withdrawn and frees room for the refused RT4 (a member slot, or a path of a member at its path limit), as when a PE's old address is withdrawn after its new one was refused. Only the members of attached segments are written to `esi_peer_map`, the map split-horizon reads, and es delete, or es create with the segment not attached, takes them out again. A segment detached so while the table is over the limits for other segments is forgotten, so that creating and deleting segments cannot grow the table without bound; creating it again replays its RT4s.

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

The control plane decides what to install, and the eBPF/XDP data plane executes it fast. The XDP headend applies H.Encaps.L2 toward the End.DT2U SID to unicast frames, and End.DT2 / End.DT2M decapsulate and hand frames to the bridge domain. BUM is replicated to each flood destination with one TC clone per peer, which vinbero_tc_ingress encapsulates on the copy device ([BUM forwarding](fdb_vrf.md#bum-forwarding)). The sending PE applies split-horizon before it clones, and the receiving PE applies the DF drop and its split-horizon at End.DT2M. For the interop test setups see `examples/interop-clab/scenarios/evpn-2site` (RT2/RT3) and `evpn-multihoming` (RT4 DF + split-horizon).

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
- ISD (interwork segment discovery): reachability of an interwork segment. The MUP-GW advertises it, and it is used to resolve the SID of T1ST.
- DSD (direct segment discovery): reachability of a direct segment, carrying the segment id of the MUP Extended Community. The MUP-PE advertises it, and it is used to resolve the SID of T2ST.

The pairs are T1ST + ISD for downlink and T2ST + DSD for uplink. T1ST carries the TEID as an exact value, while T2ST carries it as a variable-length prefix (EndpointAddressLength covers the endpoint and the significant bits of the TEID), so one route can aggregate a TEID range. The uplink data plane is designed around this difference (see below).

A T1ST with TEID 0 is not handled as a session, because the MUP draft calls it malformed and requires treat-as-withdraw. The applier installs nothing and drops the route the same path (peer and path ID) advertised before for the {RD, prefix}, whatever its TEID, since the NLRI key does not include the TEID and a new advertisement replaces the earlier one. A T1ST re-advertisement whose import RT no longer matches any VRF is handled the same way, and so is a withdraw: GoBGP turns a re-advertisement its import policy refuses into a withdraw that carries the new TEID. The SDK's MUP controller does not use T1STs with TEID 0 either.

As for unicast and EVPN routes, the applier keeps every path of a MUP route, one per source (peer and path ID): GoBGP delivers each neighbor's path and does not send the others again when one is withdrawn. A session (T1ST, T2ST) or a discovery route (ISD, DSD) is the route of the path that comes first: a path without LLGR_STALE before one with it (RFC 9494), then by peer address and path ID, whatever order they arrived in. A withdraw, or an advertisement the applier does not act on (TEID 0, an unusable gNB endpoint or SID, an import RT no VRF matches), drops only the route its own path sent before. While other paths are left, the session or discovery route goes on as the route of the one that comes first now, so with two route reflectors the withdraw from one of them leaves the downlink and the uplink in place. The session or discovery route is removed with its last path. A VRF binding change that leaves a path imported by no VRF drops that path in the same way. One route keeps at most 32 paths, the first ones in that order. A path left out is not delivered again when room frees up; it comes back with its next advertisement or a MUP loc-rib replay.

```mermaid
flowchart LR
    T1ST["T1ST (downlink)"] --> ISD["ISD (advertised by MUP-GW)<br/>SID resolved by endpoint"]
    T2ST["T2ST (uplink)"] --> DSD["DSD (advertised by MUP-PE)<br/>SID resolved by segment id"]
    ISD --> ENC["MUP-PE: H.Encaps<br/>to UE prefix (interwork SID)"]
    DSD --> FTE["MUP-GW: F-TEID lookup<br/>(direct SID)"]
```

### Importing session routes

For T1ST/T2ST session routes, the RT can decide import, as with L3VPN. Once any VRF binding declares a MUP family (mup_ipv4 / mup_ipv6), session routes of that family are imported only when they match the import RT of some binding, and dropped otherwise. ISD/DSD discovery routes skip this filter, because they arrive with the RTs of the gateways and PEs themselves and serve as input for resolution across VRFs. Withdrawals skip the filter too, so that a route accepted earlier can always be removed.

If no binding declares the family, every session route is accepted. Setting bgp.global.mup_default_allow keeps this default-allow even when a declaration exists.

### SID resolution (segment discovery)

L3VPN/EVPN carry the service SID in the route's own Prefix-SID, but MUP also lets session routes resolve their SID from segment discovery routes (RFC 9433 §3). The controller distributes only session state, and each gateway/PE looks up the SID in the other side's discovery routes.

- T1ST → ISD: the interwork SID is resolved by longest match against the ISD prefixes that contain the gNB endpoint. A T1ST whose gNB endpoint is the unspecified address or does not parse installs no downlink, and like a withdraw it removes the session it replaces on the same path.
- T2ST → DSD: the direct SID is resolved from the DSD with the same segment id. A segment id is the Direct Segment Identifier of the MUP Extended Community in any of its three forms (draft-ietf-bess-mup-safi-01 §3.2: 2-octet AS, IPv4 address, 4-octet AS), and two segment ids are the same when both the sub-type and the six octets of the value match (§3.3.12), since the sub-type gives the format. The DSDs and T2STs Vinbero advertises carry the 2-octet AS form only, and so does the MUP projection of the Go control-plane SDK (`sdk/go/cplane/mup`), which rejects the other two forms as `unsupported_mup_community`.
- A setup where session routes carry their own Prefix-SID is also possible; that SID is then the fallback when discovery cannot resolve one.

Resolution stays within the same VPN. Membership is decided by RT, as with L3VPN: a discovery route is a resolution candidate only when its RT list and the session route's RT list share at least one RT. The RD is a key that makes routes unique per advertiser, not a VPN boundary, so resolution works even when routes of the same VPN arrive with different RDs in a cross-vendor setup. Routes of another VPN cannot take the SID of other sessions by advertising a more specific prefix or the same segment id, as long as the RTs do not overlap.

BGP does not guarantee arrival order, so when a discovery route arrives later, every session of the matching type is resolved again and deferred sessions are installed; when a discovery route is withdrawn, the sessions that depend on it are removed. Resolution is implemented to be deterministic: when ISD longest matches tie on length and when DSD segment ids collide, the lowest SID is chosen, so that map iteration order does not make the data plane flap.

### Wire format of advertisements

When advertising an ISD/DSD, the Prefix-SID carries the endpoint behavior along with the SID: End.M.GTP4.E / End.M.GTP6.E for an ISD and End.DT4 / End.DT6 for a DSD. When a T1ST carries its own SID, it carries End.M.GTP4.E / End.M.GTP6.E matching the family of the gNB endpoint, not of the UE prefix, because some receiving implementations look at the behavior to decide whether downlink composition is possible. When the SID belongs to a registered locator, the SID Structure sub-sub-TLV (RFC 9252) is derived from that locator's layout and carried too, because receiving implementations that track the next hop by the SID's locator block treat a SID of unknown structure as unreachable. When several locator prefixes contain the same SID, the structure is derived from the locator that allocated the SID, or from the longest-matching locator if no allocation was recorded; for a SID that belongs to no locator it is omitted.

For an ISD, the function and argument lengths are derived not from the locator but from the End.M.GTP4.E / End.M.GTP6.E that executes the SID, because the argument starts at the args_offset of that SID function, which need not equal the locator's function length. The SID function that covers the SID by longest match is looked up, and the locator block and locator node lengths are taken from the locator, the function length is args_offset×8 minus the locator length, and the argument length is 72 for End.M.GTP4.E (IPv4 DA and Args.Mob.Session) and 40 for End.M.GTP6.E (Args.Mob.Session). For example, with a 32/16/16/64 locator and an End.M.GTP4.E args_offset of 7, the ISD advertises 32/16/8/72. When there is no SID function, when its behavior differs from the ISD's behavior (End.M.GTP4.E for an IPv4 prefix, End.M.GTP6.E for an IPv6 prefix), when the function length comes out at 0 or less (the argument starts inside or right after the locator), or when the argument runs past the 128 bits of the SID, the ISD is advertised with the locator-derived structure and a warning naming the SID is logged. A function length of 0 is excluded because receivers that derive the argument position from the SID Structure reject that structure. DSD, T1ST and T2ST always use the locator-derived structure. The structure is derived only once, at advertisement, so after changing the SID function, re-advertise the ISD with MupUpdate.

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

Uplink state can be separated per VRF. When an ingress access circuit ({interface, VLAN}) is declared on a VRF with `vinbero vrf ac-add`, the VRF gets a vrf_id (allocated by `vrf.Manager`), and the ingress front door looks up `ingress_vrf_map` by {ifindex, vlan} to decide the vrf_id and puts it in `tailcall_ctx.vrf_id`. The F-TEID entries of T2STs whose import RT matched are installed with that vrf_id in the key, so several VRFs can use the same N3 endpoint address space and TEID space without colliding. A gate is a headend entry too, so it is looked up in the ingress VRF. Gates are therefore placed in the session's VRF and reference-counted per {VRF, endpoint}; the same endpoint in a different VRF is a different gate. There is no fallback between VRFs, and GTP-U whose own VRF lacks either the gate or the session passes through untouched. T1ST downlink is also written into the session's VRF, keyed by {VRF, UE prefix}. Attach the DN side through an AC of that VRF. One session enters only one VRF; if the import RT matches several VRFs, it is the one with the lowest VRF name. Sessions accepted through a MUP family with no binding (default-allow) or through `mup_default_allow` that match no binding go into the global VRF (vrf_id 0). An RT change or unbind of a BGP binding can change the VRF a session matches, so installed T1STs and T2STs move to the new VRF: they are written to the new VRF first and then deleted from the old one. Sessions that no longer match any binding are removed, and the MUP loc-rib is re-evaluated, so a binding that imports later gets the sessions already received. Ingress classification is a facet of the VRF object, and the BGP binding (`vrfbgp`) is a separate facet that Ensures the same VRF by name. The interop test setup is `examples/interop-clab/scenarios/mup-2site-multivrf`; it asserts that two VPNs with the same {endpoint, TEID} are separated only by their ingress access interface.

Several RDs can carry the same session, for example when two controllers advertise the same UE. The entry a session writes is keyed without the RD (a T1ST's on {VRF, UE prefix}, a T2ST's on {VRF, endpoint, TEID, TEID prefix length}, where TEID bits past the prefix length do not count) and its owner carries the RD, so only one of those sessions is installed. The same holds for two sessions of one RD whose keys name one entry (two spellings of one UE prefix, or two TEIDs that differ only past the prefix length). The session installed first keeps the entry: one that arrives later under another RD is not written and is not counted as a failed write; it is logged at info level when it starts to wait and again when the entry passes to another RD. When the installed session lets the entry go (it is withdrawn, its SID no longer resolves, it moves to another VRF or it no longer matches an import RT), the other sessions of the same key are evaluated again at once, and the first of them that can be installed takes the entry. A session installed in another VRF that moves to this one comes first, since it is written here before its old entry is removed; the waiting sessions follow in the order of the RD's 8-octet encoding (RFC 4364 §4.2): type, then administrator, then assigned number, so 65100:2 comes before 65100:10, whatever order the routes arrived in. Sessions of one RD that share an entry follow in the order of the UE prefix text or of the TEID. When one binding change moves several sessions, those whose new entry is free move first, one at a time and the first in this order each time, so a holder leaving for another VRF frees its entry before the others compete for it. Sessions that keep their VRF are evaluated before the moves, so one that lets its entry go (its SID no longer resolves) frees it first. A session whose new entry stays held gives up its old entry and waits. When the moves form a cycle, the holder of the entry the cycle's first session moves to gives up its entry, and then waits behind lower RDs like any other session (it needs the source locator to be written again). This order holds when the writes succeed. When a write or a removal fails on the way, another of the sessions may end up with the entry; the retry the failure asks for goes on until every write succeeds, and an entry is not left free while a session that can take it waits. The same order applies when a session arrives or moves to a VRF where the entry is free. A waiting T2ST holds no gate reference. Under graceful restart, an entry the earlier run left holds its key in the same way until a session of its RD writes it again or the sweep removes it (the entry records the RD, not which of that RD's sessions wrote it, so of two sessions of one RD that share it, the one replayed first takes it), and the sweep then installs the next session. When the removal of the earlier entry fails, the retry redoes it as a failed write, and the next session is written once it has succeeded.

For GTP4 downlink, the outer IPv6 source also carries the outer IPv4 source of the GTP-U (RFC 9433 §6.6). When mup_gtp4_source_prefix is set on a VRF binding, the binding is looked up from the session's RD, and the outer source is that prefix with the UPF's IPv4 anchor embedded right after it. On the receiving MUP-GW, End.M.GTP4.E extracts the IPv4 address at the prefix-length position (the v4src position) and uses it as the source of the GTP-U sent to the gNB. Vinbero's End.M.GTP4.E extracts it when gtp_v4_src_position is set with sid create, and uses a static source when gtp_v4_src_addr is set instead. The position is not signaled over BGP, so operators keep the prefix length on the embedding side and the configured position on the receiving side in line. The anchor is the T1ST's Source Address when it is an IPv4 global unicast address: draft-ietf-bess-mup-safi-01 makes the Source Address the source of the SRv6 header (§3.3.9), and for an IPv4 source it lets an implementation build the IPv6 address from a configured prefix (§3.1.5.3, written for the Source Address TLV). A T1ST without such a Source Address takes the anchor from the endpoint of the T2ST of the same RD whose TEID prefix covers this session's TEID. In 5G the gNB assigns the downlink TEID and the UPF the uplink one, so this finds the UPF only when the controller's T2ST TEID prefixes cover the downlink TEIDs. A T2ST whose endpoint is the unspecified address (`0.0.0.0` or `::`) names no UPF: the applier logs it and keeps it neither as an uplink nor as an anchor. A withdrawn T2ST stops being an anchor at once, also while the removal of its uplink entry fails and is retried, and the downlinks of its RD are written again with another anchor or with the plain source. Either way no extra configuration is needed if the controller distributes the UPF's N3 address as session state. An IPv6 Source Address is not used: a GTP6 downlink keeps the locator-derived source, and a GTP4 downlink with one falls back to the T2ST. The prefix is per VRF binding, so each VRF can use its own source pool and v4src position. When the prefix is not set or the anchor has not arrived, the encap source falls back to the locator-derived one, and a binding change reconciles the installed downlinks of that RD again, so redoing the embed or returning to the plain source takes effect.

On the egress side, End.M.GTP4.E / End.M.GTP6.E accept, besides encap with an SRH, single-SID packets in the reduced encap that omits the SRH (RFC 8986 §4.1.1), for interop with senders that use H.Encaps reduced.

For the interop test setup see `examples/interop-clab/scenarios/mup-2site`. It emulates MUP-C, MUP-GW, MUP-PE, a gNB and a DN; the controller advertises T1ST/T2ST without SIDs, each gateway/PE advertises ISD/DSD with SIDs, and the test verifies that GTP-U ⇄ SRv6 works in both directions through resolution alone. It also asserts that the downlink outer source embeds the UPF anchor with the per-VRF prefix, and that the TEID and QFI of the downlink GTP-U reaching the gNB equal the T1ST's values.

```mermaid
flowchart LR
    UP["uplink: gNB GTP-U"] --> GW["MUP-GW<br/>gate + F-TEID lookup"]
    GW -->|SRv6 with direct SID| PE["MUP-PE<br/>End.DT4 → DN"]
    DN["downlink: DN → UE prefix"] --> PE2["MUP-PE<br/>H.Encaps (interwork SID)"]
    PE2 -->|SRv6 with Args.Mob.Session| GW2["MUP-GW<br/>End.M.GTP4.E → gNB GTP-U"]
```

## Advertising direction

Besides receiving routes and SR Policies, Vinbero can advertise them. It can advertise local customer prefixes as VPN routes with a service SID, and locally defined SR Policies over SAFI 73. Advertised SR Policies are managed by {distinguisher, color, endpoint}, and withdrawals use the same key. MUP can be advertised as well: MUP-C sends T1ST/T2ST, and MUP-GW/MUP-PE each send their own ISD/DSD.

## graceful restart

With `settings.graceful_restart.enabled` turned on, vinberod exchanges BGP Graceful Restart (RFC 4724) on each session and keeps forwarding during a restart for the graceful restart families. These are the built-in families (`vpnv4`, `vpnv6`, `evpn`, `sr_policy_ipv6`, `mup_ipv4`, `mup_ipv6`, `ipv4_unicast`, `ipv6_unicast`) and the configured opaque families, or the subset that `settings.graceful_restart.families` lists. This section describes VPNv4 / VPNv6, IPv6 unicast and EVPN. `settings.pin_maps.enabled` is required, because the forwarding state (headend entries, ECMP groups, EVPN entries, SIDs) stays in the pinned maps. The data plane side is covered in [persistence.md](persistence.md#graceful-restart).

- Capability: each neighbor is sent the Restart Time (`restart_time_sec`) and a per-family tuple for each graceful restart family that is configured on that neighbor. The peer deletes the routes of the other families as usual when the session closes.
- Stop (this node is the restarting speaker): auto-advertise does not withdraw routes, and sessions close without sending a NOTIFICATION. The peer (the helper) sees the TCP connection close, keeps this node's routes as stale for the Restart Time, and keeps using them for forwarding. A crash also closes TCP, so it has the same effect. Sessions that did not exchange graceful restart are sent a NOTIFICATION (Cease) as before.
- Start: if the previous run's maps remain, the Restart State bit in OPEN and the Forwarding State bit of each family are set. GoBGP holds back advertising this node's routes until it has received End-of-RIB from every neighbor or `restart_time_sec` has passed (selection deferral), and then sends the routes and End-of-RIB. The peer then deletes the stale routes it did not receive again.
  - Routes of a binding whose `endpoint_behavior` names a plugin codepoint enter BGP after the plugin declares its SID again and an XDP program is in that SID's endpoint slot. Registered XDP plugins are loaded again at the beginning of startup ([persistence.md](persistence.md#plugin-registration)), and plugins are restored before neighbors are added and their first declaration is awaited for up to 5 seconds, so these routes enter BGP before End-of-RIB. If a plugin misses the wait, or an XDP plugin could not be loaded again, End-of-RIB goes out first. The peer deletes those routes and then receives them again, and forwarding to them stops in between.
  - For this reason neighbors are added only after auto-advertise has put the startup routes of the VRFs (and the underlay routes) into BGP. If neighbors were added first, End-of-RIB could reach a neighbor that connects right away before those routes, and the peer would delete the routes and then receive them again, stopping forwarding to them in between. The wait is up to 5 seconds; if it does not finish, a warning is logged and the neighbors are added anyway. This happens, for example, when reading the kernel route table keeps failing, and the forwarding interruption described above can then occur. EVPN auto-advertise also puts its routes into BGP before the neighbors are added: RT3 and the RT2s of the MACs in the bridge's FDB for the bridge domains enabled at startup, and the routes of the Ethernet Segments restored from `state.json`.
  - TCP listening (`bgp.global.listen_port`) starts after every neighbor has been added. The kernel refuses connections that arrive earlier (ECONNREFUSED), and the peer reconnects at its connect retry interval. If listening started first, GoBGP would accept a connection from a neighbor not yet added and close it right away. FRR then does not reconnect for about 30 seconds, so `restart_time_sec` can run out first. When that happens, the entries that the previous applier wrote from that neighbor's routes are deleted just before the routes are received again, and forwarding to those routes stops. Listening starts after neighbors are added even on startups that do not use graceful restart.
  - This node does not connect to a `passive: true` neighbor even after a restart, so the session comes back only when the peer connects. If graceful restart families (see Capability above) are configured on that neighbor, the peer waits for this node's restart as a helper. Some helpers do not connect on their own while they wait (for the Restart Time this node announced). FRR 10.2.1 has been confirmed not to connect in this state: while waiting (`PEER_STATUS_NSF_WAIT`), FRR stops its connect timer, as for a passive neighbor ([`bgp_timer_set` in bgpd/bgp_fsm.c, `case Active`](https://github.com/FRRouting/frr/blob/frr-10.2.1/bgpd/bgp_fsm.c#L358-L379)). The session with such a peer does not come back until the Restart Time has passed. If this node restarted without changing `restart_time_sec`, that is about when this node's own `restart_time_sec` runs out. If routes arrive later than that, the entries that the previous applier wrote from that neighbor's routes are deleted first, and forwarding stops until the routes are received again. When you use graceful restart with such peers, put `passive` on the peer's side, not on this node. When graceful restart is enabled, vinberod logs a warning line at every startup for each such `passive` neighbor.
- Received routes: the entries that the previous applier wrote are kept at startup instead of being deleted. When routes arrive on the new sessions, the same entries are written again, and once End-of-RIB has arrived from every neighbor, or `restart_time_sec` has passed since startup finished, the entries not received again are deleted. For EVPN, a route received again rewrites its FDB entry in place and its bridge domain peer at the same index ([persistence.md](persistence.md#evpn-entries-under-graceful-restart)). End-of-RIB arrives on the same subscription as the routes and is counted after the applier has written the routes before it. For this reason neighbors are added after the demux has subscribed (GoBGP hands over an End-of-RIB it had received at subscription time before it resends the routes that preceded it).
- As a helper: if the peer exchanged graceful restart, the peer's routes are kept as stale during the peer's restart. No withdraw reaches this node's applier, so the entries stay as they are. When the peer comes back and sends End-of-RIB, GoBGP withdraws the routes it did not receive again, and the applier deletes the entries. FRR acts as a helper by default, so nothing needs to be configured on the FRR side.
  - If both sides connect at the same time when the peer comes back, a connection from the peer can arrive after the session has been established on the connection this node opened. GoBGP holds that connection for up to 5 seconds; if the peer closes it in that time, GoBGP treats it as a connection collision (RFC 4271 Section 6.8) and keeps the session and the stale routes. If the peer does not close it, GoBGP assumes that the peer restarted before this node noticed that the old TCP connection had gone (RFC 4724 Section 4.2) and switches the session to the new connection. Routes still stale from the previous restart are deleted at that point.

If a neighbor does not come up, its End-of-RIB is awaited until `restart_time_sec`. Meanwhile, advertising new routes to the other neighbors is delayed too, while the peers keep the previous routes.

## Future BGP SRv6 services

This document is the home for SRv6 over BGP, so services added later go here too. All of them build on the same mental model as the rest of this document: distinguishing and installing by RD/RT, steering with color and SR Policy, and MUP's resolution through segment discovery. When you add a service, write at the same level of detail as the VPNv4/v6, EVPN and MUP sections what it distinguishes by RD/RT, what it binds to a service SID, and how Vinbero divides the work to install it.

## Referenced RFCs

- RFC 4724: Graceful Restart Mechanism for BGP (restarting speaker and helper, End-of-RIB, Restart State / Forwarding State bits)
- RFC 9252: BGP-based SRv6 services (L3VPN service SID and transposition, §6 EVPN and Local Bias, §8 steering)
- RFC 9256: SR Policy architecture (candidate paths, §2.9 active path selection, protocol-origin)
- RFC 9830: Advertising SR Policies in BGP (SAFI 73 NLRI, Tunnel Encap, Segment Type B)
- RFC 9012: Tunnel Encapsulation attribute (§4.3 Color Extended Community)
- RFC 8986: SRv6 Network Programming (End / End.DT4 / End.DT6 / End.DT2U / End.DT2M / H.Encaps)
- RFC 9831: SR Policy segment type extensions (Types C to K, currently out of scope)
- RFC 7432: BGP MPLS-Based Ethernet VPN (EVPN route types RT2/RT3/RT4)
- RFC 8584: EVPN default DF election (ordinal modulo)
- RFC 9433: SRv6 Mobile User Plane (End.M.GTP4.E / End.DT4 / Args.Mob.Session and the other GTP behaviors, §6.6 IPv4 source address embedding)
- draft-mpmz-bess-mup-safi: signaling MUP routes (ISD/DSD/T1ST/T2ST) with the BGP MUP SAFI (85)
- draft-ietf-dmm-srv6-mobile-uplane and related drafts: SRv6 MUP architecture
