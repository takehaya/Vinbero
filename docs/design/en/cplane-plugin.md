# Control plane plugin

This mechanism extends Vinbero's control plane by loading a WASM module into the running daemon.
Adding or updating logic such as route selection or composition needs no daemon rebuild or restart.
A data plane plugin extends packet processing with eBPF; a control plane plugin turns BGP events into declarations of the forwarding state, local SIDs and advertisements it needs.
Registration checks the ABI and permissions, and the host limits WASM output to the plugin's capabilities and scope.
The eBPF side is assumed to be a semi-trusted artifact the operator has reviewed, and its checks are best-effort (see the data plane boundary section).

The same Go controller can also be statically linked into the daemon and run through the native backend.
The CLI selects native when `--wasm` is omitted, but adding a new native implementation requires a daemon rebuild.
WASM and native share code so that the logic is not maintained twice; the ability to add WASM at run time stays.
The first loading steps are in the [SDK observer walkthrough](../../../sdk/README.md#load-a-wasm-observer), and backend selection is in the Operation section of this document.

## What it is for

The goal is for an operator to bring their own SRv6 endpoint behavior and get it
working as a network with nothing but plugins.

1. A data plane plugin implements forwarding in an endpoint slot. The existing
   plugin SDK supports this.
2. A control plane plugin claims that behavior's codepoint.
3. The plugin requests a local SID. The host allocates an address from a
   locator, writes a dispatch entry pointing at the plugin's slot, and returns
   the address to the plugin in an event. The plugin chooses the name; the host
   chooses the value. A plugin that comes back with its memory lost and declares
   the same name gets the same address back.
   With the plugin store enabled, the host reports a newly installed address even if
   applying a later name in the same declaration fails. An event the queue refuses is sent again
   ([Route delivery](#route-delivery)).
   This stability holds only while the same name is declared again from the same locator.
   It survives recreating the instance and a same-name upgrade; a declaration with a
   different locator is assigned a new address. It survives a daemon restart only when
   the cplane store is enabled (see the local SIDs and daemon restart section).
4. The plugin advertises that SID with its own codepoint in the SID TLV.
5. On the remote node, a plugin that receives the route declares headend state.
6. Vinbero's own applier does not see that route ([Behavior claims](#behavior-claims)).

With this, both nodes communicate using a behavior that neither Vinbero nor BGP
knows. A worked example in `sdk/examples/cplane-custom-behavior` implements
these six steps.

Mapped onto two nodes, the six steps run as follows. Node A implements and
advertises the behavior; node B receives it and sets up the headend.

```mermaid
sequenceDiagram
    participant OpA as operator (node A)
    participant PA as cplane plugin (node A)
    participant VA as vinberod (node A)
    participant BGP as BGP session
    participant VB as vinberod (node B)
    participant PB as cplane plugin (node B)

    OpA->>VA: register the data plane half in an endpoint slot
    OpA->>VA: register the cplane half (capabilities, scope and behavior claim)
    Note over VA: routes with a claimed codepoint are not delivered to the built-in applier
    PA->>VA: declare a local SID (name, locator and slot)
    VA->>VA: allocate an address from the locator and write the dispatch entry
    VA-->>PA: return the allocated address in an event
    PA->>VA: declare an advertisement of that SID with its own codepoint in the SID TLV
    VA->>BGP: advertise as a VPN route
    BGP->>VB: the route arrives
    Note over VB: delivered only to the plugin, not to the built-in applier
    VB-->>PB: delivered as an event
    PB->>VB: declare headend state (encap destination = node A's SID)
    Note over VB,VA: node B's customer traffic is encapsulated and reaches node A's SID, and the dispatch entry hands it to the plugin's slot
```

No new AFI/SAFI is needed. The endpoint behavior is a 16-bit codepoint inside
the SID TLV, so an advertisement with a custom codepoint rides on existing
families such as vpnv4 and EVPN as they are.

## Overview

```mermaid
flowchart LR
    subgraph kernel
        MAPS[(BPF maps)]
        NL[netlink events]
    end

    subgraph vinberod
        GOBGP[gobgp session]
        DEMUX[event demux<br>single Subscribe<br>local-origin filter + claim]
        APPLIER[built-in applier]
        OPS[capability ops<br>scope + quota + lifecycle]
        HEADEND[shared headend reconciler<br>per-owner exclusion + lease]
        subgraph CM[cplane manager]
            Q[per-plugin worker queue]
            SELECT{registered backend}
            W1[WASM instance / wazero]
            N1[native adapter / statically linked controller]
        end
        GOBGP --> DEMUX
        NL --> DEMUX
        DEMUX --> APPLIER
        DEMUX --> Q
        Q --> SELECT
        SELECT -->|WASM| W1
        SELECT -->|native| N1
        APPLIER -->|incremental headend updates| HEADEND
        APPLIER -->|other forwarding state| MAPS
        W1 -->|host function| OPS
        N1 -->|host adapter| OPS
        OPS -->|headend desired set| HEADEND
        HEADEND --> MAPS
        OPS -->|local SID| MAPS
        OPS -->|advertisements| GOBGP
    end

    CLI[vinbero plugin cplane register] --> CM
```

Each plugin runs on the backend chosen at registration, and events pass from that plugin's queue to where it runs.
WASM uses the module sent at registration; native uses the implementation already statically linked into the daemon.
Capability, scope and owner checks and the application of forwarding state happen on the shared host side.

For the headend, the daemon creates a single `pkg/headend.Reconciler`, shared by the
built-in applier and the cplane manager. Capability and scope checks stay in the plugin
host; prefix normalization, owner checks, and the mapping between leases and maps sit
in the shared layer. Plugins declare full sets; the built-in applier makes incremental
single-key updates. The demux handles route delivery that follows a behavior claim and
the removal of existing built-in state.

Side-effect-free functions in `pkg/bgp/apply/vpn_select.go` decide whether built-in VPN
routes are accepted and which ECMP members are selected. The applier checks importability against
the current family's VRF bindings and passes the result to those functions. An UPDATE
with a mismatched RT or an empty SID removes the earlier path. Paths that are not
accepted do not stay in the applier's candidate table. When a binding change alters the
import decision, the applier receives the loc-rib routes again and re-evaluates them
([srv6_bgp.md](srv6_bgp.md#re-evaluation-when-bindings-or-locators-change)).

Candidates are kept separately by RD, peer and ADD-PATH ID, and ECMP picks by SID, RD,
peer, then numeric path ID. Identical SIDs are merged into one, and up to 8 paths are
installed. The retention limit is 4096 prefixes and 32 paths per prefix. Candidates that
were not selected still hold their SR Policy references and can be promoted when a
selected path is withdrawn. The applier manages the group ID, SR Policy references,
probes, map writes and install success state; a selection result alone is not treated
as installed. A plugin's own selection rules are the plugin's job.

The forwarding key is the VRF, address family and masked prefix. Declarations by different
owners for the same forwarding key conflict even when the RD, peer or ADD-PATH ID differs.
A different VRF is a different key, so there is no conflict.
The demux and the built-in applier keep routes by the received prefix string, and the
headend reconciler normalizes them at its write boundary.

Exclusion is per owner. Full declarations and incremental updates from the same owner are
serialized, but a full-map scan by another owner does not make a synchronous BGP callback
wait. Conflicts between different owners are refused by the shared lease table. Operator
RPCs do not take part in this exclusion and use the existing BPF owner check. The owner of
a pinned or RPC entry that has no lease is also checked before a prune, but conflicts with
external writes after that are checked at the final map operation.

## Grants at a glance

Registration asks for the capabilities, the scope, the behavior claims and the other grants the
plugin gets. This table lists them together; a row whose first column is a capability is the value
passed to `--capability`, and the sections below give each one in full.

| capability or grant | CLI flag | what the plugin can then do | example | section |
|---|---|---|---|---|
| `headend` | `--capability headend`, `--headend-prefix`, `--headend-v4-slot` / `--headend-v6-slot`, `--vrf` | declare headend encap entries inside the granted prefixes and VRFs | `cplane-service-chain` | [Failover for a headend](#failover-for-a-headend), [Headend VRFs and prefixes](#headend-vrfs-and-prefixes) |
| path failover | `--probe-dst` | declare one to eight probed paths per prefix and switch between them | `cplane-service-chain` | [Failover for a headend](#failover-for-a-headend) |
| `advertise` | `--capability advertise`, `--vrf`, `--locator`, `--advertise-prefix` | originate VPN and IPv6 unicast routes | `cplane-custom-behavior` | [How the host accepts an ADVERTISE declaration](#how-the-host-accepts-an-advertise-declaration) |
| `local_sid` | `--capability local_sid`, `--locator`, `--endpoint-slot`, `--vrf` | allocate SIDs from a locator and point them at its own slot | `cplane-custom-behavior` | [Local SIDs and daemon restart](#local-sids-and-daemon-restart), [The data plane boundary and aux](#the-data-plane-boundary-and-aux) |
| `map` | `--capability map`, `--map <map>:<slot>/<name>`, `--endpoint-slot`, `--headend-v4-slot` or `--headend-v6-slot` | replace the entries of a private XDP map | `cplane-l4lb` | [Populate a private XDP map](#populate-a-private-xdp-map) |
| `sr_policy` | `--capability sr_policy`, `--sr-policy-color`, `--sr-policy-endpoint`, `--sr-policy-max-preference` | declare transport candidates per color and endpoint | `cplane-color-steer` | [Select a transport path by color](#select-a-transport-path-by-color) |
| `mup` | `--capability mup` (with `headend`) | declare MUP uplinks in a composition | `cplane-route-composition` | [MUP and EVPN forwarding and what stays in the daemon](#mup-and-evpn-forwarding-and-what-stays-in-the-daemon) |
| `evpn` | `--capability evpn` | declare per-MAC forwarding and flood peers in a bridge domain | `cplane-evpn-imet` | [MUP and EVPN forwarding and what stays in the daemon](#mup-and-evpn-forwarding-and-what-stays-in-the-daemon) |
| `publish` | `--capability publish` | replace the key and value pairs under its own name | `cplane-custom-behavior` | [Reading values published by a plugin](#reading-values-published-by-a-plugin) |
| host state | `--observe link:`, `--observe route:`, `--observe peer:` | read a link, a kernel route or a BGP session | `cplane-anycast` | [Observing a local service](#observing-a-local-service) |
| another plugin's values | `--observe plugin:<name>` | read the set another plugin published | `cplane-custom-behavior` | [Reading values published by a plugin](#reading-values-published-by-a-plugin) |
| map contents | `--observe map:<slot type>:<slot>/<name>` | read the rows of that XDP map on demand; reading a granted slot's counters or an SR Policy in scope needs no extra grant | `cplane-l4lb` | [Reading live state on demand](#reading-live-state-on-demand) |
| behavior claim | `--behavior` | receive the routes that carry that codepoint, and advertise with it | `cplane-custom-behavior` | [Behavior claims](#behavior-claims) |
| input policy | `--input-policy` | choose, per context, which routes arrive; required for groups and composition | `cplane-custom-behavior` | [Limits of the input policy](#limits-of-the-input-policy) |
| `ls` input | `--family ls` and a grant naming peers | read the BGP-LS topology | `cplane-srpce` | [BGP-LS topology input](#bgp-ls-topology-input) |
| other grants | `--prefix-sid-sub-sub-tlv`, `--large-community-admin`, `--opaque-family`, `--tick-ms` | attach a sub-sub-TLV or a large community, originate an opaque family, receive ticks | `custom-bgp-opaque`, `cplane-anycast` | none |

## Operation

To load new logic into a running daemon, specify `--wasm`.
For example, the observer module can be added as follows without changing the daemon's code.

```sh
make cplane-bgp-observer
vinbero plugin cplane register --name route-audit \
    --wasm out/cplane-bgp-observer.wasm --family evpn
vinbero plugin cplane stats --name route-audit
vinbero plugin cplane unregister --name route-audit
```

This example builds in the repository root and registers with a daemon on which BGP peers and the EVPN family are configured separately.
It grants no write capabilities, observes routes, and logs them.
Registering a new module under the same name replaces it.
[Lifecycle](#lifecycle) gives the conditions under which a writing plugin's existing state can be kept; a lossless switch is not guaranteed in every case.

The default backend for registration is native.
Without `--wasm`, the native implementation ID is `--name` and the version is the daemon catalog's version.
To use a different registration name, specify `--native <implementation ID>`; to pin the version, specify `--native-version <version>`.
For example, `vinbero plugin cplane register --name bgp-observer` starts the built-in observer.
Native is allowed by default in the daemon and can be disabled with `settings.cplane_plugins.native_enabled: false`.
The daemon does not start every example automatically, and the capability, scope and claim checks at registration still apply.

For either backend, `--input-policy` names a JSON file on the CLI host. If you see `read input policy`, check the file path and permissions. The CLI has yet to send the registration request.

A WASM-only plugin can be added by stating `--wasm` explicitly, as follows.

```sh
vinbero plugin cplane register --name custom-behavior --wasm plugin.wasm \
    --behavior 0x8001 --family vpnv4 \
    --capability headend --capability advertise --capability local_sid \
    --locator main --vrf vpn-a \
    --headend-prefix 10.7.0.0/16 --endpoint-slot 33 --tick-ms 1000
vinbero plugin cplane list
vinbero plugin cplane stats
vinbero plugin cplane unregister --name custom-behavior
```

This example passes no `--config`. The plugin reads its registration and receives the routes with
the claimed `0x8001` that fall within `10.7.0.0/16` in the headend scope.
For SID allocation and advertisement, the prefix to advertise and the next hop are passed in the
JSON configuration. The locator, VRF and slot come from the registration
([custom behavior example](../../../sdk/examples/cplane-custom-behavior/README.md#configuration)).

When an old API client omits the backend and sends a module, it is treated as WASM, as before.
A registration in the old storage format with an empty backend is also restored as WASM, and a broken or unreadable module is not switched to native.
A new registration stores the selected backend and, for native, the resolved ID, version and identity.

Both capabilities and scope can be omitted, but a plugin missing either one cannot declare
anything. That is correct for a plugin that only observes and logs; give both to a plugin that
declares. `stats` shows both running plugins and plugins that failed to restore and keep only their
claims, and shows scope in a block separate from the main table. The latter can be dropped with
`vinbero plugin cplane forget --name <plugin>`.
Forget is refused for a plugin that still has an inventory of local SIDs or forwarding state, so use `unregister`.

`MEM_PAGES` in `stats` shows a WASM plugin's linear memory as `current/peak/limit` in
64 KiB pages; in the RPC these are `memory_pages`, `memory_peak_pages` and `memory_max_pages`.
Each time the host calls the guest, it records the size at the point the call returns (including calls that ended in a trap or timeout).
Linear memory does not shrink, so the current value is the running instance's high-water mark.
The peak includes instances replaced by restarts within the same registration, so the value of an
instance that ran out of memory and crashed remains. Registering again under the same name counts
from 0. The limit is the smaller of the host's `max_memory_pages` and the limit the module declared.
When the current value approaches the limit, allocations that would grow memory past the limit
fail, and a standard Go guest traps with out of memory.
A native plugin has no limit, so it shows `-`.

`FAMILIES` in `stats` shows the registered subscribed families, and `all` when omitted.
The RPC's `families` is an empty array when omitted. A registration that specifies the same family
more than once is treated as specifying it once. `DELIVERY_IDLE` and the RPC's
`delivery_idle` become true once accepted events and replay completion barriers have been processed
and there is no snapshot creation or pending re-run, no pending delivery and no snapshot debt.
A dead plugin shows false. This is the delivery state at the time it is read; it does not guarantee
that there are no later events, running ticks or declarations awaiting retry. To confirm
initialization, also check `snapshots`, health, `pending_declarations` and the forwarding state you need.

Behaviors can be written in decimal or with a 0x prefix. RFC 8986 assigns codepoints in hex, so
reading 0x0013 as decimal 13 would claim a different behavior.

## Behavior claims

A plugin declares the codepoints it claims at registration. Routes with a claimed
codepoint are not delivered to the built-in applier.

- A claim is all-or-nothing. A plugin that fails partway never ends up holding only
  part of its behaviors.
- Collisions are rejected at registration, not at delivery.
- Codepoint 0 means no behavior, so it cannot be claimed.
- Standardized codepoints cannot be claimed. The receiver builds entries from the
  service SID without looking at the codepoint, so End.DT46 and End.DX4, which
  Vinbero does not originate, are handled correctly today. Making them claimable
  would divert real L3VPN routes away from the built-in applier. The operating rule
  is "standard codepoints belong to Vinbero; plugins use codepoints not assigned to standard behaviors".
- Pick plugin codepoints from the IANA Private Use range (0x8000–0x87FF). This
  document and the example use 0x8001. 0x8800–0xFFFE is IANA Reserved and 0xFFFF
  is Opaque; neither is a private range. The claim check is a deny list that rejects
  0, standard codepoints and codepoints held by other plugins, so claims of these
  values are accepted too.

A claim also binds the plugin's advertising side. The endpoint behavior a plugin's
advertisement puts in the SID TLV is limited to a codepoint claimed at registration or
the family default. The default is 0 or the codepoint that states it explicitly (End.DT4
for vpnv4, End.DT6 for vpnv6), giving the same wire format as Vinbero's own VPN
advertisements. A composition declaration cannot write 0, so an explicit default is
treated the same as 0. The receiver uses this codepoint to decide whether a route goes
to a plugin or to the built-in applier. If a plugin could advertise a codepoint it has
not claimed, it could pose as another plugin's codepoint and make the receiver hand the
route to that plugin, or attach to a SID a behavior the local data plane does not have.
So a declaration containing any other codepoint (an unclaimed Private Use value, a
codepoint claimed by another plugin, or a standard codepoint such as End.DT46) is
rejected as a whole set. Advertise and composition declarations, re-derivation on a
binding change, and the prune at registration all go through the same check, so
re-registering without a claim withdraws the routes that carry that codepoint. The
granularity of this match is described in the known limitations section.

The handling side also switches when an UPDATE changes the behavior. When a path delivered to
the built-in applier turns claimed, the earlier delivery is passed as a withdraw first,
and then the new UPDATE is delivered to the plugin.

VPN suppression is per VRF. The demux finds the VRFs a claimed path enters using the
same import RT rules as the built-in applier. If no VRF binding declares the family, it
is the global VRF. The built-in applier does not place ordinary paths for the same
family and prefix in that VRF, even with a different RD. The headend key is
`{vrf, prefix}`, so they would collide with the entry the plugin writes in the same VRF.
If other VRFs also import the ordinary path, the built-in applier places it there. When
two tenants use the same prefix and one tenant's route is claimed, the other tenant's
route still reaches the built-in applier. If several VRFs import one claimed path, it
suppresses in all of them. A claimed path that no VRF imports suppresses nothing.
An UPDATE of an ordinary path cannot escape this suppression, and when the last claimed
path in a VRF disappears, the remaining ordinary paths are redelivered to that VRF. When
a binding or import RT changes, the VPN RIB replay finds each path's VRFs again, so the
suppressed VRFs change with it. Families other than VPN are suppressed per NLRI.
The VRF a plugin writes its headend into is set by the plugin's configuration and has
nothing to do with where the claimed path is imported. If a plugin writes into a VRF
that does not import the claimed path, and the built-in applier holds an entry for the
same prefix there, the owners differ and the plugin's declaration fails.
While a plugin holds a claim, nothing switches to the built-in applier, even if the
plugin has stopped or failed to restore.

Refresh on unregister and forget keeps the behavior claim and prevents re-advertising retained routes that match that claim.
Refresh passes again even the paths whose handling does not change, so forget refreshes only when the plugin held a delegation.
Refresh groups paths per NLRI (per prefix for VPN), orders them by NLRI and then source, passes the first path again even if it was already delivered, and passes paths that start being delivered in the same order.
In VPN, the same prefix with a different RD is a different NLRI, so the first path is decided by the NLRI, not the source.
An applier that keeps only the last advertisement per destination (MUP) can end up with a path that differs from the last advertisement received.
Releasing a claim does not by itself replay.
Live updates, Refresh and RIB replay after the release follow the current claims and delegations, so paths of a retained custom behavior can be redelivered to the built-in applier.
The custom paths themselves do not need to be re-advertised.
The built-in applier treats them as ordinary service SIDs, with no guarantee that it reproduces the earlier plugin's forwarding rules.

An explicit RIB rescan when a claim is taken passes withdraws even when the current demux
has no history of delivering them to the built-in applier. State the previous daemon left
in pinned maps is also removed before the plugin takes over. An on-demand replay names a
registered built-in consumer and uses the same path history as live delivery. The rescue
when an EVPN import surface grows uses this entry point too, so an ordinary path from
another RD/source that came in only through a replay can also be removed when a claimed
sibling arrives. Everything from reading the RIB to applying is serialized under the same
view lock. When registration fails and the claim is rolled back, the demux re-evaluates the
latest paths it holds and hands responsibility back to the built-in applier. Paths withdrawn
during registration are not revived. A live claimed UPDATE also passes a cleanup withdraw
for a path with no delivery history. A path updated live during a RIB rescan is not
overwritten by stale scan results. The record is kept per NLRI and source so that an update
to another sibling does not miss an unchanged claimed path. This update record is discarded
when the scan ends. A claimed withdraw recorded only by the ledger before the consumer
registered is also distinguished from an unobserved ordinary withdraw.

A withdraw carries no path attributes at all. BGP sends only the NLRI that is going away,
so the behavior used at advertise time is not on the wire when the route disappears, and
left alone a claim would act only on the advertise side. The demux keeps a ledger: an
advertise with a claimed behavior records its NLRI and path, and a withdraw of a recorded
path is treated as claimed. The record is per path, because with two route reflectors or
ADD-PATH one NLRI arrives as several paths and is withdrawn several times.

## Capabilities

A plugin declares at registration what it may do, and the host links only the host
functions those declarations cover. [Grants at a glance](#grants-at-a-glance) lists each
capability; `mup` also needs `headend`. Linking is the coarser of two stages. A plugin that can write
nothing does not get the apply functions linked at all; they are functions it cannot
reach, not calls that fail. For a plugin that can write, the apply functions are shared
across declaration kinds, so the per-kind decision is made where the transaction is
opened.

`log` and `now_monotonic` are always linked. Neither changes state, and without them a
plugin author could investigate nothing. `input_features` and `grants` are also read-only
and grant no permission, so they are always linked.

A plugin granted nothing can still register. A plugin that only observes and logs is
useful in practice, and that is the safe default for a plugin that declared no capability.

## Scope

A capability selects the kind of declaration.
Scope bounds the shared keys a plugin may write.
The `publish` capability alone grants a private set of keys under the plugin's own name.

Scope is needed because owner tags and leases protect only against "overwriting a key
someone else holds". In each of these three surfaces, a stronger key can be newly created
without touching anyone else's key. The headend map is an LPM trie, so a longer prefix wins
the lookup, and for VPN routes the more specific route wins at the receiving PE. Ownership
is a per-object property, so it cannot express this pattern.

| declaration | range | reason |
|---|---|---|
| `local_sid` | Set of locator names | The declaration carries a locator name, and allocation is managed by `pkg/locator` |
| decap_vrf of `local_sid` | Set of VRF names | Binds plugin dispatch's built-in decap to permitted VRFs (the same set as advertise) |
| vpnv4 and vpnv6 advertise | Set of VRF names | RD and RT are derived from the binding |
| ipv6_unicast advertise | Inside a granted locator or exactly one of the `advertise_prefixes` | Explicit grants allow service addresses outside locator space |
| `headend` | List of trigger prefixes. For VRFs other than the global VRF, a set of VRF names (the same set as advertise) | A prefix has no name to bind to. A VRF is named in the declaration |

In addition, the registration declares the PROG_ARRAY slots the plugin owns. For the headend, the v4 and
v6 maps are separate PROG_ARRAYs that share slot numbers, so their grants are separate too.
Granting v4 slot 16 does not grant v6 slot 16. The endpoint has one. If plugin A
pointed an entry at plugin B's slot, B's program would read A's aux bytes as its own layout.

Slots are exclusive across plugins. If the same slot were granted to two plugins, one's SID
would dispatch to the other's program and mix up aux, so, as with behavior claims, this is
refused at registration. Locators are exclusive in the same way. Confining SIDs under a
locator in VPN and ipv6_unicast advertisements is safe only when that locator belongs to one
plugin alone; with a shared locator, advertisements pointing under another plugin's or a
built-in service SID's space cannot be stopped. Slot and locator exclusivity are both
enforced at registration. A plugin whose prune or restore failed leaves the running registry
but keeps its state and claims in the maps, so its slots and locators stay reserved until it
is forgotten. Otherwise a plugin under another name could take the same grants and collide
with the leftover state. The headend slots its leftover entries point at are reserved with them,
read from the maps when it is recorded: a narrowing whose prune failed records the narrowed
scope, and an entry it could not remove still sends packets to a slot it gave up. Prefix scopes are not exclusive. Operators sometimes overlap them on
purpose, and actual conflicts are arbitrated by per-entry owners and leases.

Locator exclusivity is checked by name. If locators with nested prefixes under different
names are granted to different plugins, the plugin with the wider locator can also advertise
SIDs under the narrower locator through the `Contains` check. Arbitrating prefix overlaps is
the job of locator registration (`pkg/locator`), and at registration, where the scope has only
names, the actual prefix may not be registered yet, so this check stops at name exclusivity.
The operator is assumed not to assign nested locators to different plugins.

### VPN advertisements are derived, not matched

A plugin declares only VRF names, and the host fills in the RD and RT from the binding.
Import is decided by the RT, not the RD, so matching the RD alone would still let a plugin
inject routes into a VRF it is not bound to by attaching an extra RT. With derivation, that
route disappears by construction, and the scope side no longer needs to normalize variant RD
notations. A declaration that contains an RD or RT is refused, not silently ignored.

An ADVERTISE route waits if its binding is receive-only and has no RD, or if the family has
no export RT. The host cannot choose an RD for the operator, and no peer would import the
route with empty RTs.

RT derivation decides who imports a route; where the route leads is decided by the SRv6
SID in the prefix-SID TLV. With derivation alone, a plugin scoped to VRF blue could
advertise a blue prefix behind VRF red's service SID and send blue's traffic into red. So the
SID of a VPN route is limited to SIDs the plugin allocated itself (`LocalSIDSet.LiveSIDs`).
The built-in auto-exporter and operator service SIDs are also allocated from the same
`locator.Manager` within the same locator, so a match on "under the locator" alone would let a
plugin advertise behind someone else's SID, and exclusivity of locator names between plugins
alone cannot stop built-in or operator allocations. The host holds the addresses of allocated
SIDs, so this match is done in the apply path, which knows the owner's live SID set.
The host refuses a declaration naming a SID if the plugin lacks the `local_sid` capability
or the daemon cannot allocate SIDs. It also refuses a declaration naming a VRF if the daemon
has no source of VRF bindings. Otherwise a route naming a SID the plugin has yet to
allocate waits for its next local SID declaration. Why the next hop and the segments within a grant
are not constrained is summarized in [What scope constrains and what is free within a
grant](#what-scope-constrains-and-what-is-free-within-a-grant).

### How the host accepts an ADVERTISE declaration

The host keeps an ADVERTISE declaration as the plugin wrote it and reconciles its routes one by
one against the routes on the wire. It refuses the declaration as a whole, and keeps the previous
one, when the declaration itself is wrong: a route it cannot parse, two routes with the same key
(two opaque routes whose NLRIs differ only after the family's key bytes have one key), a route
outside the scope (family, VRF), an endpoint behavior the plugin did not claim, the quota, more
routes than the binding's limit at the time of the declaration, or an RD written into an opaque
NLRI. When a route cannot go out because of state outside the plugin, the host accepts the
declaration and only that route waits: the VRF has no binding, the locator is not registered,
the plugin does not hold the SID, another producer holds the key, BGP or the encoder refuses it
once the binding's values are filled in, and so on. A declaration staged before the plugin was
published returned 0 at its commit, so when the host refuses it at the publication it holds it,
retries it with the worker's timer and counts it in `pending_declarations` until it applies or a
newer declaration replaces it.
While a refused ADVERTISE is held, a binding edit can withdraw paths but cannot originate replacements.
A refused COMPOSITION leaves the accepted routes free to follow binding edits.
For example, if a binding changes its RD, the host withdraws the old path and can advertise the route under the new RD.

A live ADVERTISE or COMPOSITION commit returns 4 if the host accepts it with work still pending.
This includes a failed withdrawal or a forwarding write even when every declared route is live.
In Go, check `cplane.Accepted(err)` before resubmitting a declaration.
The host logs the reason and retries the outstanding work.

The host checks the accepted declaration against current bindings, locators and local SIDs.
If a replay drops a refused ADVERTISE, the host resumes advertising eligible routes from the accepted declaration.
For example, when two VRFs share a key and the previous winner loses its SID, the other route can take its place.
A binding edit in another VRF cannot cancel that recovery.
A route waiting for a local SID leaves the declaration if the plugin still lacks that SID after its next successful local SID apply.

The host leaves unchanged paths on the wire.
It withdraws every live reference to a departing SID before releasing it.
While a LOCAL_SID release awaits retry, the host originates no paths on the departing addresses, including those it has already withdrawn.
If a replay cancels the release or a newer set replaces it, the next pass restores eligible paths.
After a BGP failure the worker waits at least one second before retrying that operation and doubles the delay up to a minute.
An unrelated SID change preserves that delay.
A newly accepted route declaration starts its own attempts. A new registration enforces its scope immediately.
Releasing a lease wakes the workers waiting for that key.
A failure on one route allows unrelated routes to proceed.
The host counts pending work on the accepted declaration once per owner in `pending_declarations`, regardless of the number of routes.
A missing binding, locator or local SID counts as pending. The host checks the route again when the dependency changes.

When a new declaration moves a path between VRFs that share a wire key, the host can update it in place if the previous binding and forwarding still apply.
When two VRFs share a wire key, only one route is selected. The host counts the other routes
and those excluded by a lowered VRF prefix cap in `suppressed_routes` (the `SUPPRESSED` column
of `vinbero plugin cplane stats`). They remain declared. They do not cause status 4, count as
pending or delay restoration. A binding change can make them eligible again.

### What scope constrains and what is free within a grant

Scope constrains which traffic a plugin can handle; it does not constrain where routes lead
within the grant. This line is intentional: scope holds down only the values that can cross a
boundary.

The next hop is one of these freedoms within a grant. The next hop of a VPN route is for the
importing peer to resolve reachability; the encap source is a locator address and not
necessarily the BGP transport, and the daemon has no sound guess. Binding the next hop to the
locator would break legitimate interop setups, so it stays free as in the original behavior.
VPN SIDs were confined to the locator because a SID can escape behind another VRF's decap and
cross the scope's VRF grant; the next hop has no such crossing.

What is free is which address it points at; values the receiver would not accept are refused
at declaration time. For the next hop of VPN routes and IPv6 unicast routes, these include
multicast and a zoned `::`. Together with the prefix and SID conditions, these are the same
rules as operator RPCs ([srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal)).

For the same reason, the content of the segment list a plugin builds under the locators it was
granted is also free within the grant. Every segment belongs to the plugin's own locators and has no exit
into someone else's VRF or locator, so individual segments are not matched against scope. A
segment list crossing the layout of built-in state and triggering another VRF's decap is a
matter for the data plane half, held down not by scope but by the shared map's partition and
the aux discriminator (see the data plane boundary section below).

The binding's `MaxPrefixes` also applies to a plugin's advertisements, so that granting a VRF
does not mean granting an unlimited VRF.

A binding edit re-derives the affected VRF's routes from the last accepted ADVERTISE or
COMPOSITION declaration. When the operator lowers the limit, the host withdraws the excess
routes. Routes an unbind took off the wire come back when the VRF is bound
again. When two VRFs that share an RD declare the same prefix, one route is advertised under the
key. The route already on the wire keeps the key. If neither is on the wire, the VRF whose name
sorts first wins. When another plugin holds the new key after an RD change or BGP refuses the
advertisement, the worker retries the affected keys. The declaration counts once in
`pending_declarations` until it succeeds. The plugin's other routes are re-derived
meanwhile: each is advertised on its own, so a key another plugin holds, or a route BGP refuses
because another producer such as the built-in exporter originates the same NLRI, does not hold
back the rest. A route taken off the wire because the plugin
released its local SID is not put back, even though the declaration still names it; if that
withdrawal fails, the declaration keeps the route, because the SID stays too. A declaration
some of whose routes could not be advertised is still accepted, and is the starting point of
the re-derivation. When a plugin without an input policy is registered again,
or one with an input policy is registered again and the host does not delete its state
([registering a running plugin again](#registering-a-running-plugin-again)), the owner keeps the accepted declaration,
so a route an unbind took off the wire before the re-registration comes back when the VRF is bound
again. Routes the new instance may not advertise (it lacks the capability, the route is outside its
scope, it gave up the SID or it lacks the endpoint behavior claim) are withdrawn and removed
from the declaration. Widening the scope later does not restore them. The owner retains a route
waiting only for a binding, a missing locator or a SID it has yet to acquire.
If the scope loses its last registered locator covering a route, an unregistered locator cannot keep that route in the declaration.
A failed withdrawal of every route remains the plugin's responsibility across instances. When a plugin without an
input policy is registered again, it is done before the new instance re-derives the routes it takes
over, so those routes do not move to a new RD; if it fails, the re-registration fails as it does
when other state outside the new grants cannot be removed, and the next registration does it
first again. An instance with an input policy that keeps its state retries it. A failed
re-derivation of ADVERTISE routes is not such a withdrawal: the new instance re-derives those
routes with the binding's current values.

The host orders commits for each owner across registrations. A new instance can prepare
declarations while its predecessor still runs. The host numbers those declarations together,
in commit order, when it publishes them. A live commit after publication therefore takes
precedence over the staged work. Binding edits during handoff wait for the new holder.
When the plugin keeps its input state, the holder also retries unfinished forwarding.
Clearing the owner invalidates older work, including a retry already taken from the queue.

The latest accepted ADVERTISE or COMPOSITION declaration decides the routes. Before accepting a
composition the host checks the grants, duplicate keys, headend ownership and leases, MUP gates
and the quota. The quota includes keyed groups, uplinks, peers and MAC entries. A refused
composition leaves the previous declaration in effect. A refusal under either path limit requires a new declaration.
For other refusals, the host retries until a later commit of that kind or the start of a replay drops it.

Before writing a composition, the host withdraws routes that leave.
If the writes can remove or overwrite existing forwarding, it also withdraws the old values of changed routes.
For example, when a route moves to another SID and the composition removes the old headend, the old path must leave before the headend does.
A failed withdrawal delays all forwarding writes for that composition until the withdrawal succeeds.
The host advertises new or changed routes after writing their forwarding and leaves unchanged routes on the wire.
The host retries unfinished writes even during replay.
A later ADVERTISE replaces only the routes. A retry of the earlier composition cannot restore the routes it used to declare.

During replay, binding changes apply immediately to the accepted routes, including routes
inherited from a previous instance. An unbind withdraws the affected routes and a new binding
brings them back. Input loss clears the declaration and cancels pending forwarding. A SID drain
withdraws the routes that use the expired SID.

The manager records binding edits with the owner. After a handoff the new holder processes
any edits still outstanding.

### Headend VRFs and prefixes

For a valid HEADEND_V4 or HEADEND_V6 set the host removes the owner's omitted entries
even when an ownership conflict, lease, quota or map capacity prevents additions. The host
reports the refusal and writes no new or changed values. A change that only removes entries
can proceed after a quota reduction even if the remaining count still exceeds the limit.
A malformed declaration changes nothing. A refused group or composition keeps its previous
forwarding unless the MUP controller also requests withdrawals with `prune_mup_on_refusal`.

The key of `headend_v4_map` is `{vrf_id, prefix}`. A plugin can declare a VRF by name per entry
(`PluginHeadendEntry.vrf`, `HeadendEntry.VRF` in the SDK); omitting it or writing `global` means
the global VRF (vrf_id 0). A VRF other than the global VRF that is not in the scope's VRF list
makes the whole set fail. It is the same list as for advertise and for local SID decap_vrf. The
name is resolved to a vrf_id at apply time, and a VRF that does not exist makes the whole set
fail. A declaration never creates a VRF. Declarations from a plugin with an input policy
(composition) and declarations before publication are, like other failures, held by the host and
retried at the next event. Others are not held, so the plugin declares again once the VRF exists.
From name resolution until the map write, VRF deletion is not allowed to start, so no entry is
left at a deleted VRF's id. In composition too, no BGP or service processing is interleaved in
this window. Declaring the same prefix in the global VRF and in another VRF gives two entries. The data plane looks packets up in the VRF of the ingress AC, so an entry that
encapsulates packets arriving from a tenant port is declared in that VRF
([vrf.md](vrf.md#vrfs-of-headend-entries)).
The gate of a MUP composition uplink is also placed in the VRF of the uplink's instance.
A MUP composition downlink is a headend entry like the others and goes into the VRF it names, not into the instance of the context's `mup_vrf`.
The shared MUP controller names the VRF of its `downlink_vrf` setting, the global VRF without it, while the built-in applier puts an ST1's downlink in the VRF that imports the route
([route composition example](../../../sdk/examples/cplane-route-composition/README.md#enable-forwarding)).

The host shows that it supports headend VRF with a bit in `input_features`
(`FeatureHeadendVRF`, 4). An old host that does not know the field ignores the VRF and writes into
the global VRF, so the SDK does not send declarations specifying a VRF to a host without this bit,
and returns `ErrNoHeadendVRF` at declaration time. A plugin that specifies no VRF works regardless
of the bit. A plugin that builds the wire without the SDK checks this bit itself.

A prefix has no name to bind to. The locator is not part of the key either, so the operator lists
prefixes. The prefix check applies to entries in every VRF. If unspecified, headend declarations
are refused, so a `::/0` catch-all cannot be written.

Narrowing the scope to remove a VRF from the list makes the prune at registration delete that
VRF's entries. Entries for a VRF that lost its name are also deleted as out of range.

A plugin headend entry has no `args_offset`, so H.M.GTP4.D and H.M.GTP6.D, which write
Args.Mob.Session into the last SID at that offset, are refused as its mode: with offset 0 the
arguments would overwrite that SID's locator. Such entries are created with Headendv4Create /
Headendv6Create.

There is room to later allow "the prefixes of routes delivered to the plugin under its claimed
behavior" as an element of scope. This is not adopted now. The demux narrows only by family and
claim without looking at import RTs, so the delivered set is wider than what the built-in
applier processes, and it is also derived state that shrinks on withdraw and is rebuilt on
restart.

### Where checks happen

Scope is checked when a set is applied, not when a chunk is decoded. The locators and VRF
bindings that scope refers to are registered by RPC after the daemon starts, so a restored plugin
declaring before them happens routinely. Failing at apply time lets the existing retry mechanism
do the repair as is.

If even one element is out of range, the whole set is refused. A declaration is a statement about
a set, so applying the rest would install state the plugin did not ask for.

### Removing capabilities and narrowing scope

Narrowing the scope is not fixed by the plugin's desired-set declarations alone. Continuing the
same declaration gets the whole set refused, so no reconcile runs, and state written under the
wider scope remains. So at registration the host prunes out-of-range state. This runs not only
on re-registration but also on restore. State across a daemon restart remains in pinned maps,
and a plugin restored with a narrow scope cannot touch any of it.
For the headend, the subset that is still allowed is applied as the desired set. For local SIDs,
only the names to delete are chosen, and the prune runs without recreating the SIDs that stay.
Even if the number of SIDs that stay exceeds `max_local_sids`, it is fewer than the plugin holds,
so the quota does not refuse this prune.

When a capability is removed, the host removes that kind of state even if the scope does not
change, because a plugin that lost the permission cannot even declare an empty set.
Before releasing a local SID the host withdraws its advertisements and removes any kept
headends that target it. If either removal fails, the SID and its allocation stay in place.

When replacing a running plugin with an input policy, the host retries a failed headend prune
once after reading the maps again. If it still cannot keep the permitted outputs safely, it
removes all the owner's outputs. Registration can then succeed, but even permitted entries
are absent until replay restores them.

The headend is enumerated from the BPF map's owner records, local SIDs from the live set.
When the store is enabled, the SID inventory is restored into the live set before the guest, so
narrowing the scope can remove local SIDs even before they are declared again. The advertisement
set is lost on a session restart and is rebuilt from the plugin's declarations. Constraints on
local SIDs with the store disabled or from before the inventory was introduced are described in
the known limitations section.

A manifest records a format version: 2 for a plain registration, and the highest that applies of 3
(input policy), 4 (native), 5 (SR Policy), 6 (probes), 7 (host grants), 8 (maps), 9
(publications) and 10 (reading a map). A daemon refuses a version it does not know, so such a plugin stays unrestored. Scope is
authorization information, so restoring a version 1
manifest without scope (written by a build before scope was introduced) with an empty scope
would delete at boot the forwarding state that plugin wrote. So version 1 is refused at restore,
the state is left pinned, and the plugin drops to unrestored.
This mechanism is unreleased, so no migration is provided, and an upgrade assumes starting with a
clean plugin store. Behavior claims are reserved regardless of version, so routes with that
codepoint are withheld and not passed to the built-in applier.

If removal fails even after any fallback, registration fails too. Returning success would claim that an
authorization boundary is in effect when it is not. In that case the store, claims and registry
are brought to one outcome so they do not disagree. The new registration is persisted, so the
restore on restart retries the prune and does not go back to the wider scope. Behavior claims stay
as the new set. Even if the plugin is dead, the state it wrote stays in the maps, so routes with
that codepoint keep being withheld from the built-in applier. The plugin is removed from the
running registry and recorded as unrestored, so it is not listed in both running and unrestored,
and the operator can give up on it with `forget`.

## The registration as seen by a plugin

Claims, families, capabilities and scope are written once by the operator at registration.
If a plugin also held the same values in its configuration, a mismatch between the two would
go unnoticed. So a plugin can call `grants` inside `configure` and read its own registration.
The configuration carries only the plugin's own choices.

`grants(ptr, cap)` writes the encoded bytes of `PluginGrants` (`proto/vinbero/v1/cplane_plugin.proto`)
into the guest's buffer. The return value is the length of the message. If `cap` is too small,
it writes nothing and returns the needed length, so the guest grows its buffer and calls again.
If the buffer is outside guest memory, it returns -1. The host function does not call back into
the guest's `alloc` because some language runtimes do not allow reentry while a host function
runs. The contents are capabilities, families, claimed behaviors, locators, VRFs, headend
prefixes and each slot. An empty list on any axis other than family means nothing was granted on
that axis; an empty family list means the default families plus `ls` if granted.
The values do not change during an instance, and after re-registration the new instance reads
the new values.

For the native backend, the adapter decodes the same bytes and passes them to the shared
controller. The values a plugin sees are the same for WASM and native.

Grants are information for the plugin, not permissions. On every declaration the host checks
capabilities, scope, claims and owner against the registration, and does not consult grants. A
plugin that misreads its grants only gets its declarations refused; what it can write does not
grow.
Detecting in `configure` that a configuration value disagrees with the grants, and failing, is
the plugin's choice; doing so lets the operator notice the mistake at registration time.
When a WASM guest's `configure` returns nonzero, the registration is refused with
`INVALID_ARGUMENT`, and the error carries the last warning or error line the guest logged
during `configure` (the Go SDK logs the error `Configure` returned), as valid UTF-8 of at most 512 bytes, whether
or not the log's rate limit let it through, with control and format characters and line
and paragraph separators turned into spaces. A
`configure` that traps or runs out of time is `INTERNAL`, and its error carries the same line.
A native controller's error is carried as it is.

A guest that does not import `grants` runs independently of this function. A guest that does not
call the Go SDK's `guest.Grants()` does not include the import at all. A guest that imports it is
refused before startup by the import check on a host that does not provide `grants`.

The MUP and EVPN context input envelopes do not include grants. What an envelope carries is the
context assignment by which the host narrows routes, the maximum number of paths the host passes
at once (the input policy's `max_paths`; default 4096, maximum 65536), the call timeout of a WASM
instance, and the operator's payload.
The envelope and the plugin store express a positive call timeout in whole milliseconds,
rounding down with a minimum of 1 ms. A zero timeout selects the host default.
A plugin registered with contexts reads grants through the same function, so the envelope does
not repeat them.
Each context also states its MUP output scope (`PluginInputContext.mup_output`): the MUP route
types it delegates and its `endpoint_prefixes` and `teid_prefixes`, which bound MUP uplinks and are
not in the grants. The host refuses a whole composition with one entry outside the grants or this
scope, so the MUP composition controller leaves such entries out, logs each the first time it is
left out (beyond eight in one revision, only their number), and applies the rest. The host leaves the field out before the call timeout when the envelope would pass
`max_buffer_bytes` with it; the guest then leaves the ST2 delegation, endpoint and TEID checks to the host.

The MUP controller sets `prune_mup_on_refusal` to request withdrawals separately from
the replacement. If both the accepted and new compositions set this flag and contain only
headends and MUP uplinks, a quota or ownership refusal still removes omitted sessions.
The host keeps the previous values for retained sessions and retries the full revision.
An older host ignores the flag. This option does not apply to advertisements or EVPN.

A context grant's `route_targets` are written in the
[same form](srv6_bgp.md#writing-rd-and-rt) as a binding's RTs. The host compares them with the
8-byte values in a route's extended communities attribute. A route target with an IPv6 address as
the administrator (RFC 5701) is carried in a different attribute and matches no route. Like
numbers that do not fit their range, it is refused at registration.

When no limits are specified, the SDK's `routes.View` sets the number of paths kept and the byte
count (2 KiB per path, at least 8 MiB) to match the envelope's `max_paths`. The evaluation work of
`resolve.Engine` follows the call timeout the host also sends in the envelope of a WASM instance,
not `max_paths`, because the host stops a call at that timeout however many paths it carries:
2^18 units per second, 2^19 for the default of 2 seconds. An evaluation that needs more reports
its input incomplete instead of being stopped, and raising `call_timeout_ms` raises the bound in
proportion, up to 2^31 - 1 units. A native controller gets no call timeout, since its units cost much less, and keeps
256 units per path, at least 2^20, without counting the supporting paths a result copies. So does
a guest whose envelope the call timeout alone would take past `max_buffer_bytes`, from which the
host leaves it out. The MUP and EVPN controllers use these defaults, so raising the policy's
`max_paths` also raises the routes the guest can hold.
The WASM memory limit (`settings.cplane_plugins.limits.max_memory_pages`) and the quota on what a
plugin can hold (`settings.cplane_plugins.quotas.max_headend_entries` and others) are separate
settings. A MUP controller with more than 4096 sessions also needs its quota raised. The number of
entries that fit in one declaration (one transaction) follows the quota that declaration counts
against: headend declarations use the headend quota, advertisements and local SIDs use their own
quotas, and composition uses the sum of the headend and advertisement quotas. The lower bound is
4096 and the upper bound 131072; even with an unlimited quota, one declaration is capped there.
Publication transactions have a lower ceiling of 65536 keys per topic.
A local SID declaration can also hold up to the number of SIDs the plugin holds, so that the held
set can be declared again after the quota is lowered.
A declaration's size is not its wire size but what the host allocates to decode it (the struct of each
message, strings, and the arrays of repeated fields), because an empty entry is 2 bytes on the wire and
over 100 decoded. The limit is twice the earlier limit on the wire size (512 bytes per allowed entry,
never below 16 MiB) plus 6144 bytes per entry. An entry the host takes, in the form a protobuf encoder
writes, even alone in a chunk, costs no more than twice its wire size plus 6144 bytes (a headend with ten
segments is about 1.2 KiB for 514 bytes; a route with 32 large communities and 16 sub-sub-TLVs of 1 byte,
among the costliest per wire byte, about 4.6 KiB for 269), so a declaration within the earlier limit is
still within it. Only forms no encoder writes (unknown fields, which the host does not read, a field given
more than once, packed values split over records) and a group without headends naming small numbers as
sources (the host hands out only large ones) cost more. At the default quotas the limit is 56 MiB,
80 MiB for a composition. The host checks this size and that the transaction exists before it decodes
a chunk, and refuses a chunk over the limit without decoding it.
With an old host that does not send the envelope's `max_paths`, or a guest built with an old SDK
that does not know the field, the default stays at 4096 paths, so holding more routes than that
needs both host and guest at this version. Without the envelope's call timeout, from an old host or
in a guest built with an SDK that does not know it, the work stays at 256 units per path, at least
2^20, without counting the copied supporting paths. If the memory limit is too small for the number of
paths, the guest runs out of memory and traps instead of reporting insufficient input, and stops
after repeated restarts. Set `max_paths` and the memory limit together.

## Validation at registration

Modules are validated against an allowlist.

- Imports only from `vinbero` and `wasi_snapshot_preview1`. Function names and signatures are
  validated. A module that imports a function the host does not define is refused before it uses
  that function.
- WASI provides a clock, randomness and bounded sleep for the Go runtime. Host environment
  variables, arguments, filesystem mounts and sockets are not passed. stdin is EOF, and stdout is
  discarded. `max_memory_pages` limits guest linear memory but excludes host memory allocated by WASI `poll_oneoff`, and `random_get` can run past the call timeout.
  stderr keeps only the first 4 KiB of each export call and attaches it to the error on a WASM execution failure such as a trap or timeout.
  Ordinary plugin diagnostics use `vinbero.log`, which has the existing rate limit.
- Only one memory, defined and exported by the guest. Imported memory is refused.
- Required exports must match, signatures included.
- The ABI version must match.
- Automatic execution of `_start` is disabled, and the host explicitly calls only the reactor
  initializer.

A mismatch between capabilities and scope is also rejected at registration. A mismatch is a
combination that declares part of a scope but lacks a target that a granted capability needs to
decide where to write. A registration that lists only locators and is granted `headend` is one:
it fails by having the plugin run and declare, and then having every declaration refused. That
looks like a broken plugin, so it is turned down at the operator's end. A registration that
declares no scope at all is not a mismatch. An empty scope denies writes to shared tables.
A plugin with `publish` can still publish its own values.

A registration that writes `ipv4_unicast` in the subscribed families or in an input policy grant
is also refused. If it were accepted, the plugin would keep waiting for routes that never arrive.
If it is written in the subscription, the snapshot also fails every time.
The check runs before the claim is taken and the plugin is built, so a refused upgrade changes
none of the running version, claims, advertisements or store.
The demux also checks the subscribed families at registration. Grants are checked only here.

The code of an RPC that refused a registration depends on who should fix what.

| code | reason for the refusal |
|---|---|
| `INVALID_ARGUMENT` | An error in the registration's content. This covers the name, family, module, a config the plugin does not accept, the input policy (a grant without route targets, an unknown family, out-of-range values and so on), and missing capabilities or scope needed for delegation. It will not pass until the content, or the daemon configuration it depends on, is fixed. |
| `FAILED_PRECONDITION` | Another registration holds what was requested. This covers conflicts over behaviors, slots, locators and delegations, and changes to the input policy of a plugin that is registered or unrestored. Once the holder is `unregister`ed, it is no longer refused for this reason. Every plugin call also answers this when the plugin store directory could not be created at startup; the message names the path, and it lasts until a restart with a usable path ([persistence.md](persistence.md)). |
| `PERMISSION_DENIED` | Native plugins are disabled by configuration. |
| `UNIMPLEMENTED` | BGP is disabled in the daemon. Every other control plane plugin RPC returns the same code. |
| `INTERNAL` | A failure that is none of the above. Besides daemon-side failures, this includes a module or a native controller that could not finish initialization or configure, for example by a panic or by overrunning the call deadline. |

The registration checks look at the request's content (family, input policy, scope) first and the
backend after it, and only then check conflicts with other plugins. Even on a daemon with native disabled,
an error in the content is returned as that error.
Only a native registration that passed the content checks gets `PERMISSION_DENIED`.

### When a stored registration fails current checks

Restore goes through the same checks. So when the daemon or its configuration changes after a
registration was stored, a registration that was accepted before can stop passing. Examples are a
manifest that an earlier daemon stored with `ipv4_unicast` included, a manifest whose grant
names an opaque family that has been removed from the configuration, and a native registration
whose identity differs from the rebuilt daemon's.
That plugin does not start. The reason appears in the unrestored section of `stats` and in the log.
The behavior claims, delegations from the built-in applier, pinned state and manifest remain, so the
affected routes do not reach the built-in applier, but they are not updated either until the plugin
is brought back.

Delegations are kept even when the input policy as a whole cannot be interpreted. The host reads only
the fields that decide which routes were delegated, and ignores errors unrelated to delegation, such
as a family not in the current configuration. If a route target, prefix or peer list contains even one
unreadable value, that list does not narrow routes. When there is no grant, or a grant names no family,
it is assumed it could have been a grant for any family that can be delegated.
In this case, routes that were not delegated may also be treated as delegated, but only routes that
match the context's bridge domain, or its VRF and MUP route type.
Other paths with the same NLRI as a route treated as delegated are also taken away from the built-in
applier, following the rules for families other than VPN.
A plugin that keeps delegations is logged with a warning when restore fails.
When the manifest itself cannot be read (a JSON syntax error, or a value of the wrong type), the
content of the delegations is unknown too, so they cannot be kept.

How to bring it back depends on where the error is. If the cause is an opaque family removed from the
configuration, putting it back in the configuration and restarting the daemon restores the stored
registration as is. When the cause is `ipv4_unicast`, do the following.

- If it was written only in the subscribed families, register again under the same name without
  `--family ipv4_unicast`. If it was the only `--family`, specify the family that is needed instead.
  Without `--family`, the subscription covers the default families and any granted `ls` input.
- If it was written in an input policy grant, `unregister` first, because registering with a policy
  different from the remaining input policy is refused. `unregister` removes the plugin's forwarding
  state and advertisements and releases its claims and delegations. Until the grant is fixed and the
  plugin registered again, the built-in applier applies the delegated routes with its own rules. Routes
  with a claimed behavior are not handed to the built-in applier inside `unregister`, but nothing is
  guaranteed after that. They reach it through route updates, and also through another plugin's
  `unregister` or a RIB replay.
  If it was also written in the subscribed families, remove it there too when registering again.
  Other input policy errors are fixed the same way.

A native registration stores the identity of the daemon that accepted it: a hash of the Go version,
`go.mod`, `go.sum` and the Go sources, tests aside, of the control-plane SDK (`sdk/go/cplane`) and
the native adapters (`pkg/cplane/native`); `identity.go` lists them. A daemon built with a change to any of them, or with another Go version,
refuses to restore every stored native plugin, and the log and `stats` give the
reason as `native implementation identity changed` (or `native implementation ... unavailable` when
the build also dropped the implementation's stored version). WASM plugins are not affected. Register the plugin again
under the same name with the flags it was registered with, for example
`vinbero plugin cplane register --name <plugin> --native <implementation ID> ...`; that registration
stores the running daemon's identity.

A plugin that is not to be brought back is removed with `unregister` or `forget`. Both release the
claims and delegations once the store deletion succeeds, and hand the delegated routes to the
built-in applier. The reservations do not come back even if the daemon restarts.
However, if a path with a claimed behavior also remains on the same NLRI as a delegated route,
Refresh withholds all of that NLRI's paths, and releasing the claim does not pass them again.
That route does not reach the built-in applier until the next update, a RIB replay, or the next
Refresh, for example from another plugin's `unregister`.
`forget` leaves the map state, so it is refused for a plugin with a forwarding state inventory.

## Claims and built-in state

A claim is a predicate that decides where the demux delivers routes, so routes that arrived
before the claim was taken have already been processed by the built-in applier. The built-in
applier interprets service SIDs without reading the behavior, so it installs even a route with
a plugin codepoint as an ordinary service SID under its own owner. When the plugin then tries
to write the same prefix, the owners collide and the plugin is refused.

So taking and releasing claims is matched against the flow of routes.

- At startup, the behaviors of plugins in the store are reserved before the demux starts.
  Starting involves a rib replay, so a reservation after it would always fall into this
  window. The claims of plugins that failed to restore are kept. Register itself rolls back
  claims on failure, which is the right behavior for an operator's registration, but restore
  is a different situation. The reservation exists to "not hand routes with a codepoint that
  nothing implements to the built-in applier", so leaving the rollback as is would go back to
  installing with the wrong meaning.
- The retract after a claim is taken runs only once the plugin has been built and has
  subscribed. A retract is a side effect that cannot be undone, so removing existing routes
  from the built-in applier for a module that admission then rejects would leave them
  stranded with nothing to implement them.
- On unregister, the claim is released only after the flush of the owner's state succeeds
  (see the lifecycle section). Release is not symmetric with taking. When taking, the rib is
  walked back and routes are withdrawn from the built-in applier; when releasing, the paths
  that carry the released codepoint are not fed back to the built-in applier. Routes
  re-evaluated after the release, through an advertise or an update or withdraw of another path
  for the same forwarding prefix, are delivered to the built-in applier and treated as ordinary
  service SIDs. The other paths of a prefix, which a claimed path kept out of a VRF, are handed to
  the built-in applier at the release itself, without waiting for a path to change. This holds
  for unregister, for forget, and for an upgrade that drops a behavior (once the registration
  has taken over). The claim goes before that hand-over: an upgrade drops it when it
  subscribes, unregister just before. A path carrying the released codepoint that is
  re-evaluated in between, because it or another path of its prefix changed, is delivered then,
  like any path re-evaluated after the release, and the release leaves it delivered.
  On unregister, because the flush comes first, the owner collision the claim was preventing (the plugin's
  writes and the built-in install fighting over the same prefix, while an entry with the
  wrong meaning keeps carrying traffic) does not happen. An upgrade does not flush the owner's
  state first. But all the flush guarantees is that
  there is no collision. The built-in applier applies its own ECMP / steering / encap rules,
  and the mode, segment list or source the plugin may have declared in its headend are not
  reproduced. The operating condition remains that entries installed by churn after unregister
  can forward differently from the old plugin's. Routes still in the rib reach the built-in
  applier the next time they churn.
- Taking, releasing and failed restores are handled as facets of one invariant. The
  lifetime of a claim follows the lifetime of the plugin's state. While the state is in the
  maps, routes with that codepoint are not handed to the built-in applier (which is why a
  failed restore keeps the claim), and after the state is gone they go back to ordinary routes
  (which is why unregister releases after the flush).
- The claim of a plugin that failed to restore is not released. Releasing it would make the
  built-in applier install routes with a codepoint it cannot implement as service SIDs. Not
  forwarding until the operator fixes it is better than silently forwarding wrongly.
  Keeping the claim is reported as a warning. Plugins that failed to restore are shown in a
  separate section of `vinbero plugin cplane stats`. The daemon keeps holding their state and
  claims even though they are not running, so showing only running plugins would make them
  look as if they were not there at all. Local SIDs being drained, if any, are listed in the
  same section, each with the earliest time it ends on its own (drains of `held` and drains of
  plugins that have run at least once since this startup have no time and remain until the plugin runs or is
  unregistered). The same list is also logged at startup as one Info line.
  If the operator decides a plugin is not coming back, `vinbero plugin cplane forget` drops its
  claims, delegations and store registration. Forget of a plugin that still has an inventory of
  local SIDs or forwarding state is refused; use unregister in that case. Forget does not touch
  state left in the maps, because the daemon does not know what it is for.
  The RPC answers `FAILED_PRECONDITION` while the plugin runs or holds such an inventory,
  `NOT_FOUND` for a name that is not an unrestored plugin, `INVALID_ARGUMENT` for a name the
  store does not accept as a plugin name (a manifest put into the store directory by hand),
  and `INTERNAL` when the daemon fails, for example to remove the plugin from the store.

- When a claim is taken, any routes in the rib with that behavior are redelivered to the
  built-in applier as withdraws. A claim by itself only decides where routes that arrive from
  now on go, but routes that arrived earlier have already been installed by the built-in
  applier as service SIDs under its own owner, and when the plugin tries to write the same
  prefix, the owners collide and it is refused. What remains is an entry with the wrong
  meaning, and it carries traffic. A withdraw is something the applier handles all the time, so
  the demux side does not need to know what each applier holds and how. The claim is taken
  before the plugin is built, so the prefix is free at the first declaration.
  This redelivery is not recorded in the withdrawal ledger. Recording it would make a real
  withdraw arriving later be judged as already processed.

## Advertisement ownership

Leases arbitrate ownership between plugins. There is one more layer below them: the gobgp
session holds only one local path per NLRI, so it records the producer that originated the
route. Each plugin is given its own producer name, so leases and producers fail differently. A
lease conflict is refused before anything is sent; a producer conflict protects another
plugin's routes when a lease was given up by mistake.

The session is also shared with the auto-advertise exporter and operator RPCs, so Vinbero's own
originators get producer names too. The exporter is `vinbero:export` and operator RPCs are
`vinbero:operator`. One sends routes according to the routing table and the other sends routes
the operator explicitly asked for, so with the same name, whichever came later would silently
overwrite the other, and the overwritten side would stay convinced it is still advertising. A
plugin's producer name is its owner tag, so it does not collide with the `vinbero:` prefix.

A view with a producer name provides only the surfaces that can carry the name. Embedding the
session would also satisfy the EVPN, MUP and SR Policy interfaces, and those methods do not
carry a producer, so they would write anonymously. The compiler would let that pass silently, so
the view does not embed the session.

The session records the producer so that a withdraw affects only routes the producer itself
sent. Without this, a withdraw that arrived later would delete another producer's live route,
and the deleted side would stay convinced it is still advertising.

Duplicate advertises are refused too. There is only one path per NLRI, so overwriting would
discard the record of the path the first sender advertised; when the later sender withdraws, the route
itself disappears, while the first sender, convinced it is still advertising, does not put it
back. The first sender keeps it, and the refused side is given the reason.

### Using a plugin SID for a VRF's auto-advertise

The routes a plugin sends with `advertise` are prefixes the plugin declared. To send routes
that come and go in a VRF's kernel table (such as pod /32s added by the CNI) with a plugin's
behavior, do not make the plugin count routes; write the codepoint the plugin claims into the
VRF binding's `endpoint_behavior`. The auto-advertise exporter then advertises the routes in the
VRF's table with the plugin's SID and codepoint
([srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal)).
The producer stays the exporter (`vinbero:export`), and the plugin needs no `advertise`
capability. The routes do not count against the plugin's quota either.

The SID the exporter uses is one that meets all of the following.

- It is a local SID allocated by the plugin that claims the binding's codepoint
- Its `decap_vrf` is the binding's VRF
- It has no argument (`argument_len` is 0). A SID with an argument is meant to be used after
  the headend fills in the argument, so it is not used as a service SID as is
- It is a global-scope IPv6 unicast address. Even if a link-local, loopback or multicast SID
  comes out of a locator, peers cannot send to it and the route encoder refuses it, so it is
  not used
- Its install into the data plane is complete. A SID right after a restart that the plugin has
  not declared again yet ([Local SIDs and daemon restart](#local-sids-and-daemon-restart)) is
  not used
- The plugin's XDP program is loaded in the endpoint slot the SID dispatches to

The exporter advertises only when exactly one SID qualifies. With zero, or with two or more, it
does not advertise, and it withdraws routes already advertised. A SID that meets only some of the
conditions is not counted, so even if there is one more SID in a slot with no program loaded yet,
the one that meets the conditions is used. It never switches to the built-in End.DT4 / End.DT6.
The exporter re-checks on every install and removal of a plugin SID and every claim change, so
the order of binding and plugin registration does not matter. On SID removal and on deletion of
the program in an endpoint slot, routes are withdrawn before the dispatch or program is deleted,
and if the withdraw fails, the removal is aborted.

The plugin only allocates a local SID with `decap_vrf`, receives routes with the same
codepoint, and writes them into its headend. `sdk/examples/cplane-custom-behavior` works
this way with `capabilities` set to `headend` and `local_sid` and the config set to
`{"routing":{"decap_vrf":"tenant-a","headend_vrf":"tenant-a"}}`. It tracks received routes one
by one and, on every event batch, declares the set of routes at that moment into the headend VRF
again. The host writes only the difference from the previous set into the map
([Incremental headend apply](#incremental-headend-apply)), so when one /32 is added or removed,
the other entries are not rewritten.

## Route delivery

gobgp's watch can be opened only once per daemon. Each Subscribe opens a WatchEvent
with current=true, and a second one would replay the loc-rib to a consumer that
attached later. So the daemon holds the only subscription, and consumers register
with the demux (`pkg/bgp/demux`).

The delivery history of built-in consumers is held by `builtinDeliveryState`, which
returns ordered delivery actions from live updates, withdraws, claim rollbacks and
RIB scan results. `builtinView` serializes state transitions and callback calls within
the existing lock. The delivery history is a record of what was decided to pass to the
callback; it does not show that the kernel was updated. VPN uses family / prefix and
other families use the NLRI as the aggregation key, through the same transition logic.
While no path of a group is claimed, an event decides only its own path, so its cost does
not grow with the number of paths of its prefix (one prefix in many VRFs arrives as one path
per RD). The claims of the other paths are read again at the group's next event after a
claim or delegation changes, on Refresh, and on a RIB rescan that finds a claimed path.
While a delegation matcher is installed (the control-plane plugin manager installs one for
every plugin registered with an input policy) every event reads them, because a matcher can
depend on configuration the demux does not see, such as a VRF's import route targets.

The demux enforces two rules.

- It drops local-origin paths in both the live stream and snapshot replay.
  Once a plugin starts advertising, the node's own routes flow back into the
  post-policy stream, and a consumer would build self-pointing state.
- It delivers only the families a consumer declared. A consumer can declare only
  families whose received routes reach consumers. `ipv4_unicast` can be negotiated
  with a peer, but its routes reach no consumer, so a registration declaring it is refused.

Delivery runs in a worker goroutine per plugin. The demux handler runs in the BGP
watch goroutine, whose contract is that it must not block. A single plugin using its
whole call budget would stall every consumer, the built-in applier included, so the
handler enqueues and returns. Whatever overflows the queue is dropped and counted.
`Manager.DroppedEvents` shows the count. A LOCAL_SID notice the queue refuses is not
counted: the host sends it again before the next batch.

A drop leaves a hole in the plugin's view. For a consumer that declares a desired set
this is worse than delay: its next declaration prunes what it cannot see. So a drop is
recorded as snapshot debt, and the view is rebuilt from the rib. Only one replay runs
per plugin. If two pushed into one queue there would be no order, an old copy could
arrive after a new one, and the plugin would keep the old value. A plugin that drops is
by definition slow, so starting a replay per drop would also pile them up. A request that
arrives during a run sets the debt again and is served after the run completes.
Snapshot delivery blocks instead of dropping. Replay is not the BGP watch goroutine, so
it may block, and dropping part of it would defeat its purpose.
It runs on a goroutine of its own, the replay at registration too. A replay to a slow plugin
waits for room in its queue for as long as the rib takes, and the registration lock that
unregister, forget, another registration and the daemon's stop take is not held meanwhile, so
none of them waits for it. Register returns without waiting for the rib to be queued;
`Manager.WaitIdle` and `Manager.WaitRestored` still wait for that replay.
Snapshots go through the same queue as live events. Live events that arrive during a
replay are held by the worker and flushed after the snapshot and end of replay have been
enqueued. While the rib is being scanned, an update for the same NLRI cannot cut into the
queue, so the plugin never sees a copy inside the snapshot after an update that overtook
it. Held events beyond the queue depth are dropped and set snapshot debt again, so the
failure mode is another repair, not overtaking. This is a delivery-order guarantee; it does
not guarantee that the snapshot is an atomic cut of the rib at one instant. The scan only
reads the rib family by family, so changes made during the scan can mix into the snapshot,
but the events for those changes are held and arrive after the snapshot, and the plugin's
view converges there. Events that do not fit in the queue when the hold is released are
also dropped and go back to snapshot debt, so while overload persists, this convergence is
postponed to the next replay. Nothing overtakes, but the view of a plugin that overflows
constantly stays behind.
The hold keeps one event per path, the newest: an event of a path whose held event shows the path to
the plugin (an advertisement that, under an input policy, matches a context) replaces it, and takes
the place of the newer one, so the plugin is handed each path's newest state in the order the newest
events arrived and never an intermediate state the newest replaced. A held withdrawal, or a route the
policy matches to no context, keeps its place and the newer event takes one of its own: moving the
newest event behind other paths' events would show the path in between and could take the plugin
past `max_paths` where the arrival order did not. A path whose attributes change many times during a
long replay therefore holds one place of the hold's 256, and only more changing paths than that
overflow it; a path that is withdrawn and advertised again holds one more place per withdrawal. A replay the hold overflowed is not published, and the
next one waits 100 ms, doubling up to 5 s while replays keep ending that way, rather than starting
at once under the same churn.

A replay begins with a start of replay event. A replay can state what exists but not what
has gone away. A route withdrawn while the plugin was not listening does not appear in the
replay, so a plugin that carried its view over would keep declaring that route, and no
later event would remove it. A plugin that receives start of replay discards what it knows
about that source and rebuilds from the events that follow. This makes replay a repair,
not a merge. Declarations wait until end of replay. Declaring an empty set in the middle of
a replay would drop forwarding for that interval.

The flow from a drop to its repair:

```mermaid
sequenceDiagram
    participant D as demux (BGP watch goroutine)
    participant R as replay (snapshot producer)
    participant Q as plugin worker queue
    participant G as plugin instance

    D->>Q: enqueue live event (never blocks)
    Q->>G: deliver in order
    D--xQ: if the queue is full, drop and record snapshot debt
    Note over R: on debt, start only one replay per plugin
    R->>Q: start holding. Later live events accumulate in pending
    R->>Q: start of replay
    R->>Q: enqueue copies from the rib, blocking as needed
    R->>Q: end of replay
    R->>Q: stop holding. Flush pending, dropping what does not fit back into debt
    Q->>G: discard the view at start, hold declarations until end, and rebuild
```

### BGP-LS topology input

A plugin can read the topology exported by a BGP-LS speaker ([RFC 9552](https://www.rfc-editor.org/rfc/rfc9552.html), [RFC 9514](https://www.rfc-editor.org/rfc/rfc9514.html)).
Add `ls` to the [peer's families](configuration.md#bgppeers) and grant `ls` to an input context with explicit peers.
The grant accepts peer addresses or prefixes and forbids route targets and route prefixes.
For an unnumbered peer, specify its link-local address with the interface zone, such as `fe80::2%eth0`. It matches only that interface.
A subscription that names `ls` without this grant fails registration.
Omitting `--family` includes LS only with the grant.
Registering a plugin leaves peer sessions unchanged.

The host reports `FeatureLS` (8192) in `input_features` and delivers the topology in `bgp_path`.
The [srpce example](../../../sdk/examples/cplane-srpce/README.md) reads Node and Link advertisements and computes a shortest-path tree without write capabilities.
For policy output, build the example with `make cplane-srpce` and register `cplane-srpce-policies.wasm` with JSON intents, `sr_policy`, and grants for the colors and endpoint prefixes.
The host checks write imports before configuration, so use `cplane-srpce.wasm` for read-only access.
The controller declares the complete set at the end of replay and checks for changes on each configured tick.

The live stream and snapshots use the same destination key, the complete NLRI serialized by GoBGP.
Use a GoBGP build that preserves unknown NLRI descriptors, including sub-TLVs of a node descriptor.
Older decoders that drop these bytes can merge distinct destinations or fail to produce a key.
The SDK keeps the full key it receives.
If GoBGP or the host discards a malformed LS attribute, the plugin still receives the NLRI.

### Limits of the input policy

The host checks the input policy at registration, and a value outside these bounds refuses the
whole registration as `INVALID_ARGUMENT`. A context is the unit that decides which routes the
plugin sees, and each one carries input grants with its route targets, peers and prefixes.

| item | bound |
|---|---|
| contexts | at most 64, each name unique and at most 63 bytes |
| input grants per context | 1 to 64 |
| families per grant | 1 to 8, each one the registration subscribes to |
| route targets, peers and prefixes per grant | at most 128 each |
| `max_paths` | default 4096, at most 65536 |
| `max_batch_events` | 0 (the default) or 1, each event in a batch of its own; 2 to 16 group that many |
| `stale_seconds` | 0 (5 seconds) or 1 to 30; only 0 under `STRICT` |

Which lists a grant needs follows its family. An RT-based family (vpnv4, vpnv6, evpn, mup_ipv4,
mup_ipv6 or an opaque family with an RD) needs route targets. A unicast family needs peers and prefixes and no route
targets. `ls` and a
non-RD opaque family need peers and neither route targets nor prefixes.

### Source withdrawal

For a plugin with an input policy, the host keeps a group that names sources only while each
source is valid in that group's context. A source is valid in context C when the worker has
passed that path to the plugin in C, and no event the demux has received but the worker has
not yet passed has withdrawn the path or removed it from C. When a replay starts, the record
of what was passed is emptied, and the replay passes the paths again. The record of events
the demux received is written before they are queued, so events the queue dropped are counted
too. This record is cleared when the worker passes the event. A copy of the same path passed
by a replay can be older than the event, so a copy does not clear it. The record of an event
received before a replay starts is cleared when that replay is published.

When an event the demux received withdraws a path or removes it from a context, the groups
that name that path in that context become deletion targets. The demux goroutine only records
the targets and does not write the map. The target groups are deleted when the delivery that
carried the event returns from the plugin, however it returns. When the queue dropped the
event, another goroutine deletes them at once. Even if delivery is delayed, they are deleted
T_stale (default 5 seconds, see the input loss and T_stale section) after the demux received
the event. When the delivery traps, they are deleted before the instance restarts. If, within
that delivery, the plugin declared a group with the same key again with valid sources, that
group is not deleted. A group whose deletion failed stays a target and counts as a
not-yet-applied declaration. A failed deletion is retried with an interval doubling from 1
second to 15 seconds, and also before the next event.

A declaration that names an invalid source is not applied, not kept, and does not count as
declaring that key, even within a replay. The commit succeeds. The event that made the source
invalid reaches the plugin after this, so the plugin can declare again once it receives it.
A not-yet-applied declaration is checked the same way again when it is applied. Groups with no headend (deleting a key) and
groups that name no sources are not checked.

When a replay is published, groups that name sources the replay did not pass in the group's
context are deleted, whether or not the plugin stated that its declarations were complete.
Groups whose source was withdrawn by a change the demux did not receive are also deleted by
this check.

When a registration update takes over groups, it first deletes every target at the point the
previous instance's worker stopped, then takes over. If a group that cannot be deleted remains,
there is no takeover and all of the owner's outputs are deleted. When the registry switches to
the new instance, the per-path records the previous instance held (the contexts passed, and
events received but not yet passed) move to the new instance. The new instance decides from
these records alone. If an event removed a source from a context after the previous instance
checked the group, the group is deleted at takeover.

Groups are also taken over while the previous instance's replay is in progress, or has failed
and is still unpublished. During this time, a path missing from the passed record has not
necessarily been withdrawn. So, as when the instance does not change, a path missing from the record is not a reason to
delete a group; that deletion happens when the new instance's replay is published.
Before publication, the groups deleted are those whose source an event the demux received
removed from the context, and those affected by input loss or a trap.

Events and input loss that the new instance receives in this period, between the registry
switch and the group takeover, take effect at takeover in the same way as when the instance
does not change. An event deletes groups when it has been delivered or dropped. If an event
newer than the dropped one has already been received, the dropped event deletes nothing. Input
loss deletes at once under REMOVE and after T_stale under KEEP. An instance that ends without
a takeover discards these records.

After the switch, the previous instance may still finish passing an event it took out before
the switch, or may start a replay. Whether this comes before or after the new instance's records
cannot be decided from the sequence (live events are deferred during a replay). So the new
instance leaves its records as they are, and until it starts its own replay, dropping a path's
latest event is treated as input loss even when the value equals what was passed. Events
dropped earlier as the same value are also treated as loss. This treatment lasts until the
previous instance has stopped and the new instance starts its own replay. During this
period, more may be deleted than when the instance does not change.

When two paths map to the same source handle, the handle is not treated as valid, the groups
that name it are deleted, and an error is logged once. When the recorded paths exceed 4 times
`max_paths` plus 512 (the live events the queue and the hold keep), it is treated as input loss,
and no source is valid until the next replay starts. A path that no group names, that the plugin
is not shown and that has no event in flight is not recorded for an event that puts it in no
context (a route no grant matches), and the host does not queue such an event, so a full queue
cannot lose the input to it. Such events are recorded and queued as others are while a replay's
start is queued or the replay is not published yet. They are queued without a record while the
recorded paths are over the bound, and when the input policy cannot compute the contexts of a path
the host encoded, so that the worker fails the input on it. The composition headend, groups that name no sources, local SIDs and advertisements
are outside the scope of this section.

### Input loss and T_stale

For a plugin with an input policy, how the host behaves depends on how input was lost and
on the `on_input_loss` setting.

When the queue overflows and a live event is dropped, handling depends on `on_input_loss`.
Events dropped because they did not fit in the queue when a replay's hold is released are
handled the same way.

- `KEEP` (default): only the paths the dropped event touched are examined. When the event's
  content differs from the `PluginRoute` last passed to the plugin for that path (every field, including
  NLRI, nexthop, community, large community, extended community, local preference, MED, AS
  path, and MUP and EVPN information), the groups that name that path are affected.
  Affected groups forward with their last state for up to T_stale from the time the event
  was dropped, and then the host deletes them. Until a replay is published, a declaration
  changes no group, so the content is compared with what was passed before the replay
  started. A drop prevents that replay from being published. If the content matches, groups
  applied after it was passed are unaffected. A group last applied before that may still
  reflect older content and counts as affected.
- `REMOVE`: as with `KEEP`, only the paths the dropped event touched are examined, and the
  host deletes the affected groups at once.
- `STRICT`: losing even one input deletes all groups and all outputs that name no sources at
  once. A registration that sets `stale_seconds` to a value greater than 0 is refused.

Under `KEEP` and `REMOVE`, if a newer event for the path has already arrived, dropping the
older one does not trigger group deletion. The comparison ignores the path's `best` flag, which
only a replay copy carries. If the dropped event matches the last value passed to the plugin
but the worker then passes an older queued event with different content, the path counts as
lost from the time of the drop. See [source withdrawal](#source-withdrawal) for late deliveries
by the previous instance after registration.

A lost path is not valid until the plugin is passed either the latest live event received for
that path or a copy from a replay that started after the event
was dropped, and declarations that name it are not applied. A copy from a replay that started
earlier can be older than the dropped event.

No withdrawn state is kept. When an event that removes a source from a group's context, such
as a withdrawal or an exclusion from the context, is dropped, the host deletes that group at
once whichever option is chosen (see the source withdrawal section). What `KEEP` keeps is only
groups whose sources stayed in the context while attributes or the like changed.

The effect ends when the host applies a declaration for that key after the plugin received the
current content. A group deleted under `REMOVE` comes back with that declaration. A group that
was not affected is never deleted because of a dropped event.

A group from a declaration that was checked before the event was dropped is treated as
affected from the time of the drop, even if it enters the record later. This is the case when
an event is dropped after the declaration was checked and the group is applied once the plugin
catches up, and when a new instance inherits the group in a registration takeover. For each
path, the host keeps the number of the last input loss and the time of the first loss, and
passes them to the new instance at takeover. Traps are recorded the same way. Groups the
previous instance made deletion targets are deleted before the takeover.

Outputs that name no sources (composition, groups that name no sources, groups restored after
a daemon restart, service entries, advertisements, local SIDs) are deleted by the host, and
until the deletion finishes it holds cleanup pending and stops publication. Under `KEEP`, the
host spares [restored outputs](#daemon-restart-and-restored-groups) and
[outputs awaiting a declaration after registration](#registering-a-running-plugin-again)
other than advertisements, each until its own deadline. Under `KEEP` and
`REMOVE`, this deletion keeps the headend of groups that name sources. Even if the deletion
fails, the groups that were to be deleted are removed from the record and are not written back
by a later full apply. A MUP uplink that cannot be deleted does not keep the EVPN FDB entries
and BD peers forwarding, an FDB entry that cannot be deleted keeps only the BD peer it points
at, and service entries that cannot be deleted do not keep the headends: the others are deleted
all the same, and the deletion reports the failure. The other flushes (unregistration, a
narrowed scope) do the same. A composition prunes the uplinks and the EVPN entries it no longer
names separately, and when an uplink cannot be written it still writes its EVPN entries. A
composition that names EVPN entries, though, writes them only after a prune that succeeded, and
deleting a stale BD peer deletes the MACs that point at it, those the composition moves to
another peer included. So when an uplink or an FDB entry it no longer names cannot be deleted,
it deletes the FDB entries it no longer names and keeps its stale BD peers until the retry.
When a stale BD peer cannot be deleted, it stops there: the stale peers deleted before it and
the MACs that pointed at them or at the peer that failed stay deleted, and its new peers and
moved MACs are not written until a prune succeeds. In addition to the worker's timer, the
sweeper retries this deletion with an interval doubling from 1 second to 15 seconds.

When an instance traps, the transaction is discarded. Under `KEEP` and `REMOVE`, outputs that
name no sources are deleted, and groups that name sources are kept and declared again in the
restart's replay. The same exceptions under `KEEP` apply here.
However, if the trapped delivery contained an event that withdraws a source,
the groups that name that source are deleted before the restart (see the source withdrawal
section). Groups the replay has not yet reached are treated as affected from the time of the trap.
Even if the replay keeps failing, they disappear after T_stale under `KEEP` and at once under
`REMOVE`. Even if deleting the outputs that name no sources fails temporarily, the instance
restarts and retries the deletion before publication. When the restart count exceeds the limit
and the plugin stops, all outputs are deleted as a strict loss, and the failure that caused the
stop is recorded as an input fault.
Under `STRICT`, the first trap removes all groups.
If cleanup fails, the host stops the plugin and retries removal of all its outputs.
In all three modes, a recoverable trap preserves the registration's map declarations and SR Policies and marks published values stale.

On a registration update, under any of `KEEP`, `REMOVE` and `STRICT`, the new instance takes
over the previous instance's outputs, or the host keeps them until the new instance has declared
its own ([registering a running plugin again](#registering-a-running-plugin-again)). If, at the
time of the decision, the previous instance has an input loss that is not repaired, a trap, or a
deletion that is still pending, the new instance deletes the previous outputs.
After a recoverable trap alone, the host keeps each map and the SR Policies until the replacement declares them or the takeover deadline passes.
When the new instance took the outputs over with their groups, a drop, trap or unexecuted
delivery that reaches the previous instance after the decision is treated as a strict input loss
of the generation running at that time, and deletes all outputs.
However, if, when the loss starts to be handled, a flush that deletes all of the owner's state
(such as an unregistration) has succeeded since the previous instance was replaced, or the
outputs were only kept until the new declaration, what the replay of the new instance declares
decides which outputs remain, so this loss affects no generation.
A loss whose handling started before the flush can also affect the generation running after the
flush.

For faults where the host cannot show correct input, all groups are handled strictly, and as
before all of the owner's outputs are deleted. These are invalid input, an event without a path
identifier, exceeding `max_paths`, the plugin's `INPUT_INCOMPLETE`, and exceeding the limit of
recorded paths. Even when this fault happens in the middle of a deletion that keeps groups that
name sources, local SIDs are released after all groups are deleted.
A path whose NLRI the host decoded but cannot encode again (a MUP route with octets past its
fields, for example) keeps the identifier the host derives from the decoded fields; it is in no
context, and a plugin that was shown the path gets its withdrawal. An event whose encoding failed
and whose identifier cannot be derived either is not a fault: the plugin could not name its path,
so the host skips it, live and in a replay, logs a warning (the first and every 1,000th) and counts
it in `UnnamedRoutes` of the plugin's stats in `Manager.StatsFor`, which the API does not carry.
Such a live event is not queued, so it is never dropped and cannot fill the queue.

The input comes back when the plugin has taken the whole replay after the fault and that replay
is published. A live event does not bring it back. When the limit of recorded paths is exceeded,
the host replays as soon as the deletion is done, as for an input loss. For the other faults the
cause may still be there, so the host replays after a wait (when a peer advertises a new path
before it withdraws the old one and exceeds `max_paths` for a moment, for example, the replay
after the wait brings the input back).
The wait is 1 second after the first fault, doubles each time a replay fails again, and is at
most 5 minutes. A fault counts once per replay: a later batch of the failed input that fails
again does not count. A fault within 1 minute of the publication of the replay that brought the
input back continues the count, and a fault after that minute, or after an input loss or a trap
since, starts again from 1 second. When a replay for an input loss or a trap is already waiting,
the fault neither cancels nor delays it, and an input loss after the fault is replayed at once as
well.

A plugin that stays over its limit gets one replay every 5 minutes. The wait counts from the
batch that failed, not from the end of its replay, so a replay whose remaining routes take longer
than the wait is followed by the next one as soon as it ends. In one replay the host reads
the routes of the plugin's families from the rib and makes them events (10,000 events for 10,000
routes), matches them against the input policy and hands up to `max_paths` paths to the plugin.
A batch that contains a path over the limit fails without reaching the plugin. The output deletion
runs once for the failure: the later batches that fail again, and the live events until the next
replay, delete nothing more, and a replay that fails again runs it once more. A deletion that failed
is retried until it succeeds. While the replay waits, `delivery_idle` is false.

No command asks for this replay. The input policy cannot be changed while the plugin is
registered, so raising `max_paths` means unregistering the plugin first, and the replay of the next
registration brings the input back.

The host logs the cause as a warning once per fault, and not again when a replay fails again for
the same cause. When a replay brings the input back, it logs info once. The input fault in the
plugin's stats (`input_fault`) shows, after the cause, the time until the next replay and the
number of faults in a row. The input fault of an `INPUT_INCOMPLETE` without a reason is
`the plugin reported its input incomplete`. However many `INPUT_INCOMPLETE` results one status
holds, the input fails once, for the reason of the first result (cut at 512 bytes). Before it
decodes a status the host cuts its results to the number of events it delivered plus one, for a result
about the whole batch such as the `INPUT_INCOMPLETE` the SDK's resolver adds after the result of each event
when its work budget runs out. The first `INPUT_INCOMPLETE` is kept even past that number. `QUARANTINE`
results are counted (`quarantined`) and logged in one line per batch, at most once a minute while
the same reason repeats. The input fault is cleared when a replay starts after the deletion is
done, and comes back if that replay fails again. A replay that starts before the deletion is done
cannot be published, so the host replays once more after the deletion. Unless a replay is already
asked for, that replay waits as one after a replay that failed again (from 1 second after an input
loss or a trap that followed the replay that brought it back), so a deletion that fails now and then does not cost
a replay each time. While the deletion is not done and the wait is over, the
input fault says that the host replays once the outputs are removed. A replay whose reading of the rib fails is retried on its own schedule (100 ms, doubling, at
most 5 seconds) until a reading succeeds, without the wait of the fault. A plugin the host stopped
(dead) is not replayed, and its input fault stays the cause it was stopped for.

T_stale is set by the input policy's `stale_seconds`. 0 means 5 seconds, and the allowed range
is 1 to 30 seconds (only 0 under `STRICT`). It is used both as the grace period for waiting on
delivery and as the upper limit for keeping affected groups. Registration is refused when
T_stale exceeds what `settings.sid_hold_time_sec` can protect. The allowed maximum is
max(5 seconds, hold − 25 seconds), and the refusal message gives the setting's name and the
allowed value.

The reasoning behind this limit is as follows. A stale entry keeps forwarding to the remote
node's SID for T_stale after route updates were lost. If the remote node deletes that SID and
reuses the address, traffic reaches a different function. The hold stops reuse of a deleted
SID's address only for the hold, so it is safe if the 25 seconds of propagation plus T_stale
fit within the hold. With a hold of 0 (the default) nothing is protected, but the 5-second grace
for waiting on delivery existed before, so up to 5 seconds is allowed. An operator who wants to
avoid stale forwarding chooses `REMOVE` or `STRICT`. This check assumes the local node's
setting is the same across the whole domain, and that a node keeps its holds through a
restart, which needs `settings.pin_maps` there ([configuration.md](configuration.md#settingssid_hold_time_sec)).

T_stale also sets how long restored outputs wait for their plugin after a daemon restart:
that hold is max(5 seconds, T_stale) under `KEEP` and `REMOVE` ([daemon restart and restored
groups](#daemon-restart-and-restored-groups)). The outputs a registration keeps from the instance
it replaces wait as long ([registering a running plugin
again](#registering-a-running-plugin-again)). A longer T_stale therefore keeps the previous
run's headend entries, local SIDs and EVPN entries in place longer before they go; the cost is
that stale rows stay in the maps for that time. The check above counts from an update that was
lost while the daemon was up. It does not count the time the daemon was down, nor the time from
the start until the restart is settled (`settings.graceful_restart.restart_time_sec`), during
which a restored output may also forward. An operator who wants `settings.sid_hold_time_sec` to
cover a restart as well sets it to the longest outage, plus the time until the restart is
settled, plus 25 seconds, plus T_stale (or 5 seconds when that is longer).

For an owner with keyed groups, the sweeper runs a full apply every 30 seconds even without a
declaration, and repairs entries changed outside the reconciler. When the apply fails, it waits
for the next 30 seconds. When the deadline comes while groups cannot be written to the map, as
during input loss or a replay, it keeps the deadline, checks every 30 seconds, and applies at the
first chance once writing is possible. This apply does not stop even if the replay declares no
groups.

## Observing a local service

A plugin can withdraw an anycast address when its service link goes down.
Grant the link with `--observe link:svc0` and the exact address with `--advertise-prefix 2001:db8:10::1/128`.
The [anycast example](../../../sdk/examples/cplane-anycast/README.md) shows how to register it and check the result.

Repeat `--observe` to combine host topics and publications in one registration.
All four grants require observation support. Allow at least 1,024 buffer bytes for host topics or 4,608 bytes if any grant names a publisher.
The host uses notifications to decide which keys to read again.
Use the key to replace or remove one entry in the table for that topic.

| Grant | Key | Value when present |
|---|---|---|
| `link:svc[0-9]` | Interface name such as `svc3` | `PluginLinkState` with Linux operational state and interface index. A down link still has a value. |
| `route:blue:192.0.2.0/24` | `blue:192.0.2.0/24` | `PluginKernelRoute` with gateway, protocol number and metric of the lowest-metric unicast route for the exact prefix. Use `global` for the main table. |
| `peer:2001:db8::2` | Neighbor address | `PluginPeerState` with the session state, such as `established`. |
| `plugin:edge` | Key bytes published by `edge` | Value bytes from the same publication. The publisher can change independently of the local service. |

Use a literal interface name or one `[0-9]` per decimal digit.
Give prefixes and neighbor addresses in canonical form.
An unbounded wildcard or a peer grant without an address cannot fit a fixed key budget.
At registration the host counts the distinct keys across `link`, `route` and `peer`, including keys that do not yet exist.
The [`max_observed_keys`](configuration.md#settingscplane_plugins) limit defaults to 1,024 per registration and can only be lowered.

The daemon reads each affected key at most once every 100 ms and shares the result with every plugin that observes it.
Linux can remove a route or revive a next hop without sending a route notification.
After a change to a link, IPv4 address or next hop object, the daemon checks all observed routes and checks again once the changes have settled.
It reads the keys in sequence and delivers changes together within the guest's batch limits.
A brief change between reads can go unnoticed.
For up to eight changed peers, the daemon asks GoBGP for each address. If an IPv4 address is missing, it also checks its IPv4-mapped form.
For more than eight, it reads the peer list once per second at most. Changes wait for the next read.

The lookup uses only the destination and skips dead next hops. Routes that require a particular IPv4 TOS or IPv6 source prefix do not count.
If the route uses a next hop object and `net.ipv4.nexthop_compat_mode=0`, Linux omits the gateway from the route. The gateway field then stays empty even for IPv6.
A more specific route can hide the requested prefix.
For example, a lookup of `192.0.2.0` can return `192.0.2.0/25` even if the observed `192.0.2.0/24` is present.
A `throw` route can hide a unicast route for the same prefix, even a default route.
The lookup can then report an unreachable network or return a route from another table. Neither result proves absence.
When the lookup cannot settle the question, the daemon checks the unresolved prefixes together in one table dump, at most once per second per table.
Only unicast routes count.
While a prefix waits for that dump, the daemon skips further lookups unless it receives a new notification for that prefix.

On each instance, wait for `END_OF_REPLAY` on each granted topic before treating an absent key as a removal.
The host waits for the initial BGP and host topic replays, publishes the staged declarations, then starts `self` and the publication subscriptions.
The existing deadlines for keeping earlier outputs still apply.
The worker takes batches between BGP batches and keeps the last change per key.
During a link, route or peer replay, the worker finishes the snapshot and sends the latest change for each key after `END_OF_REPLAY`.
After a netlink reconnect the host refreshes link and route observations from the kernel.
Observation keys cannot serve as GROUPS source handles.

Advertising also requires the `advertise` capability.
Repeat `--advertise-prefix` to grant more exact IPv6 network prefixes.
A grant never covers a longer prefix and confers no SID allocation rights.
The daemon rejects overlaps with registered locators and other plugins' explicit grants, including grants held after a failed restore.
It also checks new locators against existing grants.
An advertisement under a registered locator still allows a nested locator. If the original locator disappears, the live route reserves its prefix until withdrawal.
Re-registering with a smaller scope withdraws routes that have lost their grant.
If withdrawal fails, the daemon reserves the prefix until the BGP speaker confirms removal, even if the plugin stops or restarts.
Inspect both lists with `vinbero plugin cplane stats`.

## Reading live state on demand

A controller can read counters on a tick without subscribing to updates.
The optional ABI 1 import `vinbero.query` takes a `PluginQuery` and writes a `PluginQueryResult`.
If the result exceeds `cap`, it returns the required length and leaves the output untouched.
Older hosts reject the unknown import at registration.
Existing guests need no changes.

- `map` requires `--observe map:<slot type>:<slot>/<name>`, even for a table the controller writes with MAP.
  This grant alone sends no events, needs no observation callback and uses manifest version 10 so an older daemon refuses the registration on restore.
  Each row contains the raw key and value, or one unpadded value per possible CPU in CPU order.
- `slot_stats` returns the packet and byte totals for one granted slot of the specified type.
- `sr_policy` takes a color and IPv6 endpoint within the granted ranges and prefixes.
  It returns the active candidate's origin, distinguisher and preference.
  `lists` contains the installed segment lists and their effective weights in candidate order.
  For older guests, `segments` contains the first installed list.
  The preference ceiling applies to declarations.

To look up specific keys, concatenate them in `keys` and set `key_size`.
Missing keys are omitted and a trie uses longest prefix match.
Leave both fields empty to walk a map.
Repeat the same request with the returned cursor until it is empty, finishing one walk before starting another.
Leave room for the cursor in the request buffer too. Split a key list into smaller requests if the host returns −1.
Each page holds at most 4,096 rows and `max_buffer_bytes`.
The host stops reading after 50 ms and returns the rows it has with a cursor, or a retry error if it has none.
The guest's call budget keeps running.

Pages sample live values at different times.
A hash walk advances by bucket and visits keys present throughout the walk, even when another key disappears.
Treat changed keys as possibly repeated or missing.
If a bucket needs more than 4 MiB of scratch space, the host restarts the walk one key at a time, so deduplicate by key.
This fallback and trie walks save the next key before returning a page.
Repeated deletion of unread keys can restart these walks. After eight times the map capacity in steps the cursor expires with −4.
Read a quiet table for a complete inventory.

Each call holds its own reference to one map.
A read grant follows the slot through replacement and restart without reserving it.
An unregistered program leaves no readable map.
A MAP writer keeps the same binding through compatible replacements and prevents incompatible replacement and removal until release.
After restart that binding can come from a restored pin.
A row lasts only as long as its declaration, and rewriting it can erase counters the XDP program updated.

A negative result means malformed request or insufficient buffer limit (−1), missing grant (−2), retry (−3), or unavailable target or stale cursor (−4).
Start a fresh walk if the map changed identity.

## Reading values published by a plugin

Use `vinbero plugin cplane publications --name edge` to read the last complete set from `edge`.
For example, with native controllers enabled, register the custom behavior example to count the paths in its route view.

```sh
vinbero plugin cplane register --name edge --native custom-behavior --capability publish
vinbero plugin cplane publications --name edge
vinbero plugin cplane stats --name edge
```

With no matching routes, the command prints the state and one key/value pair.

```text
current
"paths" "0"
```

Both fields are quoted and escaped, including control bytes.
The stats columns `PUBLICATIONS` and `PUBLICATION_STATE` show the count against the quota and the state.
An external collector can call `PluginService.CplanePluginPublications` with the same name.
Each call streams one snapshot in messages of at most 128 pairs, in byte order by key.
Even an empty snapshot has one message.
Up to eight collectors can stream concurrently. If all slots are in use, retry later on `resource_exhausted`.
The server has 60 seconds to write the whole response.
Use the result only after the stream ends successfully.

| State | What the reader knows |
|---|---|
| `absent` | No publisher holds this name. Unregistering or dropping `publish` removes the set. |
| `pending` | The publisher has no declaration in effect. This includes startup after a daemon restart and cleanup after input loss under an input policy. |
| `current` | The plugin has declared this set. Zero pairs means it explicitly published an empty set. |
| `stale` | A trap left the previous declaration in place, or a replacement registration has yet to declare. |

A trap alone leaves the set stale until the next declaration.
If the host stops a plugin with an input policy, cleanup clears the set.
A replacement registration can keep the set only for 5 seconds, or longer if its per-group `stale_seconds` exceeds 5.
Registering again does not extend that deadline.
Expiry returns the publisher to `pending`.
Only the registration survives a daemon restart, including graceful restart.

To receive the same values in another plugin, register that reader with `--observe plugin:edge`.
Repeat the flag for each publisher.
The reader must support observations and have a buffer of at least 4608 bytes.
It can register first and will follow the name across replacements.
The host sends a replay on subscription and when the state changes.
Clear this topic at `START_OF_REPLAY` and use the rebuilt set at `END_OF_REPLAY`.
A pending publisher sends only the start marker until another replay supersedes it.
An absent publisher completes an empty replay.
During startup the host marks all stored publishers as pending before it starts any reader.
A publisher that fails to register becomes absent.

Each `plugin:` observation carries `publication_state`.
Read the raw `publication_key` and `value` bytes on updates and delete the key when `removed` is true.
The host delivers only changes to the granted topic between replays.
A topic holds at most 65,536 keys.
If the changes and removals together exceed that limit, the host replays just this topic.
The first change after a quiet period reaches the reader immediately.
Across all its publishers, the reader starts at most one update every 100 ms.
The host combines intervening changes by key, so the reader can miss intermediate values.
The initial replay and subsequent pages of the same update run without this delay.
Two plugins that keep replying to each other can continue at this rate.
Use a cumulative counter for a collector that needs totals.

## What a plugin can write

`bpf.MapOperations` is an all-powerful object with over 200 methods, so it is not handed to
plugins. There is a narrow interface per capability, and only the host functions for the
declared capabilities are linked. An ability that is not declared is not "uncallable";
it does not exist.

The basic form of a write is a desired-set apply per owner. The plugin declares the whole
set it wants, and the core computes the difference and applies it. Only the core holds the
difference, so a plugin that dies partway converges by declaring the same set again, and it
need not remember how far through an ordered edit sequence it got.

An apply is not a transaction. There is no way to write several BPF map entries
atomically, so a failure partway leaves the earlier writes in place. Applies are
idempotent, so a retry converges. Prunes run first, so a prefix being replaced never
exists twice at any instant. The "transaction" that the ABI's `apply_begin` opens is a
staging unit for stacking declaration chunks: nothing is applied until commit. It does
not mean the map update is atomic.

### Populate a private XDP map

Run `make l4lb` from the repository root to register both halves of the [IPv4 load balancer](../../../sdk/examples/cplane-l4lb/README.md).
The controller builds a Maglev table from IPv6 /128 routes received over BGP.
The program in `headend_v4` slot 16 uses the inner flow hash to look up the backend MAC address.

For another program, register the XDP half first.
Give its controller `--capability map`, the matching slot grant and one `--map` per private map, for example `--headend-v4-slot 16 --map headend_v4:16/maglev`.
Use `endpoint`, `headend_v4` or `headend_v6`.
Only one controller can own a map.
The [XDP SDK](plugin-sdk.md) describes which maps qualify.

Use `Client.ApplyMaps` (kind `MAP`, 8) to replace the entries of the named maps.
Omitted maps keep their declarations.
A `PluginMapEntry` carries the full grant name, key and value.
An entry with both byte strings empty withdraws all declared rows of that map.
A duplicate key, an invalid size, an out-of-range array index, a noncanonical LPM prefix, a missing grant or a quota violation rejects the declaration.
For `MAP`, `apply_commit` returns 2 if the quota prevents acceptance and 4 if the host accepted the declaration and is waiting to retry a write.

The XDP program can update the same rows. For example, it can count packets beside the MAC address in each Maglev bucket.
The host compares each declared value byte for byte with the previous declaration.
Repeating a declaration or changing another bucket preserves the count. Changing the MAC replaces the whole value, including the count.
A guest restart or a controller takeover that retains the previous declaration uses the same comparison.

The host reads the map when it first adopts it, including after a daemon restart or a takeover without cached state.
It also reads back maps whose writes may have partially succeeded.
Subject to the [restart hold](persistence.md#controller-owned-xdp-maps), the host replaces each differing row in full and removes undeclared keys, including keys the program added.
It zeroes removed array slots. Between reads, the host only tracks declared changes, so a row added by the program can survive an empty declaration.
For per-CPU maps the host writes the same value to every CPU. Read-back compares each declared value with CPU 0 alone.
For an undeclared array slot, the host clears all copies if any CPU has a nonzero value.

List a backend map before a map that refers to it.
The host writes additions and changes in order of first appearance and removes old keys in reverse order.
Leave room for both old and new keys during a change.
The updates are visible individually.
On a write error the host keeps the declaration, reads back the affected maps and retries with a delay that doubles from one second to one minute.
The `self` topic reports `APPLY` under `map/<grant>/<hex key>` for each outstanding difference, or `map/<grant>` when the host cannot identify a key.

A recoverable trap keeps the declaration.
A replacement controller must restate each inherited map before the takeover deadline.
On input loss or unregister, the host removes declared and held rows after dispatch entries and local SIDs.
If a plugin with an input policy stops during trap recovery, the host also discards its pending writes.
If removal fails, the host remembers what it must remove even if the next registration fails to read a map.
A later registration must finish that removal before it can apply new declarations.
If cleanup fails, retry unregister before removing the XDP program.

### Select a transport path by color

Use `SR_POLICY` to choose the transport SIDs for a VPN route while the built-in applier continues to handle the VPN.
For example, [color-steer](../../../sdk/examples/cplane-color-steer/README.md) turns an IPv6 locator into a candidate for color 128.
The route's next hop must match the candidate's endpoint.
Reserve the granted colors across the node because the lookup spans all VRFs.

Grant `sr_policy`, one or more `--sr-policy-color` values (a nonzero number or an inclusive range such as `100-199`) and `--sr-policy-endpoint` IPv6 prefixes.
The default preference and the default ceiling are both 100.
Set `--sr-policy-max-preference` above 100 only if the plugin may override a default LOCAL candidate.
Before comparing preference, Vinbero favors a fresh candidate over a BGP candidate marked `LLGR_STALE`.
Among fresh candidates at equal preference, LOCAL and BGP win over the plugin.

Apply kind 7 replaces this plugin's complete set.
Each `PluginSrPolicyCandidate` has one nonzero color, one global-scope IPv6 endpoint and one or more lists of 1–9 global-scope IPv6 SIDs.
The first 16 usable lists share flows according to `weight` (zero defaults to one).
A duplicate key, a candidate with no usable list, a scope violation or excess over the per-plugin quota rejects the whole set.
An empty set withdraws all its candidates.
After a recoverable trap, the same registration keeps its last accepted set through replay.
If you register a replacement, the host keeps the candidates still in scope until it accepts the replacement's first set or the takeover deadline expires, whichever comes first.
An identical set needs no map write. A rejected set leaves the deadline in force.
An input cleanup removes the candidates, as does unregistering the plugin.
See [persistence](persistence.md) for the restart hold.

The host reports pending changes on `self` under keys such as `sr_policy/128/2001:db8:ffff::2`, including a failed withdrawal.
It retries after one second, doubling the delay up to 60 seconds.
A candidate that loses selection is still installed in the candidate table and has no pending status.

### Failover for a headend

Declare one to eight paths for a prefix to let the host switch paths between plugin calls.
The [service chain example](../../../sdk/examples/cplane-service-chain/README.md) forwards through a backup while the primary is down.
Use the usual headend capability, trigger prefix and VRF grants.
Give each path its own segments, built-in mode and source and leave those three fields empty on the parent.
The host advertises `FeatureHeadendPaths` (bit value 4096) for sets, groups and compositions.

Within the first live tier, traffic follows each path's weight (1 to 65535, with zero treated as 1).
Tier 0 takes priority over tier 1.
With every path down, set `fail_closed` to drop traffic or leave it clear to use all paths.
See [ECMP selection](ecmp.md) for the effect on existing flows.

For each path to monitor, grant the IPv6 echo destination with `--probe-dst` and set `probe.dst`.
The probe visits the data path's segments in order, omitting the last SID, unless you supply a nonempty `probe.transit` list of up to nine segments.
This tests reachability to the echo destination through those segments.
A path without a probe stays eligible even when the others fail.
With the [prober](configuration.md#prober) off, the host installs the paths, treats them as up and reports `UNPROBED` on the family's status in `self`.

The host shares equal path sets for one owner across prefixes and address families.
Order does not affect identity, but weights, tiers, probes and the all-down policy do.
It installs a replacement group before switching a headend and keeps the old group until the last reference goes away.

The host checks `max_ecmp_groups` and `max_probe_targets` once per commit.
It counts distinct sets and targets across both address families, keyed groups and the accepted composition.
For each key the latest accepted declaration counts, even if it is waiting for a retry.
The installed paths count only if the key has no newer accepted declaration.
A rejected replacement leaves the previous declaration in force.
Paths held solely for graceful restart are exempt. A new registration takes over the count for the paths it keeps.
After a quota reduction, a declaration that adds no new set or target can still proceed.

For example, two keys share set A and the quota allows one set. Change both keys to B in one commit.
Even if a third key conflicts with another owner, the host can switch both keys to B.
If only one write succeeds, the other key keeps A until its retry succeeds.
Once the host accepts the change, both keys count toward B, even while a key waits for a VRF, another owner or a free group slot.
The old group A still occupies a node slot, but only B counts toward the plugin's limits.
A separate commit that adds C will exceed the one-set limit.
The retry keeps the original decision.
If the commit exceeds either path limit, the host reports the refusal. Submit a new declaration after correcting it.

An old group occupies one of the node's 1,024 plugin group slots until removal succeeds.
If removal fails, the applied declaration still succeeds. The worker retries cleanup separately
with increasing delays and counts it in `pending_declarations`. An explicit flush or unregister retries immediately.

Before releasing a local SID, the host checks standalone headends in both families, including entries left by an interrupted write.
It removes references to the SID from plain segment lists and ECMP groups by withdrawing or replacing the affected headends.
It also checks declarations held for restart or waiting for a retry.
If the host cannot remove a reference, it retains the SID and retries the withdrawal.

If a keyed group or composition uses the SID, replace or withdraw that declaration first.
The host keeps the group or composition intact and retries the SID withdrawal until neither the accepted declaration nor the installed headends reference the SID.
This also applies while a group waits for a VRF or another owner.

During graceful restart the host checks the saved path description in the plugin store against the pinned group and the current probe grants.
It starts probes again for retained groups because the live bitmap is lost on restart.

### Incremental headend apply

A headend declaration is applied as the difference from "the set from the last successful
apply" (the record, below), which the shared headend reconciler keeps per owner and family.
It writes entries that were added or whose value changed, deletes entries that went away,
and leaves identical entries untouched. It does not scan the whole owner map either. The
declaration is still the full set, so from the plugin's side the result is the same as a
full apply. This covers headend v4/v6 declarations and the composition headend. The
composition's MUP uplink and EVPN service map are separate applies and do not use this
record. They read the owner's entries from the maps on every apply. A MAC whose FDB entry
already holds the declared value is not written again.
The host acquires each endpoint gate once when writing the uplinks, however many share it.
Uplinks and peers are written again each time. So an
entry changed in a map behind the owner's back is put right by the next apply that reaches the
maps.

If a gate or uplink write returns `ENOSPC` or `E2BIG` because a map is full, the host stops writing MUP uplinks for this apply.
For other errors, the host skips only the uplinks behind a failed gate or the individual uplink whose write failed.
After a write failure, the host finishes the apply by releasing the owner's references to gates that none of its uplinks use.
If an update fails, the existing uplink keeps its gate.

For a composition, if the declaration (excluding the revision) is byte-for-byte identical
to the last successfully applied one and the values derived from it are also the same, only
normalization and checks as a composition (scope and so on) are done, and that revision is
marked applied. The same set in a different order counts as a different declaration. It
does not proceed to the reconciler, so there are no ownership or lease checks, no map
writes and no advertisements. Such a declaration does not become a full apply even after
30 seconds. When the host does not remember the previous composition (after the instance
starts, after input loss, or after applying the output failed partway), it applies without
this shortcut. Nor does it take the shortcut when an ADVERTISE declaration was applied after
that composition: declaring the composition again takes the routes back from it (see the
re-derivation for VRF bindings in [What scope constrains and what is free within a
grant](#what-scope-constrains-and-what-is-free-within-a-grant)).

A full apply is done in the following cases. It scans the owner map to find the entries the
owner holds, prunes entries not in the declaration and keys in a form that does not appear
in the listing, and rewrites every declared entry. On success it rebuilds the record.

- When there is no record. This is the first declaration right after the daemon starts
  (including a restart that took over pinned maps) and after a plugin instance starts
  (registration, upgrade, restart from a trap, restore). When the host keeps pinned headends during graceful restart or adopts
  them as restored groups, the entries in the map become the initial record
  ([Daemon restart and restored groups](#daemon-restart-and-restored-groups)).
- When 30 seconds or more have passed since the family's last full apply.
- When the previous apply failed after it had started changing the map.

An incremental apply skips no checks. For every entry in the declaration it checks scope,
prefix normalization and duplicates, VRF, and quota (the count in the declaration plus the
count held in families not declared), and takes the lease on every key. A key whose lease
another owner holds blocks additions and updates, even if its value has not changed.
Each key to be written is also checked against the BPF owner map before writing, and if even
one belongs to another owner, only removals from a standalone set can proceed. The writes
and deletes themselves are owner-checked on the BPF side too. For identical entries, only
the owner lookup and the rewrite are skipped.

For the composition headend, the host first computes the difference from the group record it
keeps per plugin (the composition headend from the last successful apply), and passes only
added, changed and removed entries to the reconciler. The reconciler applies this as a change
to its own record. This is used only while the reconciler's record has not changed since that
plugin's last composition apply. If there was an apply by another path, a discarded record, a
write or delete outside the record, or a prune, the whole declared set is applied under the
same rules as above. The conditions for a full apply, such as passing 30 seconds, are also
the same, and then too the whole set is passed. In this incremental path, scope, prefix
normalization and duplicates, and VRF are checked for every entry in the composition, and
quota is checked against the record plus the changes. The lease is taken and the BPF owner
map is checked only for keys that are written. Keys not written are entries in the record,
and the owner has held their leases since they were written. Leases for all keys are taken
again at the next full apply.

The record after a failure partway:

- A refusal that leaves the map untouched also leaves the record in place. The plugin's next declaration is applied as a difference as before, unless one
  of the conditions above (an expired record, for one) calls for a full apply.
- On a failure after the map started to change, the record for that apply's family is
  discarded. This includes removing omitted keys when additions are refused. How far the writes got is unknown without re-reading the map. The next
  declaration becomes a full apply, recomputes the difference from the map, and converges.

"The previous set" is therefore the set of the last successful apply, and after a failure
the map is the source of truth.

The full rewrite also repairs entries changed outside the host (deletion or rewrite with
bpftool, external writes forging the owner tag). The incremental path does not look at
these, so such changes stay until the next full apply, that is, for up to 30 seconds plus
the next declaration. For a composition, a declaration that hit the shortcut above is not
applied, so such changes stay until a declaration that does not take the shortcut arrives
after 30 seconds have passed. A composition that repeats the same declaration is not repaired while
the shortcut keeps applying. Restarting the plugin instance or registering again with the
same name repairs it at the first declaration after that. As with a full apply, nothing is
repaired while there are no declarations; no reconciliation runs on a timer. If the owner of
an entry in the record is rewritten outside the host, an incremental apply that drops that
entry from the declaration fails on the owner mismatch, discards the record, and converges at
the next full apply.

The record is correct as long as every write that changes that owner's entries goes through
the reconciler. Changes outside the record that go through the reconciler (incremental
writes and deletes by the same owner, the owner's prune) discard the record. A prune for a
narrowed scope applies a subset read from the map, so it discards the record and is applied as a
full apply. Operator RPCs and the built-in applier cannot write another owner's entries
because of the BPF owner check, so they do not shift a plugin's record.

For a plugin without an input policy, recovery by snapshot when the delivery queue overflows
rebuilds the plugin's input and is independent of the record. The declaration after a replay
is also a full set and is applied under the same rules as any other. If the record is
current, it is incremental and writes only what changed while events were missed. A replay
does not force a full apply. The queue overflows when a plugin cannot keep up, and adding a
full apply there would only add delay. For a plugin with an input policy, the cause of the loss
and [`on_input_loss`](#input-loss-and-t_stale) determine which entries and records the host keeps.
A strict cleanup removes all of the owner's outputs before replay.

`headend.ApplySet` and `cplane.ApplyHeadendSet`, which keep no record, always do a full
apply.

For headend entries the host checks ownership before writing any declared key. A desired set is
diffed per owner, so if two owners declare the same key, each keeps a view that is consistent
as its own set while they fight over one map entry. For BPF maps, the per-entry owner map is
the final enforcement; the lease is the front line that refuses early and names the other
owner.

Owners and leases deal only with fights over the same key. Creating a stronger key without
touching anyone else's key is a different problem, covered in the scope section.

### Per-group declarations

A plugin with an input policy can also declare its headend per group
(`PLUGIN_APPLY_KIND_GROUPS`). A group is a set of headend entries under a key the plugin
assigns; the plugin picks the key, UTF-8 text such as a prefix. The route key of an IP,
VPN or opaque family is a byte string (a VPN family's starts with the RD), so it is
formatted, as RD and prefix or in hex, before it is used as a key. A transaction names
only the groups that changed, and for each group it writes the whole content
(`PluginGroupReplace`). The host passes the reconciler only the difference from the
entries that group held before, and does not touch groups that are not named. A group with
an empty headend disappears. The empty key is the group for the composition headend, so it
cannot be used. A key starting with NUL is the host's and is refused. Writing the same key
twice in one transaction is refused. A group with text that is not valid UTF-8 makes its
chunk undecodable and fails the whole declaration, so the SDK refuses that group before it
sends anything.

A group carries an input context and sources. As with composition entries, its entries are
checked for capability, scope, encoding and VRF against that context. A source is the
source handle of a path used to build the group. A source handle is a value the host derives
from the path's identity (family, destination, peer, path id) and is carried on route events
to plugins with an input policy. The same path has the same value across updates,
withdrawals, replays and instances. The host keeps the sources in the group's record and
keeps the group only while its sources are valid in the group's context (see "Source
withdrawal").

An entry belongs to only one group per plugin. This is checked on the state after the
declaration, including the composition headend's group. When one declaration replaces two
groups, an entry can move from one to the other. A group that names an entry held by another
group is refused.

The host holds one not-yet-applied group declaration per key. A newer declaration for the
same key replaces the older one. If the plugin is published, the declaration is applied at commit;
before publication and during a replay, it is applied at publication. After the [path quota check](#failover-for-a-headend),
groups refused by the remaining checks or by the reconciler (another owner's key or the entry limit) are kept and
retried before the next event, while the other groups in the same declaration are applied.
Groups that hand entries to each other (such as swapping two groups) are applied together.
When the removal of a group a replay did not declare is refused together with such a group,
the host shrinks the group to the entries the others name, and its other entries go. The
removal stays due and is retried. The shrunk group keeps its sources and the point at which it
was recorded, so it still goes as usual when a source is withdrawn. A declared group is never
applied in part of what it declared: a group that hands an entry to a refused group stays as it
was. After an apply that failed once it had begun to change the map, the host does not shrink:
the shrinking apply would be a full one, removing what the failed apply wrote, which the retry
would write again.
When the groups of one apply are refused together and then applied apart, the host first
brings the reconciler's record of the plugin up to date, with one full apply if the record
had expired or been discarded, so that the reconciler checks each group's own entries and not
the plugin's whole set; if that full apply fails, or the record expires while the groups are applied apart,
the rest may still be applied in full.

When an apply fails after it began to change the map, the host looks up, one by one in the map,
the entries that apply was removing, and takes out of the groups' record those the owner no
longer holds. Kept in the record, they would be written back by a full apply, and once another
owner takes the key, every later apply would be refused. Only the entries being removed are
looked up, so the cost does not depend on how many entries the owner has. If an owner lookup
fails, the host retries the check for that address family before applying the record again.
Entries it could not remove stay in the record and their removal is retried. Until the next apply that succeeds or
until the plugin's entries are removed, the host does not do the full apply before applying
groups apart: it would remove entries the failed apply wrote for a group it did not apply, and
that group's own apply right after would write them again. When there is no group to apply in
the meantime, or no apply wrote to the map, the host does a full apply of what the record
holds, which removes entries no group's record has. It does not when the apply that failed
after changing the map was the composition's and that composition is held for retry: that retry
is a full apply when it succeeds, and writes the entries again when it fails. When this full
apply fails, it is not tried again within 14 seconds; after that, the next retry of the
pending groups tries it (before an event batch, after a GROUPS commit, when a replay is
published, or on the worker's 15-second timer). Until then its failure is shown as the group
failure. A successful full apply clears this failure, even if a composition triggered the
apply. A cleanup failure does not keep a replay open. Cleanup removes the partial writes
of a group whose source was withdrawn or which a replay omitted. It also runs when a new
composition supersedes the failed one, even if the new composition fails validation.

The total of not-yet-applied declarations is capped at the same entry count and byte count as
one GROUPS transaction. Keys are up to 512 bytes, and a group has up to 1,024 sources.

Groups applied apart go in the order of the entries each set adds to what the plugin holds,
fewest first (an entry a set takes over from a restored group adds none): removals and groups
that shrink free their entries before a group that grows is checked against the entry quota. A replay
that replaces every group of a plugin at its quota then applies the new groups that fit,
instead of having every addition refused while the old entries are still there and nothing left
until the retry. If a refused set frees entries by shrinking old groups, the host retries
earlier quota failures once in the same pass when more space is available.

A commit of a declaration the host received returns success even if some groups could not be
applied and were kept; the kept groups are named in the plugin's output status (output
failure). The plugin does not resend the same declaration. A commit fails only when the host
received nothing: when the not-yet-applied declarations exceed the limit (returned as a
refusal), when a put fails, when the open transactions have reached their limit and begin is
refused, or when the host itself fails. In that case the host replays the plugin's input
again, and what the plugin declares in that replay replaces the declaration that could not be
received. The replay starts 1 second after the failure, and the wait doubles each time
receiving fails again in a row. A failure within 1 minute of receiving the declaration of the
replay that fixed the previous failure counts as a continuation; a failure after more than 1
minute starts a new count. The minute is measured from that replay and is not restarted by
other later replays. The reason receiving failed appears in the output status and stays until
every declaration of a replay has been received and that replay is published. It is not
cleared when the replay starts. If receiving still fails after 5 replays in a row, the host
stops replaying, logs an error once, and also shows in the output status that it stopped
replaying. Once the host receives the declarations of a replay done later for another reason
(input loss, instance restart, registration), the stopped-replaying state ends. When the
plugin aborts a transaction itself, there is no replay.

If one group alone exceeds the transaction's entry or byte limit, the host skips that group
before decoding its headends. The host still checks its sources at commit and ignores a
group with an invalid source. The contexts and source handles saved for this check are
bounded together by the transaction byte limit. For a group with valid sources or none,
the host reports the key, count and limit in the
output status and applies the other groups as usual. It drops any pending replacement for
that key and keeps the group's last applied entries. The key still counts as declared for the
replay. The host does not replay the input for this failure. A replacement that fits or a new
replay clears the message. The host limits these diagnostics separately, both per transaction
and per plugin. It allows one record per KiB of the transaction byte budget, with a minimum
of one and a maximum of the transaction entry limit. The remaining groups must still fit
together.

A replay restates all of the plugin's state. During a replay, the plugin declares every group
it wants to keep. It may declare as each route arrives or all at once at the end of the
replay. Then, in one GROUPS transaction, it states that it has declared every group it wants
to keep since the replay started (`groups_complete`, `CompleteGroups` in the SDK). When the
host receives that transaction, and if it has refused no GROUPS transaction since the replay
started, it deletes the groups that have not been declared since the replay started. If the
statement came during the replay, the deletion happens at publication; if after publication,
at that commit. This is the same for the first replay, a replay after input loss, and a replay
after the instance starts. If this deletion fails, only the deletion is retried, with the
declared groups kept.

Without this statement, omitting a group from a replay does not by itself delete the group.
If a plugin holds a group with a non-empty key and has yet to make the statement at publication,
the host logs an error once. Check the output status in the plugin's stats (CLI or RPC) for
the unstated state. There is no metric for it.

While completion is unstated, the host still applies declarations in response to route changes
and follows the [input loss policy](#input-loss-and-t_stale). At publication it deletes a group
if the replay did not pass every source the group names in its context
([source withdrawal](#source-withdrawal)). The unstated state ends when the plugin makes
the statement, when a registration update replaces the instance, or when the plugin is
unregistered. When the host stops the plugin (dead), it ends once the outputs have been
deleted, together with the indication of the declaration-refused state (see the lifecycle
section). The state in which replaying stopped after 5 failed replays in a row is separate
from the unstated state. It is one of the declaration-refused states, and it ends once every
declaration of a later replay is received.

When a registration update takes over the previous instance's outputs as they are, it also
takes over the group records, so the groups not declared in the replay are deleted when the
new instance makes the statement. The takeover happens even when the previous instance was in
the unstated or declaration-refused state, was in the middle of a replay, or had groups not
yet applied or that failed to apply. The indication of refused declarations is also taken
over and stays until every declaration of the new instance's replay has been received and
that replay is published. The stopped-replaying state is not taken over, because the replay
for the new instance's registration does the next repair. Unapplied declarations are
discarded, and the new instance's replay declares them again.
In a group whose apply failed partway, the entries written to the map can disagree with the
group's record. Only groups in the record are deleted when the new instance makes the
statement, so at takeover the host brings the owner's headend in line with the records. It
deletes entries that are in no group's record and resets entries whose value differs from the
record to the recorded value. If, when deleting an entry, only the owner map delete fails, a
key with no entry stays in the owner map as the owner's, so that is deleted too.
If this cannot be done, the host does not take the records over. It keeps the outputs until the
new instance declares its own, as after a change of the registration ([registering a running
plugin again](#registering-a-running-plugin-again)).
On input loss the host keeps the records of groups that survive cleanup. A flush that deletes
the owner's outputs (such as an unregistration) also discards pending declarations. A successful
flush clears the indications of the unstated and declaration-refused states. A failed flush
leaves them in place.

### The data plane boundary and aux

The aux of a plugin's local SID (`aux_raw`) is bytes laid out by the plugin, placed in a union
called `sid_aux_entry`. This union is discriminated by the SID's action, and built-in behaviors
read it as their own variant. End.DT4 reads the first 4 bytes as a VRF ifindex, and End.B6
reads the whole segment list. A plugin's data plane half can tail call into any built-in slot,
so if the aux were passed as is, the built-in would interpret the plugin's bytes as its own
layout, break the scope's VRF grant, and decap into any VRF.

So the built-in's aux lookup is separated. The lookup for built-ins sets aux to NULL when the
action of the SID being processed is in the plugin slot range (32 and above for the endpoint).
When entering a built-in through a plugin handoff, it does not read aux. The path where a plugin
reads its own aux in its own program stays as is, so a plugin's aux is interpreted only by the
plugin.

With aux set to NULL, built-in End.DT4/DT6/DT46 lose the VRF ifindex, so the host passes that
VRF separately. Instead of trusting plugin-controlled aux again, the host provides a dedicated
grant map, `plugin_endt_vrf_map`, which it writes and which is read-only (`BPF_F_RDONLY_PROG`)
to all programs, and the VRF is looked up there. The key is the dispatch entry's aux index,
available from `tailcall_ctx` on both paths (with SRH and reduced-encap). The control plane
always allocates a non-zero aux index for a plugin local SID with a decap_vrf, resolves the VRF
name to the kernel L3 device ifindex, writes `{ifindex}` into the grant map, and deletes it when
the SID is released. Without a grant, built-in decap does not silently fall back to the ingress
table; it drops explicitly. A silent fallback is ambiguous: if a route in the ingress table
happens to match, it can forward into an unintended routing domain, so this fails closed. The
kernel structurally refuses writes from plugin ELFs through `BPF_F_RDONLY_PROG`, so a plugin
cannot forge a grant, which is stronger than the best-effort `checkROWrites`. The host checks
that decap_vrf is in the plugin's scope VRF set (the same set as advertise).

A re-declaration that changes the decap VRF of an existing SID (changing it to another VRF,
removing it, or adding one) is a handover when the plugin store is enabled
(`settings.cplane_plugins.enabled`, the default). The name gets a new address under a new
generation, which is reported to the plugin, and the old SID keeps its entry, its grant for the
old VRF and the routes naming it while it drains. It is removed once no route of the plugin has
named it for 30 seconds and the change hook has run without it, or after 10 minutes, when the
routes still naming it are withdrawn first. A re-declaration that changes the locator,
argument length or CSID flavor is handed over the same way. No entry changes VRF under a live address, so a
packet for the old VRF that arrives while a peer has not yet processed the withdraw of the old
VRF's route is still decapped into the old VRF. Registering a running plugin with an input policy
again keeps its in-scope local SIDs and the routes naming them too, so this is a handover there as
well. A SID the new instance does not declare within the hold (5 seconds, or T_stale when longer) is
removed, and so is every SID at the registration when the host keeps nothing of the replaced instance
([registering a running plugin again](#registering-a-running-plugin-again)).
A draining SID whose locator, slot or VRF the scope no longer grants is removed at once,
so to move a SID, add the new VRF or locator to the scope first and remove the old one once the
drain has ended, at most 10 minutes after the change. A handover counts the new SID and the draining
one against `max_local_sids`, so a plugin at its SID quota cannot move one until it frees a SID. A scope that grants two VRFs or locators no
longer gives a default for them, so the plugin has to be told which one to use for the rest of its
declaration.

With the store disabled, nothing would keep a drain across a restart, so a re-declaration that
changes the decap VRF refuses the whole declaration and leaves the SID as it is. A SID with the same name keeps its
address, so a packet for the old VRF arriving while the peer has not yet processed the withdraw
of the old VRF's route would be decapped into the new VRF. To move to another VRF, declare a SID
under a new name (it gets a new address), and remove the old name once the routes have moved. A
refused declaration is turned down before any withdraw of the plugin's routes, so the routes the
plugin advertises stay as they are too. A SID that the host kept when a plugin with an input policy
was registered again is not refused: when the new instance first declares it with another decap
VRF, the host withdraws the routes naming it, deletes it and allocates another address.

The handover and this refusal cover only a SID held under the same name. Removing a SID (narrowed
scope, unregister, dropping the name from the declaration) returns its address to the locator.
The locator's allocation position does not go back, so the next allocation does not take that
address right away. However, when allocation wraps around the auto range, and after a daemon
restart (the position starts from the beginning of the range), a removed address can become a
SID of another VRF, and packets from a peer that has not yet processed the withdraw can be
decapped there. This is a known constraint. `settings.sid_hold_time_sec` closes it for a time: a
removed plugin SID's address stays held for its plugin name, SID name and decap VRF, so no one else
allocates it, and the hold lasts through a restart only with `settings.pin_maps`. With the store
enabled, moving a SID by a handover avoids it. With the store disabled, a plugin that can give the
SID another name can avoid it: add
the new VRF to the scope, declare under a new name, and once the routes have moved, remove the old
name and the old VRF. The example plugin (`cplane-custom-behavior`) cannot, because its SID name is
fixed to the single name `self`.

A grant never points at a VRF being deleted: a plugin's local SID install holds the grant lock
from resolving the VRF to an ifindex until the grant is written, and `VrfDelete` holds the same
lock from its grant check to the device teardown. If install comes first, the check sees the grant
and refuses the deletion; if `VrfDelete` comes first, the resolution fails. The install also checks
that the kernel device exists, not only the VRF manager's record.

What this lock closes is a window within one daemon run. The grant map is not pinned, so the
grant map a new run loads is empty, and grants pointing at old ifindexes are not carried over.
In a graceful restart, the previous program keeps using the previous run's grant map until the
switchover. After switching to the newly loaded program, decap for SIDs restored from the
inventory drops, because there is no grant, until the plugin declares the SID again and the grant
is written. Until the plugin declares again and the grant is written, VrfDelete's grant check does
not see that SID, so the VRF the SID decaps into can also be deleted. If it is deleted, the
plugin's re-declaration fails at VRF resolution, and the SID keeps dropping.

This discrimination reads `sid_entry.action` from `tailcall_ctx_map`, so a plugin that can write
that map can forge the action and fool the discrimination. `sid_function_map` and `sid_aux_map`
carry `BPF_F_RDONLY_PROG`, so the kernel refuses plugin writes
([plugin-sdk.md](plugin-sdk.md#ro-maps-enforced-by-the-kernel)), but `tailcall_ctx_map` is written per
packet by vinbero itself, so it cannot be `BPF_F_RDONLY_PROG`. Only the ELF's static check
(`checkROWrites`) stops plugin writes to this map. Writes to the maps the discrimination and
scope trust (`tailcall_ctx_map`, `sid_aux_map`, `sid_function_map` and the dispatch PROG_ARRAY),
unlike the RO maps under migration, are not downgraded even under `ro_enforce=warn` and are
always fatal. The check scans not only the entry body but also reachable subprograms, and keeps
map identity through constant and register additions to map pointers, so writes cannot be hidden
with offsets or noinline helpers. Stores are not the only way to write a map, so helper calls are
also checked by the map provenance of the arguments the helper writes to (the map of
`bpf_map_update_elem`, the output destination of `bpf_xdp_load_bytes`, and so on). A store, or a
helper output destination, whose target cannot be resolved in the entry body cannot be proven not
to be an integrity map, so it fails closed as fatal.

The trust model for plugin ELFs is as follows. A plugin ELF is treated as a
semi-trusted artifact that the operator installs and reviews; `checkROWrites` detects accidental
misuse and is not a sandbox against hostile ELFs. The check is a data flow analysis over the
control flow graph (`pkg/bpf/plugin_dataflow.go`) that computes, per register and stack slot,
the set of maps it can point to, taking the union at branch merge points. It also follows BPF
function arguments and return values, spills to and fills from the stack, and the arguments
received by the callbacks of `bpf_for_each_map_elem`, `bpf_loop` and timers.
On the other hand, pointers obtained from kfuncs or dynptrs, and the arguments of callbacks
passed to kfuncs, cannot be resolved. Unresolvable writes are refused in the entry body but let
through inside subprograms, because there they cannot be told apart from packet rewrites. This is
handled separately as a known limitation.
For scope authorization, then, the WASM desired-set side is enforced by the host, while the
ELF data plane side is best-effort under the semi-trusted assumption. Extending operation to
allow ELFs supplied by third parties or tenants would need structural isolation, such as a
host-owned grant map that keeps plugins from referring to integrity maps.

### Using a plugin SID in a uSID container

Set `LocalSID.CSIDFlavor` to `cplane.CSIDFlavorNext` in the `LOCAL_SID` declaration and choose a uSID locator.
The host matches the block, node and function in `sid_function_map` (/64 for F3216, /80 for F4816, /96 for F3232).
The remaining bits carry subsequent C-SIDs, so `ArgumentLen` must be zero.
If the endpoint assumes a specific layout, set `LocalSID.ExpectedCSIDFormat` to `F3216`, `F4816` or `F3232` to have the host reject a mismatch before installation.
The [XDP plugin](plugin-sdk.md) consumes the node and function.
Omitting the field (`CSIDFlavorNone`) keeps the existing behavior, including /128 for a SID with no argument.
If the host lacks `FeatureLocalSIDCSID` (mask 64 in `input_features`), the Go SDK returns `ErrNoLocalSIDCSID` before opening a transaction.

Advertise the SID with the plugin's own claimed codepoint, such as `0x8001`.
The host supplies the locator's SID Structure with AL=0 for an `ADVERTISE` declaration.
A raw Prefix-SID in a composition must include that structure explicitly.
For an installed NEXT SID, the host refuses a declaration that uses a family default,
a standard NEXT-C-SID codepoint or a behavior the plugin did not claim. It checks the
behavior again before advertising a route that waited for its SID.
A peer following [RFC 9800 §6.2, S12](https://www.rfc-editor.org/rfc/rfc9800.html#section-6.2) can append the SID at the end of a container when the block matches and the fields fit.
To place it in the middle, the operator must explicitly build the container knowing the plugin's behavior.

### Changing the aux and slot of a live SID

When a plugin declares a SID it holds again, changing only the aux bytes or the slot and not the
name, locator, argument length, CSID flavor or decap VRF, the host replaces the dispatch entry without
deleting it. It writes the new aux to another aux index, writes that index's grant for a decap
SID, and then rewrites the entry of the same key with the new slot and aux index. Rewriting one
key of an LPM trie happens at once from the reader's point of view, so a packet is processed with
either the old pair or the new pair, and there is no instant when the SID cannot be found. The
exception is a full `sid_function_map` on a kernel that refuses to change an entry of a full LPM
trie ([getting_started.md](getting_started.md#prerequisites)): the host deletes the entry and
writes it again, and if that write fails, writes the old entry back (if that fails too, the SID has
no entry and the change returns an error). The
address does not change either, so routes using that SID are not withdrawn. The old aux index may
still be in use by packets that have finished reading the entry, so the host waits 1 second,
deletes the grant, and then releases it. If the release fails, the index and the SID's prefix are
logged, and the release is tried about every 0.1 seconds until it succeeds. Until then the grant
stays, so deleting that VRF is refused. An index whose grant could not be deleted when the address
was held, and the new index when the entry rewrite failed, are retried the same way. Removing the
SID itself releases at once, as before. When vinberod stops, waiting indexes are left unreleased
and released at the next startup, because in a graceful restart the program keeps processing
packets after the daemon stops.

The inventory record is written with the new declaration before the entry. If something fails
partway, the new index that was written is rolled back, the record is written back to the old
declaration, and the declaration fails with the old pair. If writing back also fails, only the
record becomes new, but at the next startup the record and the entry disagree, so the entry is
rebuilt. If a stop or a failure that could not be rolled back leaves a built-in aux index that no
entry points at, it is released together with its grant at the next startup.

Each replacement with a declaration that has aux bytes or a decap VRF uses one new aux index (and
one grant for a decap SID), and the old index becomes free again after 1 second. Changing one SID
twice within 1 second uses three indexes. When the number of such replacements within 1 second
exceeds the number of free indexes, the declarations that do not fit fail and stay with the old
pair. SIDs read from the inventory right after a restart that the plugin has not declared again
delete and rebuild the entry as before. Declarations that change the locator, argument length or CSID flavor
hand the name over to a new address with the store enabled, as described for the decap VRF
above, and delete and rebuild the entry with the store disabled.
An entry that cannot be found, or that has no owner record, is also rebuilt. In that case it is
rebuilt without withdrawing the referring advertisements. If the rebuild fails, the SID keeps its
address, with or without the store: the next declaration withdraws the referring advertisements
and rebuilds it at the same address.
When re-registration removes the old
slot from the scope, it is not a replacement either, because the SID is removed as out of scope
before the plugin declares it again. To move a slot, re-register with both the old slot and the
new slot in the scope.

## Lifecycle

- Re-registration under the same name is an in-place upgrade.
  The new instance starts with the same owner tag and converges its declarations onto the existing state it can keep.
  Narrowing permissions removes the state that falls outside them. With an input policy,
  groups inherited with their sources under an unchanged registration have no deadline.
  Other eligible outputs, including SR Policies, stay until the new declarations take effect,
  for up to 5 seconds or T_stale if longer. An unrecovered input failure forces removal before replay.
  [Registering a running plugin again](#registering-a-running-plugin-again) gives the conditions and what goes when.
- Re-registering a WASM plugin of the same name with a byte-identical module and the same input policy, families, behaviors, capabilities, scope and limits reuses the compilation result.
  A configuration-only change also reuses it, but the guest instance, memory and host ops are rebuilt every time, and the admission, ABI and configure checks run.
  The cache is shared only between generations that use the current module; a different module, a switch to native, or unregister does not keep past modules.
  The cache is released after the worker and runtime of the last generation using it have finished.
- What a plugin declares from configure is held until the registration completes.
  configure runs in the middle of instantiate, so applying there would leave state no one can delete
  if instantiate fails. It is worse on upgrade: the failed new instance has the same owner tag as the
  running old instance, so its declaration would prune the entries of a live plugin.
- Unregister is a deliberate removal, so it deletes the owner's state along with it. The order is:
  stop delivery, close the instance, delete the state.
- A trap or exceeding the budget does not delete state. The instance is recreated, the rib snapshot
  is delivered, and then it converges. The new instance remembers nothing, so without a replay its
  first declaration would be the set of only the events that arrived after the restart, and it would
  prune every other entry. When consecutive failures exceed the limit, the plugin stops with its state
  kept. The limit is a count of consecutive failures, reset, once the instance has finished its
  replay, by a successful delivery or a successful tick. Deliveries in the middle of a replay (such as
  the start marker) do not count, so a plugin that fails every time on a replayed route also stops at
  the limit.
  Failures of the periodic callback are also counted on their own, reset only by a successful tick of an instance that has had its replay, so
  a plugin whose every tick fails stops at the limit even though it handles the events in between;
  stats show the larger of the two counts as `restarts`.
  A plugin without an input policy keeps its state after it stops.
  The events still queued when it stops are not handed to the stopped instance, and a WASM instance refuses every call after one that trapped or ran out of time: the failed call left its memory undefined, so a stopped plugin declares nothing more.
  Advertisements and headend after a stop are fail-static and do not reflect later network changes.
  For a short failure this is safer than removal, but left for long it keeps advertising stale
  routes. The daemon cannot make this decision, so it is handed back to the operator. A stopped plugin
  shows up in stats, and once the operator decides not to bring it back, unregister removes it along
  with its advertisements. There is no automatic staged removal, such as dropping only the
  advertisements some time after the stop.
- When a plugin with an input policy stops, the host deletes all of the owner's state.
  It deletes advertisements, service entries, headend (including groups) and local SIDs, and returns the leases too.
  This plugin's outputs are derived from its input, and once no plugin is reading the input they only grow staler.
  From the moment of the stop the host no longer accepts the plugin's declarations, so declarations of the stopped instance are not applied, including transactions it began before.
  If the deletion fails, it is retried on the worker's 15-second timer until it succeeds. `cleanup_pending` in stats is true from the stop until the deletion succeeds. If the plugin stopped before its registration finished taking over the previous state, deletion is needed only from the point the takeover finishes, so it becomes true from there. If cleanup was already pending from an earlier input failure, it is true from that point.
  Input loss, invalid input and replays left in the queue that arrive after the stop do not change the recorded input fault (`input_fault`) and do not trigger new cleanup.
  Local SIDs are released after every other deletion has succeeded, in the same order as on input loss.
  Once the deletion finishes, the group status indications left in the output status are cleared too.
  A registration under the same name and an unregistration first flush the owner's state; if the flush fails, the registration or unregistration fails too.
  The input policy cannot be changed while the plugin is registered, so a registration under the same name always performs this flush.
  The retry state is kept only in memory and is not persisted.
  If the daemon stops in the middle of the deletion, the next startup restores the registration, and that registration flushes the owner before the replay.
  However, a plugin that declared groups in the previous run takes over the remaining headend as restored groups, and the local SIDs still in the inventory are kept with or without that mark.
  See [Daemon restart and restored groups](#daemon-restart-and-restored-groups) for details.
- On a registration update, the new instance becomes current first, before the old instance is stopped.
  The new instance can write or delete the owner's state only after the old instance has stopped and the state takeover (or the removal of what is out of permission) has finished.
  If the new instance stops before the takeover, the host immediately stops accepting its declarations, with or without an input policy.
  While the old instance can still write, nothing is deleted.
  After the old instance has stopped, there is no takeover. For a plugin with an input policy, all of the owner's state is deleted, and failures are retried as above. If that removal fails, the plugin keeps the behaviors the old instance claimed and is recorded as unrestored, so the slots its entries point at stay reserved; both last until it is registered again or unregistered, even when a retry succeeds meanwhile.
  For a plugin without an input policy, the old instance's last outputs remain, not updated, until the plugin is replaced or unregistered, except what the new capabilities or scope no longer cover: that is removed as the takeover would have removed it, so a registration that narrows the grants is in force although its plugin stopped. The plugin is then kept as a stopped plugin that holds the owner, as one that stops after the takeover is: it keeps what the old instance declared to advertise, less what the new grants no longer allow, and follows binding edits. It also keeps the behaviors the old instance claimed, which the outputs left installed may carry, so the paths with a behavior the new registration drops stay away from the built-in appliers until the plugin is registered again or unregistered. The persisted registration names only its own behaviors, so after a restart they are claimed as it says.
  The plugin shows as dead in stats, and the host logs this once as an error.
  In both cases the registration returns an error saying that the plugin stopped before it took over. The new registration is persisted all the same, so a restart restores the new grants. A restore that ends so registers the plugin as stopped; it is also listed as unrestored when the removal of its state failed, and then, as above, until it is registered again or unregistered. If removing what the new grants no longer cover fails, the registration fails as a failed prune does (see [Removing capabilities and narrowing scope](#removing-capabilities-and-narrowing-scope)).
  If the new instance stops in the middle of the takeover, the takeover is finished first, and then it is stopped as a plugin that holds the owner.
  The takeover does not wait on plugin events, only on its own map and route operations, so there is no timeout.
  If the takeover fails, the new instance is closed, the registration fails, and the plugin remains as unrestored.
  If the takeover panics, the stop is applied at the end of the registration.
  If the registration panics before stopping the old instance, the old instance is stopped at the end of the registration, and then the new instance is treated as having stopped before the takeover.
  Even if stopping the old instance itself panics partway, the stop is completed at the end of the registration, so no instance is left writing outside the registry.
  If a VRF binding changes during the takeover, it is not applied to the new instance at once; it is applied when the takeover finishes and the instance holds the owner. For a plugin with an input policy whose routes come from a composition, it is applied when the new instance's replay is published after that; routes the new instance took over from an ADVERTISE declaration are re-derived when the takeover finishes.
- Daemon shutdown does not flush.
- Unregister gives up the claim and the store only after the flush succeeds. Giving them up first
  would leave no way to retry when the flush fails. Returning the claim first would send routes back
  to the built-in applier while the plugin's state remains, and deleting the store first would leave
  no plugin to clean up even after a restart. A plugin whose flush failed is put back into the
  registry, so the operator can retry.
- An upgrade finishes subscribing before it touches the running plugin. If the old instance were
  stopped while subscribe could still fail, a mere refusal by the demux would leave neither version
  registered, and the closed old instance cannot be restored. Between subscribe and stopping the old
  instance there are two subscriptions under the same name, but the handler looks up the plugin by
  name, so there is one delivery target, and the desired set absorbs duplicate events.
- When instances are swapped, the state that belongs to the instance is rebuilt. The record of
  whether a declared SID's address was communicated is such state; if it were taken over, the
  replacing instance would not know the SIDs it holds and could not advertise. Publication is the
  same: declarations during the swap are held, and if instantiate fails they are not applied.
  Without this, the empty declaration of an instance that failed to start would remain, having
  pruned the previous instance's state.
- For complete sets, a newer commit of the same kind discards the older set held for retry,
  even when the newer commit fails. GROUPS replaces pending declarations by group key.
  Other keys stay pending until applied or removed.
- Publication happens at a host-side barrier after the worker has processed end of replay and the
  held live events. A successful EOR alone does not publish.
  For sources that support snapshots, the manager uses its own snapshot regardless of whether there
  was a replay at registration. When a guest call succeeds and only its status is invalid, the
  status is ignored with a warning and the replay's completion stands.
  A drop or rescan request during a replay advances the generation, and a completion notice from an
  old generation does not publish. The initial declaration is held until the completion of the
  replay that paid off the snapshot debt.
  It is not applied when everything has merely been queued. A completion notice for the old instance
  cannot publish the new instance's declarations. Declarations are held until then, so the first
  declaration applied describes the whole network, not whatever events happened to be in the queue.
  For a plugin that declares a desired set, this difference is the difference between converging and
  pruning everything it holds.
- Before publication the host stages at most one complete set of each kind. GROUPS keeps
  the latest replacement for each key. The limits on open transactions, entries and bytes
  still apply. A timed takeover can also carry a refused set through replay until its deadline.
  At publication the host applies staged sets in commit order. It checks a later local SID set
  before deferring new advertisements that name a SID the set would release. A refused set
  leaves the live routes and their declaration intact. The host can move a route to a retained SID in place
  if the old forwarding stays available. ADVERTISE and COMPOSITION both state the
  routes, so the later of the two staged sets applies first, and once it is applied the earlier one finds the routes taken:
  an earlier ADVERTISE is not applied, and an earlier composition writes only its forwarding. The
  routes that leave are thus withdrawn before that composition removes the forwarding they lead
  to. If the host refuses the later set, it applies the earlier one in its original commit order,
  before any SID release that followed it. If the replay stages both declarations, the earlier
  composition can finish advertising its paths even if a withdrawal or forwarding write needs a retry.
  If the replay omits the composition and the host holds a refused ADVERTISE, the composition's
  missing paths wait until the hold ends.
  The later set replaces those routes when its retry succeeds. Retries follow the same order.
- Changes and deletions of a local SID happen after the withdraw of the advertisements that refer to
  it succeeds. Ordinary commits, publication, retries and narrowing of authorization use the same
  processing. If the withdraw fails, the SID is kept. Whether to advertise after the change is
  declared anew by the plugin. Duplicate names and quota overruns are refused before advertisements
  are changed.
- A transaction declared before publication that could not be applied at publication is kept rather
  than discarded, and retried before the next delivery. The number held is shown in stats, and the
  first failure is logged as a warning. Judging only by delivery counters, a plugin that is waiting
  for something cannot be told apart from an idle one. A restored plugin declares from configure in
  the middle of daemon startup, so a declaration naming a locator that the operator registers later
  by RPC fails at that point. The plugin has already said what it has to say, so without retries its
  SIDs and advertisements would not come back from the restart.

wazero has no fuel metering. The only way to stop a running guest is to cancel its context, and that
closes the module. So exceeding the budget loses the whole instance, not only the call. That is why the
budget is per call. The budget counts the time the call runs, the guest's code and the host functions it
calls, except the time a commit waits for applyMu, which other plugins' reconciles hold (see Known
limitations): the host stops the budget for that wait and starts it again with what remained.
wazero closes the module on a goroutine of its own when the budget ends, so the guest can still call a
host function, or return, just then. The host refuses `apply_begin`, `apply_put` and `apply_commit` from a
call whose budget has ended, and discards the transaction such a commit names, so nothing a guest declares
after its budget reaches the data plane, and it reports such a call as one that exceeded its budget even
when the guest returned normally.

wazero notices the cancel when the host's call into the guest starts and when it returns, and in
between, inside compiled guest code, only at the head of a loop. Compiled guest code cannot be
preempted, so until it gets there the goroutine running it holds its thread, and a garbage collection
waits for it with every other goroutine of the daemon stopped. Code without loops is not short for that:
a function that calls itself twice doubles the work with every level, a function that calls itself and
then runs straight-line code runs that code once for every frame as the calls return, and a function
body can repeat a `memory.fill` of the whole linear memory many times. An empty loop at the start of
every function and after every call would make wazero check there, but each check leaves guest code
for the host and comes back, and a call passes two of them: that made a call into the route composition
example (`sdk/examples/cplane-route-composition`, built with Go) 30 to 40 percent slower.

So before compiling a module the host gives it a counter, a global the guest cannot name, and charges
it where those checks would go. At the start of every function that does not start with a loop, and
after every `call` of the module's own functions and every `call_indirect`, the guest subtracts from the counter the most work the rest of
the function body can do: its bytes of code, with each load and store weighing 16 more. Code in a body
moves only forward unless it branches back to the head of a loop, where wazero checks anyway, so no
path does more than that before the next charge. Only when the counter goes below zero does the guest
pass a check, an empty loop, and set the counter back to 2^18. Before a `memory.copy` or `memory.fill`
whose length is a constant below 1 MiB, written in at most three bytes, the guest also charges that
length, one unit for every 16 bytes and one more.
Before every other `memory.grow` and bulk memory or table instruction (`memory.init`, `memory.copy`,
`memory.fill`, `table.init`, `table.copy`, `table.grow`, `table.fill`), and before `ref.func`, which
wazero runs in Go, the host puts a check. It puts one after every `call` of an imported function too:
a host function's work can grow with its arguments (`random_get` fills a buffer of any length), and
wazero does not check when it returns. A module may not put an imported function in a table or take a
reference to one, so `call_indirect` reaches only the module's own functions; none of the supported
toolchains does either. Between two checks the guest then does at most 2^18 units of work, plus the
code of one function body once, one such instruction and one host function call, so the budget stops
such a guest too, although an instruction or host call that has started, such as one `memory.fill`,
still runs to its end (`random_get` over all of 64 MiB took up to 200 ms). On a loaded x86-64 host
straight-line code took at most 22 ns a byte (a chain of float and integer conversions; `f64.sqrt`
took up to 14), and loads that each miss the cache 3 to 9 ns a unit, so 2^18 units take at most
about 6 ms: a guest running such code returned at most 4.6 ms late. Two costs
outside the guest's code are not counted either. wazero grows the guest's stack in Go, doubling and
copying it, up to about 84 MB in each call with the old copy alive while it copies: a deep recursion of wide frames returned up to 91 ms
late. And the first store to each page of linear memory takes a page fault of about 2 µs, once in
the life of an instance: a guest storing to fresh pages returned up to 34 ms late. A charge is a few instructions,
and a call into the route composition example took 1 to 6 percent longer than without any of this
(3,800 sessions, one ISD change per call). The rewritten code is at other offsets, so the host does
not use DWARF sections, and the stack trace of a trap shows no source lines.

instantiate itself also runs under the same budget. By the spec, a WebAssembly start section runs
during instantiate, so it is guest code too. Without a budget, a module that loops forever in its
start section would block registration forever, and the operator's RPC would never return.

The table below shows what happens to a plugin's belongings in each transition. Map state includes leases,
because leases grow and shrink together with the owner's state. The table shows each transition when
it succeeds; what remains after partial failures is summarized after the table.

| transition | behavior claim | store | running registry | map state and advertisements |
|---|---|---|---|---|
| register (new) | Taken. Rolled back on a failure before instantiate | Persisted once complete | Added | Built according to declarations |
| restore succeeds | Stays as reserved at startup | Kept | Added | Local SIDs are reserved from the inventory, and re-declaration takes over the entry at the same address or rebuilds it. Advertisements are also rebuilt from declarations |
| restore fails | Kept (withholding continues) | Kept | A failure before publish is not added and is recorded as unrestored. A persist failure after publish stays running and is also listed as unrestored (below) | A failure before the prune touches nothing. A failure after the prune started shrinks by what could be deleted. Slot and locator reservations remain from the manifest's scope and the SID inventory |
| upgrade (re-registration under the same name) | Replaced by the new set. Removed codepoints are returned before the old state is reconciled | Updated | Instance swapped (same owner tag) | With an input policy, state the new registration allows is kept if the old instance followed its input without a fault, and the new instance's declarations absorb the difference. After a change, what they leave out goes within 5 seconds, or T_stale when longer |
| unregister | Released after a successful flush | Deleted after a successful flush. A deletion failure is an error and can be retried | Removed. On a flush or store deletion failure, left as dead or unrestored | The owner's state is deleted and advertisements withdrawn even if the guest does not start |
| forget (not running, with no local SID or forwarding state inventory) | Released after the store deletion | Deleted | Removed from unrestored | Untouched. Slot and locator reservations are returned |

In a same-name replacement that uses the input API, the host compares the configuration as bytes and does not interpret plugin-specific settings such as `observe_only`.
After a change of those bytes it keeps the old outputs for at most 5 seconds, or T_stale when longer, so a change from writing to observe-only removes them without asking the observer for an empty desired set or write permissions.
With the same bytes, input permissions and limits, the new instance takes over the outputs without that limit, also between native and WASM.
There is no guarantee of detecting a transition to observe-only when a module change alone changes the meaning of the same configuration.

Partial failures each leave the following.

- A failure before instantiate in register or upgrade (claim conflict, validation, admission) rolls
  back the claim and leaves nothing. A persist failure after publish is different.
  The instance is running and the claim stays at the new set; only an error is returned.
  What a restart sees depends on the stage of the failure. If it fails before the manifest rename, the
  store is not updated, a new registration does not survive the restart, and an upgrade goes back to
  the old version. If the directory sync after the rename fails, the new version's manifest is visible
  in the current namespace, so a daemon restart restores the new version.
  However, the step that establishes durability itself has failed, so across a machine crash there is
  no guarantee which version is visible. A scope prune failure drops the plugin to unrestored with the
  claim kept at the new set (see the section on narrowing scope). If restore hits this persist failure, the plugin is published
  and running, but restore records every Register error as a restore failure, so the same plugin shows
  up in both running and unrestored. The actual harm is limited to a confusing display: Forget refuses
  a running plugin, so the state is not corrupted, but resolving the double listing is carried over.
- The prunes on restore and re-registration proceed per surface and per entry, and do not roll back
  failures partway. The map of a restore that failed in the prune is not "untouched"; it is left
  shrunk by what could be deleted.
- The unregister flush proceeds in the order: withdraw advertisements, MUP and EVPN forwarding state,
  headend, local SIDs. For the headend, IPv4 and IPv6 are both tried even if one fails; otherwise it
  stops at the failed stage and does not go on to later stages. Deleted entries are not rolled back.
  A running plugin comes back as dead and an unrestored plugin stays as it is, so it can be retried. A
  store deletion failure after a successful flush is handled the same way: an error is returned, and
  the claims, delegations and management information are kept.
  The deletion proceeds in the order manifest, module, directory sync, so the outcome depends on the
  stage that failed. Before the manifest unlink, a restart reads the manifest again and redoes the
  restore. The state has been flushed, so the plugin starts from an empty state. However, a manifest
  that cannot be restored, such as one listing `ipv4_unicast` or one from before a re-registration
  that failed to persist, becomes unrestored again and reserves its claims and delegations again. After
  the unlink, a restart no longer sees it.
- Forget deletes the store and then releases claims and delegations. If the store deletion fails, it
  returns an error, and the claims, delegations, unrestored record, slot / locator reservations and map
  state all remain, so it can be retried. On the store side it depends on the stage of the failure:
  before the manifest unlink everything remains; after the unlink, the manifest a restart would read is
  already gone.

### What happens to each output

One table for the five events an operator meets. A plugin without an input policy keeps every
output through a recoverable trap, because the recreated instance converges from a replay; its row
is the first one. For a plugin with an input policy, a recoverable trap deletes the outputs that
name no sources, except map declarations and SR Policies, and keeps the groups for the replay.

| output | trap | input loss | re-registration | unregister | daemon restart |
|---|---|---|---|---|---|
| headend entry of a full set | kept; the new instance declares it again | none: a plugin without an input policy has no input loss, and a queue overflow is repaired by a snapshot replay | kept until the new instance's first full declaration leaves it out; there is no timer | deleted after the advertisements and before the local SIDs | kept with `pin_maps` and graceful restart; the hold after settlement is 5 seconds, or ends at the first complete declaration |
| group with a key | kept; a group the replay has not reached goes after T_stale under `KEEP`, at once under `REMOVE` and `STRICT` | `KEEP`: affected groups forward for T_stale, then go; `REMOVE`: affected groups go at once; `STRICT`: every group goes at once | inherited with its sources if the registration is unchanged; otherwise kept until `groups_complete` or the deadline | deleted | kept as a restored group only for a plugin the store marks as having declared keyed groups |
| composition: headend, MUP uplink, EVPN FDB entry and peer | deleted with the other outputs that name no sources, and declared again in the replay | deleted under all three modes; an EVPN entry kept from before a restart waits for its deadline under `KEEP` | kept until a composition declares it or the deadline | deleted | EVPN entries kept with graceful restart; the headend only as restored groups; MUP uplinks not restored |
| advertisement | deleted | withdrawn under `KEEP`, deleted at once under `REMOVE` and `STRICT` | kept until a set or a composition declares it or the deadline; withdrawn at registration if the new scope or claim does not allow it | withdrawn first | not restored; the declarations advertise again |
| SR Policy candidate | kept until the replacement declares its set or the deadline | removed by the input cleanup | kept until an accepted set or the deadline | removed | not restored on a cold start; with graceful restart the stored candidates are put back before the sweep, all of them or none |
| local SID | deleted after the groups | released after every other deletion | kept in scope and taken over in place; removed if not declared within the hold | released after the headend, before the map rows | restored from the inventory and taken over in place |
| private map declaration | kept; a replacement must restate it before the deadline | declared and held rows removed after the dispatch entries and local SIDs | a replacement must restate each inherited map before the deadline | removed after the dispatch entries and local SIDs | the pinned rows are adopted: with graceful restart they are held until a complete declaration or 5 seconds after the decision; the declaration is diffed against the map and only the difference is written |
| published set | `stale` until the next declaration | `pending`: the cleanup clears the set | kept for at most 5 seconds or T_stale, then `pending` | `absent` | `pending`; only the registration survives |

### Registering a running plugin again

When you register a running plugin with an input policy again under the same name, the host
can keep its outputs in place during replay. Which outputs it keeps depends on what changed.
The host compares route targets in input grants by their wire value. For example, `1.0:7`
and `65536:7` are equivalent, while `0.65000:7` and `65000:7` encode different AS types.

- If the configuration (byte for byte), input policy, families, behaviors, capabilities, scope
  and limits are the same and the previous instance has applied its declarations and kept up
  with its input, the new instance inherits the groups and their sources. These groups have no deadline.
- Otherwise, the host keeps the outputs that the new registration allows, and the new instance's
  declarations decide which of them remain. This covers a change of the configuration, the scope,
  a capability, a behavior or a limit. Without a change it covers a previous instance that was not
  passed an event the host had received for it, whose last composition was not applied, whose
  headends the host could not bring in line with the records of the groups, or that still held
  outputs waiting to be declared.

In the second case, the host deletes the outputs that the new registration does not allow at the
registration: those of a kind whose capability was removed, those outside the new scope, and
advertisements that carry an endpoint behavior it does not claim. Advertisements are withdrawn
first and local SIDs are deleted last. Every other output stays until a declaration of the new
instance is applied that leaves it out: a group at `groups_complete`, a composition's forwarding at
a composition, an advertisement at a set of advertisements or a composition, an SR Policy candidate
at an accepted SR Policy set, and a local SID at a set of local SIDs.

- What the new instance does not declare is deleted at a limit after the registration that first
  kept it: 5 seconds, or T_stale when `stale_seconds` sets it longer, the same hold restored
  outputs have after a restart. Registering again before the limit does not extend it. An
  instance that declares nothing, for example one whose new configuration only observes, therefore
  leaves the outputs of the previous one in place until the limit. So does one that declares
  its outputs in another way, such as a composition instead of groups with keys. To delete the
  outputs at once, unregister the plugin and then register it.
- Each output has its own deadline. A group takes over a headend only when the host applies
  the whole group. A partial write can revert to the last complete value before the retry.
  At the deadline the host removes a held headend, MUP uplink, EVPN peer or MAC unless the
  latest pending declaration specifies the same value, in which case it checks again one
  second later. This includes a composition committed during replay until the host applies it,
  replaces it or discards it. If the snapshot fails or the host refuses publication, the
  declarations from that replay stop protecting entries. The host compares headends with the
  group record and service entries with the maps. A declaration whose values cannot be resolved protects no entry. Nor does a group
  that alone exceeds `max_headend_entries`, because the host could never apply it.
  A failed BGP withdrawal does not extend this deadline, so a route can remain advertised after its inherited forwarding expires.
- The host retries a failed withdrawal even if a replay replaces the pending declaration.
  A route omitted from the set cannot return on a binding edit.
- A local SID allocation can stay in use while the host retries a change to its settings or
  another SID in the set. If the update keeps failing, the old settings can remain indefinitely.
  Before releasing a SID, the host withdraws its advertisements and removes any kept headend
  with a segment matching its dispatch prefix. If either step fails, the SID waits for the retry.
- If a headend map fills up, the host first retries the declaration without this owner's
  unclaimed kept headends in that address family. If the other map also fills up or the owner
  exceeds `max_headend_entries`, the host retries without those headends in both families.
  While a composition of the same plugin awaits a retry, including a rebuild after a binding
  edit, the host keeps the headends when applying `GROUPS` would require freeing space.
  The host accepts the `GROUPS` commit, keeps the failed groups pending and reports the
  failure in the plugin's output status.
- An output declared with the same content stays in the map. If the host writes it again, as a full
  apply does ([incremental headend apply](#incremental-headend-apply)), it writes the same value.
  An advertisement declared with the same SID and attributes in a set of advertisements is not sent
  again, so the peers see nothing.
- A composition also leaves unchanged advertisements on the wire. Once the host accepts the new
  instance's route set, even with status 4, the registration deadline no longer applies to its
  routes. The host retries failed updates and withdrawals one key at a time.
  If the host can keep the old forwarding, it can leave the old route in place until the update succeeds.
- During a timed takeover the host can retry unfinished forwarding and the previous instance's
  last refused ADVERTISE or COMPOSITION set. These retries cannot extend the original deadline.
  If the successor declares nothing, even the outputs installed by those retries expire.
- A lower quota, such as `max_headend_entries`, does not delete the outputs above it at the
  registration. It applies to what the new instance declares.
- An input loss before the new instance has declared its outputs follows `on_input_loss`. Under
  `KEEP`, the advertisements are withdrawn, and the other outputs still wait for the declaration or
  the limit. Under `REMOVE` and `STRICT`, they are deleted at once. Input cleanup removes map entries and withdraws SR Policies in all three modes.
- If the previous instance stopped, had an input fault, lost input without recovering or still owed a deletion,
  the host deletes the owner's outputs at registration and the new instance writes them again during replay.
  During recovery from a trap, map declarations and SR Policies retain their takeover deadline.
- If the new instance stops before it has taken over, the host also keeps nothing: it deletes all of
  the owner's outputs before the registration returns its error, and retries a deletion that fails.

The headend prefixes of two plugins may overlap, but one entry has one owner. A destination can
move from one plugin to another by registering the first one again with a configuration that no
longer selects it: the entry goes when the first plugin's new declaration is complete, and its
other entries stay. The host does not notify the second plugin that the entry is free. If its
declaration had been refused because the first plugin held the entry, the host tries the
declaration again before the next event of the second plugin, and otherwise every 15 seconds. The
destination has no entry in between.

### Daemon restart and restored groups

With graceful restart enabled, a plugin without an input policy keeps forwarding through its pinned `HEADEND_V4` and `HEADEND_V6` entries in scope, even if it first declares an empty set before BGP neighbors are added.
The host installs new keys immediately and defers changes to the restored keys, including deletions.
The plugin keeps their leases across traps and re-registration.
Narrowing the scope removes entries outside it immediately, and unregistering removes them all.
The quota counts the plugin's declaration, so the maps can temporarily hold more entries than the quota.

Once synchronization settles, the host replays the routes.
For each address family, the host ends the hold and applies the first complete declaration from a replay begun after settlement.
A declaration made while routes are still queued is incomplete.
If no complete declaration arrives within 5 seconds of settlement, the host applies the last accepted set for that family.
The deadline still applies if a replacement plugin stops before taking over.
A route withdrawn during the outage can therefore keep forwarding to its old destination for up to 5 seconds after settlement.
With graceful restart disabled, the first declaration takes effect immediately.

If a quota, map capacity limit, lease or ownership conflict prevents additions, the host still removes omitted entries outside the hold.
Once the hold ends, this also applies to the restored entries.
If the hold times out after such a refusal, the host removes the held entries and keeps the surviving entries outside the hold.
Neither the deadline nor a declaration of the other family installs refused values.

When restoring a plugin with an input policy, the host used to delete all of the owner's
outputs before the replay. For a plugin that declared groups with keys in the previous run,
the host now takes over the headend without deleting it.

- This applies to a plugin with an input policy that has a record (a mark per plugin name in the store)
  that it declared groups with keys in the previous run. It is limited to registrations where
  no plugin of the same name is running in this daemon: the restore at daemon startup, and an
  operator registering again a plugin that could not be restored. When there is no mark (an
  upgrade from a build before the mark was written) or the mark cannot be read, the headend
  entries are deleted as before. The local SIDs are kept as described below with or without the
  mark.
- On restore, among the owner's headend entries, those within the new registration's scope
  become one group per output. These groups have no sources. Local SIDs remaining in the
  persistent inventory that are within the new registration's scope are also kept rather than
  deleted, and are taken over in place when the plugin declares them again with the same
  content (`adoptPinned`). Headend and local SIDs outside the scope are deleted at once.
  Advertisements and service entries are deleted as before, except the EVPN entries below.
- When a group the plugin declares names an output of a restored group, it takes that output
  over. If the entry is the same, nothing is written to the map.
- Restored groups and local SIDs not yet taken over are kept until graceful restart
  synchronization is settled. If graceful restart is disabled, it counts as settled at
  startup. The first complete declaration of a replay started after it is settled deletes the
  groups that were not taken over. Whatever happens to the replay, the remaining restored groups
  and local SIDs not yet taken over are deleted once the hold after settlement is over:
  5 seconds, or T_stale when `stale_seconds` sets it longer (see the input loss and T_stale
  section). A declaration of local SIDs that leaves a restored SID out deletes it at once.

With `settings.graceful_restart.enabled`, the EVPN entries of a plugin (`PluginEvpnForward`)
are kept across the daemon's restart in the same way. This needs no mark, because a composition
states all of the plugin's EVPN entries each time.

- This applies to the restore at daemon startup, and to an operator registering again a plugin
  that could not be restored, while graceful restart synchronization is not settled yet. The
  owner's FDB entries and bridge-domain peers in the bridge domains that the input policy
  delegates to the plugin are kept. Those in other bridge domains are deleted at once.
  Without graceful restart they are all deleted before the replay.
- A composition writes the MACs it declares in place, and a kept FDB entry counts as taken
  over once that write has succeeded. A peer it declares is written at the
  index of a kept peer with the same content (bridge domain, SID list, whether it is a flood
  peer, and remote address), so kept FDB entries that point at that index keep forwarding.
  A declared peer whose SID list changed is written at an index of its own while kept FDB
  entries that no composition declared point at the peer it replaces.
- Until synchronization is settled, a composition does not delete kept entries that it does not
  declare. A kept peer that a composition took over and then stopped declaring stays while kept
  FDB entries point at it.
- The first composition of a replay started after it is settled deletes the kept entries that
  no composition took over: FDB entries first, then the peers. A kept FDB entry that a
  composition declares but could not write yet is one of them, and the retry of the
  composition writes that MAC. A kept peer goes together with the owner's FDB entries that
  still point at it. Whatever happens to the replay, they are deleted once the hold after
  settlement is over. A deletion that fails is tried again every second; a kept FDB entry that
  cannot be deleted keeps only the peer it points at.
- Until they are deleted, the kept entries are held beside the declared ones, so for that
  time the owner can hold more forwarding entries than `quotas.max_headend_entries` allows.
- A flush of the owner (such as an unregistration) deletes the kept entries with the rest.
  Registering the plugin again while it runs keeps them under the same limits. Whether an input cleanup keeps them depends on `on_input_loss`, as
  described next.

When the daemon restarts, the peers send their routes again all at once, and that is when a
plugin's queue is most likely to overflow. What happens to the outputs the previous run left
(headend, local SIDs, and the EVPN entries kept under graceful restart) when the queue overflows
or an instance traps while they exist depends on `on_input_loss`: `KEEP` (the default) keeps them
until the limits above, and `REMOVE` and `STRICT` delete them at once, together with the other
outputs that name no sources or with all of the plugin's outputs.

- `KEEP` keeps them because, until the routes have been read again, the host cannot tell whether
  an output of the previous run is still correct. What the dropped events said is settled by the
  replay's declaration, as in a restart that loses no input. Dropped events are counted in
  `dropped_events` and made up for by a replay.
- Outputs that a declaration naming no sources had taken over are not deleted under `KEEP`
  either: they go back to the restored state with the value written last. Outputs that such a
  declaration created in this run are deleted. An output taken over by a group that names
  sources is handled as part of that group (see the input loss and T_stale section).
- A kept local SID keeps its address and waits to be declared again, also when a declaration of
  this run changed its settings at that address. A local SID of the previous run that is draining
  goes on draining, whichever run began the drain. When a declaration of this run moved a local
  SID to another address, the SID at the new address is an output of this run.
- An output of the previous run that a declaration of this run deleted is an output of this run
  when it is declared again. Registering the plugin again while it runs does not change which
  outputs the previous run left.
- `KEEP` protects these outputs only for a time. The headend and EVPN entries are protected until
  the first complete declaration of a replay started after synchronization is settled has been
  applied, or until the hold after settlement is over, whichever comes first. Local SIDs are
  protected until that hold is over. A queue overflow after that deletes them like
  the other outputs that name no sources.
- When the plugin stops, and for faults where the host cannot show correct input, everything is
  deleted under any setting, including what the previous run left.

There are three limits an operator sees.

- The limit after settlement is 5 seconds by default. Under `KEEP` or `REMOVE`, a longer
  `stale_seconds` lengthens it to T_stale; a shorter one changes nothing, so the default stays
  5 seconds. Outputs the replay did not declare again within that time (including local SIDs not
  yet taken over) disappear for a while and are written again when they are declared.
- When `on_input_loss` is `REMOVE` or `STRICT`, a queue overflow while outputs of the previous
  run exist deletes those outputs, and they do not come back until the replay declares them
  again. Only `KEEP` protects them from the burst of routes after a restart.
- Only registrations where no plugin of the same name is running restore outputs. When a plugin
  that has restored groups or local SIDs not yet taken over is registered again while it runs,
  they stay restored under the new instance, with the limits above. The new registration deletes
  what it does not allow.

### State transition diagram

The transitions and partial failures so far, combined into one state machine. How each state holds
the manifest, registry and claim is given in the legend below the diagram.

```mermaid
stateDiagram-v2
    state "not registered" as Absent
    state "stored, not started" as Stored
    state "running" as Running
    state "running, persist not established" as VolatileRunning
    state "stopped fail-static" as Dead
    state "restore failed" as Unrestored
    state "running and shown as unrestored" as RunningUnrestored
    state "flushed, manifest remains" as FlushedStored
    state "leftover state after forget" as Forgotten
    state "pinned state without claim reservation" as Orphaned

    [*] --> Absent

    Absent --> Running: register succeeds
    Absent --> Absent: a failure before publish rolls back the claim
    Absent --> VolatileRunning: persist failure after publish

    Running --> Running: upgrade succeeds. Instance swapped, owner tag kept
    Running --> Running: upgrade fails before publish. Claim back to the previous set, old instance kept
    Running --> VolatileRunning: upgrade persist failure after publish
    Running --> Running: trap or budget exceeded. Instance recreated, converges from snapshot
    Running --> Dead: consecutive failures exceed the limit. Fail-static without input policy, state deleted with one
    Running --> Dead: recreating the instance itself fails. Stops without waiting for the limit
    Running --> Stored: daemon shutdown. No flush
    Running --> Absent: unregister. Flush succeeds
    Running --> FlushedStored: unregister. Store deletion fails after a successful flush
    Running --> Dead: unregister flush fails. Put back into the registry as dead

    Dead --> Stored: daemon restart. Retried from the manifest
    Dead --> Absent: unregister retry succeeds
    Dead --> Dead: retry flush fails. Partial deletions are not rolled back
    Dead --> Dead: state deletion fails with input policy. Retried on the worker timer

    Stored --> Running: restore succeeds
    Stored --> Unrestored: restore fails before publish
    Stored --> RunningUnrestored: restore persist failure after publish

    Unrestored --> Running: re-registration or the next restore succeeds and clears unrestored
    Unrestored --> Forgotten: forget succeeds without inventory. Deleted from the store, claim, delegation and scope reservations released
    Unrestored --> Unrestored: forget store deletion fails. All reservations remain, and forget can be retried

    RunningUnrestored --> Running: registration retry succeeds and clears unrestored
    RunningUnrestored --> RunningUnrestored: forget refused because running
    RunningUnrestored --> Absent: unregister. The unrestored record is cleared too

    FlushedStored --> Running: restore at the next startup. Restarts from empty state
    FlushedStored --> Unrestored: restore at the next startup refuses the manifest. Claim and delegation reserved again
    FlushedStored --> Absent: unregister retry succeeds

    VolatileRunning --> Running: registration retry brings the manifest in line
    VolatileRunning --> Stored: daemon restart reads the manifest of the surviving version
    VolatileRunning --> Orphaned: daemon restart sees no manifest
    VolatileRunning --> Absent: unregister. Flush succeeds
```

The non-obvious states are as follows.

- "Running, persist not established" is a plugin running with a persist failure after publish.
  The instance, claim and state exist in this run, but the store's manifest is absent, the old
  version, or a new version whose durability is not established, and what a restart sees depends
  on the stage of the failure.
- "Pinned state without claim reservation" is the outcome when that restart saw no manifest. Only
  the pinned state remains, and no claim is reserved, so routes with that codepoint flow to the
  built-in applier. The persist failure row of the invariant table is the remedy.
- "Flushed, manifest remains" is the state after the unregister flush succeeded, only the store
  deletion failed, and it was before the manifest unlink. A plugin that was running stays in the
  registry as dead, and a plugin that was unrestored stays unrestored. Either way, unregister can be
  retried. A restart redoes the restore with the remaining manifest, with the same result as in the
  unregister flush item above.
  If the failure was after the unlink, there is no manifest, so it is the same as not registered.

The double listing when a persist failure after publish happens during restore arises because the
instance keeps running while the restore side records every failure the same way. The actual harm
is limited to a confusing display, and forget refuses a running plugin.

## Local SIDs and daemon restart

With `settings.cplane_plugins.enabled: true`, the store's `local-sids/state.json` holds the plugin
name, SID name, address, locator definition and function, slot, aux bytes and DecapVRF.
`local-sids.version` is the marker that the inventory has been introduced.
Updating a plugin's manifest or WASM does not replace this inventory.

Before downgrading to a version of `vinberod` that predates `CSIDFlavorNext`, remove all local SIDs
that plugins declared with that flavor. The older version refuses to start if any record in
`local-sids/state.json` still contains `csid_flavor`.

With the same plugin name, SID name and locator address structure, the same SID is returned after a
daemon restart. The allocation is kept even with `pin_maps` disabled. A locator whose prefix, block /
node / function / argument lengths or behavior changed is refused. Changing the auto-allocation range
is allowed, and existing functions stay reserved even if they fall outside the range.

At startup, the inventory is read and addresses are reserved before the config's locators and the
exporter. Unregistered locators are never created automatically; when one is later registered with the
same definition, the reserved functions are allocated first. An ordinary SID release cannot return
these reservations. A forced locator deletion removes the locator itself but keeps the reservations
pending, so that it can be registered again with the same definition.
Reservations are protected even with BGP disabled, but in that run plugins are not started and SIDs
are not recreated.

The inventory is a record of allocations, not a record of successful map updates. SIDs right after a
restart are treated as unconfirmed and are not used to advertise routes until the plugin declares them
again. If the re-declaration matches the inventory record and the pinned map also has the entry as
declared (same owner and prefix, same slot with no flavor, an aux allocated by this host with the same
content, or no aux if the declaration needs none), the entry is taken over without being deleted, and
only the decap grant is written. The grant map is not pinned, so it is empty after a restart. A
re-declaration that changes the locator, argument length, CSID flavor or decap VRF of a SID whose pinned entry is
as recorded is a handover ([The data plane boundary and aux](#the-data-plane-boundary-and-aux)). In
other cases where they do not match, the dispatch is removed and recreated, with a brief forwarding
outage in between. When
reading the map, resolving the VRF or writing the grant fails, nothing is deleted, the declaration
fails, and the next retry takes over. This decision is the same regardless of the `pin_maps` and
`graceful_restart` settings. The aux index and VRF ifindex are not stored; they are recomputed from the
current entry and VRF.

The pinned entry is taken over only while it carries the identity the record resolves to now: its
identity row names the plugin, the SID name, the generation and the decap VRF as a VRF object (name
and vrf_id). A VRF deleted and made again under the same name while the daemon was down is another VRF,
and an identity recorded as unknown names no one. Such a SID is not taken over, rewritten in place or
installed again at its address, where packets peers still send on stale routes for the old VRF would be
decapped into the new one. Its name moves to a new generation's address, as in a handover, and the
plugin is told the new address in a LOCAL_SID event; the old entry is removed, and held for its old
identity when `sid_hold_time_sec` is set. A draining SID whose VRF no longer resolves or whose identity
changed is not taken over either; it is removed once peers no longer hold routes from before the
restart. A SID that cannot be applied (its locator or VRF is gone) still fails the declaration, but the
other restored SIDs the declaration repeats unchanged are taken over regardless of name order, so they
keep forwarding with their grants while the plugin keeps declaring the failing one.

A plugin with an input policy takes over its restored local SIDs too, whether or not the store marks
it as having declared keyed groups ([Daemon restart and restored groups](#daemon-restart-and-restored-groups)).
Once restore gets as far as registration, its local SIDs within the new registration's scope stay
installed, and those it declares again with the same content are taken over in place and get their
decap grants back (the grant map is not pinned). Those outside the scope are deleted at once. Its advertisements and service entries are
deleted (except the EVPN entries kept with graceful restart), so the routes using its SIDs are
advertised again only by its declarations after the replay. Its headend entries are kept as restored
groups only with the mark. A restored SID that a declaration of the plugin leaves out is deleted by
that declaration, and one the plugin never declares is deleted once the hold after settlement
is over: 5 seconds, or T_stale when longer. A plugin whose restore failed before registration
keeps its state without deleting it and does not advertise routes.

The daemon restores plugins before adding BGP neighbors and waits at most 5 seconds until every plugin
has applied its first declaration. This gets the VRF routes advertised with plugin SIDs into BGP before this
node's End-of-RIB. A plugin that fails to restore is logged and skipped, and startup continues even if
the wait runs out. If a locator or VRF is not registered, the declaration errors and the reservation is
kept.
Once the dependency is registered, the plugin's tick or next declaration retries.

With pinning enabled, `sid_function_owner_map` is also saved along with the dispatch. A leftover entry
without an owner record is removed and recreated only when it matches the exact /128, slot and flavor
of the restored inventory. Entries of another owner and ownerless entries with different content are
not changed. When another owner's entry (an operator's SID created with `trigger_prefix` while the
recorded entry was gone) sits at a recorded address, the plugin's declaration moves that name to a new
generation's address, and removing the name or unregistering the plugin drops the record; both leave
that entry as it is. A held address at a recorded prefix counts as removed whoever it is held for. A new allocation that collides with an existing entry is refused before the inventory is
written.

An allocation is put into the map only after the inventory's atomic write and the file / directory
fsync succeed, and the address is returned to the guest only after the map and grant are created. If
saving or installing fails, no success is reported, and the reservation is kept and retried. A
declaration that changes only the aux or slot of a SID whose apply was confirmed in this run does not
withdraw the referring advertisements; it saves the record and then, if the same owner's entry remains,
rewrites it in place. If the entry or the owner record is missing, it falls back to removal and
recreation ([Changing the aux and slot of a live SID](#changing-the-aux-and-slot-of-a-live-sid)).
For any other content change, the host hands the name over to a new address with the store enabled
([The data plane boundary and aux](#the-data-plane-boundary-and-aux)); with the store disabled it
withdraws the referring advertisements, removes the old dispatch and applies the new declaration, and
refuses a change of the decap VRF. Even on a failure partway through a change, the allocation is not returned.

Deletion goes in this order: withdraw the referring advertisements, remove the dispatch and grant, save
and sync the deletion from the inventory, release the allocator reservation. On a failure partway,
tracking is kept. On an fsync failure after the rename, the new version may be visible, so the failure
is not treated as unwritten and the address is not returned.
If a declaration with the same content has already been applied in this run, neither the map is rewritten
nor the inventory saved.

An old store without the inventory and marker is migrated to an empty inventory. If initialization
stopped before the marker was saved, it resumes initialization when there is no snapshot, and keeps the
content of an existing snapshot if there is one. SID names are never guessed from old entries to restore
them. Unknown entries whose recorded owner matches are swept at the first declaration, but entries whose
owner record was also lost before the inventory was introduced cannot be deleted automatically.
After the inventory's introduction, a missing or corrupt inventory, an unknown version, or duplicate or
inconsistent allocations make the daemon refuse to start. Starting with an empty one would let other
allocator users take SIDs that are in use. Recover the store from a backup and restart. Deleting the whole
store or disabling persistence is outside what allocation preservation covers. Configurations where
several daemons share the same store are not supported.

With the store disabled, SID names are kept only in memory, and address stability is limited to a single
daemon run. With or without persistence, the data plane half's program has to be registered separately.

## Quotas and limits

A quota bounds the state one plugin may hold and a limit bounds the resources it may use. Both are
per plugin, a zero field takes the default, a negative quota means no bound (except
`max_observed_keys`, which stays at 1,024), and a negative limit takes the default. The host refuses a declaration that would exceed a quota and reports the refusal;
it does not evict what is already there.

| setting | default | bounds |
|---|---|---|
| `quotas.max_map_entries` | 131072 | entries declared across the plugin's private XDP maps |
| `quotas.max_publications` | 1024 | key and value pairs in the plugin's published set |
| `quotas.max_sr_policy_candidates` | 256 | SR Policy candidates across its colors and endpoints |
| `quotas.max_headend_entries` | 4096 | headend entries of both families, with MUP uplinks, EVPN peers and MACs |
| `quotas.max_ecmp_groups` | 256 | distinct path sets the plugin declares |
| `quotas.max_probe_targets` | 256 | probe destinations |
| `quotas.max_advertised_routes` | 4096 | routes the plugin originates |
| `quotas.max_local_sids` | 256 | SIDs from a locator, those draining included |
| `quotas.max_observed_keys` | 1024 | observed link, route and peer keys; this one can only be lowered |
| `limits.max_module_bytes` | 16 MiB | the size of a module the daemon loads |
| `limits.max_memory_pages` | 1024 pages (64 MiB) | the guest's linear memory |
| `limits.call_timeout_ms` | 2000 | one call into the guest |
| `limits.max_buffer_bytes` | 4 MiB | one event batch or reply across the boundary |

Some limits are not settings. One declaration holds 4,096 to 131,072 entries and is bounded in
decoded size as described in [the registration as seen by a plugin](#the-registration-as-seen-by-a-plugin).
All plugins together can hold 1,024 ECMP groups on the node, including groups pending removal.
One publication topic holds 65,536 keys even with a higher quota, and an SR Policy set holds at most
1,024 candidates, restored ones included. Entries kept only for graceful restart are exempt from
`quotas.max_headend_entries`. The input policy has its own bounds
([Limits of the input policy](#limits-of-the-input-policy)).

## Known limitations

The full apply of [Incremental headend apply](#incremental-headend-apply) is where a drift
between leases or the record and the entries is
caught, so it has not been removed; in exchange, entries changed outside the host remain until the
next one. Its interval can be changed with the reconciler's `SetFullApplyInterval`, but it is not a
daemon setting. Even incrementally the host decodes every entry and checks scope, normalization,
quota and leases, so a declaration costs CPU in proportion to its size; only the syscalls to BPF
maps are skipped.

A full apply takes time proportional to the map size. Reconciles are serialized across plugins
by applyMu. The time a plugin's commit waits for applyMu, while another plugin's reconcile or
the host's own repair holds it, is not counted in the plugin's call budget, so a slow neighbor
does not cost it its instance. What bounds that wait is the reconcile holding the lock: the
host's work on one declaration, bounded by the entry limits of a transaction and the size of the
maps it scans, not the waiting plugin's `call_timeout_ms`. A call can therefore last longer in
wall time than `call_timeout_ms`. The budget still counts the guest's own code and the host's
work on the plugin's own declaration, including its own full apply, so with large maps raise the
call budget to a value matching the map's scale. Without the pause, a plugin whose budget a
host wait used up lost its instance, and an instance lost this way does not preserve forwarding
under an input policy. As after a recoverable trap, the host deletes outputs that name no sources
and, under `STRICT`, groups too. SR Policies survive because the registration retains its declaration. The budget counts only the wait
for applyMu: a reconcile that waits on another lock inside it, such as the headend writer the
built-in appliers share, still counts that wait. A commit whose budget had ended by the time
applyMu was free (its time ran out just as the wait began) applies nothing itself and is not held
for retry: the call is a timeout, and the instance is recreated.

A binding's `MaxPrefixes` counts plugin advertisements and auto-advertise advertisements
separately. The exporter's route count lives in `pkg/bgp/export` and is not visible from here,
so a VRF where both run can hold up to each limit.

MUP and SR Policy advertises have no producer name. Their writers are two RPC services each, and
those refuse each other's routes themselves. EVPN has two writers in the session, the
auto-advertise exporters and operator RPCs, and both write their EVPN routes through views with
their producer names, so neither replaces or withdraws the other's route.

The conformance harness checks only the part of scope that can be decided without a daemon.
Whether a prefix is inside a locator and whether a VRF has a binding depend on daemon state, so
the harness does not decide them. The harness is given scope in the same string form as the
operator's, through `ParseScope`. Scopes the daemon refuses (4-in-6 prefixes, out-of-range slots)
are refused by the harness too, which keeps the harness from being looser than the daemon. A
harness given a scope also matches advertisement behaviors against claims.

The check of an advertisement's behavior is a match between codepoint and claim, not a match
against what the data plane actually runs for each SID. A local SID declaration has a locator,
slot, aux and decap VRF but no codepoint, and the built-ins the plugin's program tail calls are
not visible to the host. So a claimed codepoint can be attached to any SID that plugin allocated.
The family default can also be attached to a SID that has no decap VRF grant and cannot be passed
to built-in decap. Binding SIDs to codepoints would require the local SID declaration to carry
the codepoint that SID implements.

With the cplane store enabled, the local SID inventory is restored before the guest starts and is
also visible to the restore-time scope prune. The prune deletes only SIDs that lost permission,
and taking over or recreating the remaining SIDs waits for the plugin's re-declaration. The
advertisement set is lost with the session, so it is rebuilt from the plugin's declarations. With
the store disabled, or for SIDs from before the inventory was introduced, names cannot be
restored, and only entries that can be identified from the recorded owner are swept.

Where each surface is tracked, and where it is visible to prunes and flushes:

| surface | where tracked | prune right after restore | prune on re-registration | flush on unregister |
|---|---|---|---|---|
| headend | BPF map. The reconciler records the set from the previous apply per owner and scans fully on a full apply | Entries with an owner record are visible | Visible | Visible. Deleted after advertisements and before local SIDs; failed entries and their leases remain |
| local SID | The cplane store's inventory and the live set restored from it | Visible with the store enabled. Only deletion targets are removed | Visible | Can be deleted from the inventory even before re-declaration. Reservations are released after the map removal and the inventory update complete |
| advertisement | In-memory live set. Wire ownership is tracked by the gobgp session's producer | Not visible. Empty right after a restart, and the wire side is gone with the session | Visible | Visible. Withdrawn first |
| behavior claim | The demux's claim registry. Withdraw decisions also use the per-path ledger | Not subject to prune. Reserved at startup from the manifest before the demux starts | Not subject to prune. An upgrade takes the union with the old set before instantiate and replaces it with the new set before subscribing | Not subject to flush. Released after a successful flush |
| lease | In-memory lease table. The per-entry owner map is the final enforcement | Visible from the headend owner scan; the local SID and advertisement parts are not | Visible together with owner state, and shrinks with the prune | Removed together with owner state. Leases of entries that could not be deleted remain |

For a plugin with a local SID inventory, `unregister` can delete the owner's state even if its
WASM cannot be loaded. `forget` is refused while the inventory remains.
Collisions with another owner's entries and map operation failures remain as errors, and the
claims and reservations are kept. Confirm the correct owner of the colliding entry, resolve it,
and retry `unregister`.

`forget` of an unrestored plugin without an inventory returns its claims, delegations,
registration and slot / locator scope reservations, and leaves the map state. Old SIDs whose
names cannot be restored and leftover headend state cannot be deleted by this operation. If a
slot referred to by a leftover entry is given to another program, that program reads the old aux
bytes as its new layout, so do not reuse that slot and locator. A forced cleanup of state without an
inventory is not implemented.

The control plane half and the data plane half are not tied together by any mechanism. There is
no check that they belong to the same plugin, no readiness check that a program is loaded in the
slot, and no enforced upgrade order. The assumption is the operator's installation order: register
the data plane half in a slot, then register the control plane half with that slot in its scope.
In reverse order, or when only one half is updated, there is a period where SID allocation and
advertisement succeed but the slot has no receiver, and traffic is dropped. Slot exclusivity in
scope prevents mix-ups with another plugin, not a version skew between two halves of the same
name. A mechanism tying identity and readiness together is future work.

## ABI

What crosses the boundary is byte buffers in linear memory, with protobuf carrying the
structure (`proto/vinbero/v1/cplane_plugin.proto`). Buffers are owned by the guest; the
host has the guest's alloc reserve space before it writes. After a call returns, the host
holds no reference to guest memory, because linear memory can move when it grows.
The host calls the guest's `free` for the input buffer it wrote, after the call returns,
and for the status buffer `handle_events` returned, after it has copied it. The guest must
not free either: a second `free` of one region makes an allocator with a free list hand
out the same address twice. After a call that failed (a trap, an exit, a timeout or a cancelled caller), the
host calls nothing in the guest again, `free` included, and the instance is failed.

What the guest exports:

| export | meaning |
|---|---|
| `vinbero_abi_version() -> i32` | Supported ABI version. A mismatch is refused at registration |
| `vinbero_guest_features() -> i64` | Optional guest feature bitmap |
| `alloc(size) -> ptr` | Reserves a region for the host to write |
| `free(ptr, size)` | Frees a region |
| `configure(ptr, len) -> i32` | Receives the operator configuration. Optional |
| `handle_events(ptr, len) -> i64` | Processes an event batch. Returns the status as (ptr, len) |
| `on_tick(now_ns)` | Periodic call. Optional |
| `_initialize()` | Reactor initializer. Used by the language runtime |

What the host provides. All are imported from the `vinbero` module.

| host function | meaning |
|---|---|
| `log(level, ptr, len)` | Writes to the daemon log |
| `now_monotonic() -> i64` | Monotonically increasing ns on the same clock as `on_tick` |
| `input_features() -> i64` | Bitmap of the input formats the host can pass and the features the host supports (such as headend VRF) |
| `grants(ptr, cap) -> i32` | Writes the registration (`PluginGrants`) into the guest's buffer and returns its length |
| `query(ptr, len, out, cap) -> i64` | Reads a page of host state and returns its encoded length |
| `apply_begin(kind) -> i64` | Opens a desired-set transaction (headend v4/v6, advertise, local SID, composition, groups, SR Policy, MAP) |
| `apply_put(gen, ptr, len) -> i32` | Stacks a declaration chunk |
| `apply_commit(gen) -> i32` | Applies the difference |
| `apply_abort(gen)` | Discards the transaction |

`apply_commit` returns 0 on success, including when the host stages a declaration for publication.
A GROUPS commit also returns 0 when the host accepts it with individual groups pending or skips
an oversized group. Check the output status for those failures. A rejected commit returns 1 to 3
(2 for an ownership or quota conflict). It returns 4 when it accepted an
ADVERTISE or COMPOSITION declaration and the host still has to retry forwarding, advertise a
route or finish a withdrawal
([How the host accepts an ADVERTISE declaration](#how-the-host-accepts-an-advertise-declaration)).
An SDK that does not know 4 takes it for a failure and declares again; applying the same
declaration again does not change the wire.

`log` and `now_monotonic` are holes that break determinism on purpose. The sandbox has
neither stdout nor a filesystem, so without log a plugin author has no way to investigate.
Without a clock, liveness logic cannot be written. A query also depends on when the guest reads the live state.

A `log` line holds at most 4096 bytes, and lines past 64 a second are dropped, with one line the
next second giving the number dropped. The warnings for an `apply_begin`, `apply_put` or
`apply_commit` the host refused are written per kind for the first refusal and whenever the error
changes; while the same error repeats it is counted and written at most once a minute with that count
(`repeated`); the line of a changed error carries the number of failures not written since the line before (`unlogged_before`). Errors that differ only in their numbers (a transaction id, a count) are the same error. A line for a changed error counts against the same limit as `log`, and a string the
plugin chose is cut at 512 bytes where the host quotes it.

In the daemon, `on_tick` and `now_monotonic` share the same clock from startup, and
recreating an instance does not move its origin. In the harness, the time advanced with
`Tick(elapsed)` is also read by the host function, and it carries over across a restart.

### Tracking outstanding declarations

A plugin can find out which route is waiting after a commit returns 4, and whether a later retry succeeds.
The host sends changes on the `self` topic as `PLUGIN_EVENT_KIND_OBSERVATION` events.
For example, if the binding for `vpn-a` disappears, the plugin receives `WAITING` with reason `BINDING` for `advertise/vpnv4/vpn-a/10.7.0.0/24`.
When the route goes back on the wire, the host sends the same key with `removed = true` and an empty value.
Removing a declaration also clears its status once any outstanding withdrawal succeeds.

Rebuilding a Go plugin leaves its event stream unchanged until it sets `Observe`.
For WASM, register `guest.Handlers.Observe` with a function of type `func([]cplane.Event)` in `init`.
For native plugins, implement `Observe([]cplane.Event)` on the controller.
Only `Observe` receives observations and their replay markers.
The WASM `Events` callback and native `Update` method keep receiving the original inputs.

The host calls `vinbero_guest_features() -> i64` after the WASM reactor's `_initialize`.
The Go SDK returns the `OBSERVATION` bit (1024) only when `Observe` is set.
A plugin that implements the ABI directly can return this bit from the same optional export.
The host reports the same bit in `input_features`.
Without an explicit observation grant, ABI 1 still works if either side lacks the bit. In that case the guest receives no observations.
The `self` topic requires no extra capability or operator setting.

Read `PluginEvent.observation` as a `PluginObservation`.
On `self`, use the entire `key` as the identity and decode a present `value` as `PluginItemStatus`.
Route keys start with `advertise/` or `composition/` and include the family, VRF and prefix or opaque key.
Changing a binding's RD preserves the key.
For a problem affecting a declaration as a whole, the key is just the kind, such as `local_sid`, `headend_v4`, `headend_v6`, `groups`, `advertise` or `composition`.
Branch on `state` and `reason` and log `text`.
The table omits the enum prefixes `STATE_` and `REASON_`.

| State | Reason | What happened |
|---|---|---|
| WAITING | BINDING | The host cannot resolve the VRF binding. |
| WAITING | LOCATOR | The locator is unavailable. |
| WAITING | SID | The local SID or its required layout is unavailable. |
| WAITING | LEASE | Another owner holds the route key. |
| WAITING | FORWARDING | The composition needs its forwarding entries in place first. |
| WAITING | HOLD | Another transaction delays the update. |
| WAITING | UNPROBED | The paths are installed with probing disabled. |
| WAITING | CAPACITY | The plugin ECMP group pool, SR Policy pool or SR Policy map is full. |
| FAILED | NOT_INSTALLABLE | The SR Policy write or removal failed. |
| FAILED | ENCODING | The host cannot encode the resolved route. |
| FAILED | ADVERTISE | BGP refused the advertisement. |
| FAILED | WITHDRAW | BGP refused the withdrawal, possibly under the previous RD. |
| FAILED | APPLY | The host could not apply the declaration or finish its cleanup. |
| SUPPRESSED | VRF_CAP | The binding's route limit excluded this route. |
| SUPPRESSED | SHARED_KEY | Another VRF won the same wire key. |
| SUPPRESSED | GROUP_SIZE | A group exceeded the size limit. |

The worker delivers these batches separately from BGP.
Each instance receives the current outstanding items between `START_OF_REPLAY` and `END_OF_REPLAY`, including any suppressed routes it inherited.
Both markers carry the topic in `observation.topic` and `replay_source` (here, `"self"`).
Input stream markers leave `observation` unset, so a guest can distinguish the two without knowing the topic names.
Clear only the self table at the start and wait for the matching end before using the whole table.
The host keeps the latest change per key, so a retry with the same outcome produces no event and intermediate states may disappear.
More than 256 distinct pending changes trigger a fresh self replay without dropping BGP input.
The host reserves room for the largest sequence number.
If a replay marker cannot fit with that number, the host logs the problem and skips observations for the instance so the guest never waits for a missing end marker.
If a single event would exceed the guest buffer limit, the host omits the text and sends the state and reason. It logs and skips an event that still cannot fit.

## Shared implementation for WASM and native

The policy is that every Go control plane plugin provided in this repository keeps its logic for WASM and native in one Go package.
Route decoding, retention, selection, composition, and desired set generation and retries are shared, and the SDK's codecs, views, resolvers and builders are used from both backends.
The logic does not depend on `guest` or wazero; output to the host and logging are passed in from the adapter.
When adding native support to a new plugin, call this shared package from both as well.

Target-specific entry points, host function wiring and runtime control live in the adapter.
When optimizations such as memory allocation or buffer reuse are chosen per target, the shared logic stays, and the choice is made with build tags or small target-specific implementations.
Route acceptance, forwarding settings, error decisions and the ownership contract do not change with the build choice.
The capability, scope and owner checks the host performs are shared too, and are not skipped by an optimization choice.
WASM's memory limits and forced termination, and native's in-process execution and cooperative cancellation, are treated as properties of each runtime.

For a plugin that provides both backends, the same configuration and event sequence are given to both, and the result status and output transactions are checked to match.
Replays, withdraws and retries after a failed apply are covered too, and performance comparisons record the source revision, build choice and input.
When switching an optimization, output equality is also confirmed, and performance is measured per backend.

Currently, the MUP writing and observing profiles call `sdk/go/cplane/mupcontroller` from the WASM example and from `pkg/cplane/native`.
The custom behavior calls `sdk/go/cplane/customcontroller`, and the BGP observer calls `sdk/go/cplane/bgpobserver`, in the same way.
Their native implementation IDs are `custom-behavior` and `bgp-observer`, with version `1`.

The dedicated JSON-configured example is `custom-cdplane-behavior` (version `1`).
The same shared adapter interprets the configuration for both Native and WASM.
The meaning of the configuration and the encoding of aux for the Dplane live on the plugin side, and the host passes the configuration bytes through unchanged.
For the procedure, see the [dedicated Cplane and Dplane example](../../../examples/custom-cdplane-behavior/README.md).
The custom behavior reads the same JSON `routing` object as `custom-cdplane-behavior`, and decides from the registration (grants) only the values whose key is absent.
If a key is present, even a value such as `"slot": 0` is validated as is.
If the headend scope has only IPv6 prefixes, it accepts no IPv4 routes at all, logs one line saying so, and starts.
The observer does not interpret configuration and checks the BGPPath feature; MUP and EVPN decode the context input envelope.
The custom behavior, registered without an input policy, receives the JSON configuration as is; registered with an input policy, it decodes the envelope and reads the payload as the same JSON configuration.
With an input policy, the host accepts forwarding declarations only as composition and per-group declarations.
So by default the custom behavior declares its headend set as a composition, placing each entry in the input context that the host lists first among those held by the path chosen for that prefix.
With `routing.headend_groups`, it declares one group per prefix. The key is the prefix, and the chosen path's source handle is written as the source. When routes change, it declares only the groups for the prefixes that changed, so the cost of one declaration does not depend on the number of routes. Only the host's full apply, every 30 seconds, rewrites all entries. It declares nothing in the middle of a replay, declares every prefix that has entries at the end of the replay, and states explicitly in the last commit that the declaration is complete. One commit holds up to 1,024 groups. The set of changed prefixes is emptied before the declaration, and the plugin does not declare again what the host did not receive. The host replays the input, and the declaration at the end of that replay takes its place.
The revision increases with each declaration within an instance and does not go back across replays.
The host lends an encap source to neither composition nor groups, so `routing.headend_source` is required.
Advertisements with an input policy are not supported, so a configuration that advertises is refused at registration.
To advertise, register without an input policy.
It still allocates local SIDs.
When input becomes incomplete, the host also releases the local SIDs, so they are declared again on every replay.
A context only points at a permitted context and does not change an entry's content, so when a path's context changes, only the context of the next declaration changes.
With two registrations whose policies both permit routes for the same prefix, both declare that prefix.
The one that declares later is refused as another owner's declaration, as without an input policy.
While input is incomplete, the host does not let declarations be opened.
The custom behavior logs that only once, and declares again when the next replay completes, not on every event or tick.
A composition refused for any other reason is logged and declared again the next time routes change.
BGPPath is encoded with the GoBGP packet codec fixed by the host (`gobgp-v4.11.0-mup-draft01/binary-v1`).
The SDK's `DecodeInputConfig` refuses an envelope whose codec differs from its own, so a plugin built with another version of the SDK fails in `Configure`.
In that case, rebuild the plugin with the same SDK version as the host's Vinbero and the same GoBGP replace.
Strict JSON decoding is provided in common by the SDK's `jsonconfig`, with the same result on both backends.

## Writing a plugin

The Go [cplane SDK](../../../sdk/go/cplane/README.md) provides WASM entry points, protobuf
exchange, and typed headend / advertise / local SID declarations.
`RouteView` keeps BGP prefix routes by family / RD / masked prefix / peer / Path ID, and during a
replay holds declarations across batches and ticks. A host with an input policy withdraws a path
that lost its last context using only the BGP path identifier, with neither prefix nor RD, so
`RouteView` also remembers that identifier per path to delete it. Completion of an empty replay is
applied too, and the unapplied state is kept until an apply succeeds. The plugin decides the route
acceptance conditions and how the SID list is built. MUP route retention is out of scope. EVPN
entries are kept across a daemon restart by the host
([Daemon restart and restored groups](#daemon-restart-and-restored-groups)).

The example is in `sdk/examples/cplane-custom-behavior`. It builds its headend from the SDK's
`RouteView`, and without an input policy it retries on tick after a failed apply. The SDK's codec
does not use reflection, and its compatibility with the generated protobuf types the daemon uses is
tested.
The registration is read with `guest.Grants()`, and the configuration is decoded as JSON with `jsonconfig`.
`jsonconfig` requires `schema_version` and, at every level (inside arrays and map values too),
refuses unknown keys, keys whose case does not match the json name, duplicate keys in the same
object, `null`, and multiple JSON values. It also refuses more elements than a fixed-length Go array
holds.
It uses `encoding/json`, so it is a package separate from the base SDK.

A harness for trying a plugin without a daemon is in `sdk/go/cplaneharness`.
It runs the same runtime as the daemon and swaps only the capability surface for recording.
It provides the flows a plugin must survive in production, such as replay, restart and commit
refusal, as methods.

The standard Go WASI reactor is the default. Go 1.24 and later support it, and the committed example
can be built with `make cplane-example`. This target sets the Go version in `go.mod`
(currently 1.25.5) through `GOTOOLCHAIN`, keeping CI and artifacts aligned.
mise's Go 1.27.3 is used for ordinary daemon builds and tests.

```sh
GOTOOLCHAIN=go1.25.5 GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -trimpath \
    -buildvcs=false -ldflags="-s -w" -o plugin.wasm .
```

wazero initializes the Go runtime and packages through `_initialize` before calling SDK callbacks.
The standard Go GC and the standard library available on WASI can be used. `time.Now` is the real
clock; the SDK's `NowMonotonic` and tick are the plugin clock the host passes. The guest runs only
while the host is calling it, and periodic work uses tick. Goroutines that use a callback's data must
finish within the callback. The call timeout applies during sleep too.
Other goroutines run only when the goroutine handling the call blocks or yields.
So the adapter yields to the scheduler once before `configure`, `handle_events` and `on_tick` return.
Even for a plugin whose callbacks never block, this lets the GC's background mark workers and sweeper
finish collecting. Without the yield, a GC started in the middle of a call may never finish, and the
heap can grow up to the memory limit with every call.

The default memory limit is 64 MiB and the call timeout is 2 seconds. The harness runs advertise /
withdraw 50,000 times under a 16 MiB limit and confirms that GC reclaims memory. The default
limit corresponds to the memory of 8,192 sessions in the MUP composition controller (holding that many
also requires raising the input policy's `max_paths` and the headend quota; see
[configuration.md](configuration.md#settingscplane_plugins) for guidance). For a plugin that holds more
routes than that, raise the limit with the daemon's `settings.cplane_plugins.limits.max_memory_pages`
before registering ([configuration.md](configuration.md#settingscplane_plugins) has guidance).
The amount needed can be checked with the harness's `MemoryStats` and with `MEM_PAGES` in `stats` while running.

When a small artifact is needed, `make cplane-example-tinygo` builds a TinyGo 0.43.0 version,
`plugin.tinygo.wasm`. It does not replace the default Go artifact.
The `wasm-unknown` target is given `-gc=conservative` to avoid the default collector, which does not
collect. Detailed flags and the callback contract are in the [SDK README](../../../sdk/go/cplane/README.md).
Both compilers use ABI 1.

## MUP and EVPN forwarding and what stays in the daemon

MUP uplinks and EVPN bridge-domain forwarding can be declared as part of a composition
(capabilities `mup` and `evpn`). The MUP uplink map has an owner map, and a reconcile rewrites only
entries of its own owner. What a plugin can declare in EVPN is the per-MAC forwarding destination and
the flood peers in the input context's bridge-domain (`PluginEvpnForward`). DF election, split-horizon
and ESI decisions stay in the daemon and cannot be declared from a plugin. Replacing decision logic such
as DF election itself is a non-goal of this design.

## Development workflow

Changes go to main through ordinary pull requests. The next candidates are:

- A Rust SDK shim.
- Tracking of local SIDs from before the inventory was introduced, and of advertisements across restarts.
- A reconcile at startup that checks the decap-grant map against the kernel and prunes stale grants
  (see the data plane boundary section).
- Tying together the identity and readiness of the control plane half and the data plane half
  (see the known limitations section).
- A forced cleanup for old state without an inventory
  (see the known limitations section).
- Resolving the double listing where a persist failure during restore puts a plugin in both running and
  unrestored (see the lifecycle section).

## References

- data plane plugin SDK: `docs/design/en/plugin-sdk.md`
- Default persistence model: `docs/design/en/persistence.md`
