# Control plane plugin

This mechanism extends Vinbero's control plane by loading a WASM module into the running daemon.
You can add or update route selection and composition logic without rebuilding or restarting the daemon.
A data plane plugin extends packet processing with eBPF; a control plane plugin declares forwarding state, local SIDs, and route advertisements from BGP events.
Registration validates the ABI and permissions, and the host restricts WASM output to the granted capabilities and scope.
The eBPF side assumes a semi-trusted artifact reviewed by the operator, and static checks are best-effort; see [The data plane boundary and aux](#the-data-plane-boundary-and-aux) for how that boundary works.

You can also link the same Go controller statically into the daemon and run it on the native backend.
Omitting `--wasm` in the CLI selects native, though adding a new native implementation requires rebuilding the daemon.
WASM and native share the core logic while keeping runtime loading available for WASM.
For first-time loading steps, see the [SDK observer walkthrough](../../../sdk/README.md#load-a-wasm-observer); for backend selection, see [Operation](#operation).

## What it is for

The goal is for an operator to bring a custom SRv6 endpoint behavior and make it work across the network using plugins alone.

1. Implement forwarding as a data plane plugin in an endpoint slot using the existing plugin SDK.
2. Have the control plane plugin claim that behavior codepoint.
3. Request a local SID from the plugin. The host allocates an address from a locator, writes a dispatch entry pointing to the plugin's slot, and returns the address in an event. The plugin chooses the name and the host chooses the value. Re-declaring the same name from the same locator after a restart or same-name upgrade returns the same address; changing the locator assigns a new address. With the plugin store enabled, if applying a later name in the same declaration fails, the host still notifies the plugin about addresses whose dispatch entries were already written. For how refused queue notifications are retried, see [Route delivery](#route-delivery); for persistence across daemon restarts, see [Local SIDs and daemon restart](#local-sids-and-daemon-restart).
4. Advertise the allocated SID with the plugin's codepoint in the SID TLV.
5. On the remote node, have the plugin receiving that route declare headend state.
6. The [behavior claim](#behavior-claims) keeps that VPN prefix out of the built-in applier in the affected VRFs.

With those six steps, both nodes communicate using a behavior unknown to Vinbero and BGP. A worked example lives in `sdk/examples/cplane-custom-behavior`.

Between two nodes, PE A advertises the behavior, and the plugin on PE B receives the route as an event and declares the headend for traffic back to A. Any other plugin subscribing to the route receives it too.

```mermaid
sequenceDiagram
    participant A as PE A
    participant B as PE B
    A->>B: VPN · SID + 0x8001
    B->>A: IPv6 · fd00:2::4
```

The BGP UPDATE between PEs carries codepoint `0x8001`, while endpoint slot 32 is local to node A. Suppose the host allocates `fd00:2::4` and the operator registers `my_counter` in slot 32.

![On PE A the SID fd00:2::4 selects action 32, which calls my_counter in endpoint slot 32.](plugin-slot.svg)

The host writes the program FD to `sid_endpoint_progs[32]` and the SID's action to `sid_function_map`. When a packet arrives with an SRH, the data plane tail-calls using that action as the index. Here `my_counter` returns through `tailcall_epilogue()`. See [plugin registration](api_sequence.md#plugin-extensions) for slot ranges and the return contract.

No new AFI/SAFI is needed. An endpoint behavior is a 16-bit codepoint inside the SID TLV, so custom codepoints travel inside existing families such as vpnv4 and EVPN.

## Overview

`vinbero plugin cplane register` selects a backend and grants capabilities and scope. On the input side, the demux subscribes to GoBGP once, filters out locally originated routes, and fans updates out to the built-in applier and plugin queues according to claims.

Separately from BGP routes, `HostFeed` delivers state requested with `--observe`. Link and route state come from the kernel via netlink, and BGP peer state comes from the BGP session.

On the output side, WASM host functions and native adapters call the same host operations. The host verifies capabilities, scope, quotas, and lifecycle state before writing local SIDs to BPF maps or advertising routes through GoBGP.

Each plugin runs on the backend chosen at registration, with events flowing from its queue to its runtime. WASM runs the module uploaded at registration; native runs the implementation statically linked into the daemon. Authorization and forwarding-state reconciliation stay in the shared host layer.

For headends, the built-in applier and cplane manager share a single `pkg/headend.Reconciler` owned by the daemon. The plugin host checks capabilities and scope, while the shared layer handles prefix normalization, owner checks, and lease-to-map reconciliation. Plugins declare full desired sets, whereas the built-in applier makes single-key incremental updates. The demux handles claim-driven route delivery and removal of existing built-in state.

Side-effect-free functions in `pkg/bgp/apply/vpn_select.go` decide built-in VPN route acceptance and ECMP member selection. The applier checks import eligibility against current VRF bindings and passes the result to those functions. An UPDATE with a mismatched RT or empty SID withdraws the earlier path, and rejected paths are not retained in the candidate table. See [re-evaluation when bindings or locators change](srv6_bgp.md#re-evaluation-when-bindings-or-locators-change) for binding changes.

Candidates are tracked per RD, peer, and ADD-PATH ID. ECMP selects by SID, RD, peer, and numeric path ID, deduplicating identical SIDs and installing up to 8 paths. Retention caps are 4096 prefixes and 32 paths per prefix. Unselected candidates keep their SR Policy references so they can be promoted when a selected path is withdrawn. The applier manages group IDs, SR Policy references, probes, map writes, and install status. Plugin-specific selection rules belong in the plugin.

The forwarding key is `{VRF, address family, masked prefix}`. Declarations by different owners for the same forwarding key conflict even if RD, peer, or ADD-PATH ID differ. Different VRFs form distinct keys and do not conflict. The demux and built-in applier retain routes by received prefix string, and the headend reconciler normalizes prefixes at its write boundary.

Exclusion is per owner. Full declarations and incremental updates from the same owner are serialized, without making synchronous BGP callbacks wait on another owner's full scan. Cross-owner conflicts are rejected by the shared lease table. Operator RPCs bypass this lock and rely on BPF owner checks. Lease-less pinned and RPC entries are also checked for ownership before pruning, with final conflicts resolved at map write time.

## Grants at a glance

Registration specifies capabilities, scope, behavior claims, and other grants together. Rows whose first column is a capability show the value passed to `--capability`; each feature is detailed in its linked section.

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
| other grants | `--prefix-sid-sub-sub-tlv`, `--large-community-admin`, `--opaque-family`, `--tick-ms` | attach a sub-sub-TLV or a large community, originate an opaque family, receive ticks (the CLI warns when vinberod rounds a nonzero interval below 100 ms up to 100 ms) | `custom-bgp-opaque`, `cplane-anycast` | none |

## Operation

Specify `--wasm` to load new logic into a running daemon.
For example, you can add the observer module without modifying daemon code:

```sh
make cplane-bgp-observer
vinbero plugin cplane register --name route-audit \
    --wasm out/cplane-bgp-observer.wasm --family evpn
vinbero plugin cplane stats --name route-audit
vinbero plugin cplane unregister --name route-audit
```

This builds from the repository root and registers against a daemon configured with BGP peers and the EVPN family.
With no write capabilities granted, the plugin observes routes and logs them.
Registering a new module under the same name replaces the existing plugin.
Conditions for preserving state on a writing plugin are described in [Lifecycle](#lifecycle); hitless switching is not guaranteed in every case.

The default backend is native.
When `--wasm` is omitted, the native implementation ID defaults to `--name` and the version comes from the daemon catalog.
Use `--native <implementation ID>` to register under a different name, and `--native-version <version>` to pin a version.
For example, `vinbero plugin cplane register --name bgp-observer` starts the built-in observer.
Native plugins are enabled by default and can be disabled via `settings.cplane_plugins.native_enabled: false`.
Examples are not auto-started, and registration checks capabilities, scope, and claims just as for WASM.

For both backends, `--input-policy` points to a JSON file on the CLI host. If `read input policy` appears, check the file path and read permissions; the CLI has not sent the registration RPC yet.

The `--wasm` flag selects the WASM backend for `custom-behavior`, which is also available as a native plugin.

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

No `--config` is passed here. The plugin reads its registration and receives routes carrying claimed codepoint `0x8001` within `10.7.0.0/16`.
To allocate SIDs and advertise routes, pass the prefix and next hop in the JSON config; the locator, VRF, and slot come from registration. See the [custom behavior example](../../../sdk/examples/cplane-custom-behavior/README.md#configuration) for configuration details.

Older API clients that omit the backend and send a module are treated as WASM.
Stored registrations in the old format with an empty backend also restore as WASM; broken or unreadable modules never fall back to native.
New registrations record the chosen backend and, for native, the resolved ID, version, and identity.

A read-only plugin can omit capabilities. A WASM module importing `apply_*` or a native writer needs a write capability.
`stats` shows scope for registered plugins in a separate block. It lists plugins that failed to restore separately, with their claims and pinned state still held.

Use `vinbero plugin cplane forget --name <plugin>` to discard an unrestored registration.
`forget` refuses a plugin with bound private XDP maps, installed SR Policies, MUP or EVPN forwarding inventory, plugin ECMP groups, or live or draining local SIDs.
By default it also refuses a plugin that still owns IPv4 or IPv6 headends in any VRF, including single-path entries.
Use `unregister` to clean up forwarding state.

If `unregister` cannot remove the headends, `vinbero plugin cplane forget --name <plugin> --force` releases the claims and delegations but leaves the headends and their owner records in the maps.
The entries can still forward traffic. vinberod logs a warning if it finds an owner record or cannot read the headend owner maps.
Only the headend check can be overridden. A running plugin or any other tracked forwarding state still prevents removal.

`MEM_PAGES` in `stats` reports a WASM plugin's linear memory as `current/peak/limit` in 64 KiB pages, matching RPC fields `memory_pages`, `memory_peak_pages`, and `memory_max_pages`.
After each guest call returns, including traps and timeouts, the host records the memory size. Because linear memory never shrinks, the current value is the running instance's high-water mark. The peak spans restarted instances within the same registration, preserving the footprint of an instance that crashed out of memory; re-registering under the same name resets it to 0. The limit is the smaller of the host's `max_memory_pages` and the module's declared maximum. Allocations past the limit fail, causing a standard Go guest to trap with out of memory. Native plugins have no limit and display `-`.

`FAMILIES` in `stats` shows subscribed families, or `all` when omitted; the RPC `families` field is an empty array when omitted. Duplicate family entries are deduplicated.

`DELIVERY_IDLE` (RPC `delivery_idle`) stays false until accepted events and replay completion barriers are processed, with no pending snapshots, queued deliveries, or snapshot debt. Dead plugins report false. Because this reflects delivery state only at read time, later events, running ticks, or declarations awaiting retry may still exist. Check `snapshots`, health, `pending_declarations`, and the target forwarding state as well to verify initialization.

Behaviors accept decimal or `0x`-prefixed hex. RFC 8986 assigns codepoints in hex, so writing `0x0013` as decimal `13` claims a different behavior.

## Behavior claims

A plugin declares its claimed codepoints at registration. Routes carrying a claimed codepoint are not delivered to the built-in applier.

- Claims are all-or-nothing; a failed registration never leaves partial claims held.
- Collisions are rejected at registration rather than at delivery.
- Codepoint 0 means no behavior and cannot be claimed.
- Standardized codepoints cannot be claimed. The receiver builds entries from the service SID without inspecting the codepoint, so behaviors Vinbero does not originate such as End.DT46 and End.DX4 work today; allowing claims on standard codepoints would divert ordinary L3VPN routes away from the built-in applier. Standard codepoints belong to Vinbero, and plugins use unassigned codepoints.
- Choose plugin codepoints from the IANA Private Use range `0x8000` to `0x87FF`; this document and the examples use `0x8001`. Ranges `0x8800` to `0xFFFE` (IANA Reserved) and `0xFFFF` (Opaque) are outside Private Use, though registration accepts them because the claim check uses a deny list rejecting 0, standard codepoints, and codepoints held by other plugins.
  A VRF binding accepts only `0x8000` through `0xFFFE` for a plugin's `endpoint_behavior`, and zero selects the built-in behavior.
  If a claim succeeds outside the plugin range, the CLI warns that the VRF binding cannot use that codepoint.

Claims also constrain advertisements. A plugin's SID TLV endpoint behavior must be either a claimed codepoint or the family default. The default is 0 or its explicit codepoint (End.DT4 for vpnv4, End.DT6 for vpnv6), matching Vinbero's wire encoding. Composition declarations cannot write 0, so an explicit default is treated identically to 0. Because the receiver routes deliveries by codepoint, permitting unclaimed codepoints would let a plugin steer routes to another plugin or attach a behavior absent from the data plane.

Any declaration containing an unclaimed Private Use value, another plugin's codepoint, or a standard codepoint such as End.DT46 is rejected as a whole set. Advertise and composition declarations, binding-change re-derivation, and registration-time pruning share this check, so re-registering without a claim withdraws those routes. For matching granularity, see [Known limitations](#known-limitations).

Ownership also switches when an UPDATE changes a path's behavior. If a path previously delivered to the built-in applier becomes claimed, the host sends a withdraw for the earlier delivery before handing the new UPDATE to the plugin.

VPN suppression is per VRF. The demux applies the same import RT rules as the built-in applier to determine which VRFs a claimed path enters, defaulting to the global VRF if no VRF binding declares that family. Ordinary paths for the same family and prefix are withheld from the built-in applier in that VRF even when they carry a different RD, because the headend key `{vrf, prefix}` would collide with the plugin's entry. If another VRF imports the ordinary path, the built-in applier still installs it there; claiming one tenant's route does not block another tenant using the same prefix.

When multiple VRFs import a claimed path, suppression applies to all of them; a claimed path imported by no VRF suppresses nothing. Ordinary path UPDATEs do not lift suppression. Once the last claimed path in a VRF disappears, remaining ordinary paths are redelivered to that VRF. VPN RIB replay on binding or import RT changes recomputes each path's VRFs and updates suppression accordingly. Non-VPN families are suppressed per NLRI.

The VRF a plugin writes headends into comes from its own config and is independent of where the claimed path is imported. Writing into a VRF that does not import the claimed path fails with an owner conflict if the built-in applier holds that prefix there. While a plugin holds a claim, traffic never fails over to the built-in applier even if the plugin has stopped or failed to restore.

Refresh on `unregister` and `forget` keeps behavior claims intact so retained routes matching those claims are not re-advertised. Because Refresh redelivers paths even when their handling has not changed, `forget` runs Refresh only if the plugin held a delegation. Refresh groups paths per NLRI (per prefix for VPN), orders them by NLRI then source, redelivers the first path even if already delivered, and delivers newly eligible paths in the same order. In VPN, the same prefix with different RDs forms distinct NLRIs, so the first path is determined by NLRI. Appliers that keep only the last advertisement per destination, such as MUP, can end up retaining a different path than the most recently received advertisement.

Releasing a claim does not trigger a replay by itself. Subsequent live updates, Refresh, and RIB replays follow the updated claims and delegations, which can redeliver retained custom-behavior paths to the built-in applier. Custom paths need not be re-advertised, though the built-in applier treats them as ordinary service SIDs and does not reproduce the former plugin's forwarding rules.

An explicit RIB rescan when taking a claim delivers withdraws even when the current demux has no built-in delivery history for those paths, clearing pinned state left by a previous daemon before the plugin takes over. On-demand replay targets a registered built-in consumer by name and shares the live delivery path history. Rescue when an EVPN import surface expands uses this path too, allowing ordinary paths from other RDs or sources learned via replay to be removed when a claimed sibling arrives.

Reading the RIB through applying updates is serialized under one view lock. If registration fails and rolls back claims, the demux re-evaluates its latest paths and restores built-in ownership without reviving paths withdrawn during registration. A live claimed UPDATE also emits a cleanup withdraw for paths lacking delivery history. Paths updated live during a RIB rescan are never overwritten by stale scan results. Tracking per NLRI and source prevents sibling updates from hiding an unchanged claimed path, and claimed withdraws recorded only in the ledger before consumer registration stay distinct from unobserved ordinary withdraws.

Withdraws carry no path attributes because BGP sends only the disappearing NLRI. Since the advertise-time behavior is absent on the wire, the demux maintains a per-path ledger: advertising a claimed behavior records its NLRI and path, and withdrawing that path is treated as claimed. Per-path tracking is required because dual route reflectors or ADD-PATH can deliver and withdraw one NLRI across multiple paths.

## Capabilities

A plugin declares allowed operations at registration, and the host links only the matching host functions. Each capability is listed in [Grants at a glance](#grants-at-a-glance); `mup` also requires `headend`. Linking is the coarser of two gates: a read-only plugin never has apply functions linked at all. For writing plugins, apply functions are shared across declaration kinds, so per-kind permission checks run when opening a transaction.

`log` and `now_monotonic` are always linked because they do not mutate state and are needed for diagnostics. `input_features`, `grants` and `query` are read-only and grant no privileges, so they are always linked too.

A plugin with no capabilities can still register. This serves observe-and-log plugins and provides a safe default when no capabilities are specified.

## Scope

Capabilities select which kinds of declarations a plugin may make, while scope bounds which keys in shared tables it may write. Publication keys live under the plugin's own name, so `publish` alone is sufficient to publish values.

Scope is necessary because owner tags and leases only stop overwriting an existing key held by someone else. Because the headend map is an LPM trie and VPN routes prefer more-specific prefixes at the receiving PE, a plugin could create a stronger key without touching anyone else's key. Per-object ownership alone cannot prevent that.

| declaration | range | reason |
|---|---|---|
| `local_sid` | Set of locator names | The declaration carries a locator name, and allocation is managed by `pkg/locator` |
| decap_vrf of `local_sid` | Set of VRF names | Binds plugin dispatch's built-in decap to permitted VRFs (the same set as advertise) |
| vpnv4 and vpnv6 advertise | Set of VRF names | RD and RT are derived from the binding |
| ipv6_unicast advertise | Inside a granted locator or exactly one of the `advertise_prefixes` | Explicit grants allow service addresses outside locator space |
| `headend` | List of trigger prefixes. For VRFs other than the global VRF, a set of VRF names (the same set as advertise) | A prefix has no name to bind to. A VRF is named in the declaration |

Registration also declares the PROG_ARRAY slots owned by the plugin. Headend v4 and v6 use separate PROG_ARRAYs, so their slot grants are separate: granting v4 slot 16 does not grant v6 slot 16. Endpoints use one PROG_ARRAY. Separating slots prevents one plugin from pointing entries at another plugin's slot and misinterpreting its aux layout.

Slots and locators are exclusive across plugins. Granting the same slot to two plugins would mix aux layouts, so registration rejects collisions. Locators are exclusive too so a plugin cannot advertise under another plugin's or built-in service SID space. A plugin whose prune or restore fails leaves the running registry, yet retains state and claims in maps, so its slots and locators remain reserved until the registration is removed. Any headend slots referenced by leftover entries are read from the maps and reserved alongside them. Prefix scopes are not exclusive: operators intentionally overlap them, and actual conflicts are arbitrated by per-entry owners and leases.

Locator exclusivity is enforced by name. Assigning differently named locators with nested prefixes to different plugins breaks isolation because the wider locator covers SIDs under the narrower one. Prefix overlap arbitration belongs to `pkg/locator`, and actual prefixes may not be registered yet when a plugin registers, so registration checks names only. Do not assign nested locators to separate plugins.

### VPN advertisements are derived, not matched

A plugin declares only VRF names, and the host fills in RD and RT from the binding. Because import depends on RT rather than RD, checking RD alone would allow injecting routes into another VRF by adding an extra RT. Derivation prevents that structurally and removes the need to normalize RD formats. Declarations that include RD or RT are refused rather than silently ignored.

For ADVERTISE, if a binding is receive-only with no RD, or has no export RT for that family, the route waits. The host will not invent an RD for the operator, and an empty RT set would never be imported by peers.

RT derivation controls import, while the SRv6 SID in the prefix-SID TLV controls forwarding. Without SID checks, a plugin scoped to VRF blue could attach VRF red's service SID to a blue prefix and steer traffic into red. Because the built-in auto-exporter and operator service SIDs share the same `locator.Manager`, checking locator containment or locator-name exclusivity is not enough.

Therefore, a VPN route's SID must be a live SID allocated by that plugin itself. The apply path validates against the owner's live SID set. If the plugin lacks the `local_sid` capability or the daemon cannot allocate SIDs, a declaration naming a SID is refused. If the daemon has no source of VRF bindings, a declaration naming a VRF is refused. When the plugin can allocate SIDs and the named SID is not allocated yet, the route waits and is rechecked on the next local SID declaration apply. See [What scope constrains and what is free within a grant](#what-scope-constrains-and-what-is-free-within-a-grant) for why next hops and granted segments remain unconstrained.

### How the host accepts an ADVERTISE declaration

The host retains an ADVERTISE declaration as written by the plugin and reconciles routes one by one against the wire. It refuses the entire declaration and keeps the previous one when the declaration itself is invalid:

- Unparseable routes or duplicate route keys, including opaque NLRIs that differ only after the family's key bytes
- Routes outside the granted family or VRF scope, unclaimed endpoint behaviors, quota breaches, routes exceeding the binding's limit at declaration time, or an RD written into an opaque NLRI

When a route cannot be originated due to external state, the host accepts the declaration and holds only that route pending. This covers missing VRF bindings, unregistered locators, unallocated SIDs, keys held by another producer, or rejections by BGP or the encoder after binding values are applied. A declaration staged before publication already returned 0 at commit, so if refused at publication the host retains it, retries via the worker timer, and counts it in `pending_declarations` until it applies or a newer declaration replaces it.

While a refused ADVERTISE is held, binding edits withdraw old paths without originating new ones. While a refused COMPOSITION is held, accepted routes still follow binding edits: for instance, changing an RD withdraws the old RD path and advertises the new RD path.

A live ADVERTISE or COMPOSITION commit returns 4 if accepted with remaining work, including a failed withdrawal or forwarding write even when all declared routes are advertised. In Go, call `cplane.Accepted(err)` before resubmitting. The host logs the failure reason and retries outstanding work.

The host reconciles accepted declarations against current bindings, locators, and local SIDs. When replay clears a held refused ADVERTISE, eligible routes from the accepted declaration resume advertising. For example, if two VRFs share a key and the advertised winner loses its SID, the other VRF's route takes over; editing another VRF's binding does not block that recovery. A route waiting on a local SID is dropped from the declaration if that SID is still absent after the next successful local SID apply.

Unchanged routes stay on the wire. Before releasing a SID, the host withdraws all live routes referencing it. While a LOCAL_SID release awaits retry, no paths are originated on the departing SIDs, including already-withdrawn ones. If replay cancels the release or a newer declaration replaces it, the next pass restores eligible paths.

BGP failures back off starting at 1 second and double up to 1 minute. Unrelated SID changes preserve that backoff, whereas a newly accepted route declaration resets it. On re-registration, routes outside the new scope are withdrawn immediately, and releasing a lease wakes waiting workers. One failing route does not block unrelated routes. An accepted declaration with pending work counts once per owner in `pending_declarations` regardless of route count, including routes waiting on bindings, locators, or local SIDs, which are rechecked when those dependencies change.

If a new declaration moves a route to another VRF with the same wire key, the host updates it in place while the previous binding and forwarding remain valid. When multiple VRFs share a wire key, the host selects one route. Unselected routes and routes excluded by a lowered VRF prefix cap remain in the declaration and count toward `suppressed_routes`, shown in the `SUPPRESSED` column of `vinbero plugin cplane stats`. Suppressed routes alone do not trigger status 4, pending counts, or restore delays, and may become eligible again on a binding change.

### What scope constrains and what is free within a grant

Scope constrains which traffic a plugin may handle, not where routes lead inside the grant. Only values capable of crossing a boundary are restricted by scope.

The next hop is free within a grant. A VPN route's next hop lets the importing peer resolve reachability; because the encap source is a locator address rather than necessarily the BGP transport, the daemon cannot guess it safely, and binding next hop to the locator would break valid interop setups. VPN SIDs are confined to the locator because a SID can jump into another VRF's decap, whereas next hops cannot cross VRF grants.

Freedom covers address choice only; values a receiver would reject are still refused at declaration time, including multicast next hops and zoned `::` on VPN or IPv6 unicast routes. Together with prefix and SID checks, these follow the same rules as operator RPCs; see [advertisement and withdrawal](srv6_bgp.md#advertisement-and-withdrawal).

Similarly, the contents of segment lists built under granted locators are free within the grant. Every segment belongs to the plugin's own locators, so individual segments are not scope-checked. Preventing a segment list from crossing built-in state layouts into another VRF's decap is a data plane responsibility handled by shared-map partitioning and the aux discriminator; see [The data plane boundary and aux](#the-data-plane-boundary-and-aux).

Binding `MaxPrefixes` also applies to plugin advertisements so granting a VRF does not grant unlimited routes.

Editing a binding re-derives that VRF's routes from the last accepted ADVERTISE or COMPOSITION declaration:

- Routes exceeding a lowered cap are withdrawn, and routes dropped by an unbind return when the VRF is bound again.
- If two VRFs sharing an RD declare the same prefix, the route already on the wire keeps the key; if neither is live, the lexicographically earlier VRF name wins.
- If an RD change moves a key into a conflict with another plugin or fails BGP advertisement, the worker retries that key and counts it in `pending_declarations` until it succeeds, without blocking other routes.
- Routes withdrawn because the plugin released their local SID are not restored even if still in the declaration; if withdrawal fails, both the SID and route stay.
- When re-registration meets the state-preservation conditions in [Registering a running plugin again](#registering-a-running-plugin-again), the new instance inherits the previous declaration so unbound routes return upon rebind.
- Routes that lose eligibility due to dropped capabilities, narrowed scope, released SIDs, or dropped behavior claims are withdrawn and removed from the declaration at re-registration; widening scope later does not restore them until re-declared. Routes waiting only on a binding, missing locator, or unallocated SID are inherited. If narrowing removes the last registered locator covering a route, remaining unregistered locators do not retain it.
- A failed full withdrawal remains the plugin's responsibility. Re-registering a plugin without an input policy runs that withdrawal before re-deriving inherited routes, failing registration if the withdrawal fails. A state-preserving instance with an input policy retries that withdrawal. Unlike a failed ADVERTISE re-derivation, the new instance re-derives using current bindings.

The host assigns monotonic commit sequence numbers per owner across registrations. Declarations staged by a new instance while its predecessor still runs are numbered in commit order at publication, so post-publication commits take precedence over staged ones. Binding edits during handoff apply once handoff completes. Clearing an owner invalidates all older declarations, including queued retries.

Between ADVERTISE and COMPOSITION, the latest accepted declaration controls routes. Before accepting a composition, the host validates permissions, key uniqueness, headend ownership and leases, MUP gates, and quotas including keyed group headends, uplinks, peers, and MAC entries. Refusal leaves the previous declaration active. Refusals under path-set or probe-destination limits require a new declaration; for other refusals, the host retries until the next commit of the same kind or the start of a replay.

Before writing composition forwarding state, the host withdraws departing routes. When writes could delete or overwrite existing forwarding, it also withdraws old values of changed routes first. A failed withdrawal blocks forwarding writes for that composition until it succeeds. New and changed routes are advertised after forwarding writes complete, while unchanged routes stay on the wire. Write retries continue during replay. A later ADVERTISE replaces routes only; retrying an earlier composition never restores its old routes.

Binding changes apply immediately during replay to accepted and inherited routes. Input loss drops the declaration and cancels forwarding retries. When a SID drain expires, routes using that SID are withdrawn. The manager records binding edits per owner so the new instance applies any unapplied edits after handoff.

### Headend VRFs and prefixes

For a well-formed HEADEND_V4 or HEADEND_V6 declaration, the host deletes omitted entries belonging to the owner even when additions fail due to ownership, lease, quota, or map-capacity errors. The host reports the refusal and performs no additions or updates. After a quota reduction, pure deletions still apply even if the remaining count exceeds the new limit. Malformed declarations change nothing. A refused group or composition preserves prior forwarding, except for withdrawals requested by the MUP controller via `prune_mup_on_refusal`.

The key of `headend_v4_map` is `{vrf_id, prefix}`. Each entry may name a VRF (`PluginHeadendEntry.vrf`, SDK `HeadendEntry.VRF`), with empty or `global` selecting the global VRF (`vrf_id` 0). Non-global VRFs must appear in the scope's VRF list, shared with advertise and local SID `decap_vrf`, or the entire set is refused. Names resolve to `vrf_id` at apply time; nonexistent VRFs cause whole-set refusal, and declarations never create VRFs.

Declarations from plugins with an input policy (composition) and staged pre-publication declarations are retained and retried on the next event like other failures. Other declarations are not held, so the plugin must re-declare after the VRF is created. VRF deletion is blocked between name resolution and map write so no entry is stranded on a deleted `vrf_id`; composition also avoids interleaving BGP or service work inside this window.

Declaring the same prefix in both global and another VRF creates two entries. Because the data plane looks up packets in the ingress AC's VRF, entries encapsulating tenant traffic belong in that tenant's VRF; see [VRFs of headend entries](vrf.md#vrfs-of-headend-entries). MUP composition uplink gates also sit in the uplink instance's VRF, whereas MUP composition downlinks are ordinary headend entries placed in the entry's declared VRF. The shared MUP controller uses its `downlink_vrf` setting and defaults to the global VRF, whereas the built-in applier places ST1 downlinks in the importing VRF; see the [route composition example](../../../sdk/examples/cplane-route-composition/README.md#enable-forwarding).

The host advertises headend VRF support via `FeatureHeadendVRF` (mask 4, bit 2) in `input_features`. Older hosts ignore the VRF field and write to the global VRF, so the SDK refuses to send VRF-bearing declarations without that bit and returns `ErrNoHeadendVRF` at declaration time. Plugins that omit VRF work regardless of the bit; plugins building wire messages without the SDK must check the bit themselves.

Because prefixes have no bindable name and locators are not part of the key, operators list trigger prefixes explicitly. Prefix checks apply across all VRFs. If omitted, headend declarations are refused, preventing a `::/0` catch-all.

Narrowing scope to drop a VRF causes registration-time pruning to remove that VRF's entries; entries belonging to a VRF that lost its name are pruned as out of range too.

Plugin headend entries have no `args_offset`, so H.M.GTP4.D and H.M.GTP6.D are rejected as modes: writing Args.Mob.Session at offset 0 would overwrite the last SID's locator. Create such entries via `Headendv4Create` or `Headendv6Create`.

Allowing prefixes of routes delivered under a claimed behavior as a scope element remains a future option. It is not used today because demux filtering inspects only family and claim without import RTs, making the delivered set wider than built-in scope, and because it is derived state that fluctuates on withdraws and restarts.

### Where checks happen

Scope is checked when applying a set, not when decoding chunks. Locators and VRF bindings referenced by scope are registered via RPC after daemon startup, so restored plugins routinely declare before those objects exist. Failing at apply time lets the existing retry mechanism recover automatically.

A single out-of-range element causes whole-set refusal. A declaration represents an entire desired set, and partially applying the rest would install state the plugin never intended.

### Removing capabilities and narrowing scope

Narrowing scope cannot be repaired by desired-set declarations alone: continuing to send the old declaration triggers whole-set refusal, skips reconciliation, and leaves out-of-range state behind. Therefore, the host prunes out-of-range state at both re-registration and restore. For headends, the remaining permitted subset is applied as the desired set; for local SIDs, only disallowed names are deleted so surviving SIDs are not recreated. Even if surviving SIDs exceed `max_local_sids`, reducing the held count is allowed by quota during pruning.

When a capability is removed, the host removes that category of state because the plugin can no longer declare even an empty set. Before releasing a local SID, the host withdraws its advertisements and deletes any headends targeting it; if either step fails, the SID and allocation stay intact.

When re-registering a plugin with an input policy fails a headend prune, the host reloads the maps and retries once. If keeping only permitted outputs still fails, it removes all outputs for that owner and proceeds with registration if that succeeds; permitted entries then remain absent until replay rebuilds them.

Headends are enumerated from BPF map owner records and local SIDs from the live set. With the store enabled, the SID inventory is restored before guest startup, enabling scope-narrowing prunes before re-declaration. Advertisement sets are lost across session restarts and rebuilt from declarations. For limits when the store is disabled or with pre-inventory data, see [Known limitations](#known-limitations).

A manifest's format version is the maximum version required by its features:

- Default is 2
- 3 for input policy, 4 for native, 5 for SR Policy, 6 for probes
- 7 for host grants, 8 for maps, 9 for publications, 10 for map reads

The daemon refuses unknown versions and scope-less version 1 manifests, leaving state pinned and marking the plugin unrestored. Behavior claims are still reserved regardless of version so routes carrying those codepoints stay withheld from the built-in applier.

If removal fails even after full-flush fallback, registration itself fails. To prevent store, claim, and registry divergence, the new registration is persisted so the next startup retries pruning, behavior claims remain at the new set, and the plugin is dropped from the running registry into unrestored so the operator can retry cleanup with `unregister`.

## The registration as seen by a plugin

Operators specify claims, families, capabilities, and scope once at registration. Repeating those values in plugin configuration risks silent drift, so a plugin can call `grants` inside `configure` to read its registration and keep only plugin-specific choices in config.

`grants(ptr, cap)` writes encoded `PluginGrants` bytes (`proto/vinbero/v1/cplane_plugin.proto`) into the guest buffer and returns the message length. If `cap` is too small, it writes nothing and returns the required length so the guest can resize and retry; if the buffer lies outside guest memory, it returns `-1`. Avoiding callbacks into guest `alloc` supports runtimes that forbid reentrancy. The message includes capabilities, families, claimed behaviors, locators, VRFs, headend prefixes, and slots. An empty list means unspecified on every axis except families, where an empty list means the default families plus `ls` if granted. Values remain fixed for the life of an instance and update in the new instance upon re-registration.

On the native backend, the adapter decodes the same bytes and passes them to the shared controller, so WASM and native see identical grants.

Grants inform the plugin; they do not confer permissions. The host checks registration state on every declaration, so misreading grants cannot widen write access. Validating config against grants inside `configure` lets operators catch mismatches at registration time.

If a WASM guest's `configure` returns nonzero, registration fails with `INVALID_ARGUMENT`, carrying the last warning or error log line emitted during `configure` as valid UTF-8 up to 512 bytes. The Go SDK logs any error returned by `Configure`. Lines dropped by log rate limiting are still captured, with control characters and line separators normalized to spaces. Traps and timeouts fail with `INTERNAL` and carry the same last log line. Native controller errors are returned directly.

Guests that do not import `grants` (such as Go SDK plugins never calling `guest.Grants()`) run unaffected. Guests that import `grants` are rejected before startup on older hosts that lack it.

MUP and EVPN context input envelopes omit grants and instead carry:

- Context assignments used by the host to filter routes, plus the operator payload
- The per-batch path cap (`max_paths` from the input policy, default 4096, max 65536)
- The WASM instance call timeout: positive values are rounded down to whole milliseconds with a 1 ms floor, and 0 selects the host default
- Per-context MUP output scope (`PluginInputContext.mup_output`, carrying delegated route types, `endpoint_prefixes`, and `teid_prefixes` absent from grants)

Because the host refuses an entire composition if any entry falls outside grants or `mup_output`, the MUP composition controller filters out-of-scope entries, logs each on first exclusion (recording only a count beyond eight per revision), and applies the rest. When an envelope would exceed `max_buffer_bytes`, the host drops `mup_output` before dropping the call timeout; the guest then defers ST2 delegation, endpoint, and TEID checks to the host.

The MUP controller can set `prune_mup_on_refusal` to request withdrawals independently of replacements. When both the accepted and new compositions set this flag and contain only headends and MUP uplinks, a quota or ownership refusal still deletes omitted sessions while preserving retained sessions and retrying the full revision. Older hosts ignore the flag, and it does not apply to advertisements or EVPN.

Context grant `route_targets` use the [same form](srv6_bgp.md#writing-rd-and-rt) as binding RTs. The host matches against 8-byte extended communities; IPv6-administrator route targets (RFC 5701) live in a different attribute, match nothing, and are rejected at registration like out-of-range numbers.

Without explicit limits, the SDK's `routes.View` sizes its path cap and byte cap (2 KiB per path, minimum 8 MiB) from the envelope's `max_paths`. In WASM, `resolve.Engine` scales its work budget to the call timeout at `2^18` units per second (`2^19` at the 2-second default), rising proportionally with `call_timeout_ms` up to `2^31 - 1`, and reports incomplete input instead of timing out. Native controllers and older envelopes without call timeout keep 256 units per path with a minimum of `2^20`. If memory limits are too low for `max_paths`, the guest traps out of memory and restarts repeatedly, so tune memory limits and `max_paths` together.

The WASM memory cap (`settings.cplane_plugins.limits.max_memory_pages`) and state quotas (`settings.cplane_plugins.quotas.max_headend_entries` and others) are independent. MUP controllers handling more than 4096 sessions must raise quotas too. Entries per declaration (transaction) track the matching quota with a floor of 4096 and ceiling of 131072, even under unlimited quotas. Publications are further capped at 65536 keys per topic. Local SID declarations allow up to the currently held SID count so held SIDs can be re-declared after a quota reduction.

Declaration size is measured by decoded host memory rather than wire bytes, because even an empty entry exceeds 100 bytes once decoded. The decoded ceiling is twice the earlier wire limit (512 bytes per allowed entry, floor 16 MiB) plus 6144 bytes per entry, yielding 56 MiB for kinds limited to 4,096 entries, 80 MiB for compositions and 896 MiB for `MAP` at default quotas. Any normal protobuf-encoded declaration that fit under the prior wire limit still fits; abnormal inputs such as padded unknown fields are rejected before decoding.

Old hosts that omit `max_paths`, or guests built with older SDKs, stay at 4096 paths. Handling more than 4096 routes requires updated host and guest versions.

## Validation at registration

Modules are validated against an allowlist:

- Only imports from `vinbero` and `wasi_snapshot_preview1` are allowed, with function names and signatures checked. Unknown host imports fail before execution.
- WASI supplies clocks, randomness, and bounded sleep for the Go runtime. Host environment variables, arguments, filesystem mounts, and sockets are withheld; stdin returns EOF and stdout is discarded. `max_memory_pages` caps guest linear memory but excludes host allocations inside WASI `poll_oneoff`, and `random_get` may finish past the call timeout. Only the first 4 KiB of stderr per export call is kept and attached to failure errors on trap or timeout; use rate-limited `vinbero.log` for normal diagnostics.
- Only one memory, defined and exported by the guest, is permitted; imported memory is refused.
- Required exports must match in name and signature.
- The ABI version must match.
- Automatic `_start` execution is disabled; the host invokes only the reactor initializer explicitly.

Capability-scope mismatches are rejected at registration too. Declaring partial scope while omitting a target required by a granted capability (such as listing only locators with `headend` granted) is refused up front. Grant `--capability map` and named maps (`--map`) together.
With no scope, a plugin can still publish under its own name with `publish` and write EVPN forwarding state for bridge domains delegated by `--input-policy` with `evpn`. Other shared-table writes are denied.

Registrations specifying `ipv4_unicast` in subscribed families or an input policy grant are refused because routes cannot arrive and subscription snapshots fail every time. This check runs before claiming behaviors or building the plugin, so a refused upgrade leaves the running version, claims, advertisements, and store untouched.

Refusal RPC codes indicate which side must fix the issue:

| code | reason for the refusal |
|---|---|
| `INVALID_ARGUMENT` | An error in registration content: name, family, module, rejected config, invalid input policy (missing route targets, unknown family, out-of-range values), or missing capabilities/scope for delegation. Fix the request or daemon config it depends on. |
| `FAILED_PRECONDITION` | Another registration holds a conflicting behavior, slot, locator, or delegation, or attempts to change the input policy of a registered or unrestored plugin. Unregister the holder to clear the conflict. Also returned by all plugin RPCs if the plugin store directory could not be created at startup; the message names the path and persists until restart with a usable path, as described in [persistence.md](persistence.md). |
| `PERMISSION_DENIED` | Native plugins are disabled by configuration. |
| `UNIMPLEMENTED` | BGP is disabled in the daemon. All other control plane plugin RPCs return the same code. |
| `INTERNAL` | Daemon-side failures or a module/native controller failing to finish initialization or configure due to panic or call timeout. |

Registration checks request content (families, input policy, scope) first, backend availability second, and conflicts with other plugins last. Even with native disabled, content errors return `INVALID_ARGUMENT` before `PERMISSION_DENIED`.

### When a stored registration fails current checks

Restore runs the same validation checks, so daemon upgrades or config changes can invalidate a stored registration. Examples include legacy manifests naming `ipv4_unicast`, manifests referencing a removed opaque family, or native registrations whose daemon identity changed after a rebuild. Such plugins stay stopped, with reasons listed in the unrestored section of `stats` and in logs. Their behavior claims, delegations, pinned state, and manifests remain intact, keeping affected routes out of the built-in applier while pausing updates until recovery.

Even when an input policy cannot be parsed in full, the host reads the delegation-relevant fields to preserve delegations and logs a warning. Unreadable filter lists widen to unfiltered, and missing grants cover all delegable families within the context's bridge domain or VRF and MUP route types. If the manifest JSON itself is corrupt, delegations cannot be preserved.

Recovery depends on the cause. If a removed opaque family caused the failure, restore it in config and restart the daemon. For errors such as `ipv4_unicast`:

- If present only in subscribed families, re-register under the same name without `--family ipv4_unicast`, specifying needed families or omitting `--family` for defaults.
- If present in an input policy grant, run `unregister` first because overwriting a differing input policy is refused. `unregister` clears forwarding state, advertisements, claims, and delegations, then you can fix the grant and re-register. Until re-registered, the built-in applier handles delegated routes, and previously claimed behavior paths may reach the built-in applier on later updates, Refresh, or RIB replay.

Native registrations store the accepting daemon's identity: the hash tracked by `identity.go` over Go version, `go.mod`, `go.sum`, and non-test production sources of `sdk/go/cplane` and `pkg/cplane/native`. Rebuilding after changing any of those causes restore to fail with `native implementation identity changed`, or `native implementation ... unavailable` if the implementation version disappeared. WASM plugins are unaffected. Re-register under the same name with the original flags to record the running daemon's identity.

To discard a plugin permanently, run `unregister`.
If the plugin failed to restore and holds no tracked forwarding state, you can also use `forget`.
Both commands delete the store entry, release claims and delegations, and hand delegated routes back to the built-in applier. If a claimed-behavior path still shares an NLRI with a delegated route, that NLRI will not reach the built-in applier until the next update, RIB replay, or another Refresh.

## Claims and built-in state

A claim is the predicate deciding demux routing. Routes arriving before a claim is taken are processed by the built-in applier as ordinary service SIDs and installed under the built-in owner, causing owner collisions when the plugin later declares the same prefix. Claim acquisition and release are therefore coordinated with route flow:

- At startup, stored plugin behaviors are reserved before the demux starts so the boot-time RIB replay never installs them into the built-in applier. Claims of plugins that fail to restore are retained rather than rolled back, keeping unimplemented codepoints out of built-in forwarding.
- Post-claim retraction runs only after the plugin builds and subscribes, avoiding removal of built-in routes for a module rejected during admission.
- On `unregister`, claims are released only after flushing the owner's state succeeds, as described in [Lifecycle](#lifecycle). Release is asymmetric with acquisition: custom-codepoint paths are not replayed into the built-in applier, though subsequent updates or sibling-path changes can re-evaluate them into built-in handling, while ordinary paths suppressed in the VRF are handed to the built-in applier upon release. Flushing first avoids owner collisions, though built-in rules do not reproduce the old plugin's mode or segment list.
- Claim lifetime matches plugin state lifetime: while state stays in maps (such as after a failed restore), routes remain withheld from built-in handling; once state is cleared (after an `unregister` flush), normal routing resumes. Exceptions are summarized in [Lifecycle](#lifecycle).
- Plugins that failed to restore appear in a dedicated section of `vinbero plugin cplane stats` and in a startup info log. Any draining local SIDs appear there with their earliest automatic expiry time, while `held` drains and drains from plugins that ran since startup omit a time and persist until the plugin runs or is unregistered. `vinbero plugin cplane forget` discards claims, delegations, and store entries for an abandoned plugin and leaves map state untouched. It returns `FAILED_PRECONDITION` if an inventory remains (except headends with `--force`), `NOT_FOUND` for unknown names, `INVALID_ARGUMENT` for invalid names, and `INTERNAL` for daemon/store failures.
- When taking a claim, existing RIB routes matching that behavior are redelivered to the built-in applier as withdraws without recording them in the withdrawal ledger, so real withdraws arriving later are not ignored.

## Advertisement ownership

Leases arbitrate ownership among plugins. Underneath, GoBGP holds only one local path per NLRI, so the session tracks the originating producer. Lease conflicts fail before sending, while producer conflicts guard other plugins' routes if a lease is mistakenly released.

Because the session is shared with the auto-advertise exporter and operator RPCs, Vinbero's own originators carry producer names `vinbero:export` and `vinbero:operator`. Plugin producer names use owner tags that never collide with the `vinbero:` prefix. Producer-scoped views expose only surfaces that carry a producer name instead of embedding the raw session, preventing accidental anonymous writes.

Recording producers on the session restricts withdraws to routes originated by that producer. Duplicate advertises are also refused, preserving the first producer's path and returning the reason to the newcomer.

### Using a plugin SID for a VRF's auto-advertise

Plugin `advertise` declarations publish prefixes declared by the plugin itself. To advertise routes arriving and leaving in a VRF's kernel table (such as CNI pod `/32`s) using a plugin behavior, set the VRF binding's `endpoint_behavior` to the plugin's claimed codepoint. The auto-advertise exporter (`vinbero:export`) then advertises those routes with the plugin's SID and codepoint; see [advertisement and withdrawal](srv6_bgp.md#advertisement-and-withdrawal). The plugin needs no `advertise` capability, and the routes do not count against its quota.

The exporter selects a SID meeting all of the following conditions:

- Allocated as a local SID by the plugin claiming the binding's codepoint
- `decap_vrf` matches the binding's VRF
- Has no argument (`argument_len` is 0; SIDs carrying headend-filled arguments are excluded)
- Is a global-scope IPv6 unicast address, excluding link-local, loopback, and multicast addresses
- Data plane install is complete; undeclared post-restart SIDs are excluded, as described in [Local SIDs and daemon restart](#local-sids-and-daemon-restart)
- The target endpoint slot has the plugin's XDP program loaded

The exporter advertises only when exactly one SID qualifies, and withdraws advertised routes if zero or two or more qualify. Only fully qualifying SIDs are counted, so an extra SID pointing at an empty slot does not interfere. The exporter never falls back to built-in End.DT4/End.DT6. Every plugin SID install, removal, or claim change triggers re-evaluation, so binding and plugin registration order does not matter. Removing a SID or slot program withdraws routes before tearing down dispatch or program state, aborting removal if withdrawal fails.

The plugin simply allocates a local SID with `decap_vrf`, receives routes carrying that codepoint, and writes headend entries. For example, `sdk/examples/cplane-custom-behavior` works this way with `headend` and `local_sid` capabilities and config `{"routing":{"decap_vrf":"tenant-a","headend_vrf":"tenant-a"}}`. Because the host writes only diffs via [Incremental headend apply](#incremental-headend-apply), adding or removing one `/32` leaves other entries untouched.

## Route delivery

GoBGP's watch is opened once per daemon, and consumers register with the demux in `pkg/bgp/demux`. Built-in consumer delivery history stays inside the demux, which serializes state transitions and callbacks per aggregation key: family and prefix for VPN, or NLRI for other families.

While no path in a group is claimed, each event evaluates only its own path, so load does not grow with the number of VRFs sharing a prefix. Claims on other paths are reread on the next event after a claim or delegation changes, on Refresh, and on a RIB rescan. While a delegation matcher from an input-policy plugin is active, every event re-evaluates because the matcher may depend on config invisible to the demux, such as VRF import RTs.

The demux enforces two rules:

- Local-origin paths are dropped in both the live stream and snapshot replays so locally originated routes never loop back into self-pointing state.
- Only families declared by the consumer are delivered. Registrations declaring `ipv4_unicast` are refused because received routes never reach consumers.

Delivery runs on a per-plugin worker goroutine. To avoid blocking the BGP watch goroutine, the handler enqueues and returns immediately; overflows drop events and increment `Manager.DroppedEvents`. Refused `LOCAL_SID` notices are not counted and are resent before the next delivery.

Drops leave holes in a desired-set consumer's view, so the host records snapshot debt and rebuilds the view from the RIB. Only one replay runs per plugin on its own goroutine without holding the registration lock, so `unregister` and other registrations are never blocked; `Manager.WaitIdle` and `Manager.WaitRestored` still wait for replay completion. Snapshot delivery blocks instead of dropping.

Live events arriving during replay are held by the worker and flushed after the snapshot and end of replay are enqueued, preventing stale snapshot copies from overtaking newer updates. The hold retains one latest event per path, keeping withdrawals and policy-unmatched routes in separate slots to preserve ordering. If the 256-entry hold overflows, the replay is not published and retries with backoff doubling from 100 ms up to 5 seconds.

Each replay begins with a start-of-replay event. Because disappearing routes do not appear in a replay, the plugin discards its view for that source on start of replay, rebuilds from subsequent events, and waits until end of replay before declaring.

When the live event queue overflows, a repair replay starts. To keep later updates from overtaking queued ones, the worker keeps holding incoming events while draining held events to the queue; drain attempts wait for space except on the final pass. If the hold overflows, the host skips publication and retries after a delay.

```mermaid
flowchart TD
    H["Hold live events"] -->|start| R["Replay RIB"]
    R -->|end| D["Drain in order"]
    D -->|complete| P["Publish"]
    D -->|loss| W["Retry later"]
```

### BGP-LS topology input

A plugin can read topology exported by a BGP-LS speaker under [RFC 9552](https://www.rfc-editor.org/rfc/rfc9552.html) and [RFC 9514](https://www.rfc-editor.org/rfc/rfc9514.html).
Add `ls` to the [peer's families](configuration.md#bgppeers) and grant `ls` to an input context with explicit peers.
Peers are specified as addresses or prefixes; route targets and route prefixes are forbidden.
For an unnumbered peer, specify its link-local address with the interface zone, such as `fe80::2%eth0`, which matches only that interface.
Specifying `--family ls` without this grant fails registration; omitting `--family` includes LS only when granted. Registering a plugin does not affect peer sessions.

The host signals support via `FeatureLS` (8192) in `input_features` and delivers topology in `bgp_path`.
The [srpce example](../../../sdk/examples/cplane-srpce/README.md) reads Node and Link advertisements and computes a shortest-path tree without write capabilities.
To declare SR Policies, build `cplane-srpce-policies.wasm` with `make cplane-srpce`, pass JSON intents, and grant `sr_policy` along with colors and endpoint prefixes.
Because the host checks write imports before reading config, use `cplane-srpce.wasm` for read-only access.
The controller declares all candidates at end of replay and rechecks for changes on each configured tick.

Both live updates and snapshots use the full NLRI serialized by GoBGP as the destination key. Use a GoBGP build that preserves unknown NLRI descriptors, including sub-TLVs inside Node descriptors; older decoders that skip them can merge distinct routes or fail to build keys. The SDK retains all received key bytes, and the plugin still receives the NLRI even if GoBGP or the host discards a malformed LS attribute.

### Limits of the input policy

The host validates the input policy at registration and rejects out-of-range values with `INVALID_ARGUMENT`. A context defines which routes reach the plugin and carries one or more input grants specifying route targets, peers, or prefixes.

| item | bound |
|---|---|
| contexts | at most 64, each name unique and at most 63 bytes |
| input grants per context | 1 to 64 |
| families per grant | 1 to 8, each one the registration subscribes to |
| route targets, peers and prefixes per grant | at most 128 each |
| `max_paths` | default 4096, at most 65536 |
| `max_batch_events` | 0 (the default) or 1, each event in a batch of its own; 2 to 16 group that many |
| `stale_seconds` | 0 (5 seconds) or 1 to 30; only 0 under `STRICT` |

Required grant lists depend on the family. RT-based families (vpnv4, vpnv6, evpn, mup_ipv4, mup_ipv6, and opaque families with an RD) require route targets. Unicast families require peers and prefixes and forbid route targets. `ls` and non-RD opaque families require peers and forbid route targets and prefixes.

### Source withdrawal

For a plugin with an input policy, a group that names sources stays installed only while every source remains valid in that group's context. A source is valid in context C when the worker has delivered that path to the plugin in C and no undelivered event received by the demux has withdrawn the path or excluded it from C. Starting a replay clears the delivered record so replay redelivers paths. The undelivered record is written before enqueueing, so dropped events are tracked too, and is cleared when the worker delivers the event or when the replay is published.

When the demux receives an event that withdraws a path or removes it from a context, groups naming that path become deletion targets. The demux goroutine only marks targets without touching BPF maps. Deletion runs:

- When the delivery carrying that event returns from the plugin, unless the plugin re-declared the same group key with valid sources during that delivery
- Immediately on another goroutine if the queue dropped the event
- After T_stale (default 5 seconds; see [Input loss and T_stale](#input-loss-and-t_stale)) from when the demux received the event, even if delivery is delayed
- Before restarting the instance if the delivery trapped

Failed deletions remain pending declarations and retry with backoff doubling from 1 to 15 seconds, as well as before the next event. A declaration naming an invalid source is discarded without being applied while commit still returns success; the invalidating event arrives afterward so the plugin can re-declare. Groups without headends (deletions) and groups without sources bypass this check.

On replay publication, groups naming sources not delivered by that replay in the group's context are deleted regardless of whether the plugin reported completion.

When re-registration takes over groups, all deletion targets at the moment the previous worker stops are deleted first; if any deletion fails, takeover aborts and all owner outputs are deleted. At registry switchover, the previous instance's per-path records transfer to the new instance. If the previous instance's replay was still unpublished at takeover, missing delivered records do not trigger deletion until the new instance publishes its replay. Events and input loss arriving on the new instance between switchover and takeover follow the same rules; while ordering relative to delayed deliveries from the previous instance is ambiguous, the host fails safe and treats drops as loss.

If two paths collide on the same source handle, the handle becomes invalid, affected groups are deleted, and an error is logged once. Exceeding `max_paths * 4 + 512` recorded paths counts as input loss, leaving no valid sources until the next replay begins. Routes named by no group, undelivered, in-flight free, and matching no context are neither recorded nor queued so they cannot overflow the queue, except while a replay start is queued or unpublished. While over the recorded-path cap or when policy evaluation fails, events are queued unrecorded so the worker fails input on them. Composition headends, source-less groups, local SIDs, and advertisements are outside this section's scope.

### Input loss and T_stale

For a plugin with an input policy, behavior on input loss depends on how input was lost and on `on_input_loss`. When live events are dropped on queue overflow or replay hold release:

- `KEEP` (default): examines only paths touched by the dropped event. If its content differs from the last `PluginRoute` delivered to the plugin (all fields except replay-only `best`), groups naming that path are marked affected, keep forwarding for up to T_stale, and are then deleted. Before replay publication, comparison uses pre-replay delivered content and that replay is not published.
- `REMOVE`: examines only paths touched by the dropped event as in `KEEP`, and deletes affected groups immediately.
- `STRICT`: losing any single input immediately deletes all groups and all source-less outputs. Setting `stale_seconds` above 0 is refused at registration.

Under `KEEP` and `REMOVE`, dropping an older event after a newer event for the same path arrived does not trigger deletion. A lost path stays invalid, ignoring declarations that name it, until either the latest live event or a copy from a replay started after the loss is delivered. Dropping an event that removes a source from its context (such as a withdrawal or context exclusion) deletes the group immediately regardless of `on_input_loss`; see [Source withdrawal](#source-withdrawal). `KEEP` preserves only groups whose sources stay in context while attributes change.

Once the plugin receives current content and re-declares the key, the effect ends and groups deleted under `REMOVE` return. Declarations validated before a drop that enter the record later or carry over via takeover are judged accurately from each path's recorded loss sequence and timestamp.

Outputs that name no sources are deleted by the host, which holds cleanup pending and blocks publication until removal completes. This covers compositions, source-less groups, restart-restored groups, service entries, advertisements, and local SIDs. Under `KEEP`, outputs preserved by [Daemon restart and restored groups](#daemon-restart-and-restored-groups) and [Registering a running plugin again](#registering-a-running-plugin-again) stay until their deadlines, while advertisements are withdrawn; `KEEP` and `REMOVE` keep headends of source-naming groups. Deletions proceed individually where possible across MUP uplinks, EVPN FDB entries, BD peers, service entries, and headends. Stale BD peers stay while MACs still reference them, and failed deletions retry via worker timers and the sweeper with backoff doubling from 1 to 15 seconds.

When an instance traps, its in-flight transaction is discarded. Under `KEEP` and `REMOVE`, source-less outputs are deleted while source-naming groups stay for re-declaration during the restart replay; if the trapped delivery contained a source withdrawal, those groups are deleted before restart. Continued replay failures expire those groups after T_stale under `KEEP` or immediately under `REMOVE`. Exhausting restart retries triggers a strict loss deleting all outputs. Under `STRICT`, the first trap deletes all groups. In all modes, recoverable traps preserve map declarations and SR Policies and mark publications `stale`.

On registration updates, all three modes preserve previous outputs until takeover or replacement declaration completes; see [Registering a running plugin again](#registering-a-running-plugin-again). If the previous instance has unresolved input loss, a trap, or pending deletion at decision time, previous outputs are deleted, except that after a recoverable trap alone maps and SR Policies stay until deadline. Drops or traps hitting the previous instance after group takeover trigger strict loss on the active generation, unless a full flush has already succeeded or outputs were only held pending new declarations.

Faults where the host cannot present accurate input are treated strictly and delete all owner outputs. These include invalid input, paths without identifiers, limit breaches, `INPUT_INCOMPLETE`, and recorded-path overflows. Local SIDs are released after all groups are deleted. An NLRI that decodes but cannot re-encode keeps its decoded identifier, matches no context, and is delivered as a withdrawal. Events whose identifier cannot be derived are skipped live and on replay without faulting, logged as warnings, and counted in `UnnamedRoutes` in `Manager.StatsFor`.

Recovery completes once a post-fault replay is fully received and published. Recorded-path overflows replay right after deletion; other faults back off from 1 second up to 5 minutes so transient limit breaches can settle. Recurrences within 1 minute of recovery continue the backoff count, while faults after 1 minute or after input loss or traps reset to 1 second. While limits stay exceeded, replays run every 5 minutes, over-limit batches fail without reaching the plugin, and `delivery_idle` stays false. Raising `max_paths` requires unregistering and re-registering.

The host logs one warning per fault cause and an info message on recovery. `input_fault` reports the cause, time until next replay, and consecutive fault count. An `INPUT_INCOMPLETE` with no reason reports `the plugin reported its input incomplete`, and reasons are truncated at 512 bytes. Before decoding status, results are capped at delivered events plus one for a batch-wide `INPUT_INCOMPLETE`, always preserving the first `INPUT_INCOMPLETE`. `QUARANTINE` results increment `quarantined`, throttled to once per minute per repeated reason. Replays starting before deletion finishes cannot publish and rerun afterward; RIB read failures retry from 100 ms up to 5 seconds. Dead plugins are never replayed.

T_stale comes from `stale_seconds` in the input policy: 0 means 5 seconds, and 1 to 30 seconds are allowed, while `STRICT` permits only 0. It governs both delivery grace and affected-group retention. Registration rejects values above `max(5s, hold - 25s)` based on `settings.sid_hold_time_sec` so 25 seconds of propagation plus T_stale fit inside the SID reuse hold. With the default hold of 0, only the 5-second grace is allowed. Preserving holds across restarts requires `settings.pin_maps`, as noted in [settings.sid_hold_time_sec](configuration.md#settingssid_hold_time_sec).

T_stale also sets the deadline (`max(5s, T_stale)` under `KEEP` and `REMOVE`) for restored post-restart outputs and retained re-registration outputs; see [Daemon restart and restored groups](#daemon-restart-and-restored-groups) and [Registering a running plugin again](#registering-a-running-plugin-again). To protect across daemon restarts with `settings.sid_hold_time_sec`, set it to at least maximum outage plus `settings.graceful_restart.restart_time_sec` plus 25 seconds plus `max(5s, T_stale)`.

For owners with keyed groups, a sweeper runs a full apply every 30 seconds even without declarations, repairing external map edits. If the deadline fires while writing is blocked (such as during input loss or replay), it applies at the first opportunity once writing resumes.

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
In the Go WASM SDK, use `Host` from `sdk/go/cplane/guest/query` for `cplane.Client` queries. The plain `guest.Host` returns `ErrQueryAbsent` through the client.
For read-only registration, check that the compiled module imports no `apply_*` functions. The host checks imports even for functions the plugin never calls.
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
Leave room for the cursor in the request buffer too. Split a key list into smaller requests if the host returns -1.
Each page holds at most 4,096 rows and `max_buffer_bytes`.
The host stops reading after 50 ms and returns the rows it has with a cursor, or a retry error if it has none.
The guest's call budget keeps running.

Pages sample live values at different times.
A hash walk advances by bucket and visits keys present throughout the walk, even when another key disappears.
Treat changed keys as possibly repeated or missing.
If a bucket needs more than 4 MiB of scratch space, the host restarts the walk one key at a time, so deduplicate by key.
This fallback and trie walks save the next key before returning a page.
Repeated deletion of unread keys can restart these walks. After eight times the map capacity in steps the cursor expires with -4.
Read a quiet table for a complete inventory.

Each call holds its own reference to one map.
A read grant follows the slot through replacement and restart without reserving it.
An unregistered program leaves no readable map.
A MAP writer keeps the same binding through compatible replacements and prevents incompatible replacement and removal until release.
After restart that binding can come from a restored pin.
A row lasts only as long as its declaration, and rewriting it can erase counters the XDP program updated.

Negative return values have the following meanings; start a fresh walk if the map changed identity:

- `-1`: malformed request or insufficient buffer limit
- `-2`: missing grant
- `-3`: retryable error
- `-4`: unavailable target or stale cursor

## Reading values published by a plugin

Use `vinbero plugin cplane publications --name edge` to read the last complete set from `edge`.
A `PUBLISH` set must have unique keys of 1 to 256 bytes. A value can be at most 4,096 bytes, and all values together at most 4 MiB. Exceeding any limit rejects the whole set.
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

`bpf.MapOperations` exposes over 200 methods and is never handed to plugins directly. Each capability gets a narrow interface, and only the host functions matching granted capabilities are linked; ungranted operations do not exist.

Writes follow per-owner desired-set reconciliation. A plugin declares the entire set it wants, and the core diffs and applies changes. Because only the core holds the diff, a restarted plugin converges simply by re-declaring its desired set without tracking an edit log.

An apply is not atomic. Because BPF maps have no multi-entry atomic transaction, a partial failure leaves earlier writes in place, while idempotency ensures retries converge. Deletions run first so a replaced prefix never appears twice. The transaction opened by `apply_begin` is only a staging unit for declaration chunks: nothing applies until commit.

### Populate a private XDP map

Install `clang`, put `out/bin` on `PATH` after `make build`, and start `vinberod` with `--bgp-enabled`.
Run `make l4lb` from the repository root to register both halves of the [IPv4 load balancer](../../../sdk/examples/cplane-l4lb/README.md).
The controller builds a Maglev table from IPv6 `/128` routes received over BGP.
The program in `headend_v4` slot 16 hashes inner packet flows against this table to select the backend MAC address.

To use your own program, register the XDP half first.
Grant the controller `--capability map`, the matching slot, and one `--map` per private map, such as `--headend-v4-slot 16 --map headend_v4:16/maglev`.
Valid slot types are `endpoint`, `headend_v4`, and `headend_v6`. Only one controller may write a given map. See the [XDP SDK](plugin-sdk.md) for eligible map rules.

`Client.ApplyMaps` (kind `MAP`, 8) replaces entries in named maps while leaving omitted maps untouched.
Each `PluginMapEntry` passes the full granted map name, key, and value. Passing one entry with empty key and empty value withdraws all declared rows from that map.
Duplicate keys, bad sizes, out-of-range array indexes, LPM prefixes with nonzero host bits, missing grants, or quota breaches reject the entire declaration.
For `MAP`, `apply_commit` returns 2 on quota refusal and 4 when accepted with writes pending retry.

The XDP program may update the same rows, such as counting packets alongside each Maglev bucket's MAC address. Because the host compares declared values byte-for-byte against the previous declaration, repeating a declaration or modifying another bucket preserves packet counts, whereas changing a bucket's MAC replaces the whole row including its count. Guest restarts and state-preserving takeovers use the same comparison.

The host reads back a map when first managing it, after a daemon restart, on takeover without cached state, or after partial write failures. After resolving [restart-held keys](persistence.md#controller-owned-xdp-maps), it replaces differing rows in full, deletes undeclared keys including program-added ones, and zeroes removed array elements. Between read-backs it applies only declared diffs, so program-added rows can survive an empty declaration. Per-CPU maps write the same value to every CPU and compare against CPU 0 on read-back; undeclared array slots are zeroed across all CPUs if any CPU is nonzero.

Declare backend maps before maps that reference them. The host writes additions and updates in order of first appearance and deletes old keys in reverse order. Because updates are visible mid-transition, leave room for both old and new keys. On write failure, the host retains the declaration, reads back affected maps, and retries with backoff doubling from 1 second to 1 minute. `self` reports `APPLY` under `map/<grant>/<hex key>` for each pending diff, or `map/<grant>` if the key is unknown.

Recoverable traps preserve map declarations. A replacement controller must re-declare each inherited map before its takeover deadline. On input loss or unregister, declared and held rows are removed after dispatch entries and local SIDs. If an input-policy plugin stops during trap recovery, pending writes are discarded. When removal fails, the host records unfinished cleanup so the next registration completes removal before applying new declarations; retry unregister before removing the XDP program.

### Select a transport path by color

`SR_POLICY` selects transport SIDs for VPN routes while leaving VPN route processing to the built-in applier. For example, [color-steer](../../../sdk/examples/cplane-color-steer/README.md) turns an IPv6 locator into a candidate for color 128; routes whose next hop matches the candidate's endpoint become eligible. Because all VRFs query one table, granted colors are reserved node-wide.

Grant `sr_policy`, one or more nonzero `--sr-policy-color` values or inclusive ranges such as `100-199`, and `--sr-policy-endpoint` IPv6 prefixes. Both default preference and default ceiling are 100; raise `--sr-policy-max-preference` above 100 only to override default LOCAL candidates. Fresh candidates beat `LLGR_STALE` BGP candidates before preference comparison; at equal preference among fresh candidates, LOCAL and BGP win over plugins.

Apply kind 7 replaces the plugin's full candidate set. Each `PluginSrPolicyCandidate` specifies a nonzero color, global-scope IPv6 endpoint, and one or more lists of 1 to 9 global-scope IPv6 SIDs. The first 16 usable lists share flows by `weight`, with 0 treated as 1. Duplicate keys, missing valid lists, out-of-scope values, or quota breaches reject the entire set; an empty set withdraws all candidates.

Trap recovery preserves the last accepted set through replay. Same-name re-registration keeps in-scope candidates until the first accepted set or takeover deadline; identical sets skip map writes and rejected sets leave the deadline unchanged. Input-loss cleanup and unregister remove candidates. See [persistence](persistence.md) for restart holds.

Pending changes, including failed withdrawals, are reported on `self` under keys like `sr_policy/128/2001:db8:ffff::2` and retried from 1 second up to 60 seconds. Candidates that lose selection still enter the table without pending notices.

### Failover for a headend

Declaring 1 to 8 paths per prefix lets the host switch paths before calling the plugin again. The [service chain example](../../../sdk/examples/cplane-service-chain/README.md) routes through a backup while the primary is down. Standard headend capability, trigger prefix, and VRF grants apply. Specify segments, built-in mode, and source on each path and leave those three fields empty on the parent. Hosts supporting paths in sets, groups, and compositions advertise `FeatureHeadendPaths`, bit value 4096.
Plugin slots 16–31 are invalid in `paths`. In `COMPOSITION` and `GROUPS`, specify `src_addr` explicitly on each path or, for a single headend without `paths`, on the entry.

Within the first tier containing live paths, traffic splits by weight from 1 to 65535 with 0 treated as 1; tier 0 takes priority over tier 1. Enable `fail_closed` to drop packets when all paths are down; by default all paths remain active. See [ECMP selection](ecmp.md) for effects on existing flows.

For monitored paths, set `probe.dst` to the IPv6 echo target and grant a covering IPv6 CIDR prefix with `--probe-dst` (use `/128` for one target). Probes traverse the data path segments in order excluding the last SID, unless `probe.transit` specifies 1 to 9 explicit segments. Unprobed paths are always treated as up. When the [prober](configuration.md#prober) is disabled, the host installs paths as up and reports `UNPROBED` for that family on `self`.

Identical path sets (matching weights, tiers, probes, and `fail_closed`) are shared across prefixes and address families for one owner. The host installs the new group before switching the headend and keeps the old group until its last reference disappears.

At every commit, the host checks `max_ecmp_groups` and `max_probe_targets` across both families, keyed groups, accepted compositions, and latest declarations awaiting retry. Graceful-restart holds are excluded, while re-registration carryovers count. After a quota reduction, declarations that add no new path sets or probe targets still succeed.

When replacing a shared group, the new set counts immediately upon acceptance, even while waiting for a VRF or key release. An old group occupies one of the node's 1,024 plugin group slots until removed, though only the new set counts toward the plugin's quota. Quota breaches return a refusal so you can fix and re-declare. If removing an old group fails, the applied declaration still succeeds while the worker retries removal and counts it in `pending_declarations`; flush or unregister retries immediately.

Before releasing a local SID, the host checks standalone headends in both families, including partial writes, restart holds, and pending retries. Any single segment list or ECMP group referencing that SID is withdrawn or replaced; if a reference cannot be cleared, the SID stays held and retries withdrawal. If a keyed group or composition uses the SID, replace or withdraw that declaration first: the host does not partially edit groups or compositions and retries SID release until references vanish from both accepted declarations and installed headends.

During graceful restart, the host validates path descriptions saved in the plugin store against pinned groups and current probe grants, restarting probes for retained groups because live bitmaps do not survive restart.

### Incremental headend apply

The shared headend reconciler keeps a record of the last successful apply per owner and family, and applies headend declarations as diffs against that record. Only added, changed, and removed entries are touched, skipping unchanged entries and full owner-map scans. This covers standalone `HEADEND_V4`/`HEADEND_V6` declarations and composition headends.

Composition MUP uplinks and EVPN service maps use separate applies without this record, reading owner entries from the maps each time. Unchanged MAC FDB entries are not rewritten and shared endpoint gates are acquired once, whereas uplinks and peers are rewritten each time. If a map fills up (`ENOSPC` or `E2BIG`), MUP uplink writes stop for that apply; other errors skip only affected uplinks. Unreferenced gates are released at the end, keeping gates of existing uplinks whose updates failed. If the lease on a shared MUP gate blocks a headend in a live composition, `apply_commit` returns 2. The host wakes the waiting worker when it releases the lease after the last reference to the gate is removed.

If a composition declaration (excluding revision) and its derived values match the last successful apply byte-for-byte, the host runs normalization and scope checks only and marks that revision applied without entering the reconciler. This shortcut is skipped right after instance start, after input loss or partial failure, or right after an `ADVERTISE` apply. See [What scope constrains and what is free within a grant](#what-scope-constrains-and-what-is-free-within-a-grant) for VRF binding re-derivation.

A full apply scans the owner map, prunes stale entries, rewrites all declared entries, and rebuilds the record whenever:

- No record exists, such as the first declaration after daemon or instance startup. When graceful restart keeps pinned headends or adopts restored groups, existing map entries form the initial record; see [Daemon restart and restored groups](#daemon-restart-and-restored-groups).
- 30 seconds or more have elapsed since that family's last full apply.
- The previous apply failed after starting to modify the map.

Incremental applies skip no validation: scope, prefix normalization and duplicates, VRF, quota, and leases for all keys are checked. A key leased by another owner blocks additions and updates even if unchanged, and written keys are also verified in the BPF owner map beforehand. For composition headends, only diffs against the previous composition record go to the reconciler while the record is unchanged and full-apply conditions do not fire, checking leases and owner maps only for written keys.

Failure handling for the record:

- Refusals before modifying the map leave the record intact so the next declaration stays incremental.
- Failures after modifying the map (including deletion-only applies when additions are refused) discard that family's record so the next full apply converges from the map as source of truth.

Full rewrites also repair out-of-band map edits such as `bpftool` changes. Incremental applies do not detect external changes, so they persist until the next full apply, up to 30 seconds plus the next declaration. Repeated identical compositions hitting the shortcut are not repaired; restart the instance or re-register under the same name. Out-of-record changes through the reconciler (incremental ops or scope-narrowing prunes) discard the record. Operator RPCs and built-in appliers cannot overwrite plugin entries due to BPF owner checks.

For plugins without an input policy, snapshot replay after queue overflow uses normal incremental rules rather than forcing a full apply, avoiding extra delay. For plugins with an input policy, the cause of loss and [`on_input_loss`](#input-loss-and-t_stale) determine retained entries and records. Record-less `headend.ApplySet` and `cplane.ApplyHeadendSet` always run full applies.

Headend writes verify per-key ownership up front: BPF per-entry owner maps are final enforcement, while leases reject conflicts early with the conflicting owner's name. Preventing creation of stronger overlapping keys is handled by [Scope](#scope).

A pinned headend with no recorded owner can block a replacement even when no lease covers the prefix.
The host keeps the previous group and reports the protected prefix at startup.
See [Recovery after an interrupted map update](persistence.md#recovery-after-an-interrupted-map-update) for the operator's removal procedure.

### Per-group declarations

Plugins with an input policy can declare headends by group via `PLUGIN_APPLY_KIND_GROUPS`. A group is a headend set tagged with a plugin-chosen UTF-8 key; byte-string route keys for IP, VPN, or opaque families are formatted as RD plus prefix or hex. A transaction includes only changed groups, each given in full (`PluginGroupReplace`). The host passes only diffs to the reconciler and leaves unnamed groups untouched. Empty headend sets delete the group. Empty keys (reserved for composition), NUL-prefixed keys (host-reserved), duplicate keys in one transaction, and invalid UTF-8 are rejected.

Each group specifies an input context and sources, where each source is a host-derived source handle stable across updates, withdrawals, replays, and instances. Entries undergo the same validation as compositions, and the host keeps each group only while its sources stay valid in that context; see [Source withdrawal](#source-withdrawal).

Within a plugin, each entry belongs to at most one group, including the composition headend. A single declaration replacing two groups may move an entry between them; naming an entry held by another group is refused.

The host retains the latest unapplied declaration per group key, applying at commit once published or at publication while pre-publication or replaying. After the [path quota check](#failover-for-a-headend), the host queues groups blocked by an owner conflict or an entry limit and applies the other groups in the declaration. A worker waiting for a headend lease retries pending groups when the holder releases that lease, even if no event arrives. Groups swapping entries apply together. When a replay-omitted group deletion is coupled with a refused group, the host shrinks it to entries needed by other groups except after a mid-write failure.

If an apply fails after starting map changes, the host checks each deleted entry in the map, removes absent ones from records, and keeps failed deletions for retry. Until a subsequent apply or cleanup succeeds, full applies before split group applies are suppressed to avoid redundant rewrites. Orphaned partial writes not in any group record are swept by a full apply, retrying every 14 seconds on failure.

Total unapplied declarations are capped at one `GROUPS` transaction's entry and byte limits, with keys up to 512 bytes and up to 1,024 sources per group. Split applies run in ascending order of net entry growth (excluding handoffs from restored groups) so deletions and shrinks free quota before additions are checked.

Committing an accepted declaration returns 0 even if some groups remain pending; pending groups appear in output status (`output failure`) and need not be resent.
An instance can have four transactions open at once. A fifth `apply_begin` returns generation 0 without opening a transaction.
If the host refuses a `GROUPS` begin at that limit, a put fails or the commit fails (for example, by exceeding the pending cap), the host replays input so the plugin can declare the groups again. The retry delay doubles from 1 second. Five consecutive replay failures stop replaying, log an error, and show in output status until a replay for another reason succeeds. Plugin-initiated aborts do not trigger replay.

If a single group exceeds transaction entry or byte limits, the host skips decoding its headends. Invalid-source groups are ignored; valid or source-less groups report the breach in output status while preserving prior entries and applying other groups normally, with per-transaction and per-plugin caps on diagnostic records.

During replay, the plugin declares every group it wants to keep and then signals completion once (`groups_complete`, SDK `CompleteGroups`) in a `GROUPS` transaction. If no `GROUPS` transaction was refused since replay started, undeclared groups are deleted at publication when signaled during replay, or at commit when signaled after. Without this signal, omission alone does not delete groups; holding non-empty keyed groups without signaling at publication logs one error and shows in stats output status. Route-change declarations still apply before completion, and publication still deletes groups with undelivered sources per [Source withdrawal](#source-withdrawal).

When re-registration inherits outputs directly, group records and output-failure status carry over, while stopped-replaying state is cleared and unapplied declarations are discarded. Before takeover, the host aligns owner headend and owner maps with records; if alignment fails, takeover falls back to timed retention as described in [Registering a running plugin again](#registering-a-running-plugin-again). Successful flushes such as `unregister` clear unstated and refusal status.

### The data plane boundary and aux

A plugin local SID's aux (`aux_raw`) sits inside the `sid_aux_entry` union, which built-in behaviors interpret by SID action. Passing aux unchanged when a plugin's data plane half tail-calls a built-in slot would let plugin bytes be read as built-in layouts and bypass VRF grants to decap into arbitrary VRFs.

Therefore, built-in aux lookup returns NULL whenever the active action is in the plugin slot range (32 and above for endpoints), while plugins continue reading their own aux in their own programs. Built-in End.DT4/DT6/DT46 instead read the VRF ifindex from a dedicated `plugin_endt_vrf_map` written by the host and read-only (`BPF_F_RDONLY_PROG`) to all programs. The control plane allocates a nonzero aux index for any plugin local SID with `decap_vrf`, validates VRF scope, writes the L3 device ifindex, and deletes the grant on release. Missing grants fail closed and drop rather than falling back to the ingress table.

With the plugin store enabled (`settings.cplane_plugins.enabled`, the default), re-declaring an existing SID with changed `decap_vrf`, locator, argument length, or CSID flavor performs a handover. The host allocates a new-generation address and notifies the plugin, while the old SID drains with its old VRF grant and referring routes intact. Draining SIDs are deleted 30 seconds after referring routes cease and the change hook runs, or after 10 minutes after withdrawing remaining referring routes.

Re-registering an input-policy plugin also hands over in-scope local SIDs; SIDs not re-declared within the hold (`max(5s, T_stale)`) are deleted, as described in [Registering a running plugin again](#registering-a-running-plugin-again). Draining SIDs whose locator, slot, or VRF leave scope are removed immediately, and both active and draining SIDs count against `max_local_sids`. With the store disabled, changing `decap_vrf` on an existing name is refused as a whole set; declare under a new name and remove the old name once routes move. A new instance may change `decap_vrf` the first time it declares a SID retained across re-registration. In that case the host withdraws the old routes and allocates a new address.

Removing a SID returns its address to the locator. Because the address can be reused for another VRF after wrap-around or daemon restart, configure `settings.sid_hold_time_sec` to delay reuse; preserving holds across restarts requires `settings.pin_maps`.

Local SID install and `VrfDelete` share a grant lock so grants never reference a VRF being deleted, and install also verifies the kernel VRF device exists. Because the grant map is not pinned, it starts empty after a graceful restart switchover, dropping decap packets until the plugin re-declares its SIDs and restores grants.

The kernel blocks plugin writes to `sid_function_map` and `sid_aux_map` with `BPF_F_RDONLY_PROG`. See [RO maps enforced by the kernel](plugin-sdk.md#ro-maps-enforced-by-the-kernel).
Vinbero writes `tailcall_ctx_map` for each packet, so it cannot set this flag on that map.
Even with `ro_enforce=warn`, the server rejects a plugin if `checkROWrites` detects a write to any of ten shared read-only maps (`tailcall_ctx_map`, `sid_aux_map`, `sid_function_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `esi_peer_map`, `mup_uplink_v4_map`, `mup_uplink_v6_map` and `sr_policy_map`).
The four plugin dispatch `PROG_ARRAY` maps are shared read-write. The validator checks tail-call targets separately.

Plugin ELFs follow a semi-trusted operator-reviewed trust model. `checkROWrites` is a best-effort misuse detector rather than a hostile-ELF sandbox: it tracks registers, stack slots, and helper arguments across the entry body and reachable subprograms, but cannot resolve kfunc or dynptr pointers or unresolved writes inside subprograms. Allowing third-party ELFs would require structural isolation.

### Using a plugin SID in a uSID container

Set `LocalSID.CSIDFlavor` to `cplane.CSIDFlavorNext` in the `LOCAL_SID` declaration and pick a uSID locator.
The host installs the block, node, and function prefix in `sid_function_map`: `/64` for F3216, `/80` for F4816, and `/96` for F3232.
Remaining bits carry subsequent C-SIDs, so `ArgumentLen` must be 0.
If the endpoint expects a specific layout, set `LocalSID.ExpectedCSIDFormat` to `F3216`, `F4816`, or `F3232` so mismatched declarations fail before installation.
The [XDP plugin](plugin-sdk.md) pops the node and function.
Omitting the field (`CSIDFlavorNone`) keeps `/128` matching for argument-less SIDs.
Without `FeatureLocalSIDCSID` (mask 64, bit 6 in `input_features`), the Go SDK returns `ErrNoLocalSIDCSID` before opening a transaction.

Advertise the SID using a claimed codepoint such as `0x8001`. For `ADVERTISE`, the host attaches the locator's SID Structure with AL=0; raw Prefix-SIDs in compositions must specify that structure explicitly. Installed NEXT SIDs reject family defaults, standard NEXT-C-SID codepoints, and unclaimed behaviors, rechecking routes waiting on SID allocation before advertising. Peers implementing [RFC 9800 §6.2, S12](https://www.rfc-editor.org/rfc/rfc9800.html#section-6.2) can append the SID at the end of a container when the block matches and space allows; placing it mid-container requires explicit operator construction.

### Changing the aux and slot of a live SID

Re-declaring an existing SID with changes only to aux bytes or slot (keeping name, locator, argument length, CSID flavor, and decap VRF unchanged) updates the dispatch entry in place without deleting it. The host writes the new aux to a fresh aux index, installs its decap grant if needed, and overwrites the same key with the new slot and aux index. Because single-key LPM trie updates appear atomic to readers, packets never miss the SID.

On kernels that reject updates to a full LPM trie (see [prerequisites](getting_started.md#prerequisites)), a full `sid_function_map` falls back to delete-and-recreate, restoring the old entry on failure or returning an error with no entry if restore also fails. Because the address does not change, referring routes are not withdrawn. After waiting one second for packets in flight, the host deletes the old grant, clears the aux data and releases the index.
If a step fails, the host logs the index and SID prefix and retries the release.
After a failed write to the aux data or owner map, it waits one second before retrying.
While the grant remains, vinberod refuses to delete the VRF.
When the daemon stops, it leaves pending indices for graceful restart and reclaims them at the next startup.

The inventory record updates before the map entry and rolls back on failure; if rollback also fails, the next startup detects the mismatch and rebuilds the entry. Each replacement with aux or decap VRF consumes one new aux index freed 1 second later, so exceeding free indexes within 1 second fails and preserves the old pair.

Post-restart unconfirmed SIDs are rebuilt as before. Changing locator, argument length, or CSID flavor performs a handover when the store is enabled (see [The data plane boundary and aux](#the-data-plane-boundary-and-aux)) or rebuilds when disabled. If the entry or its owner record is missing during a live update, the host rebuilds the entry without withdrawing referring routes.
If the rebuild fails, the host keeps the address and the next declaration withdraws the routes before recreating the entry. Because removing an old slot from scope at re-registration prunes the SID before re-declaration, include both old and new slots in scope when migrating slots.

## Lifecycle

- Re-registration under the same name is an in-place upgrade. The new instance starts with the same owner tag and converges declarations onto retained state, removing anything outside narrowed permissions. Under an input policy, if registration is unchanged and groups inherit with their sources, those groups have no deadline; other eligible outputs such as SR Policies stay until new declarations apply, up to `max(5s, T_stale)`. Unrecovered input faults force full removal before replay. See [Registering a running plugin again](#registering-a-running-plugin-again).
- Re-registering a WASM plugin under the same name with identical module bytes, input policy, families, behaviors, capabilities, scope, and limits reuses the compiled module, including config-only updates. The guest instance, linear memory, and host ops are still rebuilt, and admission, ABI, and `configure` checks still run. The cache is shared only across generations using the current module and is dropped on module change, switch to native, or `unregister`.
- Declarations made inside `configure` are staged until registration succeeds, preventing orphaned state on instantiate failure or pruning a live predecessor's entries on upgrade failure.
- `unregister` is deliberate teardown: stop delivery, close the instance, and flush owner state. Claims and store entries are released only after flush succeeds; on flush failure, the plugin returns to the registry for retry.
- After a trap or call-budget overrun, the host recreates the instance and replays a RIB snapshot. The host allows five consecutive restarts.
  `restarts` in `stats` reports the maximum of the overall failure count and the separate counts for ticks, observations and publications.
  Each failed call increments the overall count. Only a successful event batch or tick after replay and publication resets it. Only a successful tick at that point also resets the tick count.
  The observation count resets on successful delivery of the `self` end-of-replay marker. The publication count resets when the feed finishes delivering its pending set. See the table below for the state that survives a trap.
- A plugin without an input policy stays fail-static after stopping and refuses further calls; operators run `unregister` to withdraw stale routes.
- When a plugin with an input policy stops, the host clears publications, withdraws advertisements and removes SR Policies, service entries, headends and groups. Once these steps succeed it releases local SIDs, clears private XDP maps and releases leases. Failed deletions retry on the worker's 15-second timer with `cleanup_pending` set to true until completion. Post-stop input loss or invalid input leaves the recorded `input_fault` unchanged. If the daemon stops mid-cleanup, the next startup flushes before replay; see [Daemon restart and restored groups](#daemon-restart-and-restored-groups) for plugins that declared groups in the previous run.
- On a registration update, the new instance becomes current before the old instance stops, and may write only after the old instance stops and takeover (or out-of-scope pruning) finishes. If the new instance stops before takeover, an input-policy plugin deletes all outputs (retaining old claims and unrestored status on failure), while a plugin without an input policy prunes out-of-grant outputs and leaves the rest stopped. Both return an error while persisting the new registration; prune failures follow [Removing capabilities and narrowing scope](#removing-capabilities-and-narrowing-scope). VRF binding changes during takeover apply once takeover finishes, or after the new instance's replay publication for composition routes.
- Daemon shutdown does not flush state. Upgrades complete subscription before touching the old instance. Swapping instances rebuilds instance-local state such as notified-SID tracking and publication staging so a failed instantiate never applies an empty declaration.
- For complete sets, a newer commit of the same kind discards older pending retries; `GROUPS` replaces pending declarations per group key.
- Publication occurs at a host-side barrier after the worker finishes end of replay and held live events. Drops or rescan requests during replay advance the generation so stale completions never publish. At most one staged set per kind (latest per key for `GROUPS`) is kept pre-publication and applied in commit order. When both `ADVERTISE` and `COMPOSITION` are staged, the later route declaration takes precedence and an earlier composition applies forwarding writes only; if the later declaration is refused, both apply in original commit order.
- Local SID updates and deletions run only after referring advertisements are withdrawn, retaining the SID if withdrawal fails. Duplicate names and quota breaches fail before touching advertisements.
- The host keeps transactions that fail at publication and retries them before the next delivery. If another owner holds a headend lease that blocks a transaction, releasing the lease also wakes the worker. The host counts pending transactions in `pending_declarations` and logs the first failure as a warning. This lets restored plugins recover when a missing locator or VRF becomes available.

wazero has no fuel metering: exceeding the call budget cancels the context, closes the module, and recreates the instance. The budget counts guest execution and host functions, excluding time waiting on `applyMu` held by another plugin's reconcile; see [Known limitations](#known-limitations). Calls whose budget expired cannot open, put, or commit declarations so nothing reaches the data plane.

Because wazero checks cancellation only at loop headers, straight-line recursion or large `memory.fill` calls could block a goroutine. Before compiling, the host instruments bytecode with a decrementing cost counter checked at `2^18`-unit intervals across function entries, calls, bulk memory/table instructions, and imported host calls. This keeps normal overhead to a few percent while reliably stopping runaway guests. An already-started single instruction or `random_get` runs to completion, and code rewriting disables DWARF line numbers. `instantiate` runs under the same budget to stop infinite loops in the start section.

The table below summarizes each successful transition, with leases included in map state:

| transition | behavior claim | store | running registry | map state and advertisements |
|---|---|---|---|---|
| register (new) | Taken. Rolled back on a failure before instantiate | Persisted once complete | Added | Built according to declarations |
| restore succeeds | Stays as reserved at startup | Kept | Added | Local SIDs are reserved from the inventory, and re-declaration takes over the entry at the same address or rebuilds it. Advertisements are also rebuilt from declarations |
| restore fails | Kept (withholding continues) | Kept | A failure before publish is not added and is recorded as unrestored. A persist failure after publish stays running and is also listed as unrestored (below) | A failure before the prune touches nothing. A failure after the prune started shrinks by what could be deleted. Slot and locator reservations remain from the manifest's scope and the SID inventory |
| upgrade (re-registration under the same name) | Replaced by the new set. Removed codepoints are returned before the old state is reconciled | Updated | Instance swapped (same owner tag) | With an input policy, state the new registration allows is kept if the old instance followed its input without a fault, and the new instance's declarations absorb the difference. After a change, what they leave out goes within 5 seconds, or T_stale when longer |
| unregister | Released after a successful flush | Deleted after a successful flush. A deletion failure is an error and can be retried | Removed. On a flush or store deletion failure, left as dead or unrestored | The owner's state is deleted and advertisements withdrawn even if the guest does not start |
| forget (unrestored, with no tracked forwarding state except headends when using `--force`) | Released after the store deletion | Deleted | Removed from unrestored | Untouched. Slot and locator reservations are returned |

In same-name replacements using the input API, the host compares config as raw bytes without interpreting plugin-specific fields such as `observe_only`. Changed config bytes cap prior output retention at `max(5s, T_stale)`, so switching from writer to observer removes prior outputs without requiring an empty declaration or write permissions. When config bytes, input permissions, and limits match, outputs transfer without a deadline even across native and WASM.

Partial failures leave the following state:

- Failures before instantiate (claim conflict, validation, admission) roll back claims and leave nothing. A persist failure after publish returns an error while keeping the running instance and new claims: failure before manifest rename reverts to the old version on restart, while directory-sync failure after rename usually restores the new version without crash durability. Scope-prune failures drop the plugin to unrestored with new claims kept, as in [Removing capabilities and narrowing scope](#removing-capabilities-and-narrowing-scope). A post-publish persist failure during restore lists the plugin in both running and unrestored, though `forget` refuses running plugins so state stays intact.
- Restore and re-registration prunes run per surface and per entry without rolling back completed deletions.
- `unregister` clears publications, synchronizes SID inventory, withdraws advertisements and removes SR Policies. A failure here stops cleanup.
  Next it removes MUP and EVPN forwarding state. Even if that fails, it attempts both IPv4 and IPv6 headends and ECMP groups.
  Only after these steps succeed does it release local SIDs, flush private XDP maps and release leases, in order.
  Completed deletions stand. A failure leaves a running plugin dead or an unrestored record available for retry. Store-deletion failure after flush behaves similarly: failures before manifest unlink retry restore on next boot, whereas failures after unlink vanish on next boot.
- `forget` releases claims and delegations only after store deletion succeeds; failures leave everything intact for retry.

### What happens to each output

Summary across the five operator-facing events. Plugins without an input policy keep outputs across recoverable traps and converge via replay. Plugins with an input policy keep map declarations and SR Policies across recoverable traps while deleting other source-less outputs.

| output | trap | input loss | re-registration | unregister | daemon restart |
|---|---|---|---|---|---|
| headend entry of a full set | kept; the new instance declares it again | none: a plugin without an input policy has no input loss, and a queue overflow is repaired by a snapshot replay | kept until the new instance's first full declaration leaves it out; there is no timer | deleted after the advertisements and before the local SIDs | kept with `pin_maps` and graceful restart; the hold after settlement is 5 seconds, or ends at the first complete declaration |
| group with a key | kept; a group the replay has not reached goes after T_stale under `KEEP`, at once under `REMOVE` and `STRICT` | `KEEP`: affected groups forward for T_stale, then go; `REMOVE`: affected groups go at once; `STRICT`: every group goes at once | inherited with its sources if the registration is unchanged; otherwise kept until `groups_complete` or the deadline | deleted | kept as a restored group only for a plugin the store marks as having declared keyed groups |
| composition: headend, MUP uplink, EVPN FDB entry and peer | deleted with the other outputs that name no sources, and declared again in the replay | deleted under all three modes; an EVPN entry kept from before a restart waits for its deadline under `KEEP` | kept until a composition declares it or the deadline | deleted | EVPN entries kept with graceful restart; the headend only as restored groups; MUP uplinks not restored |
| advertisement | withdrawn with an input policy, kept without one | withdrawn immediately in all three modes | kept until a set or a composition declares it or the deadline; withdrawn at registration if the new scope or claim does not allow it | withdrawn before forwarding state is removed | not restored; the declarations advertise again |
| SR Policy candidate | kept until the replacement declares its set or the deadline | removed by the input cleanup | kept until an accepted set or the deadline | removed | not restored on a cold start; with graceful restart the stored candidates are put back before the sweep, all of them or none |
| local SID | kept without an input policy, otherwise released after dependent groups | released after dependent forwarding state, before private map rows | kept in scope and taken over in place; removed if not declared within the hold | released after the headend, before the map rows | restored from the inventory and taken over in place |
| private map declaration | kept; a replacement must restate it before the deadline | declared and held rows removed after the dispatch entries and local SIDs | a replacement must restate each inherited map before the deadline | removed after the dispatch entries and local SIDs | the pinned rows are adopted: with graceful restart they are held until a complete declaration or 5 seconds after the decision; the declaration is diffed against the map and only the difference is written |
| published set | `stale` until the next declaration | `pending`: the cleanup clears the set | kept for at most 5 seconds or T_stale, then `pending` | `absent` | `pending`; only the registration survives |

### Registering a running plugin again

When re-registering a running plugin with an input policy under the same name, the host can preserve outputs across replay depending on what changed. Route targets are compared by wire value, so `1.0:7` matches `65536:7`, whereas `0.65000:7` and `65000:7` have different AS types and differ.

- If config bytes, input policy, families, behaviors, capabilities, scope, and limits are all identical and the previous instance finished processing its input and declarations, the new instance inherits groups and sources with no deadline.
- Otherwise (changed config or permissions, undelivered events, unapplied compositions, or mismatched group records), the host retains only outputs permitted by the new registration with a deadline. Disallowed outputs (removed capabilities, out-of-scope entries, unclaimed-behavior routes) are removed immediately, withdrawing advertisements first and deleting local SIDs last.

Rules for timed output retention:

- Outputs not re-declared by the new instance are deleted after `max(5s, T_stale)` from the registration that first held them; repeated re-registrations do not extend the deadline. To delete immediately, `unregister` first.
- Deadlines are checked per output: an entry matching the latest pending declaration or in-replay composition survives its deadline and is rechecked 1 second later. Unapplicable declarations (such as a single group exceeding `max_headend_entries`) and declarations from failed replays do not protect entries.
- Failed BGP withdrawals do not extend deadlines and continue retrying even if replay replaces declarations. Routes omitted from the new declaration never return on binding changes.
- Local SIDs stay usable while settings changes or sibling SIDs retry; before releasing a SID, referring advertisements are withdrawn and referring headends are removed.
- If a headend map fills up, the host retries after removing undeclared kept headends for the same owner in that family, or in both families if the other family is full or `max_headend_entries` is exceeded. While a composition awaits retry, headends are not freed to make room for `GROUPS`.
- Re-declaring identical headends or advertisements causes no map rewrites or BGP resends. Unchanged composition routes stay on the wire, and accepting a new route declaration clears the re-registration deadline even on status 4.
- During timed handover, the host retries pending writes and inherited held declarations without extending the original deadline. At publication, the host wakes the new worker to retry inherited declarations that replay did not replace. If a headend lease still blocks a declaration, the worker watches for its release. Lowering quotas such as `max_headend_entries` does not evict existing outputs at registration; it applies to the new instance's declarations.
- Input loss before the new instance declares follows `on_input_loss`: `KEEP` withdraws advertisements and holds other outputs until deadline, while `REMOVE` and `STRICT` delete immediately. Map entries and SR Policies are removed in all modes.
- If the previous instance was stopped, faulted, had unrecovered input loss, or owed deletions, registration deletes owner outputs so replay rebuilds them, except that map declarations and SR Policies keep their deadline during trap recovery. If the new instance stops before takeover, all outputs are deleted and retried until complete.

Two plugins can declare the same headend prefix in a VRF. The first to acquire the lease keeps the entry until it gives it up. To move a destination, withdraw the route from the first plugin or re-register it with a configuration that omits the destination. Once the host removes the row and its owner record, it releases the lease and wakes any plugin with a pending declaration blocked by that lease. If several plugins are waiting, the first to acquire the released lease wins. A plugin must resubmit a live `HEADEND_V4` or `HEADEND_V6` declaration that the host rejected without retaining it.

When an input-policy plugin stops or re-registration clears its outputs, a waiting plugin can claim a headend as soon as the host releases it, leaving the new instance waiting if it declares the same prefix during replay.

### Daemon restart and restored groups

With graceful restart enabled, pinned `HEADEND_V4` and `HEADEND_V6` entries within scope keep forwarding even if a plugin without an input policy declares an empty set before BGP neighbors are added. New keys install immediately while changes and deletions to restored keys wait. Leases survive traps and re-registration; narrowing scope removes out-of-scope entries immediately and `unregister` removes all. Quotas count only declared entries, so maps may temporarily hold more entries than the quota.

Once graceful restart settles, the first complete declaration from a post-settlement replay ends the hold for that family; declarations made while routes remain queued count as incomplete. If none arrives within 5 seconds of settlement, the last accepted set applies. With graceful restart disabled, the first declaration applies immediately. Even when quota, capacity, or ownership blocks additions, omitted entries outside the hold are removed, and timing out while refused removes all held entries.

When restoring a plugin with an input policy, the host checks for a store mark indicating keyed groups were declared in the previous run. Only with that mark are headends kept as restored groups; without it (or if unreadable), headends are deleted as before. In-scope local SIDs are preserved regardless of the mark and adopted via `adoptPinned` on re-declaration.

- Applies only when no plugin of the same name is running, such as startup restore or re-registering an unrestored plugin. In-scope headends become one source-less group per output; out-of-scope headends, local SIDs, advertisements, and service entries (other than EVPN below) are deleted.
- When a declared group names a restored output, it adopts it without rewriting identical map entries.
- Restored groups and unadopted local SIDs survive until graceful restart settles (startup when disabled), and the first complete post-settlement replay declaration deletes unadopted entries. Remaining entries expire after `max(5s, T_stale)` post-settlement; local SIDs omitted from a local SID declaration are deleted immediately.

With `settings.graceful_restart.enabled`, plugin EVPN entries (`PluginEvpnForward`) also survive pre-settlement restores or re-registrations without needing a mark, since compositions declare all EVPN entries each time. FDB entries and peers in delegated bridge domains are kept, matching peers reuse their original indexes, and peers whose SID list changed take a separate index while undeclared FDB entries still point to the old peer. The first post-settlement composition or `max(5s, T_stale)` deletes unadopted entries in FDB-then-peer order, retrying failures every second, during which `quotas.max_headend_entries` may temporarily be exceeded.

If post-restart route bursts trigger queue overflow or traps, `on_input_loss` governs restored outputs (headends, local SIDs, and EVPN entries): `KEEP` (default) preserves them until the earlier of `max(5s, T_stale)` post-settlement or the first complete declaration, while `REMOVE` and `STRICT` delete immediately. Plugin stops and strict input faults delete all outputs regardless of mode.

Three practical constraints apply for operators:

- Post-settlement grace defaults to 5 seconds (lengthened to T_stale under `KEEP`/`REMOVE` if `stale_seconds` exceeds 5, never shortened below 5); undeclared restored outputs disappear briefly after expiry.
- Only `KEEP` shields restored outputs from post-restart queue overflows; `REMOVE` and `STRICT` delete them immediately.
- Only registrations with no running plugin of the same name restore outputs; re-registering a running plugin carries over existing restored state and deadlines while pruning disallowed items immediately.

### State transition diagram

An upgrade keeps the owner tag. Failure before publication rolls back new claims and leaves the previous instance running. A replacement failing before takeover stops immediately. For a running owner, traps or budget overruns recreate the instance and replay snapshots; failing recreation or exceeding consecutive failure limits stops the plugin.

```mermaid
flowchart TD
    A["Absent"] -->|register| R["Running"]
    R -->|stop daemon| S["Stored"]
    S -->|restore| R
    R -->|unregister| F["Flush and remove"]
```

Daemon shutdown leaves forwarding state and stored records intact. Partial `unregister` failures keep completed deletions and leave the stopped plugin and its claims in the registry for retry. Startup restores failing before publication are recorded as unrestored until a later registration or restore succeeds. `forget` releases reservations only when eligible and store deletion succeeds.

Non-obvious states:

- "Running, persist not established": a post-publish persist failure leaves the instance, claims, and state active in this run, while the store holds no manifest, the old version, or an unsynced new version depending on where failure occurred.
- "Pinned state without claim reservation": the restart outcome if no manifest was visible, leaving pinned state without reserved claims so routes with that codepoint reach built-in handling; resolved as in the persist-failure row above.
- "Flushed, manifest remains": `unregister` flushed state successfully but failed store deletion before manifest unlink. Running plugins remain dead in the registry and unrestored ones stay unrestored; both allow retrying `unregister`, while a restart retries restore as in [Lifecycle](#lifecycle). Failures after manifest unlink hold reservations in the current process until retry succeeds, with no manifest left for the next boot.

The double listing from a post-publish persist failure during restore occurs because the instance keeps running while restore logs every error uniformly. Harm is limited to display confusion, since `forget` refuses running plugins.

## Local SIDs and daemon restart

With `settings.cplane_plugins.enabled: true`, the store saves allocation records in `local-sids/state.json`, including plugin name, SID name, address, locator definition, function, slot, aux bytes, and `DecapVRF`. `local-sids.version` marks inventory adoption. Updating a plugin's manifest or WASM never overwrites this inventory.

Before downgrading `vinberod` to a version predating `CSIDFlavorNext`, withdraw all local SIDs declared with that flavor: older versions refuse to start if any record in `local-sids/state.json` still includes `csid_flavor`.

For the same plugin name, SID name, and locator address structure, the same SID returns across daemon restarts regardless of `pin_maps`. Locators with changed prefix, block/node/function/argument lengths, or behavior are refused. Auto-allocation range changes are allowed while keeping existing functions reserved even outside the new range.

At startup, inventory loads and reserves addresses before config locators and the exporter. Unregistered locators are never auto-created; when later registered with the same definition, reserved functions are claimed first. Reservations persist past forced locator deletion and remain protected even when BGP is disabled.

The inventory records allocations, not map install success. Post-restart SIDs stay unconfirmed and unused for route advertisement until re-declared. If re-declaration matches the inventory and the pinned map holds the matching entry, the host adopts it in place and writes only the decap grant, since the grant map is not pinned and starts empty. Changing locator, argument length, CSID flavor, or decap VRF performs a handover as in [The data plane boundary and aux](#the-data-plane-boundary-and-aux); other mismatches recreate the dispatch entry with a brief forwarding interruption. On map read, VRF resolution, or grant write failures, nothing is deleted and the next retry adopts the entry.

Pinned entries are adopted only while their identity matches: plugin name, SID name, generation, and VRF object consisting of name and `vrf_id`. A VRF deleted and recreated under the same name while stopped is a different VRF and is not adopted; instead it hands over to a new generation's address, removes the old entry, and holds it under `sid_hold_time_sec` if configured. Even if one SID fails due to a missing locator or VRF, unchanged sibling SIDs are still adopted and keep forwarding.

Plugins with an input policy also adopt restored local SIDs regardless of the store group mark; see [Daemon restart and restored groups](#daemon-restart-and-restored-groups). In-scope SIDs are adopted in place with grants restored on re-declaration, out-of-scope SIDs are removed immediately, and undeclared restored SIDs expire `max(5s, T_stale)` after graceful restart settles.

The daemon restores plugins before adding BGP neighbors and waits up to 5 seconds total for initial declarations before sending End-of-RIB. Startup proceeds even on restore failure or timeout, and declarations depending on unregistered locators or VRFs retry on later ticks or declarations.

With pinning enabled, vinberod saves `sid_function_owner_map` alongside the dispatch.
At restart, a record in the persistent ledger lets the host remove a leftover dispatch without an owner only at the exact recorded prefix.
Ignoring the aux index, the entry must contain just the recorded slot as its action, with every other field zero.
The host leaves entries with different contents or another owner in place.
If another owner's entry sits at a recorded address, the name moves to a new generation without touching that entry; new allocations colliding with existing entries fail before writing inventory.

Allocations write maps and grants only after an atomic inventory write and fsync, returning the address to the guest afterward. Confirmed SIDs changing only aux or slot update in place per [Changing the aux and slot of a live SID](#changing-the-aux-and-slot-of-a-live-sid); other changes hand over when the store is enabled per [The data plane boundary and aux](#the-data-plane-boundary-and-aux) or withdraw and recreate when disabled, except changing `decap_vrf` is refused with the store disabled. Deletion runs in order: withdraw referring advertisements, remove dispatch and grant, update and sync inventory, and release the reservation.

Legacy stores migrate to an empty inventory. After introduction, missing, corrupt, unknown-version, duplicate, or inconsistent inventories prevent startup so active SIDs are never reallocated to other users; restore from backup and restart. Sharing one store across multiple daemons is unsupported. With the store disabled, SID names live only in memory, and data plane programs must always be registered separately.

## Quotas and limits

Quotas bound state held by one plugin, and limits bound its resources. Both are per plugin: 0 selects the default, negative quotas mean unlimited (except `max_observed_keys`, which stays at 1,024), and negative limits select defaults. Declarations exceeding a quota are refused with a reason without evicting existing state.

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

Fixed limits also apply. One declaration holds 4,096 to 131,072 entries subject to the decoded-memory cap in [The registration as seen by a plugin](#the-registration-as-seen-by-a-plugin). All plugins together share 1,024 node-wide ECMP group slots including pending removals. One publication topic holds at most 65,536 keys.
All plugins share `settings.cplane_plugins.sr_policy_pool` distinct `(color, endpoint)` keys (default 256, maximum 1,024).
A plugin installs at most 1,024 candidates including restored ones. If its quota permits more than the available capacity, excess candidates wait with status `WAITING` and reason `CAPACITY`.
Entries kept solely for graceful restart are exempt from `quotas.max_headend_entries`. For input policy bounds, see [Limits of the input policy](#limits-of-the-input-policy).

## Known limitations

Full applies in [Incremental headend apply](#incremental-headend-apply) detect external edits and drift, so out-of-band map changes persist until the next full apply, which runs every 30 seconds by default and is not a daemon setting. Incremental applies still decode and validate every declared entry, skipping only BPF map syscalls.

Full apply duration scales with map size. Reconciles serialize across plugins on `applyMu`, but waiting for another plugin's reconcile is excluded from the caller's call budget so a slow neighbor does not kill an instance, though wall time may exceed `call_timeout_ms`. A plugin's own full apply and waits on the shared headend writer lock do count toward budget, so raise `call_timeout_ms` for large maps. Commits whose budget expired before acquiring `applyMu` time out without applying.

A short forwarding gap remains between removal of the old row and installation of the new one. The worker must acquire `applyMu` and recheck the declaration.

The first lease release wakes the worker immediately. After each retry triggered by a release, the worker waits ten times as long as that retry took, up to one second, before handling the next wake. The worker handles all headend and BGP advertisement releases that arrive during this pause in one retry.

Pending declarations still get a retry before the next event or on the 15-second timer. This fallback covers rows written directly by operator RPCs, which have no lease to release. The built-in BGP applier wakes waiting plugins when it releases a lease. When the applier itself is waiting for a VPN prefix, it retries tracked routes with backoff.

Binding `MaxPrefixes` counts plugin advertisements and auto-advertise exporter (`pkg/bgp/export`) routes separately, so a VRF using both can advertise up to each cap.

MUP and SR Policy advertisements carry no producer names and rely on their respective RPC services to reject conflicts. EVPN routes from both auto-advertise exporters and operator RPCs write through producer-named views without overwriting each other.

The conformance harness validates only scope rules decidable without a daemon, omitting locator containment and VRF binding checks. It uses the same `ParseScope` as operators so it is never looser than the daemon, and verifies advertisement behaviors against claims.

Advertisement behavior checks match codepoints against claims rather than inspecting what the data plane actually executes per SID. Because local SID declarations carry no codepoint, any claimed codepoint can be attached to any SID allocated by that plugin.

With the cplane store enabled, the local SID inventory restores before guest startup and is visible to restore-time scope pruning, whereas advertisements disappear with the BGP session. With the store disabled or for pre-inventory SIDs, names cannot be restored and only entries identifiable from owner records are swept.

Tracking location and visibility across prunes and flushes:

| surface | where tracked | prune right after restore | prune on re-registration | flush on unregister |
|---|---|---|---|---|
| headend | BPF map. The reconciler records the set from the previous apply per owner and scans fully on a full apply | Entries with an owner record are visible | Visible | Visible. Deleted after advertisements and before local SIDs; failed entries and their leases remain |
| local SID | The cplane store's inventory and the live set restored from it | Visible with the store enabled. Only deletion targets are removed | Visible | Can be deleted from the inventory even before re-declaration. Reservations are released after the map removal and the inventory update complete |
| advertisement | In-memory live set. Wire ownership is tracked by the gobgp session's producer | Not visible. Empty right after a restart, and the wire side is gone with the session | Visible | Visible. Withdrawn first |
| behavior claim | The demux's claim registry. Withdraw decisions also use the per-path ledger | Not subject to prune. Reserved at startup from the manifest before the demux starts | Not subject to prune. An upgrade takes the union with the old set before instantiate and replaces it with the new set before subscribing | Not subject to flush. Released after a successful flush |
| lease | In-memory lease table. The per-entry owner map is the final enforcement | Visible from the headend owner scan; the local SID and advertisement parts are not | Visible together with owner state, and shrinks with the prune | Removed together with owner state. Leases of entries that could not be deleted remain |

Plugins with a local SID inventory can be cleaned up with `unregister` even if their WASM fails to load, and `forget` is refused while inventory remains. Owner collisions or map failures keep claims and reservations until you resolve the conflict and retry `unregister`. Running `forget` on an unrestored plugin without inventory returns reservations while leaving map state behind; do not reuse slots or locators referenced by leftover entries. Forced cleanup of inventory-less state is not implemented.

Control plane and data plane halves have no built-in coupling, readiness check, or enforced upgrade order. Register the data plane half in a slot first, then register the control plane half with that slot in scope.

## ABI

Host and guest exchange byte buffers in linear memory structured with protobuf (`proto/vinbero/v1/cplane_plugin.proto`). Buffers belong to the guest: the host calls guest `alloc` to write inputs and calls guest `free` after the call returns, and also frees the status buffer returned by `handle_events` after copying it. Never double-free from the guest. After any trap or timeout failure, the host never calls into the guest again, including `free`, and marks the instance failed.

Guest exports:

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

Host functions, all imported from the `vinbero` module:

| host function | meaning |
|---|---|
| `log(level, ptr, len)` | Writes to the daemon log |
| `now_monotonic() -> i64` | Monotonically increasing ns on the same clock as `on_tick` |
| `input_features() -> i64` | Bitmap of the input formats the host can pass and the features the host supports (such as headend VRF) |
| `grants(ptr, cap) -> i32` | Writes the registration (`PluginGrants`) into the guest's buffer and returns its length |
| `query(ptr, len, out, cap) -> i64` | Reads a page of host state and returns its encoded length |
| `apply_begin(kind) -> i64` | Opens a desired-set transaction (headend v4/v6, advertise, local SID, composition, groups, SR Policy, MAP, PUBLISH) |
| `apply_put(gen, ptr, len) -> i32` | Stacks a declaration chunk |
| `apply_commit(gen) -> i32` | Applies the difference |
| `apply_abort(gen)` | Discards the transaction |

`apply_commit` returns 0 on success (including pre-publication staging and `GROUPS` commits with pending individual groups), 1 to 3 on refusal (2 for ownership or quota conflict), and 4 when an `ADVERTISE`, `COMPOSITION`, `SR_POLICY` or `MAP` declaration is accepted with map or forwarding writes, advertisements, or withdrawals still pending; see [How the host accepts an ADVERTISE declaration](#how-the-host-accepts-an-advertise-declaration). SDKs unaware of 4 treat it as failure and re-declare without changing the wire.

`log`, `now_monotonic`, and `query` sit outside determinism for diagnostics and liveness. `log` enforces 4096 bytes per line and 64 lines per second, dropping excess lines and logging the drop count next second. Refusal warnings for `apply_begin`, `apply_put`, and `apply_commit` aggregate identical errors (ignoring numeric differences) to once per minute, truncating quoted strings at 512 bytes. In the daemon, `on_tick` and `now_monotonic` share one startup clock whose origin survives instance recreation, and the harness ties both to `Tick(elapsed)`.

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
Both markers carry the topic in `observation.topic` and `replay_source`, which is `"self"` here.
Input stream markers leave `observation` unset, so a guest can distinguish the two without knowing the topic names.
Clear only the self table at the start and wait for the matching end before using the whole table.
The host keeps the latest change per key, so a retry with the same outcome produces no event and intermediate states may disappear.
More than 256 distinct pending changes trigger a fresh self replay without dropping BGP input.
The host reserves room for the largest sequence number.
If a replay marker cannot fit with that number, the host logs the problem and skips observations for the instance so the guest never waits for a missing end marker.
If a single event would exceed the guest buffer limit, the host omits the text and sends the state and reason. It logs and skips an event that still cannot fit.

## Shared implementation for WASM and native

Go control plane plugins in this repository share one Go package across WASM and native backends for route decoding, retention, selection, composition, desired-set generation, and retries, alongside shared SDK codecs, views, resolvers, and builders. Core logic does not import `guest` or wazero; host output and logging enter through adapters.

Target-specific entry points, runtime control, and memory optimizations live in adapters or build tags without changing route acceptance, forwarding behavior, error decisions, or ownership and authorization contracts. Dual-backend plugins verify identical statuses and output transactions for identical configs and event streams.

Currently, MUP controllers share `sdk/go/cplane/mupcontroller`, custom behavior uses `sdk/go/cplane/customcontroller` with native ID `custom-behavior` version `1`, and the BGP observer uses `sdk/go/cplane/bgpobserver` with native ID `bgp-observer` version `1`.

The dedicated JSON-configured example is `custom-cdplane-behavior` (version `1`), where the same shared adapter parses config on both native and WASM; see the [dedicated Cplane and Dplane example](../../../examples/custom-cdplane-behavior/README.md). Custom behavior reads the same JSON `routing` object, filling only omitted fields from grants; if headend scope has only IPv6 prefixes, it rejects IPv4 routes.

Without an input policy, custom behavior receives raw JSON config; with an input policy, it reads the same JSON from the envelope payload. Under an input policy, the host accepts only compositions and per-group declarations: by default custom behavior emits compositions, or per-prefix groups with `routing.headend_groups` at up to 1,024 groups per commit, ending replay with `groups_complete`. `routing.headend_source` is required. Advertising under an input policy is unsupported, so register without an input policy to advertise. While input is incomplete, declarations are skipped until the next replay completes.

`BGPPath` uses the host’s GoBGP packet codec (`gobgp-463bc5ff-mup-draft01/binary-v1`). The previous codec loses some Color and EVPN flags when re-encoding paths. Both backends use `jsonconfig` for strict JSON decoding.

### Upgrading to a version with another codec

The codec `gobgp-463bc5ff-mup-draft01/binary-v1` replaces `gobgp-v4.11.0-mup-draft01/binary-v1`. Neither side reads the other's paths, so upgrade the daemon and the plugins together, in this order:

1. While the old daemon still runs, build the WASM plugins with the SDK of the new version. This needs Go 1.26.0 or later. Go ignores `replace` directives in dependencies, so copy the GoBGP `replace` from the new version's `go.mod` into the `go.mod` of each plugin that uses `gobgppath`, directly or through SDK packages such as `routes` and `evpn`. With upstream GoBGP or the previous fork, such a plugin stops in `_initialize`, and its registration is refused with `incompatible GoBGP`.
   Check custom WASI limits before upgrading. The Go 1.26 build of `cplane-custom-behavior` grew about 4% from v0.2.1 (3.89 to 4.05 MB), and initialization can take longer.
   Test the rebuilt module with extra headroom if `limits.max_module_bytes` is below 4.1 MiB or `limits.call_timeout_ms` is 200 or less. The defaults are 16 MiB and 2 seconds.
2. Restart `vinberod` with the new binary, following [Upgrading](persistence.md#upgrading).
3. Register the rebuilt plugins again at once, under the same names and with the same input policy, grants and configuration. Native plugins need no build, but the identity in their registration covers `go.mod` and the SDK, so register each of them again with its original flags as well.
4. Check that `vinbero plugin cplane stats` lists no unrestored plugin and that `DELIVERY_IDLE` is `true` for each plugin.

Until step 3, native plugins and WASM plugins that refuse the new codec in `Configure` stay unrestored. A plugin with an input policy refuses it if it reads its configuration with `DecodeInputConfig`. For an unrestored plugin:

- Entries in pinned maps stay as the old daemon left them. No BGP update changes them. A pinned local SID in phase `draining` retires automatically only after both its deadline and the post-restart wait for peer routes have passed.
  `vinbero plugin cplane stats` shows the earliest end time. A pinned SID in phase `held` stays held while the plugin remains unrestored.
- The plugin's SR Policy candidates are not put back. With graceful restart they stop steering routes when the restart settles, without it at the start.
- Behavior claims and MUP or EVPN delegations stay reserved, so the built-in applier does not install those routes either.
- A local SID with `decap_vrf` drops the packets it passes to built-in decapsulation once the new programs run, because its VRF grant is not pinned and returns only when the plugin declares the SID again.
- The plugin's routes are not advertised. Neighbors remove them when the session goes down or, with graceful restart, when the restart completes.

Registering such a plugin again takes over its local SIDs. A plugin without an input policy also keeps the headends in its scope until its first full declaration, and a plugin with one keeps them only if it declared keyed groups. EVPN entries stay in place only if graceful restart is enabled and has not settled yet. Headends and EVPN entries that are not kept are deleted at registration and written again by the replay.

Any other WASM plugin starts with its old module. If it reads `BGPPath`, `gobgppath.Decode` returns `ErrCodec` and `Route.BGPKey` finds no key for every path until you register the rebuilt module. Such a plugin is running, so a declaration it makes without those paths removes the entries it leaves out. The host refuses the advertisements it encodes with `gobgppath`. A plugin that uses neither an input policy nor `BGPPath` needs no rebuild.

To go back to a version with the previous codec, use the same order with plugins built for that version.

## Writing a plugin

The Go [cplane SDK](../../../sdk/go/cplane/README.md) provides WASM entry points, protobuf exchange, and typed headend, advertise, and local SID declarations. `RouteView` tracks BGP prefix routes by family, RD, masked prefix, peer, and Path ID, staging declarations across replay batches. It supports identifier-only withdrawals from input-policy hosts and applies empty replay completions; MUP route retention is out of scope. For how EVPN entries survive restarts, see [Daemon restart and restored groups](#daemon-restart-and-restored-groups).

See `sdk/examples/cplane-custom-behavior` for a complete example. It reads registration via `guest.Grants()` and decodes config strictly with `jsonconfig`, which requires `schema_version` and rejects unknown keys, case mismatches, duplicate keys, `null`, multiple JSON values, and oversized fixed-length arrays at every level. `sdk/go/cplaneharness` lets you test plugins without a daemon, reproducing replays, restarts, and commit refusals.

The standard Go WASI reactor (Go 1.24+) is the default; build with `make cplane-example` using the Go version in `go.mod` (currently 1.26.0), while normal daemon builds and tests use mise's Go 1.27.3:

```sh
GOTOOLCHAIN=go1.26.0 GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -trimpath \
    -buildvcs=false -ldflags="-s -w" -o plugin.wasm .
```

wazero runs `_initialize` to start the Go runtime and packages before invoking SDK callbacks. Standard Go GC and WASI-compatible standard library packages work. `time.Now` reads wall time while `NowMonotonic` and ticks use the host's plugin clock. Guests execute only during host calls, periodic work uses ticks, goroutines accessing callback data must finish within the callback, and sleep obeys the call timeout. Because other goroutines run only when the active goroutine blocks or yields, the adapter yields once before `configure`, `handle_events`, and `on_tick` return so background GC mark workers and sweepers can finish collecting instead of letting heap growth hit the memory limit.

Default limits are 64 MiB of memory and a 2-second call timeout. The harness verifies GC reclamation across 50,000 advertise/withdraw cycles under a 16 MiB cap. The default 64 MiB fits roughly 8,192 sessions in the MUP composition controller, which also requires raising `max_paths` and headend quotas. For larger route tables, raise `settings.cplane_plugins.limits.max_memory_pages` before registering; see [settings.cplane_plugins](configuration.md#settingscplane_plugins) for sizing and check real usage with harness `MemoryStats` or `MEM_PAGES` in `stats`.

For a smaller binary, `make cplane-example-tinygo` builds `plugin.tinygo.wasm` with TinyGo 0.43.0 without replacing the default Go artifact. Pass `-gc=conservative` on `wasm-unknown` to avoid the non-collecting default GC. See the [SDK README](../../../sdk/go/cplane/README.md) for flags and callback contracts. Both compilers target ABI 1.

## MUP and EVPN forwarding and what stays in the daemon

MUP uplinks and EVPN bridge-domain forwarding can be declared inside compositions using the `mup` and `evpn` capabilities. The MUP uplink map carries an owner map so reconciliation rewrites only the owner's entries. In EVPN, plugins declare per-MAC forwarding targets and flood peers (`PluginEvpnForward`) within the input context's bridge domain. DF election, split-horizon, and ESI decisions stay in the daemon and cannot be declared by plugins; replacing DF election logic is outside this design.

## Development workflow

Changes land on main through normal pull requests. Next candidates:

- Add a Rust SDK shim.
- Track pre-inventory local SIDs and advertisements across restarts.
- Add startup reconciliation checking the decap-grant map against the kernel to prune stale grants, as noted in [The data plane boundary and aux](#the-data-plane-boundary-and-aux).
- Tie control plane and data plane identity and readiness together, as noted in [Known limitations](#known-limitations).
- Add forced cleanup for legacy inventory-less state, as noted in [Known limitations](#known-limitations).
- Resolve the double listing where a restore persist failure lists a plugin in both running and unrestored, as noted in [Lifecycle](#lifecycle).

## References

- data plane plugin SDK: `docs/design/en/plugin-sdk.md`
- Default persistence model: `docs/design/en/persistence.md`
