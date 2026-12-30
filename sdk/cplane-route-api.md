# Context route API

The context route API lets a WASM plugin retain authorized paths, join projected fields, and declare forwarding and advertisements.
The host owns input grants, internal IDs, map ownership, and cleanup.
The SDK exposes the pinned GoBGP packet model; it does not expose the GoBGP server or an unrestricted AddPath operation.

## Input and View

Registration opts in with `CplanePluginRegisterRequest.input.version = 1` or `vinbero plugin cplane register --input-policy policy.json`.
A daemon without BGP runs no control-plane plugins and answers every control-plane plugin RPC with `UNIMPLEMENTED`.
The policy defines named contexts and grants by family, route target, peer, and prefix.
VPN, EVPN, MUP and opaque families with an RD require explicit route targets.
Opaque families without an RD require peers and forbid route targets and prefixes.
Both `ipv6_unicast` and `sr_policy_ipv6` require peers and prefixes and forbid route targets.
The `ls` family requires an explicit peer grant and forbids route targets and route prefixes, including for Prefix NLRIs.
Use [`gobgppath.DecodeLS`](go/cplane/README.md#bgp-ls-input) for the topology.
Plugins cannot subscribe to `ipv4_unicast`.
An input policy holds at most 64 contexts, and each context 1 to 64 grants.
A grant names 1 to 8 families, and at most 128 route targets, 128 peers and 128 prefixes.
A grant family must be one the registration subscribes to.
A policy that breaks these limits is refused at registration.

A grant prefix must contain the whole route prefix. For SR Policy the host uses the endpoint as a /128.
A color-only policy (endpoint `::`) matches only `::/0`, even if the grant lists `::/128`.
For MUP the host uses the ISD or T1ST prefix, the DSD address or the T2ST endpoint. The last two count as host prefixes.
Omit prefixes to receive opaque routes or EVPN routes other than RT5. They have no prefix to match.

Each grant combines its restrictions with AND; multiple grants combine with OR.
A path may belong to several contexts, but the View stores it once.
The configure envelope contains only the following fields:

- context names and families
- each context's MUP output scope
- the maximum paths the host delivers at once and the call timeout of a WASM instance
- the operator's original payload and codec identifier

The guest cannot enlarge that catalog.

```go
input, err := cplane.DecodeInputConfig(configBytes, guest.InputFeatures())
if err != nil { return err }
view, err := routes.NewView(input, routes.Limits{})
```

The View holds at most the policy's `max_paths` paths and the host passes that number in the envelope as `InputConfig.MaxPaths`.
Raising it raises what the guest keeps, but neither the WASM memory limit (`settings.cplane_plugins.limits.max_memory_pages`) nor the quota on what a plugin may hold, so raise `max_paths`, the memory limit and the quota together.
A MUP controller with more than 4,096 sessions also needs `settings.cplane_plugins.quotas.max_headend_entries` raised.

| Limit | Default | Maximum | Where it comes from |
| --- | --- | --- | --- |
| Paths delivered (`InputConfig.MaxPaths`) | 4,096 | 65,536 | the policy's `max_paths` |
| `routes.Limits.MaxBytes` | 2 KiB per path, at least 8 MiB | none | a zero field follows `MaxPaths` |
| `resolve.Limits.MaxWork` | 2^18 units per second of the call timeout (2^19 for 2 s) | none | the envelope's `InputConfig.CallTimeoutMs`, or the field; a derived bound stops at 2^31 - 1 |
| Entries in one declaration | 4,096 | 131,072 | the quota it is charged against |

A unit is one path a rule selects, one index bucket it probes, one candidate it matches, or, when the envelope carries a call timeout, one supporting path it copies into a result.
A `Contains` rule visits only the prefix lengths the right side holds for the address's family.
It reads the index once per address and length in an evaluation and keeps at most 2^16 buckets; an address first met once the cache is full is read at every visit, and every visit is charged.
The host stops a call into a WASM instance that runs past `call_timeout_ms` however many paths the View holds, and in a WASM guest 2^18 units take roughly half a second, so an evaluation that needs more than its timeout allows reports its input incomplete instead of being stopped.
Raising `call_timeout_ms` raises the bound in proportion, up to 2^31 - 1 units, and lowering it lowers the bound.
The units estimate time and are not a deadline: a slower or busier host can still stop the call first, and the controller's own work outside the evaluation, which grows with its paths, is not counted.
A native controller, whose units cost much less, gets no call timeout, and like a guest whose host does not send one it allows 256 units of work per path the View may hold, never less than 2^20, and does not charge the supporting paths it copies, so it accepts what it accepted before the host sent the timeout.
With a call timeout, the MUP controller spends 4 units per path, and each session adds one per bucket it probes, one per candidate it matches and one per path supporting its result; with one prefix length, one matching candidate and one supporting path, a session costs 7 units, and a View of 65,536 paths fits the bound of the default timeout.

One declaration (one transaction) may carry as many entries as the quota it is charged against: the headend quota for headend sets, the advertisement or local-SID quota for those, and the headend and advertisement quotas added for a composition.
Its size is limited too, counted as the memory that decoding it takes: `2 × max(16 MiB, N × 512 bytes) + N × 6 KiB` for a declaration that may carry N entries.
With ordinary entries the entry limit is reached first.

A host that does not send the number leaves the defaults of 4,096 paths and 8 MiB, and a guest built with an SDK that predates the field ignores it and keeps those defaults; both host and guest need this version for a View larger than 4,096 paths.
The host also leaves the call timeout out when the field alone (2 to 6 bytes) would take the envelope past `max_buffer_bytes`, so a registration whose envelope fitted before still registers and restores; its guest then keeps the bound of a host that does not send the timeout, which near that limit can mean a raised timeout no longer raises the bound.
Likewise a host that does not send the call timeout leaves the work bound that grows with the View, and a guest built with an SDK that predates `CallTimeoutMs` ignores the field and keeps that bound.
Fields a plugin states are kept; an unstated `MaxBytes` scales with the `MaxPaths` in effect, whether stated or taken from the host, and a stated `MaxWork` is kept whatever the timeout.
If the memory limit is too small for that many paths, the guest runs out of memory and traps (and is restarted, then stopped after repeated failures) instead of reporting its input incomplete, so size the two together.

`routes.View` starts unready and becomes readable after a complete BGP start/end replay.
It keys paths by host-supplied identity, including peer and ADD-PATH ID, independently of attributes.
An attribute replacement removes the old value before decoding the replacement.
Malformed attributes quarantine that path; missing identity or exceeded budgets invalidate the whole input until a new complete replay, which the host starts itself after a wait.
A path the host decoded but cannot encode again keeps its identity when the host can derive it from the decoded fields.
Because it belongs to no context, a path the plugin was shown gets the key-only withdrawal below.
A path whose identity cannot be derived either is not delivered and does not invalidate the input; the host logs it and increments `UnnamedRoutes` in the `Manager.StatsFor` plugin stats, which the API does not carry.
The host sends a key-only withdrawal when an update takes a path out of its last authorized context, without disclosing its new attributes or NLRI: it carries the family, peer, path ID, `BGPPath.RouteKey` and, for an opaque family, `OpaqueRouteKey`. A BGP withdrawal of a path the plugin still holds carries the same and, for an opaque family, the `OpaqueNLRI` of the withdrawal: the one the peer sent in it (for an update GoBGP treats as a withdrawal, that update's), or, when GoBGP withdraws the path itself, as when the session ends, the one it held.
Every withdrawal a plugin with an input policy receives has no `BGPPath.NLRI`, so identify it with `Route.BGPKey()` rather than `gobgppath.Decode`, which refuses a path without NLRI.
`Range` yields packet models borrowed read-only for that callback; `gobgppath.Encode` copies them before serialization.
The byte budget measures retained encoded data plus accounting overhead, not the Go runtime's exact heap consumption.

Existing registrations without `input` keep their original configure bytes and legacy output API.
The presence of an `input_features` import alone never switches the configure format.

### Grouping route updates

Set the top-level `"max_batch_events": 16` in the JSON passed to `--input-policy` to allow the host to group contiguous snapshot replay BGP route events and already queued live BGP route events.
Omitting the field, or setting it to 0 or 1, retains one delivery per call; values from 2 through 16 set the maximum event count.
The same policy applies to native and WASM controllers.
The worker adds no timer or waiting period to fill a group and never merges across `START_OF_REPLAY`, `END_OF_REPLAY`, completion barriers, non-route events, or replay/live boundaries.
Non-blocking live queue and replay-hold drop limits continue to count original live deliveries; blocking snapshot replay packs up to `max_batch_events` routes per queued batch, and the existing buffer size and call timeout still bound each handler call.

Events retain their order and sequence numbers, including successive replacements of the same path.
A controller that reconciles once per callback may install only the final desired state of that group, so enable grouping when intermediate forwarding states are unnecessary.
Input preparation is also performed on the group: if one route fails validation, the group is withheld from the controller and the host marks input incomplete and starts output cleanup.
There is no guarantee that a valid prefix of that group will be delivered before the failure; a complete valid replay is required to recover, and the host starts one after a wait.
See [cplane-plugin.md](../docs/design/en/cplane-plugin.md#input-loss-and-t_stale) for the retry intervals.
Per-event status still refers to the original sequence number; a handler failure applies to the combined call and uses the existing restart/replay recovery.
This host setting is preserved in input policy and stats and does not alter the guest configure envelope.

## Rules

A selector projects a packet into a comparable value containing every field the output builder reads.
A field accessor returns Present, Missing, Invalid, or Ambiguous; a missing Direct Segment community is distinct from a present zero-valued community.
Typed left and right references prevent accidentally comparing two fields from the same side.
`Register` refuses a condition over a field without a name or a getter, and a rank that has no name or getter itself; `LongestPrefix` over such a field returns a rank without a name.

```go
engine, err := resolve.NewEngine(view, resolve.Limits{})
rank := resolve.LongestPrefix(resolve.Right(mup.ISDPrefix))
down, err := resolve.Register(engine, resolve.Rule[mup.ST1, mup.ISD]{
    Name: "downlink", Context: "mobile",
    Left: mup.ST1Selector(), Right: mup.ISDSelector(),
    Match: resolve.Contains(resolve.Right(mup.ISDPrefix), resolve.Left(mup.ST1Endpoint)),
    Rank: &rank, Choose: resolve.Unique,
})
```

`Equal`, `Contains`, and `All` express the join independently of MUP or EVPN.
Rules use equality or prefix indexes and enforce rule, work, and diagnostic budgets.
Right-side supporters of the same canonical destination collapse only when their complete projections agree.
Right candidates with different destinations or conflicting projections stay distinct; a tie between them at the highest rank is ambiguous, and without a `Rank` every matching candidate ties.
Each left path is an independent query; writing callers must coalesce identical outputs and suppress conflicts at the actual forwarding key, which can be shared even by different BGP destinations.
No map iteration order chooses a winner, and these rules do not implement BGP best-path selection.
The generic VPN service-SID to IPv6-unicast longest-prefix example is exercised in `go/cplane/resolve/rule_test.go`.

## Outputs

After `engine.Update(events)` reports Ready, builders consume resolved pairs and produce a complete `cplane.Composition` with that View revision.
`Client.ApplyComposition` uses the existing bounded apply transaction transport.
A newer committed desired set supersedes older retries even when the newer set cannot apply.
Rebuild a failed desired set from the latest ready View on the next event or tick.
Replay and incomplete input suspend writes; a complete set with no entries withdraws outputs.
Local SID declarations for a context guest should be made after the replay barrier.

| Output | Host authority |
| --- | --- |
| Forwarding headend | `headend` capability, context membership, trigger prefix and slot scope |
| MUP uplink | `mup` and `headend`, delegated ST2, endpoint and TEID scopes, host-resolved MUP VRF |
| EVPN remote MAC or flood peer | `evpn`, delegated bridge domain, host-assigned peer index |
| BGP advertisement | `advertise`, context family, VRF/locator scope, allocated SID ownership |

One entry that fails these checks makes the host refuse the whole composition, so a controller should leave such entries out rather than submit them.
The context family is checked only for a composition's advertisements, which name a context. A set sent with `Client.ApplyAdvertise` names none: the host checks it against the registration as it checks every advertisement (the `advertise` capability, a family the host can originate, the opaque families, VRFs and locators of the scope, SID ownership, the claimed behaviors and the granted metadata), not against the families of the input contexts, so a plugin may originate a family it does not receive.
The capabilities, the headend prefixes and the VRFs are in the grants (`guest.Grants()`).
The rest of a MUP uplink's scope is in the envelope: `InputContext.MUPOutput` holds the context's delegated MUP route types, `endpoint_prefixes` and `teid_prefixes`, and `MUPOutputScope.Uplink` reports why the host would refuse an uplink.
`MUPOutput` is nil when the host does not send it: a host older than the field, or an envelope that would pass `max_buffer_bytes` with it, from which the host leaves it out before the call timeout.
A guest built with an SDK older than the field ignores it.
The shared `mupcontroller` takes the grants in `New` and leaves out what either does not allow.
See the [route composition example](examples/cplane-route-composition/README.md#updates-and-recovery) for details.

MUP sessions are handed away from built-ins only by explicit delegation matching the context grants and host-resolved target VRF.
EVPN delegation similarly checks the bridge domain.
Delegations stay reserved when a plugin fails or cannot restore, and cannot be taken by a different plugin while cleanup is outstanding.
Changing input policy requires unregistering and finishing cleanup first.
A registration writes the highest store manifest version its features need:

- `2`: legacy registration
- `3`: input policy
- `4`: native backend
- `5`: SR Policy
- `6`: probe destinations
- `7`: advertise prefixes or observe
- `8`: maps
- `9`: publish
- `10`: reading a map

An older daemon refuses a version it does not know, so it never restores a registration while ignoring what that version added.

The initial MUP builders support GTP4 ST1+ISD and ST2+DSD.
The downlink requires an explicit IPv6 source and a compatible SID argument layout; the uplink leaves the DSD SID unchanged.
The layout rule is `mup.ArgsOffset`, which the built-in MUP applier also uses to derive its downlink offset; the offset is 7 when the ISD carries no SID Structure.
ST2+ISD and GTP6 outputs are rejected by this profile.
The EVPN helpers support single-homed RT2/RT3 with zero ESI, Ethernet tag zero, an IPv6 next hop, and a DT2U/DT2M service SID.
On receipt, the SDK's SID reader (`gobgppath.ReadServiceSID`) uses the first SRv6 SID Information Sub-TLV of the first Service TLV and ignores the SID Flags, as RFC 9252 Section 3.1 says of a receiver; a later Information Sub-TLV does not replace a first one it refuses.
Controlled EVPN MAC entries are static, and plugin peers do not create dynamic remote MAC entries.
A remote PE has one unicast reverse mapping; a separate flood peer does not replace it.
MAC mobility, aliasing, and multihoming are outside this profile.

`gobgppath.Encode` accepts native NLRI and path attributes for advertisements.
The host currently admits IPv6 unicast and single-service SRv6 VPNv4/VPNv6 profiles: IGP origin, one matching MP_REACH, and one L3 Prefix-SID for VPN.
VPN NLRI uses zero RD/label placeholders; the host derives RD and RTs from the authorized VRF binding.
SID Structure is retained; label transposition and attributes the host cannot reproduce are rejected.
An advertisement still carries exactly one SRv6 SID Information Sub-TLV, and the host refuses one with SID Flags set.
Unknown received attributes remain available in the input packet model even when they are outside this output profile.

### Ordering and failure

The host withdraws advertisements before changing their forwarding dependencies and advertises only after all forwarding outputs succeed.
Apply is ordered convergence, not an atomic multi-map transaction; a failure can leave partial forwarding state with ownership reserved for retry.
Input loss invalidates pending work and initiates owner-scoped cleanup.
Stats expose input readiness/fault, cleanup pending, and desired/applied revisions with the last output failure.

### Restart

Persistent owner inventories preserve failed deletes across daemon restart, including peer companions and shared MUP gate dependencies.
A plugin registered with an input policy keeps its local SIDs within its scope across a daemon restart, whether or not it declares keyed groups, and takes them over when it declares them again after its replay; one it has not declared 5 seconds after graceful restart synchronization is settled is removed. Its advertisements do not survive: once its restore reaches registration, the restore deletes them, and the routes that use its SIDs stay unadvertised until it declares them again. A restore that fails before registration leaves the state in place and the routes unadvertised.

### Quota units

The forwarding quota and its usage count owned IPv4/IPv6 headend keys, MUP uplink keys, EVPN peer slots, and EVPN MAC keys.
For example, one EVPN peer with two MACs uses three units; repeated equivalent service declarations use the same keys once.
Shared MUP gates and reverse peer companions are dependencies and do not consume additional per-plugin units.
Failed cleanup retains its ownership usage; an inventory read failure is reported in the output failure field rather than silently presented as a complete count.
The legacy standalone conformance validator lacks context policy and rejects composition transactions; use the manager integration tests for this API.

## Run the example

See [the composition guest](examples/cplane-route-composition/README.md) for complete read-only and writing builds, registration policies, and retry handling.
From the repository root, `make cplane-route-composition-observer` builds an artifact without write imports, and `make cplane-route-composition` builds the writing artifact.
`make cplane-route-composition && go test ./pkg/cplane -run TestCompositionBackendReplayAndWithdraw` runs the writing controller natively and as WASM in the real host. Without the artifact, the WASM half is skipped.
