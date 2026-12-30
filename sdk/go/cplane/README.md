# Go control-plane plugin SDK

`github.com/takehaya/vinbero/sdk/go/cplane` supplies typed events and desired
sets, and a view of BGP prefix routes. The `guest` subpackage supplies Go
WASM entry points and host calls. Both use the daemon's existing ABI version 1.

Compile a plugin to WASM to load new controller code into a running daemon without rebuilding it.
The [SDK walkthrough](../../README.md#load-a-wasm-observer) covers loading, registration, and backend selection.
Keep controller logic in a package independent of `guest`; a native adapter can call that package when it is linked into the daemon.
The WASM entry point imports `guest`, while the shared controller uses typed events and an injected output host.
Adding a native implementation requires rebuilding the daemon; uploading a WASM module does not add it to the native catalog.

The SDK is part of the Vinbero Go module. Use a module dependency pinned to a
revision containing it, or a local `replace` as in
[the custom-behavior example](../../examples/cplane-custom-behavior/go.mod).
The base SDK and guest packages do not use the generated protobuf runtime or reflection.

## Registering callbacks

Import `cplane` and `cplane/guest` from the paths above, then register handlers
from `init`. `main` is empty: the daemon initializes the reactor and invokes the
callbacks. For example, an observation-only plugin can report route events:

```go
package main

import (
    "github.com/takehaya/vinbero/sdk/go/cplane"
    "github.com/takehaya/vinbero/sdk/go/cplane/guest"
)

func init() {
    guest.Register(guest.Handlers{
        Events: func(events []cplane.Event) []cplane.EventResult {
            for _, ev := range events {
                if ev.Kind == cplane.EventRoute {
                    guest.Log(cplane.LogInfo, ev.Route.Prefix)
                }
            }
            return nil
        },
    })
}

func main() {}
```

`Configure func([]byte) error` receives the plugin's configuration bytes;
copy any bytes retained after it returns. `Events` receives owned event data
and can return per-event `Quarantine` results with a reason. Nil results mean
all events were handled. `Events` carries `EventRoute`, `EventMAC`,
`EventLocalSID` and the `EventStartOfReplay`/`EventEndOfReplay` markers of a
route replay; a batch of `EventObservation`, including a topic's replay markers,
goes to `Observe` instead. `Tick func(int64)`
receives monotonic nanoseconds;
`guest.NowMonotonic` uses the same clock. Callbacks run serially. Register with
`--tick-ms 1000` (or set `TickInterval` through the API) to drive periodic retries;
omitting the interval leaves `Tick` undriven.

## Configuration and grants

A registration already states a plugin's behavior claim, families, capabilities and scope.
Call `guest.Grants()` from `Configure` to read them as a `cplane.Grants`, and keep the configuration for choices only the plugin makes.
For example, the [custom-behavior example](../../examples/cplane-custom-behavior/README.md) takes its behavior from the claim and its receive prefixes from the headend scope, so a receiver is registered with no configuration at all.
A native adapter decodes the same bytes with `cplane.DecodeGrants` and passes the result to the shared controller.

The host exposes three optional feature flags:

- `FeatureLocalSIDArgument`: parameterized local SIDs and SID Structure co-binding
- `FeatureScopedBGPMetadata`: scope-authorized Prefix-SID Sub-Sub-TLVs 2..254 and RFC 8092 BGP Large Communities
- `FeatureOpaqueFamilies`: operator-defined opaque BGP families and composite route keys

On older hosts, the client enforces these flags fail-closed before opening a transaction.

Grants are information, not authority.
The host checks every declaration against the registration whatever the plugin does with them, so a plugin that misreads its grants loses declarations but gains nothing.
They are fixed for the instance; a new registration starts a new instance.
In `Grants`, an empty list means nothing was granted on that axis, except `Families`, where it means the default families plus `ls` if granted.
Report a configured value that contradicts the grants from `Configure`: the registration then fails with that message instead of starting a plugin whose declarations are refused.

The accessor imports the read-only `vinbero.grants` host function.
A guest that never calls `guest.Grants` does not import it.
A host that does not provide it refuses a guest that imports it at registration, before `Configure` runs.

The host forwards configuration bytes without decoding them.
The plugin chooses its configuration format. This example uses JSON with a `schema_version` key. The `jsonconfig.Decode` function requires exactly one object with the expected version, and rejects `null`, repeated keys and keys that do not match the target's json names exactly, at every level (inside arrays and map values too), and more elements than a fixed-length array holds, so a misspelled key fails registration rather than taking a default.
`jsonconfig` uses `encoding/json`, which works under both compilers; it is a separate package so the base SDK stays free of reflection.

```go
type config struct {
    jsonconfig.Version
    Prefix string `json:"prefix"`
}

guest.Register(guest.Handlers{
    Configure: func(data []byte) error {
        grants, err := guest.Grants()
        if err != nil {
            return err
        }
        var c config
        if err := jsonconfig.Decode(data, 1, &c); err != nil {
            return err
        }
        // Combine c with grants, then start the shared controller.
        return nil
    },
})
```

Configuration is separate from the bytes a Dplane program reads.
Validate it before making declarations, then use the existing desired-set APIs for the required outputs.
The [JSON-configured Cplane/Dplane example](../../examples/cplane-custom-cdplane-behavior/README.md) reuses `customcontroller.Routing` and `NewWithConfig` for routing and adds its own endpoint policy.
Its `AuxRaw` field carries opaque endpoint bytes; the routing controller does not interpret their policy.

## Context inputs and replacement

When a context-input registration replaces a healthy instance, the outputs that the new
registration allows stay until the new instance has declared its own. If the configuration bytes,
the input authority and the limits are unchanged, they stay without a time limit, also between
native and WASM. After a change, the ones the new instance does not declare are removed within 5
seconds, or within `stale_seconds` when that is longer. The same holds without a change if the
replaced instance had not received every event, or if its last composition was not applied. A
change from writing to observe-only therefore needs no empty set from the observer and no write
capability. Declare the whole set after the replay, as after a restart, and the entries that do
not change keep forwarding.
The host does not interpret plugin configuration; changing a module's meaning without changing
configuration is outside this guarantee. See
[Registering a running plugin again](../../../docs/design/en/cplane-plugin.md#registering-a-running-plugin-again).

Context registrations can opt into grouping already queued live BGP updates with
`max_batch_events` in their input policy.
Callbacks must preserve event order and report dispositions using each event's original sequence number.
The host adds no waiting period to fill a group, and a group shares the existing per-call limits.
Input preparation and runtime failures affect the whole combined call.
See [grouping route updates](../../cplane-route-api.md#grouping-route-updates) for the operator setting and recovery semantics.

## Building

Build with standard Go; Go 1.24 or later supports WASI reactors. This
repository builds its committed WASM artifacts with the `go.mod` version
(currently 1.26.0) through `GOTOOLCHAIN`; the Go 1.27.3 that `mise.toml` pins
is for daemon builds and tests:

```sh
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -trimpath \
    -buildvcs=false -ldflags="-s -w" -o plugin.wasm .
```

The host links WASI preview 1 and calls `_initialize` before the ABI callbacks. The guest environment:

- The Go runtime, garbage collector, reflection and WASI-compatible standard library packages are available.
- WASI supplies real clocks and randomness, without inheriting the host environment, arguments, filesystem mounts or sockets.
- Stdin is EOF and stdout is discarded.
- The host retains at most the first 4 KiB of stderr per export call and attaches it only when WASM execution fails, such as a trap or timeout. Use `guest.Log` for normal diagnostics.
- `time.Now` uses real time; `guest.NowMonotonic` and `Tick` use the host's plugin clock, which a test harness can simulate.
- The existing hard memory cap and call timeout remain the resource boundaries, and timers and sleeps stay inside the call timeout.

Guest work runs only while the host calls the module; use `Tick` for periodic work and finish any goroutines that access callback data before returning.
Other goroutines get the CPU only while the goroutine serving a call blocks or yields, so the adapter yields once before each `configure`, `handle_events` and `on_tick` call returns.
That is what lets the garbage collector's background mark worker and sweeper finish a collection when the callbacks never block; without it the heap can grow on every call until the memory limit.

`make cplane-example` builds the committed example with standard Go. The runtime
limits are 64 MiB of linear memory and 2 seconds per call by default; the memory
limit is a ceiling, and linear memory grows only as the guest uses it. The
harness tests 50,000 update/withdraw pairs within 16 MiB; larger
route views may require a higher limit, which the daemon takes from
`settings.cplane_plugins.limits.max_memory_pages`. `Harness.MemoryStats` reports
the pages a plugin's instance holds, and `vinbero plugin cplane stats` shows the
same figure for a running plugin as `MEM_PAGES`.

TinyGo 0.43.0 remains an optional smaller build:

```sh
tinygo build -o plugin.tinygo.wasm -target=wasm-unknown \
    -scheduler=none -gc=conservative -panic=trap -no-debug .
```

Use `make cplane-example-tinygo` for the example. `-gc=conservative` is required
for reclaiming memory on this target; its default leaking collector is unsuitable
for a long-running plugin. TinyGo's standard-library and scheduler limitations
still apply. Both compilers use the same SDK callbacks and ABI 1.

## Declaring state

Construct `cplane.Client{Host: guest.Host{}}` and call `ApplyHeadendV4`,
`ApplyHeadendV6`, `ApplyAdvertise`, `ApplyLocalSIDs`, `ApplySRPolicies` or
`Publish`. Each slice is the complete desired set for that kind; an empty
slice removes that kind's entries belonging to this plugin. `ApplyGroups`
declares headends per group under an input policy, `ApplyMaps` replaces the rows
of the maps it names, and `ApplyComposition` submits a complete composition. The client stages chunks of at most 32 KiB
by default, aborts staging when a chunk fails, and commits once. Adjust
`MaxChunkBytes` if the host uses a smaller buffer limit. An individual entry
must fit within that limit.

The host enforces capabilities, scope, ownership and quotas. Writes to shared tables require both the capability and its scope. A refused begin is `ErrBeginRefused`;
the ABI does not identify its cause. Put/commit failures are `ApplyError` values
with the stage and host status. Live commits are synchronous and may partially
apply before returning an error. During initialization/replay before publication,
success means the host staged the declaration; the host applies it at publication
and retries failures. Retain desired state after a returned error and retry as
appropriate. The ABI exposes no separate acceptance/application generations or
cross-kind dependency status.

On same-name replacement, the host prunes existing state excluded by the new
capabilities or scope. A guest cannot clear a kind after its capability is
revoked. Within one daemon run this covers every kind of declaration.
After a daemon restart the host finds the headend entries and XDP map rows left
in pinned maps and, with the store enabled, local SIDs from the inventory. In a
graceful restart it also finds the SR Policy candidates saved in the store.
Advertisements and published values are not restored.
During authorization pruning, advertisements referencing a removed SID must be
withdrawn before that SID is released. A failed withdrawal keeps the SID and
fails the replacement so the operator can retry.

A headend entry names its VRF in `HeadendEntry.VRF`. Empty (or `global`) is
the global VRF and needs no grant. Any other VRF must be in the registration's
scope VRF list and must exist when the set is applied; otherwise the whole set
is refused. The host keeps and retries it on the next event only for a plugin
with an input policy (compositions) or a declaration staged before
publication; otherwise declare it again once the VRF exists. The same prefix in two VRFs is two entries. The data plane looks a packet up
in the VRF of the access circuit it arrived on (the global VRF for a port with
none), so an entry that encapsulates a tenant's traffic goes in that tenant's
VRF.

Under an input policy, `Client.ApplyGroups` declares headends per group: each
`GroupReplace` states one group's whole content under a key the plugin
chooses, and a declaration names only the groups that changed. A group with no
headends is deleted; the empty key is reserved. A key is UTF-8 text that does
not start with NUL: a BGP route key of an IP, VPN or opaque family is raw
bytes (a VPN family's starts with the RD), so format it, as RD and prefix or in hex, before
using it as a key. `Sources` names the
`Route.SourceHandle` of each path the group was built from; the host derives
the handle from the path's identity, so an update and its withdrawal carry the
same one.

A replay restates the plugin's state: during it, declare every group you want
(as each one's routes arrive, or all at the end), then say so once with
`Client.CompleteGroups`, which declares its groups and states that the plugin
has declared every group it wants since the replay began. Only then does the
host remove the groups the replay did not declare, and only if it took every
groups declaration since the replay began. Without the statement nothing is
removed for not having been declared: if a group could not be built or sent,
do not call `CompleteGroups`, and the host keeps what the plugin held. A
plugin that holds keyed groups (installed or pending) and finished a replay
without the statement is reported once in the host's log and in the plugin's
output state; a plugin with none owes no statement.

Never declare a group again because of what the host returned. A group the
host accepted but cannot apply is kept and retried, the others of the same
declaration are applied, and the commit succeeds. A commit fails only when the
host took nothing of it (its pending limits, a failed chunk, its limit on open
transactions, a host failure); the host then replays the plugin's input after
a delay, and what the plugin declares in that replay stands in for the failed
commit. A group the client can tell the host would not take (a bad key or
source list, text that is not valid UTF-8, larger than one chunk, a VRF the
host does not support) fails with a `GroupError` naming it before anything is
sent: leave it out, declare the others, and do not state that replay's
declaration complete.
`RouteView` with `TrackPrefixes` keeps the prefixes whose paths changed since
the last `Applied` (`ChangedPrefixes`; a replay starts the set again, so at
its end it names every prefix the view holds) and gives the paths of one
prefix (`RangePrefix`).

Naming a VRF needs a host that reports `FeatureHeadendVRF` (the
`input_features` bitmap). A host without it would ignore the field and write
the entry into the global VRF, so the client refuses such a declaration with
`ErrNoHeadendVRF` before sending anything. A single segment list without a named VRF needs no such feature.

For local SIDs, declare a name, locator and endpoint slot. While its address is
unknown, retry until the matching allocated SID event arrives: a successful
commit does not guarantee notification delivery when the host queue is full.
An unchanged address and SID structure already delivered to this instance need
not be notified again.

To match a uSID container through the function, set `LocalSID.CSIDFlavor` to `CSIDFlavorNext` on a uSID locator and leave `ArgumentLen` at zero.
`ApplyLocalSIDs` returns `ErrNoLocalSIDCSID` before sending anything if the host lacks `FeatureLocalSIDCSID`.
The [XDP plugin](../../../docs/design/en/plugin-sdk.md) shifts the container.

To allocate a parameterized SRv6 behavior (`LOC:FUNC:ARG::`, RFC 8986 §3.1),
set `LocalSID.ArgumentLen` to the bit width of the argument accepted immediately
after `LOC:FUNC` (`0 < ArgumentLen <= locator.ArgumentLen`). Setting a non-zero
`ArgumentLen` requires a host that reports `FeatureLocalSIDArgument` (bit 8 in
`input_features`); otherwise `ApplyLocalSIDs` refuses with
`ErrNoLocalSIDArgument` before sending anything. When `ArgumentLen > 0`, the
host installs the BPF `sid_function_map` LPM entry at
`/(block_len + node_len + function_len)` instead of `/128`, reports the
effective layout in `LocalSIDAllocated.SIDStructure`, and stamps the matching
`SID Structure (LBL/LNL/FL/ArgumentLen)` on advertisements of that SID. On the
receiving side, `Route.SIDStructure` carries the decoded `SID Structure`
Sub-Sub-TLV, and `WithSIDArgument` / `ExtractSIDArgument` embed and read
argument bits fail-closed (refusing missing structures, transposed layouts, or
`ArgumentLen < required`, including `AL=0`). Receiving a SID does not check
that it can be a first segment, but the host refuses a whole headend
declaration with one entry whose first segment cannot name a node
(IPv4-mapped, `::`, `::1`, link-local or multicast); `IsSRv6NodeAddr` makes that check, and the bundled opaque
controllers leave out a route whose segment, with the argument written in,
fails it.

Before changing or removing a SID entry, the host withdraws advertisements
referencing it. A failed withdrawal refuses the SID change, including during
publication and retries. The plugin must redeclare its desired advertisements
after a successful SID change. The SDK does not automatically order declarations
or restore those advertisements. The host derives VPN RD/RT from the declared VRF.
Stable SID names retain their addresses across guest replacement with the same locator.
With `settings.cplane_plugins.enabled` (the default), the same plugin name, SID name, locator and SID structure get the same address after a daemon restart; with the store disabled, the mapping lasts only one daemon run.
Changing the locator moves the SID to a new address; with the store on, the old SID keeps serving its routes until 30 seconds after the last route naming it goes, or 10 minutes at most.

### Populate a private XDP map

Run `make l4lb` to try the [BGP load balancer](../../examples/cplane-l4lb/README.md).
Its controller uses `Grants.Maps` to check the grant and `ApplyMaps` to replace every bucket in one transaction.
Register with `--capability map` and name the slot and the map, as in `--headend-v4-slot 16 --map headend_v4:16/maglev`.
The following smaller declaration sets bucket 1 and zeroes the other buckets.

```go
const table = "headend_v4:16/maglev"
err := client.ApplyMaps(cplane.MapEntry{
    Map: table, Key: []byte{1, 0, 0, 0},
    Value: []byte{2, 0, 192, 0, 2, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
})
```

Pass all desired entries for each named map in order of dependency.
A map omitted from the call keeps its entries.
Use `client.ApplyMaps(cplane.MapEntry{Map: table})` to withdraw all declared rows. Rows added by the program can remain until read-back.
Encode integer fields in little-endian order and include the padding the XDP layout expects.
An unchanged row keeps the packet count the program recorded. A change replaces the whole value, including the count.
The host replicates a per-CPU value on all CPUs and zeroes removed array slots.
See [map declarations](../../../docs/design/en/cplane-plugin.md#populate-a-private-xdp-map) for read-back after restart or a failed write.
The client returns `ErrNoMap` before opening a transaction if the host lacks `FeatureMap` (256).

### Read host state

Import `github.com/takehaya/vinbero/sdk/go/cplane/guest/query` in the WASM entry point to opt in.
The native client already implements the same calls through the optional `cplane.Querier` host interface.
Leave the import out of guests that need to run on older hosts.

```go
client := &cplane.Client{Host: query.Host{}}
page, err := client.ReadMap("headend_v4:16/maglev", nil, nil)
for err == nil {
    consume(page.Rows)
    if len(page.Cursor) == 0 {
        break
    }
    page, err = client.ReadMap("headend_v4:16/maglev", nil, page.Cursor)
}
```

Grant the map with `--observe map:headend_v4:16/maglev`.
For a lookup, replace the second argument with the same list of raw keys on each page.
Read `row.Values` in CPU order on per-CPU maps.
Use `client.SlotStats("headend_v4", 16)` for the slot totals and `client.ActiveSRPolicy(10, "2001:db8::1")` for the installed candidate within scope.
`QueryResult.Lists` gives the installed segment lists in candidate order, each with its effective `Weight`.
`Segments` still holds the first installed list.
When an older host returns only `Segments`, the SDK reports one list with weight 1.
Handle `ErrQueryInvalid`, `ErrQueryDenied`, `ErrQueryRetry` and `ErrQueryAbsent` separately.
In tests supply `cplaneharness.Options.Query` to answer authorized requests.

### Declare SR Policy candidates

Call `ApplySRPolicies` with one candidate per color and endpoint.
Register with `--capability sr_policy`, `--sr-policy-color` and `--sr-policy-endpoint`.
The [color steering example](../../examples/cplane-color-steer/README.md) derives this set from BGP locator routes.

```go
err := client.ApplySRPolicies([]cplane.SRPolicyCandidate{{
    Color: 128, Endpoint: "2001:db8:ffff::2", Preference: 100,
    Segments: []string{"2001:db8:80::1"},
}})
if !cplane.Accepted(err) {
    return err
}
```

Read `SRPolicyColors`, `SRPolicyEndpoints` and `SRPolicyMaxPreference` from `Grants`.
A zero preference selects 100.
For multiple transports set `Lists` to a slice of `cplane.SegmentList` and leave `Segments` empty on the candidate.
Each list takes 1–9 IPv6 SIDs in `Segments` and a relative `Weight`, where zero defaults to one.
The first 16 usable lists share flows by weight.
Older hosts that accept only a single list reject multi-list declarations.
The client returns `ErrNoSRPolicy` before opening a transaction when the host lacks `FeatureSRPolicy` (2048).
Use `ApplySRPolicies(nil)` to withdraw the entire set.
When testing with `cplaneharness`, include `sr_policy` in `Options.Capabilities` and set the color and endpoint grants in `Options.Scope`.

## Send traffic through a backup path

Use `Paths` to give a prefix up to eight paths.
Register with `--capability headend` and the prefix in `--headend-prefix`.
The host uses the live paths in tier 0 first and turns to tier 1 when all primaries are down.
Within one tier, `Weight` controls each path's share, with zero defaulting to one.
Grant the echo destination with `--probe-dst 2001:db8:4::1/128` and enable the prober as in the [service chain example](../../examples/cplane-service-chain/README.md).
Set `FailClosed` to drop packets when every path is down.
A path without a probe always counts as up.
The client returns `ErrNoHeadendPaths` before opening a transaction if the host lacks `FeatureHeadendPaths`.

```go
entry := cplane.HeadendEntry{
    TriggerPrefix: "192.0.2.0/24",
    FailClosed:    true,
    Paths: []cplane.HeadendPath{
        {Segments: []string{"2001:db8:2::1", "2001:db8:4::d4"}, SrcAddr: "2001:db8:1::1", Probe: &cplane.Probe{Dst: "2001:db8:4::1"}},
        {Segments: []string{"2001:db8:3::1", "2001:db8:4::d4"}, SrcAddr: "2001:db8:1::1", Probe: &cplane.Probe{Dst: "2001:db8:4::1"}, Tier: 1},
    },
}
return client.ApplyHeadendV4([]cplane.HeadendEntry{entry})
```

### Publish a set of values

Grant `--capability publish` to let a plugin replace the values under its own name.
For example, `edge` can publish the number of paths in its view.
The [custom-behavior example](../../examples/cplane-custom-behavior/README.md#read-a-path-count-from-another-plugin) publishes that count and reads it from another plugin.

```go
err := client.Publish([]cplane.Publication{
    {Key: []byte("paths"), Value: []byte("3")},
})
```

`Publish(nil)` declares an empty set.
Keys are unique byte strings of 1–256 bytes.
Values take up to 4096 bytes each and 4 MiB in total.
The default quota is 1024 keys. A topic holds at most 65536 keys.
The host rejects the entire set on error.
The SDK returns `ErrNoPublish` before opening a transaction on a host without `FeaturePublish` (512).

To log updates in another plugin, grant it `--observe plugin:edge` and set its `guest.Handlers.Observe` to `observePaths`.
The granted topic names appear in `Grants.Observe`.

```go
func observePaths(events []cplane.Event) {
    for _, ev := range events {
        o := ev.Observation
        if o.Topic == "plugin:edge" && o.PublicationState == "current" &&
            ev.Kind == cplane.EventObservation && o.Key == "paths" && !o.Removed {
            guest.Log(cplane.LogInfo, fmt.Sprintf("paths=%q", o.Value))
        }
    }
}
```

The SDK preserves the key bytes in a Go string, including invalid UTF-8.
For a complete view, start a new table for that topic at `EventStartOfReplay`, update it by key and delete keys with `Removed` set.
Wait for `EventEndOfReplay` before using the whole table.
A new start supersedes an unfinished replay.
Check `PublicationState` on the markers to distinguish an empty declaration from a missing, pending or stale publisher.
See [the publication states](../../../docs/design/en/cplane-plugin.md#reading-values-published-by-a-plugin).

## Tracking declarations after a commit

When `cplane.Accepted(err)` is true, the declaration stands even if the commit returned `StatusWaiting` (4).
To see which items still need work, keep an `observe.View` from `github.com/takehaya/vinbero/sdk/go/cplane/observe` for the life of the instance.
Set `guest.Handlers.Observe` to a `func([]cplane.Event)` in `init` or implement `Observe([]cplane.Event)` on a native controller.
In `Observe`, call `view.Update(events)` on each batch and check the error.
The existing `Events` or `Update` handler receives no observations or topic replay markers.
While `view.Replaying` is true, defer decisions that depend on the complete table.
Otherwise, `view.Items` holds the latest outstanding items by key.
Recovery removes the key.

Rebuilding a Go plugin leaves its event stream unchanged until it sets `Observe`.
Only then does the guest SDK report `cplane.FeatureObservation` (1024).
An older host sends no self replay, so the zero value of the view is ready and empty.
You can also decode one `self` value with `observe.Decode(ev.Observation.Value)` after checking the topic and ruling out a removal.
Use `Harness.Observe` to inject a `PluginObservation` in a test.
`Restart` replays the values still present.

## Reading link, route and peer observations

Check `Grants.Observe` before waiting for a topic.
Register with `--observe link:<pattern>`, `route:<vrf>:<prefix>` or `peer:<address>` for the topics the plugin reads.
For a present key, pass `ev.Observation.Value` to `observe.DecodeLink`, `observe.DecodeRoute` or `observe.DecodePeer` according to `ev.Observation.Topic`.
`observe.DecodePeer` returns the BGP session state in `PeerState.State`.
A removal has `Removed` set and no value.
At a replay start clear only that topic and defer decisions about missing keys until its end.
The [anycast example](../../examples/cplane-anycast/README.md) reads the exact /128 from `Grants.AdvertisePrefixes` and calls `ApplyAdvertise(nil)` to withdraw it.

## Maintaining a route view

`RouteView` supports `vpnv4`, `vpnv6` and `ipv6_unicast` prefix routes. It also
reads `ipv4_unicast` routes, but Vinbero delivers none to a plugin: the daemon
negotiates that family with peers only, and refuses a registration or an input
grant that names it. `Accept` filters advertisements; a rejected update removes the prior
version of that path. Withdrawals match recorded paths without needing behavior
attributes. Identity includes family, RD, masked prefix, peer and ADD-PATH ID.
Under an input policy the host withdraws a path that lost its last context by
its BGP path identity alone, without prefix or RD; the view keeps each path's
BGP identity so such a withdrawal still removes it.
EVPN and MUP require different NLRI identities and are not tracked by this view;
the typed event decoder still exposes their available route fields.

Pass every batch to `view.Update(events)` before computing declarations. A BGP
replay clears the view and suppresses `Pending()` across batches and ticks until
its end marker. Markers for other sources do not alter it. Without
`TrackPrefixes`, an empty completed replay is pending too, so stale headend
entries can be pruned. With `TrackPrefixes`, `Pending()` names changed prefixes
only, so a replay that changed no prefix (one that delivered no route the
view keeps, say) leaves it false: a plugin that declares groups calls
`CompleteGroups` at the end of every replay (when a batch holds the BGP end
marker), with no groups if none changed, or the host keeps the groups the
replay did not declare. As above, it does not call it when a
group of that replay could not be declared. The zero value accepts live events
before any replay marker arrives.

When `Pending()` is true, use `Range` to compute your desired headend set. For a
whole-set declaration, call `Applied()` only after the declaration succeeds; on
failure it stays pending, and a tick can retry using the latest view. With
`TrackPrefixes` and groups, take `ChangedPrefixes()` and call `Applied()` before
declaring: the host repairs a declaration it did not take by replaying the input
(see above), so nothing is kept for a retry. Methods assume serialized callbacks.
Do not mutate retained route slices or the view during `Range`.

The view does not choose a path or combine its SIDs. Several input paths can
map to one forwarding key; selection belongs to the plugin and must be independent
of map iteration order. See the example's
[`headendEntries`](customcontroller/controller.go) in the shared controller for a deterministic
selection policy and its handling of local SID and advertisement retries.

## BGP-LS input

Check `cplane.FeatureLS` (8192) and decode the input envelope in `Configure`.
Register with `--family ls` and an input policy whose grant names the peer and the `ls` family.
For each `ls` event use `Route.BGPKey()` to remove the prior path, including on a withdrawal or a failed replacement.
Call `gobgppath.DecodeLS(route)` on announcements.
It returns an owned `LSPath` for Node, Link, IPv4 Prefix, IPv6 Prefix and SRv6 SID NLRIs.

`Attributes` gives the IGP, TE and prefix metrics, the administrative group bitmask, SR algorithms, the endpoint behavior and algorithm of the advertised SID, and End.X SIDs.
A nil metric is missing, while zero is a valid cost.
An unknown TLV leaves the key intact.
When `DecodeLS` detects a malformed LS attribute, it sets `Attributes.Discarded` to true, clears the attribute fields and keeps the NLRI.
If GoBGP or the host already discarded the attribute, `DecodeLS` receives no LS attribute and leaves the flag false.
Use the [srpce example](../../examples/cplane-srpce/README.md) to compute paths after replay.

## Reading the GoBGP packet model

`Route.BGPPath` carries the serialized NLRI, complete path attributes, an opaque destination key and source metadata alongside the legacy fields.
The host supplies this model for its currently supported received BGP families on both live events and RIB snapshots.
It is a serialization of GoBGP's parsed model, not a capture of the original BGP message.
Attribute order, duplicates and unknown attribute values are retained as represented by GoBGP.
The NLRI has no ADD-PATH header; `Route.Peer` and `Route.PathID` identify the received source.
`Metadata.LocalPathID` is the host's separate local identifier.
`Metadata.Best` is present for snapshots and absent for live post-policy updates, where GoBGP does not supply it.

For native packet types, import the optional `cplane/gobgppath` package and call `gobgppath.Decode(route)`.
The returned NLRI and attributes own their data and use `github.com/osrg/gobgp/v4/pkg/packet/bgp` types.
This adapter does not expose GoBGP server calls or change write permissions.
The codec is pinned to the host's MUP fork; consumer modules must repeat the GoBGP replacement from the [observer example](../../examples/cplane-bgp-observer/go.mod).
`cplane.BGPPathCodec` names it (`gobgp-463bc5ff-mup-draft01/binary-v1`), and the host sends its own value in the configure envelope and on every `BGPPath`.
Go ignores replacements in dependencies. At initialization, `gobgppath` stops the plugin if the linked codec cannot round-trip Color and EVPN flags or a source-less draft-01 MUP T1ST route.
The host then refuses the registration. The previous codec loses some Color and EVPN flags when it re-encodes a path.
`DecodeInputConfig` refuses an envelope with another codec, so a guest built with an SDK that names another codec fails `Configure`. For such a path, `gobgppath.Decode` returns `ErrCodec`.
When the codec changes, follow [Upgrading to a version with another codec](../../../docs/design/en/cplane-plugin.md#upgrading-to-a-version-with-another-codec).
The base SDK remains independent of GoBGP.

Use `Route.BGPKey()` to identify retained inputs.
Its key includes codec, AFI/SAFI, the host's opaque destination identity, peer and received ADD-PATH ID.
Destination identity follows the pinned GoBGP RIB: VPN labels, EVPN non-key fields and MUP ST1 TEID/QFI/endpoint parameters may change without creating a new destination.
Complete NLRI bytes retain those fields as payload.
Do not derive identity from serialized NLRI or formatted packet values in a guest.
A codec upgrade must review these identity semantics.

Encoding failures are explicit in `EncodingError`; the adapter rejects them rather than returning partial attributes.
An attribute failure can still carry a valid `BGPKey()`.
When maintaining a view, remove the previous value of that key before decoding or filtering its replacement, so a rejected update cannot leave stale input.
A missing key requires an explicit recovery policy such as rebuilding the view; the SDK does not provide a generic MUP/EVPN view yet.
Withdrawals retain the destination key and omit attributes.
Without an input policy they also retain the NLRI; with one, the host sends them without `BGPPath.NLRI` (see the [context route API](../../cplane-route-api.md)), and `gobgppath.Decode` refuses such a withdrawal as `ErrMalformed`, so match it by `BGPKey()`.

`guest.InputFeatures()` returns a support bitmap; test `cplane.FeatureBGPPath` before requiring this input.
This read-only import adds no capabilities and leaves `Configure` bytes unchanged.
Guests using only the original SDK continue to run on the updated host.
A guest importing `input_features` requires an updated host; older hosts refuse the unknown import before execution.
See the [read-only observer](../../examples/cplane-bgp-observer) for a complete example.

## Testing

The base package works in native Go tests: inject a `Host` implementation to
record declarations or simulate failed calls. Codec tests compare SDK messages
with the daemon's generated protobuf types.

[`cplaneharness`](../cplaneharness/harness.go) runs compiled WASM through the real
runtime. `Deliver`, `Route`, `Tick`, `Restart`, `Reconfigure` and `SetDenyCommits` exercise replay
boundaries and recovery, with `Declarations` exposing successfully committed
sets. Set explicit capabilities and scope when testing deployment constraints;
zero-valued harness scope intentionally skips checks that a daemon registration
would enforce. With a scope, the harness also refuses an advertisement whose
behavior is neither one of `Behaviors` nor the family default, as the daemon
does. The harness options `Capabilities`, `Scope`, `Behaviors` and
`Families` also make up the grants `guest.Grants` returns. `ipv4_unicast` in
`Families` fails the test, as the daemon refuses that registration; other names,
including an opaque family's, are not checked. Locator membership and VRF
bindings still require daemon tests.

From the repository root:

```sh
make cplane-example
go test -race ./sdk/go/cplane/... ./sdk/go/cplaneharness ./pkg/cplane/...
```

## Reusable packages and companion SDKs

Shared controller and guest helper subpackages under `sdk/go/cplane/`:

| Package | Purpose |
| --- | --- |
| [`anycast`](anycast/README.md) | Shared anycast controller announcing an IPv6 `/128` from link or kernel route observations |
| [`colorsteer`](colorsteer/README.md) | Shared color steering route-selection controller declaring SR Policy candidates from locator routes |
| [`observe`](observe/README.md) | `observe.View` and observation decoders (`Decode`, `DecodeLink`, `DecodeRoute`, `DecodePeer`) |
| [`servicechain`](servicechain/README.md) | Shared service-chain failover controller managing primary and backup probed headend paths |
| [`srpce`](srpce/README.md) | Shared BGP-LS shortest-path-tree controller |
| [`l4lb`](l4lb/README.md) | Shared L4 load-balancer controller building a 257-bucket Maglev table in a private XDP map |
| [`guest/query`](guest/query/README.md) | Optional `query.Host{}` adapter adding the `vinbero.query` WASM import for reading host state |

Companion Go SDK packages under `sdk/go/`:

- [`sdk/go/cplaneharness`](../cplaneharness/README.md): test harness running compiled WASM control-plane plugins through the real `wazero` runtime without root or `vinberod`.
- [`sdk/go/plugin`](../plugin/README.md): typed Go Connect RPC client (`PluginAux[T]`) for XDP plugin standalone aux lifecycle management.
