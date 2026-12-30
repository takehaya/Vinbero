# Control-plane plugin test harness

`github.com/takehaya/vinbero/sdk/go/cplaneharness` runs a compiled WebAssembly control-plane plugin through Vinbero's real `pkg/cplane/wasm` (`wazero`) runtime without root privileges, BPF maps, or a running `vinberod`.
It replaces the daemon's capability surface with an in-memory recorder that runs the daemon's own validation checks and returns every committed desired set as an ordinary Go `Declaration` value.

To unit-test a shared Go controller package natively without compiling WASM, inject a test `cplane.Host` implementation into `cplane.Client` (see the [Go control-plane plugin SDK](../cplane/README.md)).
Use `cplaneharness` to exercise the compiled WASM artifact across the real ABI boundary, including admission checks, memory caps, replays, restarts, and refused commits.

## Quick start

Load the compiled `.wasm` bytes, start a `Harness` with `cplaneharness.New`, inject events, and assert on the recorded declarations.

```go
package myplugin_test

import (
    "os"
    "testing"

    v1 "github.com/takehaya/vinbero/api/vinbero/v1"
    "github.com/takehaya/vinbero/pkg/cplane"
    "github.com/takehaya/vinbero/sdk/go/cplaneharness"
)

func TestSteersClaimedBehavior(t *testing.T) {
    module, err := os.ReadFile("plugin.wasm")
    if err != nil {
        t.Fatal(err)
    }
    h := cplaneharness.New(t, module, cplaneharness.Options{
        Capabilities: []string{"headend"},
        Behaviors:    []uint16{0x8001},
        Scope: cplane.ScopeSpec{
            HeadendPrefixes: []string{"10.0.0.0/8"},
        },
    })

    if _, err := h.Route(&v1.PluginRoute{
        Family:           "vpnv4",
        Peer:             "192.0.2.1",
        EndpointBehavior: 0x8001,
        Rd:               "65000:1",
        Prefix:           "10.0.0.0/24",
        Srv6Sid:          "fd00:2::100",
    }); err != nil {
        t.Fatalf("deliver route: %v", err)
    }

    decl, ok := h.LastDeclaration()
    if !ok || decl.Kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4 {
        t.Fatalf("unexpected declaration: %+v (ok=%v)", decl, ok)
    }
    if len(decl.Entries) != 1 || decl.Entries[0].GetTriggerPrefix() != "10.0.0.0/24" {
        t.Fatalf("entries = %+v, want 10.0.0.0/24", decl.Entries)
    }
}
```

`New(tb testing.TB, module []byte, opts Options) *Harness` fails the test immediately via `tb.Fatalf` if admission, scope validation, family checks, observation feature checks, or `configure` fail.
It registers `tb.Cleanup` hooks to close every WASM instance and the shared `wazero.CompilationCache`, delivers `PLUGIN_EVENT_KIND_LOCAL_SID` answers for any local SIDs declared during `configure`, and runs the initial `self` observation replay when the guest advertises `wasm.FeatureObservation`.

## Configuring Options

`Options` mirrors the operator-facing registration settings that control admission, grants, runtime limits, and simulated host failures.

| Field | Type | Purpose |
| --- | --- | --- |
| `Capabilities` | `[]string` | Write capabilities to grant; empty defaults to `headend`, `advertise`, and `local_sid` |
| `Scope` | `cplane.ScopeSpec` | Operator-facing scope parsed through `cplane.ParseScope`; zero value skips scope enforcement |
| `Behaviors` | `[]uint16` | Claimed SRv6 endpoint behavior codepoints exposed in grants and checked on advertisements when `Scope` is set |
| `Families` | `[]string` | Subscribed BGP families exposed in grants; empty means all families (`ipv4_unicast` fails `New`) |
| `Config` | `[]byte` | Opaque operator configuration blob handed to `configure` and preserved across `Restart` |
| `Limits` | `wasm.Limits` | Per-instance resource caps (`MaxModuleBytes`, `MaxMemoryPages`, `CallTimeout`, `MaxBufferBytes`) |
| `Query` | `QueryFunc` | Callback answering authorized `vinbero.query` requests |
| `DenyCommits` | `bool` | Forces every `apply_commit` to fail with a policy refusal (toggleable via `SetDenyCommits`) |

### Capabilities and Scope

When `Capabilities` is empty, `New` grants `headend`, `advertise`, and `local_sid`.
Pass `"map"`, `"sr_policy"`, or `"publish"` explicitly to test those declaration kinds, or pass a narrower list such as `[]string{"advertise"}` to verify that ungranted kinds are refused at `apply_begin`.

`Scope` uses `cplane.ScopeSpec` (the same fields carried by the CLI and `CplanePluginScope`: `HeadendPrefixes`, `Locators`, `VRFs`, `HeadendV4Slots`, `HeadendV6Slots`, `EndpointSlots`, `Maps`, `Observe`, `SRPolicyColors`, `SRPolicyEndpoints`, `SRPolicyMaxPreference`, `ProbeDestinations`, `PrefixSIDSubSubTLVs`, `LargeCommunityAdmins`, `OpaqueFamilies`, and `AdvertisePrefixes`).
`New` runs `cplane.ParseScope` and `cplane.ScopeCoversCapabilities`, so a 4-in-6 prefix, an out-of-range plugin slot, an invalid observation topic, or a non-empty scope that fails to cover a granted capability fails the test at startup just as `vinberod` rejects registration.

A zero-valued `Scope` intentionally skips scope checks so you can iterate on a module before fixing its deployment scope.
Because `vinberod` refuses shared writes when registered with an empty scope, always exercise production modules with their intended `Capabilities`, `Scope`, and `Behaviors`.
When `Scope` is non-empty, advertised routes must carry a behavior in `Behaviors` or the family default (for a `CSIDFlavorNext` local SID, only a claimed behavior passes).

`Capabilities`, `Scope`, `Behaviors`, and `Families` are encoded via `cplane.EncodeGrants` so the guest reads them from `guest.Grants()`.
Naming `"ipv4_unicast"` in `Families` fails `New` through `bgp.CheckDeliverableFamily`; other names, including operator-defined opaque families, are accepted as written.

The following example enables private XDP map writes and authorized map queries in one harness:

```go
h := cplaneharness.New(t, module, cplaneharness.Options{
    Capabilities: []string{"map"},
    Families:     []string{"ipv6_unicast"},
    Scope: cplane.ScopeSpec{
        HeadendV4Slots: []uint32{16},
        Maps:           []string{"headend_v4:16/maglev"},
        Observe:        []string{"map:headend_v4:16/maglev"},
    },
    Query: func(_ context.Context, q *v1.PluginQuery, _ int) (*v1.PluginQueryResult, int64) {
        if q.GetMap().GetMap() != "headend_v4:16/maglev" {
            return nil, cplane.QueryAbsent
        }
        return &v1.PluginQueryResult{
            Rows: []*v1.PluginMapRow{
                {Key: []byte{0, 0, 0, 0}, Values: [][]byte{{1, 0, 0, 0, 0, 0, 0, 0}}},
            },
        }, 0
    },
})
```

### Query handler

`QueryFunc` has the signature `func(context.Context, *v1.PluginQuery, int) (*v1.PluginQueryResult, int64)`.
Every guest call to `vinbero.query` passes through `cplane.Scope.RunQuery` before reaching `Options.Query`.
`RunQuery` enforces protobuf decoding, the request and response buffer `limit`, and scope authorization:

- `map` queries require `"map:<map_id>"` in `Scope.Observe`.
- `slot_stats` queries require the slot in `Scope.HeadendV4Slots`, `Scope.HeadendV6Slots`, or `Scope.EndpointSlots`.
- `sr_policy` queries require the color and endpoint within `Scope.SRPolicyColors` and `Scope.SRPolicyEndpoints`.

Return status `0` with a `*v1.PluginQueryResult` on success, or one of `cplane.QueryInvalid` (`-1`), `cplane.QueryDenied` (`-2`), `cplane.QueryRetry` (`-3`), or `cplane.QueryAbsent` (`-4`).
When `Options.Query` is nil, authorized queries return `cplane.QueryAbsent`.
For an active SR Policy query result, populate `Lists` in candidate order and set `Segments` to the first installed list, matching how `vinberod` answers older guests.

### Limits and configuration

`Config` is passed verbatim to the guest's `configure` export on start and re-supplied on every `Restart` (until replaced by `Reconfigure`).

Zero fields in `Limits` (`wasm.Limits`) take `wasm.DefaultLimits()`: `MaxModuleBytes` `16 MiB`, `MaxMemoryPages` `1024` (`64 MiB`), `CallTimeout` `2s`, and `MaxBufferBytes` `4 MiB`.
Setting a tighter `MaxMemoryPages` (for example `256` pages / `16 MiB`, as in `soak_test.go`) lets churn tests verify garbage collection and memory ceilings.

## Driving events, observations, and ticks

`*Harness` provides four input methods corresponding to the host callbacks.

| Method | Signature | Purpose |
| --- | --- | --- |
| `Route` | `Route(route *v1.PluginRoute) (*v1.PluginEventStatus, error)` | Shorthand for delivering one `PLUGIN_EVENT_KIND_ROUTE` event |
| `Deliver` | `Deliver(events ...*v1.PluginEvent) (*v1.PluginEventStatus, error)` | Sends a `PluginEventBatch`, assigns monotonic sequences, flushes allocated local SIDs, and decodes `PluginEventStatus` |
| `Observe` | `Observe(o *v1.PluginObservation) error` | Injects and retains a `self` topic observation (replayed automatically on `Restart`) |
| `Tick` | `Tick(elapsed time.Duration) error` | Advances the monotonic host clock to `elapsed`, calls `on_tick`, and flushes allocated local SIDs |

`Route` delivers a single BGP route advertisement or withdrawal.
On withdrawals (`IsWithdraw: true`), omit `EndpointBehavior` and path attributes to match BGP wire behavior.

`Deliver` assigns monotonically increasing `Sequence` numbers to any event whose `Sequence` is zero, invokes `handle_events`, delivers any newly allocated `PLUGIN_EVENT_KIND_LOCAL_SID` answers, and returns the guest's `*v1.PluginEventStatus` (including any `PLUGIN_EVENT_DISPOSITION_QUARANTINE` results).
Use `Deliver` for BGP replay markers (`PLUGIN_EVENT_KIND_START_OF_REPLAY` and `PLUGIN_EVENT_KIND_END_OF_REPLAY`), local MAC events (`PLUGIN_EVENT_KIND_MAC`), explicit local SID notifications, and host or publisher observations (`link:<pattern>`, `route:<vrf>:<prefix>`, `peer:<address>`, and `plugin:<name>`).
On topic replay markers, set both `ReplaySource` and `Observation.Topic` to the topic name.

`Observe` accepts only `Topic: "self"` with a non-empty `Key` (for example, marshaled `v1.PluginItemStatus` values, or `Removed: true`).
The harness keeps the live `self` table and replays it automatically after `Restart`.
If the guest does not advertise `wasm.FeatureObservation` or the event exceeds `MaxBufferBytes`, `Observe` returns nil without invoking the guest.

```go
// Deliver link and BGP peer observations through Deliver.
linkVal, err := proto.Marshal(&v1.PluginLinkState{Oper: "up", Ifindex: 7})
if err != nil {
    t.Fatal(err)
}
peerVal, err := proto.Marshal(&v1.PluginPeerState{State: "established"})
if err != nil {
    t.Fatal(err)
}
if _, err := h.Deliver(
    &v1.PluginEvent{
        Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_OBSERVATION,
        Observation: &v1.PluginObservation{
            Topic: "link:eth*", Key: "eth0", Value: linkVal,
        },
    },
    &v1.PluginEvent{
        Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_OBSERVATION,
        Observation: &v1.PluginObservation{
            Topic: "peer:192.0.2.1", Key: "192.0.2.1", Value: peerVal,
        },
    },
); err != nil {
    t.Fatal(err)
}

// Inject a retained self observation and advance the monotonic clock.
statusVal, err := proto.Marshal(&v1.PluginItemStatus{
    State:  v1.PluginItemStatus_STATE_WAITING,
    Reason: v1.PluginItemStatus_REASON_BINDING,
    Text:   "VRF binding unavailable",
})
if err != nil {
    t.Fatal(err)
}
if err := h.Observe(&v1.PluginObservation{
    Topic: "self",
    Key:   "advertise/vpnv4/vpn-a/10.7.0.0/24",
    Value: statusVal,
}); err != nil {
    t.Fatal(err)
}
if err := h.Tick(time.Second); err != nil {
    t.Fatal(err)
}
```

## Inspecting declarations and runtime state

Every committed transaction is appended to the recorder's history and exposed by these inspection methods:

| Method | Return type | Purpose |
| --- | --- | --- |
| `Declarations` | `[]Declaration` | All committed desired sets, oldest first |
| `LastDeclaration` | `(Declaration, bool)` | Most recent committed `Declaration`, or `false` if none was committed |
| `MemoryStats` | `wasm.MemoryStats` | Running instance linear memory (`Pages` high-water mark and `MaxPages`, in 64 KiB pages) |
| `Logs` | `[]string` | Lines written through the `log` host function (`"<level>: <msg>"`) |
| `Aborted` | `int` | Count of open transactions the guest abandoned via `apply_abort` |

Each `Declaration` carries `Kind v1.PluginApplyKind` and populates the slice matching that kind:

| `Declaration` field | Element type | `v1.PluginApplyKind` |
| --- | --- | --- |
| `Entries` | `*v1.PluginHeadendEntry` | `PLUGIN_APPLY_KIND_HEADEND_V4`, `PLUGIN_APPLY_KIND_HEADEND_V6` |
| `Routes` | `*v1.PluginAdvertisedRoute` | `PLUGIN_APPLY_KIND_ADVERTISE` |
| `LocalSIDs` | `*v1.PluginLocalSid` | `PLUGIN_APPLY_KIND_LOCAL_SID` |
| `SRPolicies` | `*v1.PluginSrPolicyCandidate` | `PLUGIN_APPLY_KIND_SR_POLICY` |
| `Publications` | `*v1.PluginPublication` | `PLUGIN_APPLY_KIND_PUBLISH` |
| `MapEntries` | `*v1.PluginMapEntry` | `PLUGIN_APPLY_KIND_MAP` |

When a plugin commits `PLUGIN_APPLY_KIND_LOCAL_SID`, the recorder enforces a simulated `32/16/16/64` (`F3216`) locator layout (`expected_csid_format` must be empty or `"F3216"`, and `argument_len <= 64`), allocates a synthetic IPv6 address per SID name, and immediately delivers `PLUGIN_EVENT_KIND_LOCAL_SID` with `PluginLocalSidAllocated` and its `SidStructure`.
A stable SID name keeps its address across redeclarations and `Restart` on the same locator and `CSIDFlavor`, moves to a new address when the locator or flavor changes, and is released when omitted from a later declaration.

`MemoryStats()` reports the running instance's linear memory in 64 KiB pages as of the last guest call.
Because WASM linear memory never shrinks, `Pages` is the instance's high-water mark; `Restart` starts a fresh instance whose counter begins again from its initial size.

## Simulating refusals, restarts, and replays

Production failures rarely appear on the first route event; they surface when commits are refused, an instance traps and restarts, or a replay omits a withdrawn route.
`*Harness` provides direct methods to test these sequences:

- `Options.DenyCommits` and `SetDenyCommits(deny bool)` simulate a host policy refusal (as though another owner held a key) without restarting the instance. Toggle `SetDenyCommits(false)` and call `Tick` to verify that the plugin aborts failed transactions cleanly (`Aborted`), stays responsive, and converges once the conflict clears.
- `Restart()` closes the running instance and starts a fresh one from the shared `wazero.CompilationCache` and the same `Config`. Allocated local SID addresses survive the restart, while notification tracking resets so the fresh instance is notified again when it redeclares them. Retained `self` observations are replayed automatically.
- `Reconfigure(config []byte)` replaces `Config` and calls `Restart()`, modeling a same-name upgrade or configuration update that retains owner state and grants.
- Replay markers (`PLUGIN_EVENT_KIND_START_OF_REPLAY` and `PLUGIN_EVENT_KIND_END_OF_REPLAY` with `ReplaySource: "bgp"`) verify that the plugin defers declarations during a multi-batch replay and prunes stale entries when an empty replay completes after `Restart`.

```go
h := cplaneharness.New(t, module, cplaneharness.Options{
    DenyCommits: true,
})

// Route changes while commits are refused; latest state must apply after recovery.
if _, err := h.Route(&v1.PluginRoute{
    Family: "vpnv4", Peer: "192.0.2.1", EndpointBehavior: 0x8001,
    Rd: "65000:1", Prefix: "10.0.0.0/24", Srv6Sid: "fd00:2::1",
}); err != nil {
    t.Fatal(err)
}
h.SetDenyCommits(false)
if err := h.Tick(time.Second); err != nil {
    t.Fatal(err)
}

// Restart wipes guest memory; an empty BGP replay must prune stale entries.
h.Restart()
if _, err := h.Deliver(&v1.PluginEvent{
    Kind:         v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY,
    ReplaySource: "bgp",
}); err != nil {
    t.Fatal(err)
}
decl, ok := h.LastDeclaration()
if !ok || len(decl.Entries) != 0 {
    t.Fatalf("stale entries were not pruned: %+v", decl)
}
```

## Running tests with the race detector

Keep `-race` enabled when testing `sdk/go/cplaneharness`.
Because `wazero`'s compiler instrumentation under Go's race detector slows down module compilation and sustained churn tests (such as `soak_test.go`, which runs 50,000 advertise/withdraw pairs and 50 restarts inside a 16 MiB `MaxMemoryPages: 256` cap), a full run can exceed Go's default 10-minute test timeout.
Pass `-timeout 35m` to match CI, and build the committed example artifact first if running the repository's own harness tests:

```sh
make cplane-example
go test -race -timeout 35m ./sdk/go/cplaneharness
# Run a single test during iteration
go test -race -run '^TestPluginConvergesAfterRestart$' ./sdk/go/cplaneharness
```

## Scope of the harness

`cplaneharness` checks the same chunk validation, scope bounds, claimed behaviors, and query framing as `vinberod`, but a few daemon-only responsibilities remain outside its recorder:

- Context input policies (`CplaneInputPolicy`), `PLUGIN_APPLY_KIND_COMPOSITION`, and `PLUGIN_APPLY_KIND_GROUPS` are not handled by the harness recorder (`ApplyBegin` handles `HEADEND_V4`, `HEADEND_V6`, `ADVERTISE`, `LOCAL_SID`, `SR_POLICY`, `MAP`, and `PUBLISH`). Test context-input controllers natively with a test `cplane.Host` or through `pkg/cplane` manager tests.
- Checks that require live daemon state, such as whether a configured locator actually contains an advertised prefix, whether a VRF has an active kernel or BGP binding, or real BPF map installation, still require daemon tests in `pkg/cplane`.
- Leaving `Options.Scope` zero-valued skips scope enforcement; set `Scope` explicitly when validating deployment grants.

For writing Go control-plane plugins, see the [Go control-plane plugin SDK](../cplane/README.md).
For the full ABI, authorization model, and lifecycle semantics, see the [control-plane plugin design document](../../../docs/design/en/cplane-plugin.md).
