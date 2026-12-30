# cplane-custom-behavior

An operator's own SRv6 endpoint behavior, driven from the control plane.

The implementation lives in the shared [`customcontroller`](../../go/cplane/customcontroller) package.
This example supplies the WASM entry points and host transport; the daemon's native adapter calls the same controller.

This is the control-plane half of the case the plugin mechanism exists for.
You define a behavior of your own, number it from the IANA Private Use
range (0x8000–0x87FF), implement its forwarding as a data-plane plugin in an eBPF
slot, and let this half of the plugin claim the codepoint, watch for routes
carrying it, and program the headend entries that steer traffic into the
SID each advertisement names.

Vinbero's own appliers never see those routes. They read a service SID
without consulting its behavior codepoint, so an unrecognized one would be
installed with the wrong meaning and then collide with this plugin's write
to the same prefix. The claim is what keeps the two apart.

## What it does

It runs both halves of the case.

Sending: at startup it asks the daemon for a local SID from its
locator, pointing at the eBPF slot its data-plane half occupies. The daemon
allocates the address, installs the dispatch entry and tells the plugin
which address it got; the plugin names the SID, and the daemon chooses the
value. Recreating the plugin with the same locator within the same daemon run
preserves that name/address mapping. Changing the locator gives the SID a new
address. With the plugin store on (the default), the old address keeps serving
while it drains as long as the scope still grants the old locator; see
`decap_vrf` below for details. A daemon restart keeps the mapping only with
the plugin store on. It then advertises the configured prefix behind
that SID, naming its own behavior codepoint in the SID TLV.

If a route has to wait, look for its key and reason in the daemon log.
For example, removing the binding for `vpn-a` can produce this line on both WASM and native backends.

```text
waiting for advertise/vpnv4/vpn-a/10.7.0.0/24: VRF binding unavailable
```

The WASM example registers `guest.Handlers.Observe` in `init` and passes each batch to the controller's `Observe` method.
The native host calls that method directly.
It logs waiting routes on `self` and leaves retries to the host.
Rebuilding an existing plugin leaves its event stream unchanged until it sets `Observe`.
Restoring the binding lets the host advertise the route again.
Older hosts send no observations.

Receiving, on every batch of events:

- an advertisement carrying the claimed behavior and an SRv6 SID, within the
  receive prefixes, adds a headend entry steering into that SID
- a withdrawal removes that path, keeping any alternatives
- an update whose behavior no longer matches removes the old version of that path

Two nodes running this plugin therefore reach each other over a behavior
neither Vinbero nor BGP knows anything about.

It then declares the whole set, not a delta. The daemon diffs the
declaration against what this plugin already owns and applies the
difference, which is what makes a restart uneventful: a fresh instance
comes back with no memory, the daemon replays the routes, and the same
declaration converges on the same state.

A withdrawal is matched by family, RD, masked prefix, peer and ADD-PATH ID,
or, when an input policy withdraws a path without prefix or RD, by its BGP
path identity. BGP withdrawals carry no behavior attributes. Several paths for one prefix
remain distinct until selection: this example chooses the lowest RD, then
peer, then numeric path ID, among the paths whose segment it can declare. A
path whose SID is not an SRv6 node address (link-local, IPv4-mapped), or whose
SID Structure has no room for `headend_argument_len`, is skipped (the first
few of each batch with a warning each, the rest in one count), so it neither
hides another path of its prefix nor makes the host refuse the whole
declaration.

The SDK suspends headend declarations from BGP replay start through its end,
across batches and ticks. Empty completed snapshots still declare an empty set
to prune stale entries. Without an input policy, failed declarations remain
pending and retry on ticks; they do not need another route update to make
progress. Under a policy they wait for the next replay or route change, as
[Under an input policy](#under-an-input-policy) describes.

## Build

```sh
make cplane-example        # from the repository root
```

or directly:

```sh
GOOS=wasip1 GOARCH=wasm go build -buildmode=c-shared -trimpath \
    -buildvcs=false -ldflags="-s -w" -o plugin.wasm .
```

The default is standard Go, pinned to Go 1.26.0 by this repository. The reactor
build exports `_initialize` and the SDK callbacks; the daemon invokes them via
wazero with WASI preview 1. `-trimpath`, `-buildvcs=false` and stripped debug
information keep the committed artifact reproducible.

The host grants clocks and randomness without host filesystem, environment or
network access. Use `guest.Log` for diagnostics. The churn test runs 50,000
update/withdraw pairs under a 16 MiB memory limit with Go's collector.

`make cplane-example-tinygo` optionally creates `plugin.tinygo.wasm` without
replacing the default artifact. See the [SDK build instructions](../../go/cplane/README.md)
for its flags and runtime limitations.

## Run natively

Native is the default backend and is enabled by default in the daemon.
For the registration named `custom-behavior` below, omit `--wasm sdk/examples/cplane-custom-behavior/plugin.wasm` to run the shared controller natively.
Use `--native custom-behavior` for a different registration name, and optionally pin the implementation with `--native-version 1`; otherwise the daemon resolves and persists its catalog version.
Set `settings.cplane_plugins.native_enabled: false` to allow only WASM plugins.
Keep the same configuration, behavior claims, families, capabilities, scopes and tick interval.
Both backends read the same JSON configuration and the same registration grants, with or without an input policy.
Receive-only operation needs a headend grant; sending also needs the existing local-SID and advertisement grants and scopes.

The controller is statically linked into the daemon, so adding or updating it requires rebuilding the daemon.
Native calls run in the daemon process with cooperative cancellation, without WASM memory isolation or forced interruption.
Persisted native registrations must match the rebuilt daemon's source identity; an identity mismatch requires an explicit registration update.

To check both builds from the repository root:

```sh
make cplane-parity-wasm
VINBERO_CPLANE_PARITY=1 go test -race ./pkg/cplane/native
VINBERO_CPLANE_PARITY=1 go test -race ./pkg/cplane -run 'TestExample|TestNativeCustomBehaviorIntegration'
```

The differential tests compare configure-time transactions, encoded outputs, event statuses, logs and retries.
The Manager integration tests reuse the same expected forwarding maps and authorization checks for both backends.

## Run

From the repository root, with the daemon running and the CLI built (`make build`),
register a receive-only instance handling `10.7.0.0/16`:

```sh
./out/bin/vinbero plugin cplane register \
    --name custom-behavior \
    --wasm sdk/examples/cplane-custom-behavior/plugin.wasm \
    --behavior 0x8001 \
    --family vpnv4 \
    --capability headend \
    --headend-prefix 10.7.0.0/16 \
    --tick-ms 1000

./out/bin/vinbero plugin cplane list
./out/bin/vinbero plugin cplane unregister --name custom-behavior
```

A receiver needs no `--config`. The plugin reads its registration when it
starts: it steers the behavior it claims (`--behavior`) and accepts the
prefixes of its headend scope (`--headend-prefix`).

A sender also allocates a SID and advertises a prefix behind it. The
registration supplies the locator, VRF and endpoint slot; the configuration
names what only the plugin knows:

```sh
cat > /tmp/custom-behavior.json <<'EOF'
{"schema_version": 1,
 "routing": {"prefix": "10.2.0.0/24", "next_hop": "2001:db8:ff::2", "decap_vrf": "vpn-a"}}
EOF
./out/bin/vinbero plugin cplane register \
    --name custom-behavior \
    --wasm sdk/examples/cplane-custom-behavior/plugin.wasm \
    --config /tmp/custom-behavior.json \
    --behavior 0x8001 \
    --family vpnv4 \
    --capability headend --capability advertise --capability local_sid \
    --headend-prefix 10.7.0.0/16 \
    --locator main --vrf vpn-a --endpoint-slot 33 \
    --tick-ms 1000
```

The capabilities are what this plugin is allowed to do. The daemon links
only the host functions they cover, so a plugin granted nothing that writes
cannot reach the apply functions at all; between the kinds of declaration
the check happens where the transaction is opened, because those functions
are shared. A receive-only deployment needs the `headend` capability and its
prefix scope. A sender also needs `local_sid` and `advertise`, with grants
for its locator, VRF and endpoint slot. See the
[two-site lab](../../../examples/interop-clab/scenarios/cplane-plugin-2site/README.md)
for the data-plane registration and complete deployment configuration.

Registering the same name again upgrades in place: the entries the running
instance wrote stay, and the new module reconciles over them. Unregistering
is the deliberate removal and takes the plugin's entries with it. Disabling
allocation or advertising in the configuration declares empty sets for those
kinds, retracting state retained from the previous instance. Failed cleanup
commits retry on ticks. Without an input policy, a kind whose declaration
cannot begin is skipped for this instance, including after capability
revocation, and failed puts/commits and missing SID notifications remain
retryable; the next subsection says how a policy changes this. Periodic
retries require `--tick-ms`; it defaults to disabled.

### Read a path count from another plugin

With `--capability publish`, the controller publishes the number of usable paths in its route view as decimal bytes under `paths`.
Several paths to the same prefix count separately.
Run these commands from the repository root with native controllers enabled.
Both instances publish their own count, and the native reader logs changes from the WASM instance.

```sh
vinbero plugin cplane register --name reader --native custom-behavior \
    --capability publish --observe plugin:edge
vinbero plugin cplane register --name edge \
    --wasm sdk/examples/cplane-custom-behavior/plugin.wasm --capability publish
vinbero plugin cplane publications --name edge
```

With no matching paths, look for `plugin:edge paths="0"` in the daemon log.
The example logs only current values.
To see the count for an existing deployment, keep its routing options and add `--capability publish` when registering it again.

### Under an input policy

With `--input-policy`, the host delivers only the routes the policy grants,
as the [route API](../../cplane-route-api.md) describes, and passes the
configuration inside the input envelope; both backends read the envelope's
payload as the configuration below. The host then takes forwarding only as a
composition or as groups. By default the plugin declares its headend set as
one composition, with a revision that grows with each declaration of an
instance, and each entry in the first input context of the path chosen for
its prefix. With `routing.headend_groups` it declares one group per prefix
instead, keyed by the prefix, naming the chosen path's source handle: a route
change declares only the prefixes it touches, so its cost does not grow with
the number of routes. The host still restates the whole set in its full apply
once per full-apply interval. Nothing is declared during a replay; its end
declares every prefix that has an entry, at most 1,024 groups per commit, and
with the last commit states the declaration complete, so the host removes the
groups of prefixes the replay no longer holds. The plugin keeps no record of
what the host took and never declares a group again: the host keeps and
retries a group it accepted but cannot apply, and after a commit it did not
take it replays the plugin's input, whose end declares everything again. A
group the client refuses as malformed is logged and left out, and that
replay's declaration is not stated complete, so the host keeps the group the
prefix had. The host does not lend its encap source to either, so
`routing.headend_source` is required.
Advertising under an input policy is not supported by this plugin: a
configuration that advertises is refused at registration, and a sender
registers without a policy. A local SID is still allocated; the host releases
it when the input is lost, so the plugin declares it again with the replay that
follows. Registering the running plugin again
[keeps it](../../../docs/design/en/cplane-plugin.md#registering-a-running-plugin-again)
until the new instance declares its local SIDs. The context only
names a granted context and does not change the entry, so a path that moves
to another context changes only the next declaration; two registrations
whose policies grant routes for the same prefix both declare it, and the
host refuses the second, as it refuses another owner's declaration without a
policy.
While the input is incomplete, the host refuses to open a declaration; the
plugin logs that once and declares again when the next replay ends, not on
every event or tick. A composition the host rejects for another reason is
logged and declared again on the next route change.

## Configuration

The configuration is a JSON object that the daemon passes to the plugin
without reading it. Empty configuration is the same as `{"schema_version": 1}`.
Unknown keys and `null` values are refused, so a misspelled key fails
registration instead of being ignored.

```json
{
  "schema_version": 1,
  "routing": {
    "behavior": 32769,
    "headend_prefixes": ["10.7.0.0/16"],
    "locator": "main",
    "slot": 33,
    "decap_vrf": "vpn-a",
    "vrf": "vpn-a",
    "prefix": "10.2.0.0/24",
    "next_hop": "2001:db8:ff::2"
  }
}
```

To process a C-SID in the middle of a container, set `routing.locator` to a uSID locator and add `"next_csid_format": "F3216"` alongside `"schema_version": 1`.
Choose `F3216`, `F4816` or `F3232` to match the locator and leave `argument_len` at zero.
The host chooses the prefix length from the locator, while [the XDP plugin](../plugin-custom-behavior/README.md) chooses the shift from the format byte in aux.
The example sets `ExpectedCSIDFormat` so the host rejects a mismatch before installing the SID.
The advertised behavior remains the plugin's claimed codepoint.
Omit `next_csid_format` for the original terminal behavior.

Every `routing` key is optional. Where the registration already decides a
value, leave the key out and the plugin takes it from the registration:

| key | meaning | when omitted |
|---|---|---|
| `behavior` | endpoint behavior codepoint to steer and to advertise | the claimed behavior if exactly one is claimed; `0x8001` if none, which only a configuration that does not advertise may use |
| `headend_prefixes` | IPv4 receive prefixes (CIDR) | the IPv4 prefixes of the headend scope; none at all if the scope has only IPv6 prefixes |
| `headend_source` | outer IPv6 source of the headend entries; required under an input policy | the daemon's encap source |
| `headend_groups` | `true` declares the headends one group per prefix rather than as one composition; needs an input policy | one composition |
| `headend_vrf` | VRF the headend entries of received routes are declared in; packets are looked up in the VRF of the access circuit they enter on, so a receiver serving a tenant names the tenant's VRF, which the registration must grant with `--vrf`. The claim keeps Vinbero's own applier off a received route's prefix only in the VRFs that import the route's route targets, so name one of those | the global VRF; it is not taken from the scope's VRFs, which also serve advertisements and decapsulation |
| `locator` | locator to take a local SID from | the scope's locator, if it lists exactly one |
| `slot` | eBPF endpoint slot the SID dispatches to, in [32,64) | the scope's endpoint slot, if it lists exactly one |
| `decap_vrf` | VRF a plugin-dispatched End.DT4 decapsulates into. With the plugin store on (`settings.cplane_plugins.enabled`, the default), changing this key on a running registration hands the SID over: the daemon gives `self` a new address in the new VRF and tells the plugin, and the old SID keeps decapsulating into the old VRF while it drains. The routes naming the old SID stay too. The old SID goes once no route of the plugin has named it for 30 seconds, or after 10 minutes, when the routes still naming it are withdrawn first. This works with or without an input policy (under one, the plugin must declare the SID again within 5 seconds of the re-registration, or within `stale_seconds` when that is longer), but only while the scope grants both VRFs: register again with the new VRF added to `--vrf`, the new `decap_vrf` and, for an advertising configuration, `vrf` set explicitly (a scope with two VRFs has no default VRF), and drop the old VRF from `--vrf` once the drain has ended, at most 10 minutes later, because a scope without it removes the old SID at once. With the store off, the daemon refuses to change the decap VRF of a SID the plugin already holds (the SID would keep its address), so changing this key on a running registration without an input policy leaves the SID as it was and its declaration refused; under one, the daemon removes the SID and allocates another address when the new instance declares it. Releasing the SID does not make a move safe: unregistering, dropping the name, or a scope change that removes the VRF returns the address to the locator. The locator does not hand a returned address to the next allocation, but it can after its auto range wraps around or after a daemon restart (allocation then starts at the bottom of the range again), so a SID declared later can get the same address in another VRF while peers still route to it. With the store off, this example cannot keep the old SID while declaring one in the new VRF: it declares a single SID named `self`. Registering it again with another locator as well as the new VRF avoids the old address, with the SID down in between | no decap grant |
| `vrf` | VRF to advertise into | the scope's VRF, if it lists exactly one |
| `prefix` | IPv4 prefix to advertise behind the SID | no advertisement |
| `next_hop` | IPv6 next hop to advertise with | no advertisement |

Only an absent key takes the registration's value. A key that is present is
used as written, so `"slot": 0`, `"locator": ""` or `"headend_prefixes": []`
is refused rather than replaced. Keys must match the names above exactly and
appear once.

A value the configuration does give must agree with the registration: a
behavior it does not claim, a receive prefix outside its headend scope, or a
locator, VRF or slot outside its scope fails registration with an error naming
both values. When the registration lists several candidates and the
configuration names none, registration fails and asks for one. An axis the
registration grants nothing on is not checked; the host still refuses every
declaration outside the scope. A `decap_vrf` or `vrf`, or a `headend_vrf` other
than the global VRF, given while the registration grants the capability that
uses it (`local_sid`, `advertise`, `headend`) but no VRFs, is logged as a
warning at start, since the host refuses everything in that VRF. The behavior of a configuration that advertises
is checked even when the registration claims nothing: the host advertises only
a codepoint the registration claims (or End.DT4, the VPNv4 default), so a
sending configuration with an unclaimed behavior, the `0x8001` fallback
included, fails registration and asks for `--behavior`. A headend scope with only IPv6
prefixes leaves this IPv4 receiver nothing to install, so it accepts no routes
and logs that once; a sending configuration still starts.

The configuration picks the mode:

- Receive-only mode has no SID or advertisement key. The plugin originates
  nothing and only acts on routes carrying its behavior, which is an
  ordinary way to run it.
- Allocating mode sets any of `locator`, `slot` or `decap_vrf`. The plugin asks
  the host for a SID, is told the address, and points it at its slot. The
  slot is where its eBPF half lives; [`../plugin-custom-behavior`](../plugin-custom-behavior)
  is that half, and the two are exercised together by the
  `cplane-plugin-2site` interop scenario.
  Registering again with only a different `slot` keeps the SID, as long as
  the scope still covers the old slot as well as the new one: the daemon
  points the SID's dispatch entry at the new slot in one map update, so the
  SID keeps its address, its traffic is not dropped and its advertisement is
  not withdrawn. A scope that no longer covers the old slot removes the SID
  before the plugin can declare it again. A different `locator` moves the
  SID to a new address: with the plugin store on (the default) the old SID
  drains as under `decap_vrf` above while the scope still grants the old
  locator (set `locator` explicitly while the scope grants two), and with
  the store off it is removed and another one allocated.
- Advertising mode sets any of `prefix`, `next_hop` or `vrf`, which also
  allocates. `prefix` and `next_hop` are both required: the daemon refuses
  an advertisement with no next hop rather than guessing one.

The receive prefixes matter because the guest receives routes outside its
headend scope too. Filtering them before building the desired set keeps one
rejected route from blocking valid withdrawals. A route must fit wholly
inside one receive prefix.

A plugin may advertise only a SID it was itself allocated: the daemon
refuses a route pointing at any other SID, since one the plugin did not
allocate could belong to another VRF. Fronting a SID an operator
provisioned outside the plugin would need an explicit operator grant the
scope model does not yet carry, so there is no "advertise a given SID" mode.

The route distinguisher and route targets come from the VRF's binding
rather than from this config. A plugin cannot name them: they are what
decides which VPN a peer imports the route into.

`decap_vrf` is the return direction. When the eBPF half hands decapsulated
traffic to a built-in End.DT4, the handoff nulls the SID's own aux so the
plugin cannot spell an arbitrary VRF there. Naming the VRF makes the host
record it in a grant it owns, and the built-in decap reads the VRF from the
grant. It must be a VRF in the plugin's scope, the same set the
advertisement is bound to. Leave it unset for a half that forwards on its
own without a built-in handoff; the built-in decap drops with no grant.

## Notes on the code

`main.go` connects the shared controller to `guest.Register`, which supplies the WASM entry points.
Its `Configure` reads the registration with `guest.Grants()` and passes it to `customcontroller.NewFromConfigure` with the configuration bytes, which are the JSON configuration or, under an input policy, the input envelope.
In [`customcontroller`](../../go/cplane/customcontroller), `RouteView` tracks input paths and replay, and `Client` sends typed desired sets through the injected host transport.
That package decodes the configuration with [`jsonconfig`](../../go/cplane/jsonconfig) and fills unset values from the grants in `Routing.Resolve`.

`vinbero_abi_version` is what lets the daemon refuse a module built against
an ABI it no longer implements, rather than letting it trap on the first
call into a function whose signature moved.

Without an input policy, the periodic callback retries failed declarations.
The WASM instance uses host logging and has no filesystem or network access.
The host supplies BGP events and performs the declared writes.
