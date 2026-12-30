# Vinbero Plugin SDK

Vinbero's plugin SDK lets you extend vinbero without modifying it. There
are two halves, and a plugin may be either or both.

A data-plane plugin is an eBPF object that runs in a reserved
PROG_ARRAY slot, extending the XDP data plane with custom tail call
targets. That is what most of this document is about.

A control-plane plugin extends routing logic by observing BGP routes and declaring forwarding state, local SIDs, and advertisements.
Upload a WebAssembly module to add or upgrade that logic while `vinberod` is running, without rebuilding the daemon.
Shared Go controllers can also be statically linked into the daemon and registered through the native backend.
Start with [Control-plane plugins](#control-plane-plugins) below for the WASM walkthrough and backend selection.
The [context route API](cplane-route-api.md) adds authorized Views, typed route joins, and owned composition outputs.

Register and unregister plugins through the Connect RPC `PluginService` API or the `vinbero plugin` CLI.
New eBPF and WASM code is supplied as an artifact; native registration selects an implementation already compiled into the daemon.

Rebuild data-plane plugins that read the FDB against these headers.
Use `fdb_read_forward()` for one coherent forwarding snapshot and the lookup key's BD ID for peer lookups; separate field loads can mix concurrent MAC-learning updates.
A local entry (`is_remote` 0) holds the VLAN of its circuit (`vlan_id`) where a remote entry holds `peer_index`, so check `is_remote` before reading a peer index.
The FDB map layout remains 32 bytes, so existing pinned maps do not need migration.

`headend_v4_map` and `headend_v6_map` are keyed by `struct headend_v4_key` and `struct headend_v6_key`: `{prefixlen, instance, addr}`, where `instance` is the vrf_id in big-endian and `prefixlen` counts its 32 bits ahead of the address prefix.
The data plane looks a packet up in its ingress VRF (`tailcall_ctx.vrf_id`, 0 for a port with no access circuit) and never again in another VRF, so a lookup on a packet's destination uses `prefixlen` 64 (IPv4) or 160 (IPv6) with `instance` set to that vrf_id.
`<vinbero/maps.h>` declares every shared map, so build data-plane plugins against these headers (`VINBERO_SDK_VERSION` 8).
Registration refuses an ELF whose headend map key has another type or size, and the kernel refuses any store into the read-only shared maps except `fdb_map`, `headend_l2_ext_map`, and `tailcall_ctx_map`.
Of those three, the load-time validator refuses a store into `fdb_map` and `tailcall_ctx_map` whatever `ro_enforce` says, and into `headend_l2_ext_map` under `plugin validate` or `enforce`.
Under `warn`, the server logs the store and attempts to load the plugin, which the kernel can still refuse; see the plugin SDK design notes for details.
See [plugin-sdk.md](../docs/design/en/plugin-sdk.md#headend-map-keys) for a lookup example and the raw key layout.

## Slot ranges

Indices below the plugin range hold the built-in behaviors (at the index of
their enum value) and room for more; plugins cannot be registered there.

| Map                  | `--type`     | Built-in and reserved | Plugin    |
|----------------------|--------------|-----------------------|-----------|
| `sid_endpoint_progs` | `endpoint`   | 0-31                  | 32-63     |
| `headend_v4_progs`   | `headend_v4` | 0-15                  | 16-31     |
| `headend_v6_progs`   | `headend_v6` | 0-15                  | 16-31     |
| `headend_l2_progs`   | `headend_l2` | 0-15                  | 16-31     |

The L2 headend dispatcher handles only frames of a circuit whose mode is
H.Encaps.L2 or H.Encaps.L2.Red (`headend_should_encaps_l2_any` in
`src/headend/srv6_headend.h`), and tail-calls at the mode of the entry it chose
as the encap target (`src/dispatch/l2_headend.c`). The dispatcher therefore
calls a plugin registered in a `headend_l2` slot only through a BD peer whose
mode is that slot number: it runs for a unicast frame whose destination MAC has
an FDB entry pointing at that peer. A headend plugin can also hand a packet to
it by tail call.

## Return contract

Plugins either return through `tailcall_epilogue(ctx, action)` (leaf) or
`bpf_tail_call` into a vinbero PROG_ARRAY of the kind they are registered
in (handoff): `sid_endpoint_progs` from an endpoint slot, `headend_v4_progs`,
`headend_v6_progs` or `headend_l2_progs` from a headend slot, and never
`service_return_progs`. The server validator rejects ELFs that satisfy neither.
It also wants each exit of the entry function to have the `tailcall_epilogue`
call or the `bpf_tail_call` within 64 instructions before it, and looks only at
calls in the entry function itself: an entry that hands the packet on through a
`__noinline` function, and returns without calling the epilogue, is rejected
unless another path's epilogue call or tail call happens to lie within those 64
instructions, because the check goes by distance in the object file rather than by path. Make
such a function `__always_inline`, or keep the `bpf_tail_call` in the
entry; see `docs/design/en/plugin-sdk.md` for details.

When an `endpoint` plugin hands a packet to a built-in slot of
`sid_endpoint_progs`, the built-in ignores the plugin SID's own
`sid_aux_entry`. Each built-in behavior acts as follows:

- Behaviors that require their own aux (`End.X`, `End.DX2`, `End.DX2V`, `End.DT2`, `End.DT2M`, `End.M.GTP4.E`, `End.M.GTP6.E`, service proxies, uSID, and `REPLACE-CSID`) see a `NULL` aux and drop the packet.
- `End.B6` and `End.B6.Encaps` drop only when an SRH is present, and otherwise pass the packet to the kernel.
- Built-in L3 decapsulation (`End.DT4`, `End.DT6`, `End.DT46`, `End.DX4`, `End.DX6`) reads the decapsulation VRF only from `plugin_endt_vrf_map`, which only a control-plane plugin allocating a local SID with `decap_vrf` populates; without that grant (including a plugin SID created with `vinbero sid create`), the packet is dropped.
- Built-in `End`, `End.AN`, and `End.T` advance the segment list when the SRH is valid, `Segments Left > 0`, and the Hop Limit is above 1.
- At the end of the segment list with the `USD` flavor, behavior depends on whether an SRH is present. Without an SRH (reduced encap), an IPv4 or IPv6 payload requires the same VRF grant and is dropped without it, while an Ethernet payload passes unchanged. With an SRH (`Segments Left == 0`), they decapsulate an IPv4 or IPv6 payload into the table of the ingress interface without a VRF grant. No API sets the `USD` flavor and a grant together: `vinbero sid create` sets the flavor alone, and a control-plane plugin's local SID sets the grant alone.

The recommended way to write a plugin is the `VINBERO_PLUGIN(name)`
macro, which generates a `SEC("xdp")` wrapper that always returns
through `tailcall_epilogue`:

```c
#include <vinbero/plugin.h>
#include <vinbero/maps.h>

VINBERO_PLUGIN(my_plugin)
{
    if (tctx->l3_offset > 22)
        return XDP_DROP;
    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
```

## Installation

Two options:

### From a release tarball (recommended for plugin authors)

```bash
curl -L https://github.com/takehaya/Vinbero/releases/download/vX.Y.Z/vinbero-sdk-vX.Y.Z.tar.gz \
  | sudo tar xz -C /usr/local/
```

This installs:

- `/usr/local/include/vinbero/*.h`: public ABI headers
- `/usr/local/include/core/*.h`: internal headers referenced by the public ones
- `/usr/local/include/vinbero/Makefile.plugin`: build template for plugin projects
- `/usr/local/share/vinbero-sdk/{README.md,LICENSE}`: SDK overview and license
- `/usr/local/share/vinbero-sdk/proto/vinbero/v1/cplane_plugin.proto`: control-plane wire contract

Examples and Go packages remain in the repository; the tarball does not install them.
The packaged README links to repository documentation at the source commit used to build the SDK, or to `main` when built without Git metadata.

### From an in-tree checkout (for vinbero developers)

```bash
git clone https://github.com/takehaya/Vinbero
cd Vinbero
sudo make install-sdk
```

This target installs the C headers and build template from the working tree.
Use this checkout for the documentation, examples, and Go packages.

## Build

The build needs `clang` and the libbpf headers (`clang` and `libbpf-dev` on Ubuntu).

1. Create a one-line Makefile that includes the SDK template:
   ```
   echo 'include /usr/local/include/vinbero/Makefile.plugin' > Makefile
   make
   ```
   The template picks up every `*.c` in the directory and builds `*.o`.
   See `sdk/examples/*/Makefile` for the in-tree pattern (overrides
   `VINBERO_SDK_ROOT` / `VINBERO_CORE_ROOT` for local builds).
2. Validate locally before uploading:
   ```
   vinbero plugin validate --prog plugin.o --program my_plugin --type endpoint
   ```
3. Register with a running vinbero:
   ```
   vinbero -s http://localhost:8080 plugin register \
       --type endpoint --index 32 --prog plugin.o --program my_plugin
   ```
   The daemon records the registration next to its state file and loads the
   same ELF into the same slot again each time it starts, until the plugin is
   unregistered. Maps the plugin owns itself start with the ELF's initial
   contents after a restart.

## Passing per-SID config with plugin aux

Plugins can read per-SID configuration from `sid_aux_entry.plugin_raw`
(256 bytes). Declare a matching struct in the plugin source and anchor
it so clang keeps the type in BTF:

```c
#include <vinbero/plugin.h>
#include <vinbero/types.h>

struct my_plugin_aux {
    __u32            limit;
    vinbero_mac_t    match_mac;
    struct vinbero_ipv6_prefix_t source;
};
VINBERO_PLUGIN_AUX_TYPE(my_plugin, my_plugin_aux);
```

Inside the plugin body, fetch the aux via `TAILCALL_AUX_LOOKUP` and cast
with `VINBERO_PLUGIN_AUX_CAST`:

```c
TAILCALL_AUX_LOOKUP(tctx, aux);
if (aux) {
    struct my_plugin_aux *cfg =
        VINBERO_PLUGIN_AUX_CAST(struct my_plugin_aux, aux);
    ...
}
```

On the CLI side there are three ways to attach aux data to a SID, and
they are mutually exclusive per SID:

```
# A) inline JSON: server encodes via plugin BTF, aux lives with the SID
vinbero sid create --trigger-prefix fc00::100/128 --action 32 \
  --plugin-aux-json '{"limit": 100,
                      "match_mac": "aa:bb:cc:dd:ee:ff",
                      "source": "fc00:1::/64"}'

# B) hex bytes: bypass BTF, caller pre-encodes
vinbero sid create --trigger-prefix fc00::101/128 --action 32 --plugin-aux-hex <hex>

# C) reference a standalone aux allocated separately
IDX=$(vinbero plugin aux alloc --map-type endpoint --slot 32 \
        --json '{"limit":200}' | cut -d= -f2)
vinbero sid create --trigger-prefix fc00::200/128 --action 32 --plugin-aux-index "$IDX"
```

Well-known SDK typedefs (`vinbero_mac_t`, `vinbero_ipv4_t`,
`vinbero_ipv6_t`, `vinbero_ipv4_prefix_t`, `vinbero_ipv6_prefix_t`)
get parsed from their natural string forms. Plain arrays and integers
accept hex or decimal strings / JSON numbers.

### Standalone aux lifecycle

The `vinbero plugin aux` subcommands manage aux entries independently of
SID creation. Each entry carries an owner tag (`plugin:v1:<map_type>:<slot>`)
so only the slot that allocated it can touch it:

```
vinbero plugin aux alloc  --map-type endpoint --slot 32 --json '{...}'
vinbero plugin aux update --map-type endpoint --slot 32 --index 1 --json '{...}'
vinbero plugin aux get    --map-type endpoint --slot 32 --index 1
vinbero plugin aux list   --map-type endpoint --slot 32 --match-slot
vinbero plugin aux free   --map-type endpoint --slot 32 --index 1
vinbero plugin aux purge  --map-type endpoint --slot 32
```

`PluginUnregister` does not free the slot's aux indices, and `purge` works
only on a slot with no registered plugin (returning `FailedPrecondition` while
one is registered): run `purge` after `vinbero plugin unregister`, or free
indices individually beforehand. Any index a SID still refers to is kept and
reported; until freed or purged, the next plugin registered in that slot
inherits the slot's aux.

Standalone aux entries are not persisted across daemon restarts
unless `settings.pin_maps.enabled` is true.
See [`docs/design/en/persistence.md`](../docs/design/en/persistence.md)
for details.

### Go client wrapper

For Go controllers there's a small typed wrapper under
`sdk/go/plugin`:

```go
import "github.com/takehaya/vinbero/sdk/go/plugin"

aux := plugin.NewPluginAux[MyAuxStruct](client, "endpoint", 32)
idx, _ := aux.Alloc(ctx, MyAuxStruct{Limit: 100})
v, _   := aux.Get(ctx, idx)
_       = aux.Free(ctx, idx)
```

`MyAuxStruct` must be a fixed-size, host-byte-order, C-struct compatible
layout (it is decoded from the on-wire raw bytes via
`encoding/binary`, which reads the fields packed). Declare the padding
the C struct has before a member as a `_` field (the mirror of a packed
C struct declares a `_ plugin.Packed` field instead); `Get` returns an
error for a type with padding before a field.

## Directories

- `c/include/vinbero/` - public C headers (re-export of internal vinbero
  headers; treat these as the stable API surface)
- `c/Makefile.plugin` - build template for plugin ELFs
- `examples/plugin-counter/` - packet counter with aux-driven increment,
  three-router E2E demo
- `examples/plugin-acl-prefix/` - source-prefix ACL driven by aux
  (`vinbero_ipv6_prefix_t`), three-router E2E demo
- `examples/simple-acl/` - IPv6 source ACL via hash map,
  `CALL_WITH_CONST_L3` helper demo; `pkg/bpf/plugin_slot_forward_test.go`
  runs it
- `examples/plugin-end/` - SRv6 End written as an endpoint plugin, with the
  packet rewritten in a subprogram; compared with the built-in End by
  `pkg/bpf/plugin_slot_bench_test.go`
- `examples/plugin-h-encaps/` - SRv6 H.Encaps of IPv4 written as a
  headend_v4 plugin; compared with the built-in H.Encaps by the same test
- `examples/plugin-counter-l2/` - per-BD packet counter in a `headend_l2`
  slot, handing off to built-in H.Encaps.L2
- `examples/plugin-custom-sh/` - TX-side EVPN split-horizon filter in a
  `headend_l2` slot using `<vinbero/headend_l2_helpers.h>`
- `examples/plugin-custom-behavior/` - data-plane half of an
  operator-defined endpoint behavior paired with `examples/cplane-custom-behavior/`,
  handing off to built-in End.DT4 through a VRF grant
- `examples/plugin-custom-cdplane-behavior/` - outer IPv6 source-prefix
  endpoint policy in BTF aux paired with `examples/cplane-custom-cdplane-behavior/`,
  handing off to built-in End.DT4
- `examples/plugin-opaque-session/` - 32-bit SID argument check against
  session parameters in raw aux paired with `examples/cplane-opaque-session/`,
  handing off to built-in End.DT4
- `examples/plugin-counter-evil/` and `examples/plugin-slot-evil/` -
  negative validator fixtures checked by `make sdk-test-negative`

## Observability

- Registered plugins (program name, aux type, map classification):
  ```
  vinbero plugin list                  # MAP_TYPE / SLOT / PROGRAM / AUX_TYPE / REGISTERED
  vinbero plugin list --type endpoint  # filter by PROG_ARRAY
  vinbero plugin list -v               # expand owned / shared RO / shared RW maps
  ```
- Global XDP and TC counters (ingress RX counted once, the four action totals PASS / DROP / REDIRECT / ABORTED, then split-horizon, BUM, decap, hand-over and drop-reason counters; the event counters can count one packet in several):
  ```
  vinbero stats show
  ```
- Per-slot invocation counters (builtin + plugin, labeled by function name):
  ```
  vinbero stats slot show                  # all slots, packets>0
  vinbero stats slot show --type endpoint  # one PROG_ARRAY only
  vinbero stats slot show --plugin-only    # only plugin slots
  vinbero stats slot show --top 10         # hot slots first
  ```
  Requires `enable_stats: true` in `vinbero.yml`. Plugin slots are
  labeled `plugin:<program_name>` based on the registration.

For packet capture and deep inspection, use the external `bpf-ninja` tool.
The SDK does not require any BPF-side instrumentation for this.


## Control-plane plugins

A control-plane plugin receives BGP events and declares the state it wants installed, advertised, or allocated.
Its WASM artifact is a dynamic extension point: an operator can load new routing logic through the API without rebuilding or restarting the daemon.
The host applies authorized declarations to the existing forwarding and BGP machinery.
WASM runs in the daemon's wazero runtime; the plugin does not process packets in the kernel.

### Load a WASM observer

Use a checkout containing the control-plane SDK and a Go version supported by its `go.mod`.
The development toolchain is recorded in `mise.toml`.
Run the following commands from the repository root, with `vinbero` on `PATH` and a running daemon reachable at the CLI's server address:

```sh
make cplane-bgp-observer
vinbero plugin cplane register --name route-audit \
  --wasm out/cplane-bgp-observer.wasm --family evpn
vinbero plugin cplane stats --name route-audit
```

The module logs route events and requests no write capabilities, so it cannot install forwarding state or originate routes.
Configure BGP peers and the selected address family separately; registration subscribes to received events and does not establish sessions.
The registration name `route-audit` need not identify a native implementation because `--wasm` supplies the code.
See the [observer example](examples/cplane-bgp-observer/README.md) for its input requirements and log format.

To upgrade, build the new module and repeat registration with the same name and the required configuration and grants.
To remove this observer:

```sh
vinbero plugin cplane unregister --name route-audit
```

For writing plugins, replacement and cleanup depend on their input authority, configuration, and owned outputs.
Same-name replacement can retain compatible forwarding state, but it is not an unconditional loss-free handoff guarantee.
The [lifecycle reference](../docs/design/en/cplane-plugin.md#lifecycle) specifies those conditions.

### Selecting a backend

| | WASM | Native |
| --- | --- | --- |
| Code supplied at registration | A `.wasm` file through `--wasm` | An ID already in the daemon's implementation catalog |
| Adding or updating controller code | Rebuild the module and register it with the running daemon | Rebuild and deploy the daemon |
| Execution boundary | Guest linear-memory limit and call timeout | In-process execution with cooperative cancellation |
| Go controller source | Shared controller package called through the guest adapter | The same package called through the native adapter |

The CLI selects native when `--wasm` is omitted.
For the linked observer, register `--name route-audit --native bgp-observer --family evpn`; this selects the same shared controller used above.
Without `--native`, the implementation ID defaults to the registration name; `--native-version` can pin its catalog version.
Native execution is enabled by default, and `settings.cplane_plugins.native_enabled: false` restricts the daemon to WASM registrations.
This setting does not add a native copy of a new WASM plugin: native support requires an explicit adapter and a daemon build.
An invalid WASM module is rejected rather than falling back to native.
Treat native implementations as trusted daemon code; they have no per-instance heap cap or forced call termination.

### Routing policies

The case it exists for is an SRv6 endpoint behavior of your own. The
behavior is a 16-bit codepoint inside the SID TLV, so a plugin can claim
one, advertise routes naming it, and act on routes carrying it, with no
new BGP family and nothing to standardize first. Vinbero's own appliers
never see a claimed route, because they read a service SID without
consulting its behavior and would install it with the wrong meaning.

### The contract

Everything crossing the boundary is protobuf, defined in
`vinbero/v1/cplane_plugin.proto` (shipped in this tarball under
`share/vinbero-sdk/proto/`). Generate bindings from it in whatever
language you write the plugin in.

The module exports a small ABI (`alloc`, `free`, `handle_events`,
`vinbero_abi_version`, and optionally `vinbero_guest_features`, `configure`, `on_tick`, and the
reactor initializer `_initialize`) and imports host functions from the
`vinbero` module. A module missing `vinbero_abi_version` is refused at
registration: it is what lets the daemon turn away a plugin built against
an ABI it no longer implements, rather than letting it trap on the first
call into a function whose signature moved. A headend entry can name its VRF
(`PluginHeadendEntry.vrf`); a daemon that places it there reports the
`FeatureHeadendVRF` bit (4) in `input_features`. A daemon without the bit
ignores the field and writes the entry into the global VRF, so the Go SDK does
not send a VRF to it, and a plugin that builds the wire itself checks the bit
first.

To learn which routes are waiting after a commit, set `guest.Handlers.Observe` in `init` or implement `Observe([]cplane.Event)` on a native controller.
Rebuilding a Go plugin leaves its event stream unchanged until it sets `Observe`.
Only this callback receives observations and their replay markers.

For WASM, the host calls the optional `vinbero_guest_features() -> i64` export after `_initialize`.
The Go guest SDK returns bit 1024 (`OBSERVATION`) only when `Observe` is set.
On a topic's `START_OF_REPLAY` and `END_OF_REPLAY`, both `observation.topic` and `replay_source` carry the topic name.
An input replay marker omits `observation`.
The host reports support in `input_features` and sends `PluginObservation` events on `self` only when both sides support the feature.
No extra grant or import is needed.
Older hosts ignore the export, so keep processing BGP even if no self replay arrives.
See [Tracking outstanding declarations](../docs/design/en/cplane-plugin.md#tracking-outstanding-declarations) for the keys and reasons.

To read the values that `edge` publishes, run `vinbero plugin cplane publications --name edge`.
To receive changes in another plugin's `Observe` callback, register the reader with `--observe plugin:edge`.
Only the publisher needs `--capability publish`.
See [Publish a set of values](go/cplane/README.md#publish-a-set-of-values) for both sides of the exchange.

`configure` receives the operator's configuration bytes unchanged. The
plugin can also read what its registration granted (capabilities,
families, claimed behaviors, and scope) through the read-only `grants`
host function, so the configuration need only carry the plugin's own
choices. The grants are information for the plugin: the host checks every
declaration against the registration regardless. Each plugin defines its own configuration format.
[Source filtering](examples/cplane-custom-cdplane-behavior/README.md) reads JSON with a `schema_version`, while the [service chain](examples/cplane-service-chain/README.md) reads JSON without a version field.
[Anycast](examples/cplane-anycast/README.md) expects a plain IPv6 next hop.
The [BGP observer](examples/cplane-bgp-observer/README.md) needs no configuration file.
For a versioned format, see the
[Go guest SDK](go/cplane/README.md#configuration-and-grants).

Which host functions are linked depends on the capabilities the plugin was
granted. That is the coarse half of the gate: a plugin granted nothing that
writes cannot reach the apply functions at all: they are not calls that
fail but functions it cannot import. The apply functions are shared across
the kinds of declaration, so which kind a plugin may declare is checked
where it opens the transaction instead: one granted `advertise` alone is
refused when it opens a headend transaction.
The [design reference](../docs/design/en/cplane-plugin.md) documents the ABI, event delivery, authorization, and lifecycle in full.

### Writing one

The [Go guest SDK](go/cplane/README.md) supplies Go WASM entry points,
typed events and desired-set declarations, and a prefix-route view that handles
BGP replay boundaries. The plugin supplies route selection and the forwarding
state it wants. Host ownership and scope checks still apply to every declaration.

Standard Go WASI reactors are the default build; TinyGo remains an optional smaller artifact.
Choose a worked example by the policy being implemented:

| Example | Purpose |
| --- | --- |
| [BGP observer](examples/cplane-bgp-observer/README.md) | Read received GoBGP paths without write capabilities |
| [Anycast](examples/cplane-anycast/README.md) | Use a link or kernel route to decide when to advertise an IPv6 /128 outside the locators |
| [Custom behavior](examples/cplane-custom-behavior/README.md) | Claim a behavior, allocate local SIDs, advertise routes, and declare headend state |
| [Color steering](examples/cplane-color-steer/README.md) | Select SR Policy candidates from IPv6 locator routes |
| [JSON-configured Cplane and Dplane](examples/cplane-custom-cdplane-behavior/README.md) | Configure an outer source-prefix policy, advertise its service SID, and use native or WASM with the same JSON |
| [MUP composition](examples/cplane-route-composition/README.md) | Join authorized MUP routes and build forwarding outputs |
| [IMET-gated EVPN](examples/cplane-evpn-imet/README.md) | Join RT2 and RT3 for an optional static MAC policy |

The custom-behavior example is exercised by the `cplane-plugin-2site` interop lab.
Each example documents its grants, build options, and supported profile.

The [context route API](cplane-route-api.md) defines authorized views, generic join rules, and complete composition outputs for MUP and EVPN.

The guest SDK is a Go package in this repository's module. The header/proto
tarball does not install Go packages; use a checkout or a Go module dependency
pinned to a Vinbero revision containing the SDK.

Rust is a natural fit for this ABI (`wasm32-unknown-unknown` with
`prost` in a `no_std + alloc` profile covers everything the boundary needs),
but no Rust shim ships here yet, because none has been built and tested
against the daemon. The ABI is small and fully documented, so writing one
does not require anything this SDK withholds.

### Testing one

`sdk/go/cplaneharness` runs a plugin against the real runtime with no
daemon: it drives the sequences that matter (a rib replay, a restart, a
refused commit) and hands back what the plugin declared as ordinary Go
values. A plugin that quietly depends on state from before a restart
passes every other test and fails there.
