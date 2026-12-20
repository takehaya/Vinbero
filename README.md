# Vinbero
Vinbero is a very fast high-performance SRv6 implementation.

<div style="text-align:center;">
<img src="./design/logo-w.png" width="400">
</div>

The [previous implementation](
https://github.com/takehaya/Vinbero-legacy/tree/master) has become outdated, so we decided to reimplement it with a new codebase.

## Highlights

- **eBPF/XDP + TC fast path** — kernel-resident packet forwarding, the only open-source SRv6 stack that does EVPN L2VPN on eBPF.
- **In-process BGP** — GoBGP v4 inside `vinberod`, no sidecar. VPNv4/VPNv6, EVPN (SRv6), MUP, SR Policy.
- **Unified VRF binding** — one `vbctl vrf-bgp bind --rt FAMILY:RT:DIRECTION` drives import/export policy and auto-advertise across every AF.
- **Interop tested** — SRv6 L3VPN (including uSID), ECMP and SR Policy against FRR in CI; EVPN and MUP scenarios run Vinbero to Vinbero. See `examples/interop-clab/scenarios/`.
- **Custom XDP plugins** — reserved tail-call slots, runtime register via `vinbero plugin`. SDK in `sdk/`.
- **Control-plane plugins** — dynamically load WASM routing logic without rebuilding or restarting `vinberod`; shared Go controllers can also run through a statically linked native backend.
- **Connect RPC + gRPC** — every primitive reachable over HTTP/2.

## Quickstart

### Install (prebuilt binaries)

The fastest way to get `vinberod` and `vinbero` is the one-liner installer,
which pulls the latest GitHub release and drops both binaries into
`/usr/local/bin`. It needs `curl`, `jq`, and `install` available. Checksum
verification uses `sha256sum` when present and is skipped otherwise, and
`--with-sdk` additionally needs `tar`.

```bash
# Latest release
curl -fsSL https://raw.githubusercontent.com/takehaya/Vinbero/main/scripts/install_vinbero.sh | sudo bash

# Pin a specific release
curl -fsSL https://raw.githubusercontent.com/takehaya/Vinbero/main/scripts/install_vinbero.sh | sudo bash -s -- --version v0.0.8

# Also install the plugin SDK (headers + docs) under /usr/local
curl -fsSL https://raw.githubusercontent.com/takehaya/Vinbero/main/scripts/install_vinbero.sh | sudo bash -s -- --with-sdk
```

Prebuilt binaries currently target `linux/amd64`. To build from source instead,
see below.

### Build

```bash
make protobuf-gen
make bpf-gen
make build
```

This produces two binaries:
- `out/bin/vinberod` — SRv6 daemon (XDP/TC dataplane + Connect RPC server)
- `out/bin/vinbero` — CLI client for managing the daemon

### Run

```bash
# Start the daemon
sudo ./out/bin/vinberod -c vinbero.yml
```

### Configuration

```yaml
# vinbero.yml
internal:
  devices:
    - eth0
  bpf:
    device_mode: "driver"  # or "generic"
  server:
    bind: "127.0.0.1:8080"
  logger:
    level: info

settings:
  enable_stats: true      # needed for `vinbero stats ...`
  pin_maps:
    enabled: true         # optional: keep control-state across restarts
    path: /sys/fs/bpf/vinbero
```

The API has no authentication, and whoever reaches it can load programs into the
kernel and change or stop the forwarding. Treat access to it as root access to
the host. `internal.server.bind` is therefore `127.0.0.1:8080` unless set
otherwise, and `vinberod` logs a warning at startup when it is an address other
hosts can reach.

> **Migration:** the default used to be `0.0.0.0:8080`. If `internal.server.bind`
> is not set and the API is used from another host, from another network
> namespace or through a published container port, set it to an address those
> clients can reach and let only them reach the port (firewall). For another
> host, an SSH tunnel (`ssh -L 8080:127.0.0.1:8080 <host>`) also works with the
> default, unless `vinberod` runs in a container or network namespace of its
> own. A client on the same host that connects to `[::1]` or to an interface
> address has to use `127.0.0.1`; so does the CLI
> (`VINBERO_SERVER=http://127.0.0.1:8080`) where `localhost` is only `::1`. An
> explicit `bind` works as before.

See [`docs/design/ja/configuration.md`](./docs/design/ja/configuration.md) for
the full field reference and [`docs/design/ja/persistence.md`](./docs/design/ja/persistence.md)
for what survives a restart with and without `pin_maps`.

## CLI

`vinbero` CLI provides a convenient interface to the daemon's Connect RPC API.

```bash
# Set default server address (optional, defaults to http://localhost:8080)
export VINBERO_SERVER=http://localhost:8080

# Network resources: vrf100 is an L3 VRF (kernel device facet for End.DT4);
# evi-100 is a separate L2-only VRF whose bridge facet backs End.DT2 (bd 100).
vinbero vrf create --name vrf100 --table-id 100 --members eth0 --enable-l3mdev-rule
vinbero vrf bridge-attach --vrf evi-100 --name br100 --bd-id 100 --members eth1

# SRv6 SID functions
vinbero sid create --trigger-prefix fc00::1/128 --action END_DT4 --vrf-name vrf100
vinbero sid create --trigger-prefix fc00::2/128 --action END_DT2 --bd-id 100 --bridge-name br100
vinbero sid list

# Headend encapsulation
vinbero hv4 create --trigger-prefix 192.0.2.0/24 --src-addr fc00::1 --segments fc00::100,fc00::200
vinbero hv4 list --all-vrfs            # every VRF; without it the global VRF (--vrf X for one)
vinbero hl2 create --interface eth1 --vlan-id 100 --src-addr fc00::1 --segments fc00::100,fc00::200 --bd-id 100

# BUM flood peers
vinbero peer create --bd-id 100 --src-addr fc00::1 --segments fc00::100,fc00::200

# FDB (MAC address table)
vinbero fdb list

# VLAN cross-connect (End.DX2V)
vinbero vt create --table-id 5 --vlan-id 100 --interface eth1

# Stats: global + per-tail-call-slot
vinbero stats show
vinbero stats slot show --type endpoint --plugin-only

# Custom XDP plugins
vinbero plugin validate --prog plugin.o --program plugin_counter
vinbero plugin register --type endpoint --index 32 \
    --prog plugin.o --program plugin_counter
vinbero sid create --trigger-prefix fc00:2::32/128 --action 32 \
    --plugin-aux-json '{"increment": 10}'

# Bulk flush (requires --yes)
vinbero sid flush --yes
vinbero fdb flush --yes --keep-static
vinbero peer flush --yes --bd-id 100

# JSON output
vinbero --json sid list

# Specify server address per command (a remote one needs internal.server.bind set)
vinbero -s http://192.168.1.1:8080 sid list
```

### Shell Completion

```bash
# bash
eval "$(vinbero completion bash)"

# zsh
eval "$(vinbero completion zsh)"
```

### Available Commands

| Command | Alias | Description |
|---------|-------|-------------|
| `sid-function` | `sid` | SRv6 SID endpoint functions (End, End.DT4, End.DT2, etc.) |
| `headend-v4` | `hv4` | SRv6 Headend for IPv4 (H.Encaps) |
| `headend-v6` | `hv6` | SRv6 Headend for IPv6 (H.Encaps) |
| `headend-l2` | `hl2` | SRv6 Headend for L2 frames (H.Encaps.L2) |
| `bd-peer` | `peer` | Bridge Domain remote PE management |
| `vrf` | | Linux VRF device management |
| `fdb` | | FDB (MAC address table) entries |
| `vlan-table` | `vt` | VLAN cross-connect table for End.DX2V |
| `stats` | | Global and per-slot packet statistics |
| `plugin` | | Register / unregister BPF plugins; manage control-plane plugins with `plugin cplane` |
| `completion` | | Shell completion scripts |

Each resource command carries a `flush` subcommand (requires `--yes`) that
clears the underlying BPF map in one call; useful together with
`settings.pin_maps.enabled` for resetting persistent state without
removing the pin directory. With `--yes=false` it deletes nothing and exits
with an error.

Only `headend-group get <group-id>` and `sid-function hold release PREFIX...`
take positional arguments. Every other command exits with an error when it is
given one, and sends no request: flags after a stray word are not read, so
`peer flush --yes false --bd-id 100` would otherwise flush the peers of every bridge domain.
Write the value of a boolean flag with `=`, as in `--yes=false`. `help`,
`--help` and `--version` only print their text and run no command.

## Supported SRv6 Functions

See [docs/loadmap.md](./docs/loadmap.md) for supported functions and roadmap.

## Plugins

Control-plane plugins extend how BGP routes become forwarding state, local SIDs, and advertisements.
Load a WASM module into the running daemon to add or upgrade routing logic without rebuilding `vinberod`.
The daemon checks the module's ABI, capabilities, and output scope before accepting its declarations.
Start with the [WASM observer walkthrough](./sdk/README.md#load-a-wasm-observer), then use the [Go SDK](./sdk/go/cplane/README.md) to write a plugin.
The [context route API](./sdk/cplane-route-api.md) covers authorized route views and composition rules, with MUP and EVPN examples.

The same Go controller can also be compiled into the daemon and selected through the native backend.
Native is the CLI default when `--wasm` is omitted; adding native controller code requires rebuilding the daemon.
See [backend selection](./sdk/README.md#selecting-a-backend) for the distinction between dynamic WASM loading and native registration.

Vinbero's XDP data plane can be extended with custom BPF plugins.
Plugins are loaded into reserved PROG_ARRAY slots and can be dynamically
registered / unregistered via the Connect RPC API or the `vinbero plugin` CLI.

### Quick Start

```c
#include <vinbero/plugin.h>

VINBERO_PLUGIN(my_plugin)
{
    return XDP_PASS;
}
char _license[] SEC("license") = "GPL";
```

```bash
# Build, validate, and register
make -f /usr/local/include/vinbero/Makefile.plugin
vinbero plugin validate --prog my_plugin.o --program my_plugin
vinbero plugin register --type endpoint --index 32 \
    --prog my_plugin.o --program my_plugin
```

### Plugin Aux (per-SID Config)

Declare a struct with the `VINBERO_PLUGIN_AUX_TYPE` macro, and JSON
passed via `--plugin-aux-json` is automatically encoded into the
plugin's byte layout through BTF.

SDK-provided types accept their natural string representations:

| Type | JSON Example |
|------|-------------|
| `vinbero_mac_t` | `"aa:bb:cc:dd:ee:ff"` |
| `vinbero_ipv4_t` | `"192.0.2.1"` |
| `vinbero_ipv6_t` | `"fc00::1"` |
| `vinbero_ipv4_prefix_t` | `"192.0.2.0/24"` |
| `vinbero_ipv6_prefix_t` | `"fc00:1::/64"` |

Runnable examples live under [`sdk/examples/`](./sdk/examples/).
See [`sdk/README.md`](./sdk/README.md) for the full SDK reference.

## CNI plugin

`vinbero-cni` connects Kubernetes pods to a Vinbero VRF as a
[Multus](https://github.com/k8snetworkplumbingwg/multus-cni) secondary
network (L3 mode, IPv4). Each NetworkAttachmentDefinition maps to one VRF:
the plugin creates a veth per pod, puts the host end on the XDP data plane
through the node's `vinberod`, and installs the pod's /32 into the VRF table
so `vinberod` advertises it as VPNv4. Pods on other nodes are reached over
SRv6 (End.DT4). The primary CNI keeps handling ClusterIP, DNS and
NetworkPolicy. Pods in different VRFs do not reach each other, so networks
in different VRFs may use the same subnet (see cni.md for the conditions).

1. Give every node an IPv6 underlay: a loopback address, routes to the other
   nodes' loopbacks and locators, and IP forwarding enabled.
2. Install the binary on every node as `/opt/cni/bin/vinbero`.
3. Run `vinberod --bgp-enabled` with `bgp.global.auto_advertise: true`,
   `bgp.global.listen_port: 179`, a locator, the VPNv4 peers and, ideally, the
   VRF and its binding (`redistribute: [static]`) in its config.
4. Create a NetworkAttachmentDefinition:

```yaml
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata:
  name: tenant-a
spec:
  config: |
    {
      "cniVersion": "1.0.0",
      "name": "tenant-a",
      "type": "vinbero",
      "server": "127.0.0.1:8080",
      "vrf": "tenant-a",
      "tableId": 100,
      "ipam": {"type": "whereabouts", "range": "10.100.0.0/16"}
    }
```

See [`docs/design/ja/cni.md`](./docs/design/ja/cni.md) for every field, the
ADD/DEL sequence, the node setup, the `vinberod` config and the current limits, and
[`examples/cni-l3/`](./examples/cni-l3/) for a two-node run without Kubernetes.

## Examples

See [examples/](./examples/) for playground environments.

## Trivia
The Vinbero is an Esperanto word meaning `grape`
A meshed node running SRv6 looks like a grape when viewed from above:)
