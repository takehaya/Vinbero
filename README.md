# Vinbero
Vinbero is a very fast high-performance SRv6 implementation.

**Documentation:** <https://profile.takemio.net/Vinbero/> (English and Japanese)

<div style="text-align:center;">
<img src="./design/logo-w.png" width="400">
</div>

The [previous implementation](
https://github.com/takehaya/Vinbero-legacy/tree/master) has become outdated, so we decided to reimplement it with a new codebase.

## Highlights

- **eBPF/XDP + TC fast path** — kernel-resident packet forwarding, the only open-source SRv6 stack that does EVPN L2VPN on eBPF.
- **In-process BGP** — GoBGP v4 inside `vinberod`, no sidecar. VPNv4/VPNv6, EVPN (SRv6), MUP, SR Policy. On all-active Ethernet Segments, [`vinbero es create --auto-esi-routes`](./docs/design/en/srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) advertises Ethernet A-D routes and the learned segment on MAC and MAC+IP routes. Both PEs can keep a shared host local when each receives frames from it at intervals under 30 seconds. By default, `--df-link-tracking auto` withdraws the segment route when the last known bridge circuit stops, so another PE can take over BUM forwarding.
- **Unified VRF binding** — one `vinbero vrf-bgp bind --rt FAMILY:RT:DIRECTION` drives import/export policy and auto-advertise across every AF.
- **Interop tested** — SRv6 L3VPN (including uSID), ECMP and SR Policy against FRR in CI; EVPN and MUP scenarios run Vinbero to Vinbero. See `examples/interop-clab/scenarios/`.
- **Custom XDP plugins** — reserved tail-call slots, runtime register via `vinbero plugin`. SDK in `sdk/`.
- **Control-plane plugins** — dynamically load WASM routing logic without rebuilding or restarting `vinberod`; shared Go controllers can also run through a statically linked native backend.
- **Connect RPC + gRPC + Prometheus `/metrics`** — every primitive reachable over HTTP/2, with Prometheus metrics exposed on `/metrics`.

## Quickstart

### Install (prebuilt binaries)

The fastest way to get `vinberod` and `vinbero` is the one-liner installer,
which pulls the latest GitHub release and drops both binaries into
`/usr/local/bin`. Releases from v0.2.0 on also publish `vinbero-cni` as a separate
asset (see [CNI plugin](#cni-plugin)). The installer needs
`curl`, `jq`, and `install` available.
Checksum verification uses `sha256sum` when present and is skipped otherwise,
and `--with-sdk` additionally needs `tar`.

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

[Getting Started](./docs/design/en/getting_started.md#prerequisites) lists the tools and kernel modules a fresh system needs.

```bash
# make protobuf-gen   # only after editing proto/
# make bpf-gen        # only after editing src/
make build
```

This produces four binaries under `out/bin/`:
- `out/bin/vinberod` — SRv6 daemon (XDP/TC dataplane + Connect RPC server)
- `out/bin/vinbero` — CLI client for managing the daemon
- `out/bin/vinbero-cni` — CNI plugin binary (install as `/opt/cni/bin/vinbero`; see [`docs/design/en/cni.md`](./docs/design/en/cni.md))
- `out/bin/vinbero-ecmpdemo` — ECMP demo helper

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
    bind: "0.0.0.0:8080"
  logger:
    level: info

settings:
  enable_stats: true      # needed for `vinbero stats ...`
  pin_maps:
    enabled: true         # optional: keep control-state across restarts
    path: /sys/fs/bpf/vinbero
```

See [`docs/design/en/configuration.md`](./docs/design/en/configuration.md) for
the full field reference, [`docs/design/en/persistence.md`](./docs/design/en/persistence.md)
for what survives a restart with and without `pin_maps`, and
[`docs/design/en/troubleshooting.md`](./docs/design/en/troubleshooting.md)
for XDP drop-reason counters and live packet tracing with `bpf-ninja`.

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
vinbero peer create --bd-id 100 --src-addr fc00::1 --remote-src-addr fc00::200 --segments fc00::100,fc00::200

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

# Specify server address per command
vinbero -s http://192.168.1.1:8080 sid list
```

### Shell Completion

```bash
# bash
eval "$(vinbero completion bash)"

# zsh
eval "$(vinbero completion zsh)"
```

Both need the completion of the shell itself. In zsh, run `autoload -Uz compinit && compinit` first. In bash, the `bash-completion` package is optional.

If you keep the output in a file instead, write it again after an upgrade. With the old file, TAB can still evaluate the line. A command line that ends in `--generate-bash-completion` after a `--`, as the old scripts send it, fails with a message to generate the script again, also where you type it yourself.

TAB does not run the command line you are typing, so the words before the cursor are not evaluated:

- Quotes, backslashes, `~`, `$name`, `${name}`, `${name[@]}`, `${name[N]}` with a number `N` in digits, which bash reads as octal after a leading `0`, as the shell does, and takes negative only from 4.2 on, and `{a,b}` are understood, and in bash also file name patterns. In bash, a variable whose name starts with `__vinbero_completion_`, as the script's own variables do, has the script's value. bash 3.2 itself does not complete after a word with a `{` outside quotes, other than in `${`.
- In zsh, a variable that is unset, or that has the name of a local variable of zsh's completion system such as `line` or `state`, is taken as typed. Inside the completion function such a local hides your variable, and while unset it looks like an unset variable. `IFS` is such a local, so a word whose expansion depends on it is taken as typed too: with `sh_word_split` a variable outside quotes, and `${name[*]}`. An array in double quotes without a subscript, as in `"$parts"`, is joined with a blank whatever your `IFS` holds, while your shell joins it with the first character of `IFS`. With `ksh_arrays` it stands for the first element, as in your shell. An element that an array lacks, as `${parts[2]}` where `parts` has one, expands as in your shell, to no word outside quotes and to an empty one in quotes, while an unset variable is taken as typed, as is such an element with `nounset`. A variable whose name is not ASCII, as in `$変数` or `$café`, is taken as typed. So is a word with both a `$` and a `[` that is neither escaped nor in single quotes, other than in `${name[N]}` with a number `N` or in `${name[@]}`, as in `"$HOME/a[1]"`, where zsh may take the bracket for a subscript.
- Anything else, such as `$(...)`, backticks, `$((...))`, `${name:-value}`, `$1` or bash's `$"..."`, is taken as typed. If such a word stands for a subcommand or for several words, the candidates after it are those of the wrong command. If it is in the path of `vinbero` itself, there are none. The same holds for an alias that bash expands in an argument, after an alias of `vinbero` that ends in a blank.
- A word under the cursor that holds a substitution or arithmetic is not completed to a file name. In bash, neither is one with an open single quote followed by a `${...}` that holds more than a name, or a subscript other than a number in digits, `@` or `*`, since bash evaluates that too, unless the directory of the text after that quote exists as it is, as the current one does where that text has no `/`, and the text before that quote holds no backtick, no `$` other than in `$name`, `${name}` and `$'...'`, and no backslash inside quotes: bash completes only the text after the quote, and then evaluates nothing.

The words after the cursor do not reach `vinbero`. After a partial flag such as `--prog`, with the cursor before other words, the candidates are the flags it may be, such as `--program`, also where you meant a file name or that flag comes later on the line. zsh then offers no file name, unless, with `complete_in_word`, the cursor is inside a word that starts with `-` and no flag starts with the whole word, as before the `.o` of `--prog.o`; bash still completes one that no candidate matches. In bash, a backslash inside quotes before a character it does not escape, as in `"d\e`, stays part of the word, as in the shell, so the word matches no candidate. In zsh, a word in quotes as a whole, as `"--ser"`, unlike `--"ser"`, is not completed, since zsh would leave the cursor inside that quote. After a flag that takes a value, as `--prog`, the program may offer the flags whose names start with it, as `--program`, and zsh then offers no file name, as before for such a line typed plainly. Words with quotes or variables before the cursor, as `"plugin"` or `$cmd`, and the word under the cursor without its quotes, as `--"pro` or `--"pro"`, and in bash also with its variables, as `--p$x`, unless the word has an open quote or is the name of a variable alone, as `$sub`, which bash completes as a name, complete as the words they stand for. Before, zsh passed all of these to `vinbero` as typed, and bash compared the candidates with the word under the cursor as typed, so that they could get file names instead. In bash, the file name of a redirection is completed by `bash-completion` only from version 2.12 on, since earlier versions evaluate the word for it, as in `> '$(cmd)`; elsewhere bash completes it itself, and expands a `~` after an open quote, as in `> '~roo`, and with `hostcomplete` takes a word with an `@` for a host name, as in `> '@tab`.

Three cases are outside the reach of the completion script:

- zsh itself evaluates the word under the cursor, with any program: its default TAB widget expands the word before it asks for completions, and the option `auto_param_slash` looks up a word that ends in `$name`. A command substitution in that word, as in `vinbero plugin validate --program $(cmd)`, then runs on TAB. `bindkey '^I' complete-word` and `unsetopt auto_param_slash` turn this off, except for the file name of a redirection such as `>$(cmd)/`.
- bash 3.2 evaluates parts of the word under the cursor when it completes a file name, with any program, and has no way to turn this off for one call: an array subscript and `$[...]`, and after an open single quote also `${...}` with an operator, as in `'${v-$(cmd)}/`. A command substitution there, or in a variable used there, runs.
- A wrapper around `vinbero` that clears the environment, as `sudo` does, and also drops the last argument or adds one after it, can make TAB run the command.

### Available Commands

| Command | Alias | Description |
|---------|-------|-------------|
| `sid-function` | `sid` | SRv6 SID endpoint functions (End, End.DT4, End.DT2, etc.) and SID holds (`sid hold`) |
| `headend-v4` | `hv4` | SRv6 Headend for IPv4 (H.Encaps) |
| `headend-v6` | `hv6` | SRv6 Headend for IPv6 (H.Encaps, H.Insert) |
| `headend-l2` | `hl2` | SRv6 Headend for L2 frames (H.Encaps.L2) |
| `bd-peer` | `peer` | Bridge Domain remote PE management |
| `es` | `ethernet-segment` | RFC 7432 Ethernet Segment (ESI) management |
| `vrf` | | VRF devices, bridge / IRB facets, and ingress access circuits |
| `device` | | Attach and detach interfaces on the data plane at runtime |
| `locator` | `loc` | SRv6 locator management |
| `vrf-bgp` | `vbgp` | VRF-to-BGP route-target bindings |
| `bgp` | | BGP peers, peer groups, route policies, authentication, BFD, and local routes |
| `sr-policy` | `srp` | Color-based SR Policy management |
| `mup` | | Local BGP MUP routes (SAFI 85) |
| `fdb` | | FDB (MAC address table) entries |
| `vlan-table` | `vt` | VLAN cross-connect table for End.DX2V |
| `headend-group` | `hgroup` | Inspect ECMP path groups resolved by the headend |
| `prober` | | Inspect the SRv6 liveness prober |
| `stats` | | Global and per-slot packet statistics |
| `plugin` | | Register / unregister BPF plugins; manage control-plane plugins with `plugin cplane` |
| `completion` | | Shell completion scripts |

Seven commands have a `flush` subcommand (requires `--yes`) that deletes their
entries in one call: `sid-function`, `headend-v4`, `headend-v6`, `headend-l2`,
`bd-peer`, `fdb` and `vlan-table`. The others, such as `vrf`, have none.
All but `headend-l2` and `vlan-table`, whose entries have no recorded owner, keep
what BGP or a plugin wrote. `headend-v4` and `headend-v6` cover only the global
VRF unless given `--vrf` or `--all-vrfs`. Flush is useful together with
`settings.pin_maps.enabled` for resetting persistent state without removing the
pin directory. With `--yes=false` it deletes nothing and exits with an error.

Only `headend-group get <group-id>` and `sid-function hold release PREFIX...`
take positional arguments. Every other command exits with an error when it is
given one, and sends no request: flags after a stray word are not read, so
`peer flush --yes false --bd-id 100` would otherwise flush the peers of every bridge domain.
Write the value of a boolean flag with `=`, as in `--yes=false`. `help`,
`--help` and `--version` only print their text and run no command.

`vinberod` takes no positional arguments either and does not start when given
one: in `vinberod --bgp-enabled false -c vinbero.yml`, BGP would be on and `-c`
would not be read. A unit file or script with a stray word, which used to start
the daemon with the wrong settings, now fails to start it; the error names the
word.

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

The build needs `clang` and the libbpf headers (`clang` and `libbpf-dev` on Ubuntu).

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

`vinbero-cni` connects Kubernetes pods to a Vinbero VRF (L3 mode, VPNv4 /32
routes over End.DT4) or to an EVPN bridge domain (`mode: "l2"`, EVPN RT2/RT3
over End.DT2/DT2M) as a [Multus](https://github.com/k8snetworkplumbingwg/multus-cni)
secondary network (IPv4 IPAM). In L3 mode, each NetworkAttachmentDefinition
maps to one VRF: the plugin creates a veth per pod, puts the host end on the
XDP data plane through the node's `vinberod`, and installs the pod's /32 into
the VRF table so `vinberod` advertises it as VPNv4. In L2 mode, pods share a
stretched Ethernet segment across nodes over SRv6 EVPN. The primary CNI keeps
handling ClusterIP, DNS and NetworkPolicy. Pods in different VRFs or bridge
domains do not reach each other, so separate tenants may use the same subnet
(see [`docs/design/en/cni.md`](./docs/design/en/cni.md) for the conditions).

1. Give every node an IPv6 underlay: a loopback address, routes to the other
   nodes' loopbacks and locators, and IP forwarding enabled.
2. Copy `out/bin/vinbero-cni` (from `make build`; releases from v0.2.0 on also
   publish it) onto every node as `/opt/cni/bin/vinbero`.
3. Run `vinberod --bgp-enabled` with `bgp.global.auto_advertise: true` (or
   `evpn_auto_advertise: true` for L2 mode), `bgp.global.listen_port: 179`, a
   locator, the VPNv4 or EVPN peers, the bridge domain (`vrfs.entries[].bridge`,
   required in L2 mode), and ideally the VRF and its binding in its config.
4. Create a NetworkAttachmentDefinition (L3 mode shown below):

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

See [`docs/design/en/cni.md`](./docs/design/en/cni.md) for every field, L3 and
L2 modes, the ADD/DEL sequence, the node setup, the `vinberod` config and the
current limits, and [`examples/cni-l3/`](./examples/cni-l3/) and
[`examples/cni-l2/`](./examples/cni-l2/) for two-node runs without Kubernetes.

## Examples

See [examples/](./examples/) for playground environments.

## Trivia
The Vinbero is an Esperanto word meaning `grape`
A meshed node running SRv6 looks like a grape when viewed from above:)
