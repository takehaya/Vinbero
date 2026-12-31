# Getting Started

## Prerequisites

- Linux kernel 6.6 or later; Vinbero uses XDP, and TCX to attach its TC program. On older kernels without the full LPM trie in-place update fix (6.6 before 6.6.66, 6.7 through 6.11, and 6.12 before 6.12.5), updating an existing key in a full trie falls back to deleting and reinserting it on `ENOSPC`. See [vrf.md](vrf.md#connected-prefixes-and-own-addresses) for details.
- Building from source requires `git`, `make` and Go 1.26.0 or later.
  The steps below use [`mise`](https://mise.jdx.dev/) to install the pinned Go toolchain.
  Install `mise` and activate it in the shell you use for the build (in Bash, run `eval "$(mise activate bash)"`) so the shell can find `go`.
- Docker, required only when regenerating the committed BPF objects with `make bpf-gen` after editing `src/`.
- Root privileges for running `vinberod` and performing eBPF operations.
- The L3VPN examples use `vinbero vrf create`, which requires kernel support for VRF devices.
  If an Ubuntu cloud image lacks the `vrf` kernel module, install `linux-modules-extra-$(uname -r)`.
  Without VRF support, the command fails with `operation not supported`.

## Installation

On Linux (`amd64`), you can install prebuilt binaries from GitHub Releases directly into `/usr/local/bin` with the install script: `curl -fsSL https://raw.githubusercontent.com/takehaya/Vinbero/main/scripts/install_vinbero.sh | sudo bash`. The script requires `curl`, `jq`, and `install`.
To install the SDK headers as well, install `tar` and end the pipeline with `sudo bash -s -- --with-sdk`.
Download the `vinbero-cni` binary from v0.2.0 or later release assets and install it as `/opt/cni/bin/vinbero`.

To build from source, clone the repository and run the build commands:

```bash
git clone https://github.com/takehaya/Vinbero.git
cd Vinbero
make install-dev-pkg
make install-build-tools
# make bpf-gen            # only after editing src/
make build
```

The build produces four binaries under `out/bin/`: the `vinberod` daemon, the `vinbero` CLI, the `vinbero-cni` CNI plugin, and the `vinbero-ecmpdemo` ECMP demo helper. See [cni.md](cni.md) for installing and configuring `vinbero-cni`.

## Minimal configuration file

`vinbero.yml` holds startup-fixed settings such as the interfaces to attach XDP to, the API server bind address, and BPF map capacities. Resources such as VRFs, bridges, and SIDs can be configured through the API or CLI after startup or declared in `vinbero.yml`. [configuration.md](configuration.md) lists every field, and [persistence.md](persistence.md) explains what survives a restart and what is lost.

```yaml
internal:
  devices:
    - eth0
    - eth1
  bpf:
    device_mode: generic
  server:
    bind: "127.0.0.1:8080"
  logger:
    level: info

settings:
  enable_stats: true        # when using vinbero stats / stats slot
  entries:
    sid_function:
      capacity: 1024
    headendv4:
      capacity: 1024
    headendv6:
      capacity: 1024
```

## Starting the daemon

If several routers run on one host, give each `vinberod` [separate paths for state, pinned maps and plugins](persistence.md#several-vinberod-instances-on-one-host), even in separate network namespaces.
Start `vinberod` with the configuration file for that router.

```bash
sudo ./out/bin/vinberod -c vinbero.yml
```

## Using the CLI

The `vinbero` CLI reads the server URL from `--server` (short form `-s`) or the `VINBERO_SERVER` environment variable. The examples below assume `http://localhost:8080`.

Open a second terminal in the repository root and put the CLI you built on its search path.

```bash
export PATH="$PWD/out/bin:$PATH"
export VINBERO_SERVER=http://localhost:8080
# or pass vinbero -s http://localhost:8080 ... on every command
```

Main subcommands:

| Command | Purpose |
|---|---|
| `sid` (`sid-function`) | Manage SRv6 endpoint functions (`End`, `End.DT4`, `End.DT2`, [uSID / REPLACE-C-SID](usid.md), etc.) and SID holds |
| `hv4` / `hv6` (`headend-v4/-v6`) | Manage headends that encapsulate IPv4 / IPv6 traffic |
| `hl2` (`headend-l2`) | Manage headends that encapsulate L2 frames (`H.Encaps.L2`) |
| `peer` (`bd-peer`) | Manage remote PEs of a Bridge Domain (BUM flood targets) |
| `vrf` | Manage VRF objects (Linux VRF device, L2 bridge, IRB, ingress access circuits) |
| `device` | Attach and detach data-plane interfaces at runtime |
| `locator` (`loc`) | Manage SRv6 locator pools and SID allocation |
| `vrf-bgp` (`vbgp`) | Bind VRFs and bridge domains to BGP route targets |
| `bgp` | Manage BGP peers, peer groups, route policies, authentication, BFD, and local route advertisements |
| `es` (`ethernet-segment`) | Manage Ethernet Segments (ESI) and DF election for EVPN multi-homing |
| `sr-policy` (`srp`) | Manage color-based SR Policies |
| `mup` | Manage Mobile User Plane (BGP MUP, SAFI 85) routes |
| `fdb` | Manage L2VPN MAC address table (FDB) entries |
| `vt` (`vlan-table`) | Manage per-VLAN L2 cross-connect (`End.DX2V`) tables |
| `headend-group` (`hgroup`) | Inspect ECMP path groups referenced by headends |
| `prober` | Check ECMP path liveness (SRv6 liveness prober) status |
| `stats` | Show global and per-tail-call-slot XDP statistics |
| `plugin` | Validate, register, and unregister XDP plugins, and manage control-plane plugins via `plugin cplane` |
| `completion` | Output shell completion scripts for bash and zsh |

Run `vinbero <command> --help` for detailed options on each subcommand. Use the global `--json` flag for JSON output on list commands. `vinbero --json plugin aux list` prints an array of entries with `index` and `owner`. See the [status exercise](plugin_status.md) for reading control-plane plugin runtime status.

## L2VPN (P2MP) setup example

This example connects two edge routers (`router1` and `router3`) through a transit router (`router2`) over an IPv6 underlay.
`router2` uses SID `fc00:2::1` on the forward path and `fc00:2::2` on the return path.
On all three routers, enable IPv6 forwarding with `sysctl -w net.ipv6.conf.all.forwarding=1` and add underlay routes to the other routers' SIDs.
On Bridge Domain 100, `router1` accepts VLAN 100 frames on customer port `eth0` and `router3` on `eth1`.

In network namespaces with generic XDP, put a bridge on each underlay link between routers.
With a direct veth pair, [flooded frames such as ARP requests can be lost](configuration.md#internalbpf).
On each customer host, disable TX VLAN offload on the parent veth so XDP can see the VLAN 100 tag.
For example, if the host sends on `eth0.100`, run `ethtool -K eth0 txvlan off` in that host's namespace.
For an end-to-end test, see [examples/end-dt2-p2mp](../../../examples/end-dt2-p2mp/README.md).

### 1. Create the bridge (both ends)

On `router1` and `router3`, attach bridge `br100` as the L2 facet of VRF object `evi-100` and add the customer port. See [vrf.md](vrf.md) for the relationship between VRF objects and bridges.

```bash
# router1
vinbero vrf bridge-attach \
  --vrf evi-100 --name br100 --bd-id 100 --members eth0

# router3
vinbero vrf bridge-attach \
  --vrf evi-100 --name br100 --bd-id 100 --members eth1
```

### 2. Register the SIDs (End.DT2 on both ends, End on router2)

On `router1` and `router3`, register an `End.DT2` SID that decapsulates SRv6 packets and forwards them into BD 100 and `br100`.
On `router2`, register the two transit SIDs.

```bash
# router1: decap of the return path
vinbero sid create \
  --trigger-prefix fc00:1::2/128 \
  --action END_DT2 \
  --bd-id 100 \
  --bridge-name br100

# router2: transit, one SID per direction
vinbero sid create --trigger-prefix fc00:2::1/128 --action END
vinbero sid create --trigger-prefix fc00:2::2/128 --action END

# router3: decap of the forward path
vinbero sid create \
  --trigger-prefix fc00:3::3/128 \
  --action END_DT2 \
  --bd-id 100 \
  --bridge-name br100
```

### 3. Configure the L2 headend (both ends)

On both edge routers, map VLAN 100 on the customer port into BD 100.

```bash
# router1: forward path
vinbero hl2 create \
  --interface eth0 \
  --vlan-id 100 \
  --src-addr fc00:1::1 \
  --segments fc00:2::1,fc00:3::3 \
  --bd-id 100

# router3: return path
vinbero hl2 create \
  --interface eth1 \
  --vlan-id 100 \
  --src-addr fc00:3::3 \
  --segments fc00:2::2,fc00:1::2 \
  --bd-id 100
```

### 4. Register the remote PEs (both ends, BUM flood targets)

Register each remote PE on both ends so broadcast and unknown unicast (BUM) frames replicate across the bridge domain. Setting `--remote-src-addr` to the far PE's outer source address lets `End.DT2` learn remote MAC addresses from incoming encapsulated frames.

```bash
# flood from router1 to router3
vinbero peer create \
  --bd-id 100 \
  --src-addr fc00:1::1 \
  --remote-src-addr fc00:3::3 \
  --segments fc00:2::1,fc00:3::3

# flood from router3 to router1
vinbero peer create \
  --bd-id 100 \
  --src-addr fc00:3::3 \
  --remote-src-addr fc00:1::1 \
  --segments fc00:2::2,fc00:1::2
```

## L3VPN setup example

This example creates a tenant VRF `vrf100` on egress router `router3` and binds an `End.DT4` SID to it. By default, `vrf create` installs an `unreachable default` route in the VRF table so destinations absent from that table cannot leak into the `main` table. To test end-to-end connectivity in network namespaces, see [examples/end-dt4](../../../examples/end-dt4/README.md).

```bash
# Create the VRF (it becomes a first-class VRF object with a kernel device and a vrf_id).
# Table 100 gets an unreachable default, so a destination missing from the table does not
# fall through to the main table (--no-unreachable-default leaves it out)
vinbero vrf create \
  --name vrf100 \
  --table-id 100 \
  --members eth0 \
  --enable-l3mdev-rule

# End.DT4 SID (named by VRF name)
vinbero sid create \
  --trigger-prefix fc00:3::3/128 \
  --action END_DT4 \
  --vrf-name vrf100

# Check (the kernel facet and the ingress facet in one table)
vinbero vrf show

# Deletion is refused while references remain (SID / ingress AC / vrf-bgp binding)
vinbero vrf delete --name vrf100   # → refused: referenced by SID fc00:3::3/128
vinbero sid delete --trigger-prefix fc00:3::3/128
vinbero vrf delete --name vrf100   # → OK (the device and the identity are removed)
```

For the design of the VRF object (facets, lifecycle, default-deny), see [vrf.md](vrf.md).

## Example BGP L3VPN and EVPN setup

`vinberod` runs GoBGP in process when started with `--bgp-enabled`. Without that flag, `vinberod` validates the `bgp` section at startup and keeps the BGP speaker off. By default `bgp.global.listen_port` is `-1` (no inbound listener), so set `listen_port: 179` when peers connect to this node.

Prepare the host before starting `vinberod`:

- Run `sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1` to enable IPv4 and IPv6 forwarding.
- Add underlay routes to each peer's loopback (`next_hop`) with `src` set to this PE's loopback.
- Add underlay routes to each peer's locator prefix.
- When testing EVPN with generic XDP in network namespaces, connect the PEs through a bridge.
  With a direct veth pair, [EVPN flooding can fail](configuration.md#internalbpf) even when L3VPN works.

Configuration for PE 1 follows. On PE 2, replace `router_id`, `next_hop`, locator `prefix`, and `peers[].neighbor` with PE 2's values:

```yaml
internal:
  devices: [eth0, eth1, eth2] # eth0: underlay, eth1: L3 customer, eth2: L2 customer
  bpf:
    device_mode: generic
  server:
    bind: "127.0.0.1:8080"
bgp:
  global:
    local_asn: 65000
    router_id: "10.0.0.1"
    listen_port: 179          # default -1 does not listen on TCP
    source_locator: LOC1
    auto_advertise: true      # export VRF routes as VPNv4/VPNv6
    evpn_auto_advertise: true # export bridge FDB and flood SID as EVPN RT2/RT3
    next_hop: "2001:db8::1"   # loopback IPv6 of this PE
  locators:
    - name: LOC1
      prefix: fd00:1::/48
      block_len: 32
      node_len: 16
      function_len: 16
      argument_len: 64
  peers:
    - neighbor: "2001:db8::2"
      peer_asn: 65000
      families: [vpnv4, evpn]
```

Start `vinberod` with `--bgp-enabled`, then bind an L3 VRF (`vrf100`) and an L2 bridge domain (`evi-100`, `bd_id 100`) to BGP route targets:

```bash
sudo ./out/bin/vinberod --bgp-enabled -c vinbero.yml

# L3VPN: create vrf100, classify eth1 into it, bind VPNv4 RT, and add a static route
vinbero vrf create --name vrf100 --table-id 100 --members eth1 --enable-l3mdev-rule
vinbero vrf ac-add --vrf vrf100 --interface eth1
vinbero vrf-bgp bind \
  --vrf vrf100 \
  --rd 65000:1 \
  --default-locator LOC1 \
  --redistribute static \
  --rt vpnv4:65000:100:both
sudo ip route replace 192.0.2.0/24 dev eth1 table 100 proto static

# EVPN: attach bridge br100 (BD 100), classify eth2 frames into BD 100, and bind EVPN RT
vinbero vrf bridge-attach --vrf evi-100 --name br100 --bd-id 100 --members eth2
vinbero hl2 create --interface eth2 --vlan-id 0 --src-addr fd00:1::1 --bd-id 100
vinbero vrf-bgp bind \
  --vrf evi-100 \
  --rd 65000:101 \
  --default-locator LOC1 \
  --rt evpn:65000:101:both

# Check session state, bindings, auto-allocated service SIDs, and imported entries
vinbero bgp peer list
vinbero vrf-bgp list
vinbero sid list
vinbero hv4 list --vrf vrf100
vinbero peer list --bd-id 100
vinbero fdb list
```

With `auto_advertise` and `evpn_auto_advertise` enabled, `vinberod` allocates `End.DT4`, `End.DT6`, `End.DT2`, and `End.DT2M` service SIDs from `LOC1`. It then exports `proto static` routes from `vrf100` and MAC addresses learned on `br100` to remote PEs. Note that `redistribute static` only exports routes marked with `proto static`. Incoming VPNv4 and EVPN RT2 / RT3 routes whose Route Targets match are installed into the corresponding VRF and Bridge Domain automatically. VRFs and `bgp.vrf_bindings` can also be declared directly in `vinbero.yml`; see [srv6_bgp.md](srv6_bgp.md) and [cni.md](cni.md#configuration-needed-on-vinberod).

## Adding custom XDP plugins

Vinbero lets you register custom eBPF programs as plugins on the running XDP data plane.
[Try registration and replacement in your browser](plugin_start.md) to see why three packets give a slot count of 3 and a plugin count of 30.
Here you build the same [counter](../../../sdk/examples/plugin-counter/README.md), register it with a test instance of `vinberod`, and remove it.

### Build and validate locally

Run these commands from the repository root as the user who built the CLI.
You need Clang 18 and the BPF development headers.

```bash
make -C sdk/examples/plugin-counter BPF_CLANG=clang-18 plugin.o
vinbero plugin validate --type endpoint \
  --prog sdk/examples/plugin-counter/plugin.o --program plugin_counter
```

The message `passes plugin contract` means the object passed static validation.
You can run this check while `vinberod` is stopped.
The kernel verifier checks the program when you register it.

### Bind a SID to a slot

Start `vinberod` in a test VM and check the registered programs and SIDs.

```bash
vinbero plugin list --type endpoint
vinbero sid list
```

Registering a program in an occupied slot replaces the existing program.
Continue only if endpoint slot 32 and `fc00:2::32/128` are free and no other SID refers to slot 32.
The [Plugin SDK](plugin-sdk.md) reserves slots 32–63 in `sid_endpoint_progs` and slots 16–31 in `headend_v4_progs`, `headend_v6_progs` and `headend_l2_progs` for plugins.

```bash
vinbero plugin register --type endpoint --index 32 \
  --prog sdk/examples/plugin-counter/plugin.o --program plugin_counter &&
vinbero sid create --trigger-prefix fc00:2::32/128 \
  --action 32 --plugin-aux-json '{"increment": 10}'

vinbero plugin list --type endpoint
vinbero sid list
```

Look for `endpoint`, `32` and `plugin_counter` in the same row of `plugin list` and for `fc00:2::32/128` in `sid list`.
The option `--action 32` binds the SID to slot 32. The `increment` field tells the program to add 10 for each packet.
The server uses the plugin's BTF to convert the JSON into aux bytes.

### Remove the registration

Running `plugin unregister` alone leaves the SID in place.
Delete the SID you created above, then free the slot if deletion succeeds.
If registration succeeded but SID creation failed, remove only your registration with `vinbero plugin unregister --type endpoint --index 32`.

```bash
vinbero sid delete --trigger-prefix fc00:2::32/128 &&
  vinbero plugin unregister --type endpoint --index 32

vinbero sid list
vinbero plugin list --type endpoint
```

Check that both entries have disappeared from their respective lists.
Next, [try the C lab](plugin_xdp_lab.md) to send packets through three routers, cap the increment and compare the counters.

## Checking that it works

Inspect the state of a running `vinberod` instance with the commands below:

```bash
# Managed resources (VRF devices / bridge facets / ACs in one table)
vinbero vrf show

# SIDs / headends
vinbero sid list
vinbero hv4 list
vinbero hv6 list
vinbero hl2 list

# FDB entries
vinbero fdb list

# BD peer
vinbero peer list --bd-id 100

# Statistics
vinbero stats show                            # RX / PASS / DROP / REDIRECT / ABORTED
vinbero stats slot show --type endpoint       # per slot, builtin + plugin
vinbero stats slot show --plugin-only --top 10 # busiest plugin slots
```

Without `--vrf`, every `hv4` and `hv6` subcommand operates on the `global` VRF. With `--all-vrfs`, `list` and `flush` cover every VRF. To create a headend entry in another VRF, name an existing VRF with `--vrf`. The data plane looks up packets in the VRF of the ingress access circuit (AC) and uses the `global` VRF when a port has no AC; see [vrf.md](vrf.md#vrfs-of-headend-entries) for details.

```bash
vinbero hv4 create --trigger-prefix 10.0.0.0/24 --src-addr fc00::1 --segments fc00::100 --vrf tenant-a
vinbero hv4 list --vrf tenant-a
vinbero hv4 list --all-vrfs
vinbero hv4 delete --trigger-prefix 10.0.0.0/24 --vrf tenant-a
```

For scriptable JSON output, pass the global `--json` flag:

```bash
vinbero --json sid list | jq '.[] | {prefix: .trigger_prefix, action}'
```

JSON field names match the `.proto` definitions, and empty lists typically print as `[]`. `vinbero --json device list` returns an object, `{"devices": []}` when empty.
Use `vinbero device list --json-array` to print the array directly.
For example, `vinbero --json prober status | jq '.paths[] | select(.up == false)'` selects paths that are currently down.

## Bulk deletion (flush)

The `flush` subcommand deletes entries in bulk across the seven commands below; `vrf` and other resource commands do not provide it. Except for `hl2`, `vt`, `fdb` and `peer`, flush removes only operator-created entries.
`peer flush` removes operator-created peers and the dynamic remote MACs learned behind those peers.
`fdb flush` preserves entries owned by BGP and plugins and deletes dynamically learned MACs. It also deletes static entries unless `--keep-static` is set. To guard against accidental deletion, `--yes` is required. When specifying a boolean flag value explicitly, join it with `=`, as in `--yes=false`.

```bash
vinbero sid flush --yes              # SID function
vinbero hv4 flush --yes              # Headend v4 (global VRF; --vrf X for that VRF, --all-vrfs for every VRF)
vinbero hv6 flush --yes
vinbero hl2 flush --yes
vinbero peer flush --yes [--bd-id N] # BD peers (can be limited to one BD)
vinbero fdb flush --yes [--bd-id N] [--keep-static]
vinbero vt flush --yes [--table-id N]
```

Omitting `--bd-id` or `--table-id` targets all IDs. To delete an entry with ID 0 specifically, use `delete` instead of `flush`. If extra positional arguments appear after flags, the CLI aborts with an error without deleting anything.

Safe ways to use flush together with `settings.pin_maps.enabled: true`:

- Resetting a demo or test environment: clear the entries in the pinned maps with `sid flush --yes && hv4 flush --yes --all-vrfs && ...`, then load them again.
- Relearning the FDB: `fdb flush --yes --keep-static` deletes only dynamically learned entries.
- Withdrawing a single Bridge Domain: `peer flush --yes --bd-id 100 && fdb flush --yes --bd-id 100` clears only that BD.
