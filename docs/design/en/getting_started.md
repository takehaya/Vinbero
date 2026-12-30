# Getting Started

## Prerequisites

- Linux kernel 6.6 or later (Vinbero uses XDP, and TCX to attach its TC program). A kernel without the fix "bpf: Handle in-place update for full LPM trie correctly" (6.6 before 6.6.66, 6.7 to 6.11, 6.12 before 6.12.5) refuses to change an entry of a full LPM trie. When `sid_function_map`, a headend map or a MUP uplink map is full there, Vinbero changes an entry by deleting it and writing it again, so for that moment packets to its prefix match a covering entry or none. The flag that marks a headend entry as covering a local prefix is not written that way: the local prefix waits instead ([vrf.md](vrf.md#connected-prefixes-and-own-addresses))
- `git` and `make`
- Go 1.25.5 or later. `make install-dev-pkg` installs the pinned toolchain with [`mise`](https://mise.jdx.dev/). Install `mise` first and activate it in your shell (`eval "$(mise activate bash)"`); without the activation, the next steps stop with `go: command not found`
- Docker (only when regenerating the committed BPF objects with `make bpf-gen` after editing `src/`)
- Root privileges (needed for eBPF operations)
- The `vrf` kernel module, for VRFs with a kernel device (`vinbero vrf create`, used in the L3VPN examples). Ubuntu cloud images do not include it: install `linux-modules-extra-$(uname -r)`. Without it, creating a VRF fails with `operation not supported`

## Installation

```bash
git clone https://github.com/takehaya/Vinbero.git
cd Vinbero
make install-dev-pkg
make install-build-tools
# make bpf-gen            # only after editing src/
make build
```

The build produces four binaries under `out/bin/`: `vinberod` (the daemon), `vinbero` (the CLI), `vinbero-cni` (the CNI plugin; install it as `/opt/cni/bin/vinbero`, see [cni.md](cni.md)), and `vinbero-ecmpdemo` (the ECMP demo helper).

## Minimal configuration file

`vinbero.yml` holds only the devices and the server bind address. Resources such as VRFs and bridges are configured through the API or the CLI once the daemon is running. [configuration.md](configuration.md) lists every field, and [persistence.md](persistence.md) explains what survives a restart and what is lost.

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

```bash
sudo ./out/bin/vinberod -c vinbero.yml
```

## Using the CLI

The `vinbero` CLI takes the server URL from `--server` (short form `-s`) or from the `VINBERO_SERVER` environment variable. The examples below assume `http://localhost:8080`.

Use one spelling of each flag. For example, if you supply both `-s` and `--server`, the CLI offers no completions on Tab and reports a usage error when you run the command.

Open a second terminal in the repository root and put the CLI you built on its search path.

```bash
export PATH="$PWD/out/bin:$PATH"
export VINBERO_SERVER=http://localhost:8080
# or pass vinbero -s http://localhost:8080 ... on every command
```

Main commands:

| Command | Purpose |
|---|---|
| `sid` (`sid-function`) | Manage SRv6 endpoint functions (End / End.DT4 / End.DT2 / [END_B6_ENCAPS_NEXT / END_B6_ENCAPS_REPLACE](usid.md) / ...) |
| `hv4` / `hv6` (`headend-v4/-v6`) | Manage headends (encap) triggered by IPv4/IPv6 |
| `hl2` (`headend-l2`) | Manage the headend for L2 frames (H.Encaps.L2) |
| `peer` (`bd-peer`) | Manage the remote PEs of a Bridge Domain (BUM flood targets) |
| `vrf` | Manage VRFs (kernel VRF device / L2 bridge facet / ingress AC) |
| `device` | Attach and detach interfaces on the data plane at run time |
| `locator` (`loc`) | Manage SRv6 locators |
| `vrf-bgp` (`vbgp`) | Bind VRFs and bridge domains to BGP route targets |
| `bgp` | Manage BGP peers, policies, authentication, BFD, and local routes |
| `fdb` | Manage FDB entries (the L2VPN MAC table) |
| `vt` (`vlan-table`) | VLAN cross-connect (End.DX2V) table |
| `stats` | Show XDP statistics (global + per-slot) |
| `plugin` | Validate / register / unregister BPF plugins; `plugin cplane` for control-plane plugins |

Run `vinbero --help` for the remaining commands (`es`, `sr-policy`, `mup`, `headend-group`, `prober`, `completion`). Commands such as `sid list` support the global `--json` flag. With `--json`, `plugin list` and `plugin cplane list` return arrays. `plugin cplane stats` returns an object with separate arrays for registrations and restore failures. The [status exercise](plugin_status.md) shows how to find stopped plugins.

## Example: L2VPN (P2MP) setup

This example builds an L2VPN between two sites (a Bridge Domain with BUM flooding) with the CLI. The hosts send VLAN 100 to `eth0` of router1 and `eth1` of router3. router2 is the SRv6 transit node between them, and each router needs underlay routes to the SIDs of the others. To try this with network namespaces, join the routers through bridges, not direct veths, or flooded frames such as ARP do not arrive ([configuration.md](configuration.md#internalbpf)).

### 1. Create the bridge (both ends)

Attach the bridge as the L2 facet of a VRF object (see [vrf.md](vrf.md)).

```bash
# router1
vinbero vrf bridge-attach \
  --vrf evi-100 --name br100 --bd-id 100 --members eth0

# router3
vinbero vrf bridge-attach \
  --vrf evi-100 --name br100 --bd-id 100 --members eth1
```

### 2. Register the SIDs (End.DT2 on both ends, End on router2)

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

## Example: L3VPN setup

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

## Example: BGP L3VPN and EVPN setup

`vinberod` runs GoBGP in process when started with `--bgp-enabled` (without that flag, `bgp.*` is checked at startup and the BGP speaker stays off). By default `bgp.global.listen_port` is `-1` (outbound TCP connections only), so set `listen_port: 179` when peers connect to this node. Before starting `vinberod`, enable IPv4 and IPv6 forwarding (`sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1`) and add underlay routes to each peer's loopback (`next_hop`, with `src` set to this PE's loopback) and locator prefix. To try this with network namespaces, join the PEs through a bridge, not a direct veth: over a direct veth, L3VPN works but EVPN flooding does not ([configuration.md](configuration.md#internalbpf)).

Configuration for PE 1 (on PE 2, use its own `router_id`, `next_hop`, locator `prefix`, and `peers[].neighbor`):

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

With `auto_advertise` and `evpn_auto_advertise` enabled, `vinberod` allocates End.DT4 / End.DT6 and End.DT2 / End.DT2M service SIDs from `LOC1`, exports `proto static` routes from `vrf100` (`redistribute static` ignores routes without `proto static`) and MACs learned on `br100`, and installs matching VPNv4 and EVPN RT2/RT3 routes received from peers. VRFs and `bgp.vrf_bindings` can also be declared directly in `vinbero.yml`; see [srv6_bgp.md](srv6_bgp.md) and [cni.md](cni.md#configuration-needed-on-vinberod).

## Plugins: adding custom XDP features

[Try registration and replacement in your browser](plugin_start.md) to see why three packets give a slot count of 3 and a plugin count of 30.
Here you build the same [counter](../../../sdk/examples/plugin-counter/README.md), register it with a test instance of `vinberod` and remove it.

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

Without `--vrf`, every `hv4` / `hv6` subcommand works on the global VRF. With `--all-vrfs`, `list` and `flush` cover every VRF. The second column of the list is the VRF (`global` for the global VRF). To create a headend entry in a VRF other than the global VRF, name an existing VRF with `--vrf`; a VRF that does not exist is rejected. The data plane looks a packet up in the entries of the VRF of the AC it came in on. A packet that comes in on a port with no AC uses the entries of the global VRF ([vrf.md](vrf.md#vrfs-of-headend-entries)).

```bash
vinbero hv4 create --trigger-prefix 10.0.0.0/24 --src-addr fc00::1 --segments fc00::100 --vrf tenant-a
vinbero hv4 list --vrf tenant-a
vinbero hv4 list --all-vrfs
vinbero hv4 delete --trigger-prefix 10.0.0.0/24 --vrf tenant-a
```

For JSON output, which suits scripts, add `--json`:

```bash
vinbero --json sid list | jq '.[] | {prefix: .trigger_prefix, action}'
```

Fields whose value is `false`, `0` or the empty string are still printed, and an empty list prints as `[]`. For example, `vinbero --json prober status | jq '.paths[] | select(.up == false)'` selects the paths that are down. Field names are the field names in the `.proto` files, and enums and 64-bit integers are printed as numbers. Fields missing from the output are messages or `optional` fields that the daemon left unset, such as `age_ns` of an FDB entry that does not age.

## Bulk deletion (flush)

The `flush` subcommand deletes entries in bulk. Only the seven commands below have it; `vrf` and the other commands do not. Every flush except those of `hl2` and `vt` keeps the entries that BGP or a plugin wrote (`hl2` and `vt` entries have no recorded owner). To guard against mistakes, **`--yes` is required**. With `--yes=false`, flush deletes nothing and exits with an error.

```bash
vinbero sid flush --yes              # SID function
vinbero hv4 flush --yes              # Headend v4 (global VRF; --vrf X for that VRF, --all-vrfs for every VRF)
vinbero hv6 flush --yes
vinbero hl2 flush --yes
vinbero peer flush --yes [--bd-id N] # BD peers (can be limited to one BD)
vinbero fdb flush --yes [--bd-id N] [--keep-static]
vinbero vt flush --yes [--table-id N]
```

`--bd-id 0` and `--table-id 0` are rejected. In the request, 0 means "all", so ID 0 alone cannot be selected. To delete everything, leave the flag out; to delete an entry with ID 0, use `delete`.

If the command line holds an extra word that is not a flag, flush deletes nothing and exits with an error. Flags after an extra word are not parsed, so if flush went ahead, `peer flush --yes false --bd-id 100` would delete the peers of every BD. Join a boolean flag to its value with `=`, as in `--yes=false`. The other commands reject extra words in the same way, except `headend-group get <group-id>` and `sid hold release PREFIX...`, which take positional arguments. `help`, `--help` and `--version` only print their output and do not run the command.

Safe ways to use flush together with `settings.pin_maps.enabled: true`:
- Resetting a demo or test environment: clear the entries in the pinned maps with `sid flush --yes && hv4 flush --yes --all-vrfs && ...`, then load them again
- Relearning the FDB: `fdb flush --yes --keep-static` deletes only the dynamically learned entries
- Withdrawing one tenant of a multi-tenant node, BD by BD: `peer flush --yes --bd-id 100 && fdb flush --yes --bd-id 100`
