# Getting Started

## Prerequisites

- Linux kernel 6.6 or later (Vinbero uses XDP, and TCX to attach its TC program). A kernel without the fix "bpf: Handle in-place update for full LPM trie correctly" (6.6 before 6.6.66, 6.7 to 6.11, 6.12 before 6.12.5) refuses to change an entry of a full LPM trie. When `sid_function_map`, a headend map or a MUP uplink map is full there, Vinbero changes an entry by deleting it and writing it again, so for that moment packets to its prefix match a covering entry or none
- Go 1.21 or later
- Docker (for generating the BPF code)
- Root privileges (needed for eBPF operations)

## Installation

```bash
git clone https://github.com/takehaya/Vinbero.git
cd Vinbero
make install-dev-pkg
make install-build-tools
make bpf-gen
make build
```

The build produces `out/bin/vinberod` (the daemon) and `out/bin/vinbero` (the CLI).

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
    bind: "0.0.0.0:8080"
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

```bash
export VINBERO_SERVER=http://localhost:8080
# or pass vinbero -s http://localhost:8080 ... on every command
```

Main commands:

| Command | Purpose |
|---|---|
| `sid` (`sid-function`) | Manage SRv6 endpoint functions (End / End.DT4 / End.DT2 / ...) |
| `hv4` / `hv6` (`headend-v4/-v6`) | Manage headends (encap) triggered by IPv4/IPv6 |
| `hl2` (`headend-l2`) | Manage the headend for L2 frames (H.Encaps.L2) |
| `peer` (`bd-peer`) | Manage the remote PEs of a Bridge Domain (BUM flood targets) |
| `vrf` | Manage VRFs (kernel VRF device / L2 bridge facet / ingress AC) |
| `fdb` | Manage FDB entries (the L2VPN MAC table) |
| `vt` (`vlan-table`) | VLAN cross-connect (End.DX2V) table |
| `stats` | Show XDP statistics (global + per-slot) |
| `plugin` | Validate / register / unregister custom BPF plugins |

Global flag: `--json` switches the output to JSON.

## Example: L2VPN (P2MP) setup

This example builds an L2VPN between two sites (a Bridge Domain with BUM flooding) with the CLI.

### 1. Create the bridge (decap side: router3)

Attach the bridge as the L2 facet of a VRF object (see [vrf.md](vrf.md)).

```bash
vinbero vrf bridge-attach \
  --vrf evi-100 --name br100 --bd-id 100 --members eth1
```

### 2. Register the SID (decap side: End.DT2)

```bash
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

## Plugins: adding custom XDP features

Plugins can be loaded at run time into slots 32-63 of `sid_endpoint_progs` and slots 16-31 of `headend_v{4,6}_progs`. [plugin-sdk.md](plugin-sdk.md) covers how to build them and the context they receive.

```bash
# Local validation (no server needed, suited to CI)
vinbero plugin validate --prog plugin.o --program plugin_counter

# Register with the server
vinbero plugin register \
  --type endpoint --index 32 \
  --prog plugin.o --program plugin_counter

# Create a SID bound to that slot
# aux is given as JSON (the server converts it to bytes using the plugin's BTF)
vinbero sid create \
  --trigger-prefix fc00:2::32/128 \
  --action 32 \
  --plugin-aux-json '{"increment": 10}'

# Remove it
vinbero plugin unregister --type endpoint --index 32
```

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
