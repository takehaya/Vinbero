# CLI reference (`vinbero` / `vinberod`)

This page documents the startup flags of the `vinberod` daemon and all 20 top-level command groups of the `vinbero` Connect RPC CLI.
Every command name, alias, subcommand, flag, default, and error behavior is grounded in `cmd/vinberod/main.go`, `cmd/vinbero/main.go`, and `pkg/cli/`.

See [configuration.md](configuration.md) for the YAML configuration schema, [api_sequence.md](api_sequence.md) for end-to-end call sequences, [rpc_reference.md](rpc_reference.md) for the Connect RPC service schemas, [bgp_operations.md](bgp_operations.md) for BGP operational workflows, [observability.md](observability.md) for metrics and logging, and [troubleshooting.md](troubleshooting.md) for diagnosis procedures.

## 1. `vinberod` daemon flags

`vinberod` loads a single YAML configuration file, loads the eBPF programs, starts the Connect RPC server, and optionally runs the in-process BGP control plane.

| Flag | Alias | Type | Default | Description |
|---|---|---|---|---|
| `--config` | `-c` | string | `/etc/vinbero/vinbero.yaml` | Path to the YAML configuration file |
| `--bgp-enabled` | none | bool | `false` | Enable the BGP EVPN control plane. Required for `bgp`, `vrf-bgp`, `sr-policy`, `mup`, `prober`, and control-plane plugins |
| `--version` | `-v` | bool | `false` | Print version metadata (`<version>, <commit>, <date>, <builtBy>`) and exit |
| `--help` | `-h` | bool | `false` | Print help text and exit (`vinberod help` is equivalent) |

`vinberod` enables short option handling (`UseShortOptionHandling`) and bash completion.
The process handles `SIGINT` and `SIGTERM` for graceful shutdown.

When passing an explicit value to a boolean flag, always join it with `=` rather than a space (for example, `--bgp-enabled=false` or `--bgp-enabled=true`).
Go's flag parser and `urfave/cli/v2` stop parsing flags at the first word that is neither a flag nor a flag value.
Writing `vinberod --bgp-enabled false -c /etc/vinbero/custom.yaml` would otherwise treat `false` as a positional argument and ignore `-c`, starting with BGP enabled and the default configuration file.
`vinberod` applies `cliargs.RefuseStray` to reject any unexpected positional argument before startup with `unexpected argument "<word>" to "vinberod": any flags after it were not read`.

```bash
# Start with the default config file (BGP disabled)
vinberod

# Start with an explicit config file and the BGP control plane enabled
vinberod -c /etc/vinbero/vinbero.yaml --bgp-enabled

# Use "=" when setting an explicit boolean value
vinberod -c /etc/vinbero/vinbero.yaml --bgp-enabled=false

# Check version and help
vinberod --version
vinberod --help
```

## 2. `vinbero` global flags and invocation conventions

`vinbero` is the Connect RPC client CLI for `vinberod`.

| Global flag | Alias | Environment variable | Type | Default | Description |
|---|---|---|---|---|---|
| `--server` | `-s` | `VINBERO_SERVER` | string | `http://localhost:8080` | Target `vinberod` HTTP / Connect RPC address |
| `--json` | none | none | bool | `false` | Format output of list, get, and selected mutation commands as JSON |
| `--version` | `-v` | none | bool | `false` | Print version metadata and exit |
| `--help` | `-h` | none | bool | `false` | Print help text and exit (`help` is also available on every command level) |

Key invocation conventions:

- Global flags (`-s`/`--server` and `--json`) must appear before the subcommand. Write `vinbero --json sid list`, not `vinbero sid list --json`. Separately, `plugin aux alloc` and `plugin aux update` define a subcommand-level `--json <string>` flag that supplies a BTF-encoded JSON payload rather than controlling output format.
- Unlike `protojson` or `encoding/json` with `omitempty`, `--json` prints every field without presence including zero values (`false`, `0`, `""`, and `[]`), so scripts can distinguish a false or zero value from an omitted field. Unset optional fields and unset submessages are omitted. Field names match the `.proto` snake_case names, enums and 64-bit integers are JSON numbers, and `bytes` fields are base64 strings (`""` when empty). `sid-function get` always outputs JSON even without `--json`.
- Always pass explicit boolean values with `=` (`--yes=true`, `--default-deny=false`), never a space, so flag parsing does not stop early.
- `cliargs.RefuseStray` refuses stray positional arguments on every command that does not declare positional arguments before any RPC is sent. Only two commands in `vinbero` accept positional arguments: `headend-group get <group-id>` and `sid-function hold release <PREFIX>...`. `sid-function hold release` also rejects any trailing `-`-prefixed token (such as `--help`) after a prefix so flags are not mistaken for prefixes.
- All seven `flush` subcommands (`sid-function`, `headend-v4`, `headend-v6`, `headend-l2`, `bd-peer`, `fdb`, and `vlan-table`) require `--yes` (or `--yes=true`) and reject `--yes=false` or `--yes=0` before sending an RPC. On `bd-peer flush --bd-id`, `fdb flush --bd-id`, and `vlan-table flush --table-id`, passing `0` explicitly is rejected because `0` means all entries on the wire; omit the flag to flush everything.
- Values larger than `4294967295` (`uint32` max) are rejected client-side to avoid 64-bit to 32-bit wraparound.
- Enum flags such as `--action`, `--mode`, `--flavor`, and locator `--behavior` accept short names (`END_DT4`, `H_ENCAPS`, `PSP`), dotted names (`End.DT4`, `H.Encaps`), full proto enum names (`SRV6_LOCAL_ACTION_END_DT4`), or raw numbers (such as `32` for an endpoint plugin slot or `16` for a headend plugin slot).
- When a batch-style RPC fails on one or more items, `vinbero` writes `Error [<key>]: <reason>` per failed item to stderr (`vrf-bgp unbind` and `locator delete` write `error: <key>: <reason>`) and exits with code `1` even if other items succeeded. Standard RPC and argument errors write `Error: <message>` to stderr and exit with code `1` (`plugin validate` is the sole exception, using exit codes `0`, `1`, and `2`).

```bash
# Point to the server via env var and request JSON output (--json before the subcommand)
export VINBERO_SERVER=http://127.0.0.1:8080
vinbero --json sid list

# Override the server address for a single call
vinbero -s http://127.0.0.1:8082 vrf show

# Pass explicit boolean values with "="
vinbero vrf policy --default-deny=false

# flush requires --yes (passing --bd-id 0 explicitly is refused)
vinbero fdb flush --yes --bd-id 100
```

## 3. Top-level command groups

`vinbero` provides 20 top-level command groups.

| Command | Alias | Purpose | Requires `--bgp-enabled` |
|---|---|---|---|
| `sid-function` | `sid` | Manage SRv6 SID endpoint functions and held addresses | No |
| `headend-v4` | `hv4` | Manage SRv6 headend entries for IPv4 | No |
| `headend-v6` | `hv6` | Manage SRv6 headend entries for IPv6 | No |
| `headend-l2` | `hl2` | Manage SRv6 headend entries for L2 frames | No |
| `headend-group` | `hgroup` | Inspect ECMP path groups resolved by headends | No |
| `vrf` | none | Manage VRF kernel devices, ingress ACs, bridges, and IRB facets | No |
| `vrf-bgp` | `vbgp` | Manage VRF to BGP Route Target policy bindings | Yes |
| `locator` | `loc` | Register and inspect SRv6 locators | No |
| `bd-peer` | `peer` | Manage Bridge Domain remote PEs | No |
| `es` | `ethernet-segment` | Manage RFC 7432 Ethernet Segments and Designated Forwarders | No (RT4 auto-advertise uses BGP) |
| `fdb` | none | Manage Bridge Domain MAC address table (FDB) entries | No |
| `vlan-table` | `vt` | Manage VLAN cross-connect table entries for `End.DX2V` | No |
| `bgp` | none | Manage BGP peers, peer groups, dynamic neighbors, TCP-AO, BFD, route policies, and route origination | Yes |
| `sr-policy` | `srp` | Manage local SR Policies for color-based steering | Yes |
| `mup` | none | Manage local BGP MUP (SAFI 85) routes with automatic advertisement | Yes |
| `prober` | none | Inspect the SRv6 ECMP liveness prober | Yes (and `prober.enable`) |
| `device` | none | Attach and detach XDP / TC programs on interfaces at runtime | No |
| `stats` | none | Show and reset XDP packet and per-slot invocation counters | No (`settings.enable_stats` required) |
| `plugin` | none | Manage XDP plugins, plugin aux entries, and control-plane plugins | `cplane` only |
| `completion` | none | Output bash and zsh shell completion scripts | No |

## 4. SRv6 SIDs and headends

See [forwarding_model.md](forwarding_model.md) for how forwarding tables are consulted, [usid.md](usid.md) for uSID and REPLACE-C-SID details, and [service_programming.md](service_programming.md) for proxy behaviors.

### `sid-function` (alias: `sid`)

Creates, deletes, inspects, flushes SRv6 endpoint SID functions, and lists or releases held SID addresses.

| Subcommand | Key flags / arguments | Description |
|---|---|---|
| `create` | `--action` (required), `--trigger-prefix` or `--locator-ref`, plus action-specific flags | Create a SID function |
| `delete` | `--trigger-prefix` (required) | Delete the SID function for the given trigger prefix |
| `get` | `--trigger-prefix` (required) | Print one SID function as JSON |
| `list` | none (supports global `--json`) | List all SID functions (`TRIGGER PREFIX`, `ACTION`, `FLAVOR`, `VRF`, `BD_ID`, `BRIDGE`, `OIF`, `TABLE_ID`, `IFACE_IN`, `INNER`) |
| `flush` | `--yes` (required), `--release-holds` | Delete every SID function. `--release-holds` also ends holds left by operator SIDs. Does not free plugin-owned aux entries |
| `hold list` | none (supports global `--json`) | List held SID addresses, who may reclaim each address, owner, and expiry (`UNTIL`) |
| `hold release` | positional `PREFIX...` (one or more) | End holds on the given prefixes immediately; options must precede prefixes |

All flags accepted by `sid-function create`:

| Flag | Type | Default | Description |
|---|---|---|---|
| `--action` | string | required | Endpoint action (e.g., `END`, `END_X`, `END_T`, `END_DX2`, `END_DX4`, `END_DX6`, `END_DT4`, `END_DT6`, `END_DT46`, `END_DT2`, `END_DT2M`, `END_DX2V`, `END_B6`, `END_B6_ENCAPS`, `END_B6_ENCAPS_NEXT`, `END_B6_ENCAPS_REPLACE`, `END_AS`, `END_AD`, `END_AM`, `END_AN`, `END_M_GTP6_D`, `END_M_GTP6_D_DI`, `END_M_GTP6_E`, `END_M_GTP4_E`, `END_UN`, `END_UA`, `END_UT`, `END_REPLACE`, `END_X_REPLACE`, `END_T_REPLACE`, `END_LBS`, `END_XLBS`, `END_LBS_REPLACE`, `END_XLBS_REPLACE`, dotted names, or endpoint plugin slot `32`..`63`) |
| `--trigger-prefix` | string | empty | IPv6 CIDR (e.g., `fc00:1::1/128`); mutually exclusive with `--locator-ref` (one is required) |
| `--locator-ref` | string | empty | Mint the trigger prefix from this locator (classic: `/128`; `uN`/`uT`/`END_LBS`: locator prefix; `uA`/`END_XLBS`/`uB6`/REPLACE: prefix with allocated function CSID) |
| `--locator-function` | uint | unset | Pin the function value minted via `--locator-ref` (omit for auto-allocation; not valid for `uN`/`uT`/`END_LBS`) |
| `--vrf-name` | string | empty | VRF device name (`End.DT4`/`DT6`/`DT46`, `uT`, `END_T_REPLACE`; ignored by `End.DX4`/`DX6`) |
| `--bd-id` | uint | `0` | Bridge Domain ID (`End.DT2`) |
| `--bridge-name` | string | empty | Bridge device name (`End.DT2`) |
| `--src-addr` | string | empty | Outer source IPv6 address |
| `--dst-addr` | string | empty | Destination IPv6 address |
| `--nexthop` | string | empty | Next-hop address (`End.X`/`uA`/`End.X(REP)`/`End.DX6`: IPv6; `End.DX4`: IPv4; link-local takes `fe80::1%eth0` or `--oif`) |
| `--oif` | uint | `0` | Output interface index (required for `End.DX2`; also selects the interface for a link-local next hop) |
| `--flavor` | string | empty | SRv6 flavor (`PSP`, `USP`, `USD`) |
| `--segments` | string | empty | Comma-separated IPv6 segment list (`End.B6`: 1..9; `End.B6.Encaps` and `End.M.GTP6.D`: 1..10) |
| `--headend-mode` | string | empty | `H_INSERT` / `H_INSERT_RED` for `End.B6`, `H_ENCAPS` / `H_ENCAPS_RED` for `End.B6.Encaps` |
| `--args-offset` | uint | `0` | `Args.Mob.Session` byte offset in the SID (`0..7` for `END_M_GTP4_E`, `1..11` required for `END_M_GTP6_D`, `0..11` for `END_M_GTP6_E` and `END_M_GTP6_D_DI`) |
| `--gtp-v4-src-addr` | string | empty | GTP4 outer IPv4 source address (`End.M.GTP4.E`) |
| `--gtp-v4-src-position` | uint | unset | Extract GTP4 outer IPv4 source from outer IPv6 SA at bit position `0..96` (RFC 9433 6.6; mutually exclusive with `--gtp-v4-src-addr`) |
| `--table-id` | uint | `0` | VLAN table ID (`End.DX2V`) |
| `--iface-in` | uint | unset | Return circuit ifindex (required for `END_AS`/`END_AD`/`END_AM`) |
| `--vlan-in` | uint | unset | Return circuit VLAN (`0` = untagged; for `END_AS`/`END_AD`/`END_AM`) |
| `--inner-type` | string | empty | Proxy `INNER-TYPE`: `ipv4`, `ipv6`, or `l2` (required for `END_AS`/`END_AD`/`END_AM`; `END_AM` requires `ipv6`) |
| `--service-mac` | string | empty | Static service MAC toward `IFACE-OUT` (optional for `END_AS`/`END_AD` L3 to resolve via FIB; required for `END_AM`) |
| `--hop-limit-margin` | uint | unset | Tolerated outer hop-limit drift before dynamic cache refresh (`END_AD` only) |
| `--service-name` | string | empty | NF-catalog name of the SR-aware service (`END_AN` only) |
| `--usid-block-len` | uint | unset | Locator block length in bits (NEXT: default `32` or `48`; REPLACE: required, byte-aligned unless derived from locator) |
| `--csid-len` | uint | unset | C-SID length in bits (NEXT: default `16` or `32`; REPLACE: default `32` or `16`) |
| `--target-block` | string | empty | Target locator block IPv6 prefix for `End.LBS`/`End.XLBS` (NEXT and REPLACE) |
| `--plugin-aux-hex` | string | empty | Plugin-defined aux payload as hex (at most 256 decoded bytes; mutually exclusive with `--plugin-aux-json*` and `--plugin-aux-index`) |
| `--plugin-aux-json` | string | empty | Plugin-defined aux JSON (server encodes via plugin BTF) |
| `--plugin-aux-json-file` | string | empty | Path to a file containing plugin aux JSON |
| `--plugin-aux-index` | uint | `0` | Aux index previously returned by `plugin aux alloc` |

```bash
# Create an End.DT4 SID with an explicit trigger prefix
vinbero sid create --trigger-prefix fc00:1::dt4/128 --action END_DT4 --vrf-name vrf100

# Mint an End.X SID from a locator with auto-allocation
vinbero sid create --locator-ref LOC1 --action END_X --nexthop fe80::1%eth1

# List, inspect JSON, and check or release held addresses
vinbero sid list
vinbero sid get --trigger-prefix fc00:1::dt4/128
vinbero sid hold list
vinbero sid hold release fc00:1::dt4/128
```

### `headend-v4` (alias: `hv4`) and `headend-v6` (alias: `hv6`)

Manage IPv4 and IPv6 L3 headend entries.
Both expose `create`, `delete`, `list`, and `flush` (neither has a `get` subcommand).
Omitting `--vrf` targets the global VRF (`vrf_id 0`). On `list` and `flush`, `--all-vrfs` selects every VRF and cannot be combined with `--vrf`.
`flush` removes only entries written through the API in the selected scope.

| Subcommand | Flags | Description |
|---|---|---|
| `create` | `--trigger-prefix` (required), `--src-addr` (required), `--segments`, `--mode` (default `H_ENCAPS`), `--args-offset`, `--vrf` | Create an L3 headend entry. Any named `--vrf` must already exist |
| `delete` | `--trigger-prefix` (required), `--vrf` | Delete a headend entry |
| `list` | `--vrf`, `--all-vrfs` (supports global `--json`) | List entries (`TRIGGER PREFIX`, `VRF`, `MODE`, `SRC ADDR`, `SEGMENTS`) |
| `flush` | `--yes` (required), `--vrf`, `--all-vrfs` | Delete API-created entries in the selected VRF (or all VRFs) |

Differences in `--mode` and `--args-offset` between `headend-v4 create` and `headend-v6 create`:

| Command | Accepted `--mode` values | `--segments` requirement | `--args-offset` |
|---|---|---|---|
| `headend-v4 create` | `H_ENCAPS` (default), `H_ENCAPS_RED`, `H_M_GTP4_D`, `H_M_GTP4_D_TEID`, or `headend_v4` plugin slot `16`..`31` | Required except for `H_M_GTP4_D_TEID` and plugin slots | Required for `H.M.GTP4.D` (`1..7`) |
| `headend-v6 create` | `H_ENCAPS` (default), `H_ENCAPS_RED`, `H_INSERT`, `H_INSERT_RED`, `H_M_GTP6_D`, `H_M_GTP6_D_TEID`, or `headend_v6` plugin slot `16`..`31` | Required except for `H_M_GTP6_D_TEID` and plugin slots | Required for `H.M.GTP6.D` (`1..11`) |

```bash
# Create an IPv4 headend in a tenant VRF and list all VRFs
vinbero hv4 create --trigger-prefix 10.10.0.0/24 --src-addr fc00:1::1 \
  --segments fc00:2::dt4 --mode H_ENCAPS_RED --vrf vrf100
vinbero hv4 list --all-vrfs

# Create an IPv6 headend in the global VRF
vinbero hv6 create --trigger-prefix 2001:db8:20::/48 --src-addr fc00:1::1 \
  --segments fc00:2::dt6 --mode H_ENCAPS
vinbero hv6 flush --yes --vrf vrf100
```

### `headend-l2` (alias: `hl2`)

Manages per-interface, per-VLAN L2 headend circuits (no `get` subcommand).

| Subcommand | Flags | Description |
|---|---|---|
| `create` | `--interface` (required), `--vlan-id` (required, uint, `0` = untagged), `--src-addr` (required), `--segments`, `--bd-id` (default `0`), `--mode` (default `H_ENCAPS_L2`), `--esi`, `--df-id` | Create an L2 headend circuit. `--segments` is required when `--bd-id` is `0` (direct encap); in a bridge domain, BD peers supply their own segments |
| `delete` | `--interface` (required), `--vlan-id` (required) | Delete the `{interface, vlan-id}` circuit |
| `list` | none (supports global `--json`) | List all L2 headend entries (`INTERFACE`, `VLAN`, `SRC ADDR`, `SEGMENTS`, `BD_ID`, `MODE`, `ESI`, `DF_ID`) |
| `flush` | `--yes` (required) | Delete every L2 headend entry |

`headend-l2 create` accepts `H_ENCAPS_L2` (default) or `H_ENCAPS_L2_RED` for `--mode`.
`--df-id` sets the RFC 7432 DF election service ID (`1..4294967294`, `auto` to clear, omit to keep); the CLI verifies that `vinberod` supports DF election before sending the request.

```bash
# Create an L2 circuit in Bridge Domain 100
vinbero hl2 create --interface eth2 --vlan-id 0 --src-addr fc00:1::1 \
  --bd-id 100 --mode H_ENCAPS_L2_RED --esi 01:aa:bb:cc:00:00:01:00:05:00
vinbero hl2 list
```

### `headend-group` (alias: `hgroup`)

Read-only inspection of ECMP path groups resolved by headends. See [ecmp.md](ecmp.md) for ECMP design details.

| Subcommand | Arguments | Description |
|---|---|---|
| `list` | none (supports global `--json`) | List every ECMP path group (`GROUP`, `PREFIXES`, `PATHS`, `LIVE`, `OWNER`). `LIVE` shows `unprobed` when no prober reports, or `<up>/<total> up` |
| `get` | positional `<group-id>` (uint32) | Show one group's summary and members (`INDEX`, `SEGMENTS`, `WEIGHT`, `POLICY`, `LIVE`; supports global `--json`) |

```bash
vinbero hgroup list
vinbero hgroup get 1
```

## 5. VRFs, locators, and VRF BGP bindings

See [vrf.md](vrf.md) for the VRF object and its facets, and [srv6_bgp.md](srv6_bgp.md) for BGP route-target bindings and auto-advertisement.

### `vrf`

Manages the kernel VRF device, ingress access circuits (ACs), L2 bridge domain facet, EVPN IRB (Anycast Gateway SVI), and the global ingress policy.

| Subcommand | Flags | Description |
|---|---|---|
| `create` | `--name` (required), `--table-id` (required; cannot be 253, 254, or 255), `--members` (CSV), `--enable-l3mdev-rule` (bool, default on while the VRF has ACs; `=false` opts out), `--no-unreachable-default` (bool) | Create or adopt a kernel VRF device and allocate `vrf_id` |
| `delete` | `--name` (required) | Delete the VRF device and identity; refused while referenced by a SID, AC, `vrf-bgp` binding, bridge, or headend entry |
| `show` | none (supports global `--json`) | Show global ingress policy and all VRF facets (device, bridge, IRB, ACs), plus warnings for open tables and member ports lacking an AC |
| `policy` | `--default-deny` (bool, preserves current setting when omitted), `--deny-action` (default `drop`: `drop \| pass`) | Set the global ingress policy (calls `VrfSetPolicy`). Refused if neither flag is given |
| `ac-add` | `--vrf` (required; reserved name `global` maps to `vrf_id 0`), `--interface` (required), `--vlan` (uint, default `0`), `--remove-with-interface` (bool) | Add an ingress AC `{interface, vlan}` to a VRF (creates the VRF if absent) |
| `ac-remove` | `--vrf` (required), `--interface` (required), `--vlan` (uint, default `0`) | Remove an ingress AC from a VRF |
| `bridge-attach` | `--vrf` (required), `--name` (required), `--bd-id` (required, `1..65535`), `--members` (CSV) | Attach an L2 bridge facet by creating or adopting the kernel bridge |
| `bridge-detach` | `--vrf` (required) | Detach the bridge facet and delete the kernel bridge (refused while a SID references it) |
| `bridge-member-add` | `--vrf` (required), `--interface` (required) | Enslave an interface to the VRF's bridge (persisted across daemon restarts) |
| `bridge-member-remove` | `--vrf` (required), `--interface` (required) | Release an interface from the VRF's bridge (config-declared members are refused) |
| `irb-attach` | `--vrf` (required), `--l3-vrf` (defaults to `--vrf`), `--anycast-mac` (required), `--anycast-ipv4`, `--anycast-ipv6`, `--mode` (`symmetric` default or `asymmetric`), `--arp-nd-suppression` (bool) | Attach EVPN IRB (Anycast Gateway SVI) to a VRF's bridge facet (supports global `--json`). `--arp-nd-suppression` installs `NUD_PERMANENT` neighbours on the SVI from remote RT2 MAC+IP routes (always effective in `asymmetric` mode) |
| `irb-detach` | `--vrf` (required) | Detach EVPN IRB from a VRF's bridge facet |
| `irb-list` | none (supports global `--json`) | List attached EVPN IRB gateways |

```bash
# Create a VRF and attach an ingress AC, bridge, and IRB gateway
vinbero vrf create --name vrf100 --table-id 100
vinbero vrf ac-add --vrf vrf100 --interface eth1 --vlan 100
vinbero vrf bridge-attach --vrf vrf100 --name br100 --bd-id 100 --members eth2
vinbero vrf irb-attach --vrf vrf100 --anycast-mac 02:00:00:00:01:00 \
  --anycast-ipv4 10.10.0.1/24 --mode symmetric --arp-nd-suppression

# Enable global default-deny and inspect state
vinbero vrf policy --default-deny=true --deny-action drop
vinbero vrf show
vinbero vrf irb-list
```

### `vrf-bgp` (alias: `vbgp`)

Manages VRF to BGP Route Target bindings (requires `--bgp-enabled`).
Whenever a `vpnv4` or `vpnv6` import RT is changed or removed, received routes are re-evaluated and routes no longer imported by any VRF are removed from the data plane. When no binding declares any RT for a family, that family returns to default-allow.

| Subcommand | Flags | Description |
|---|---|---|
| `bind` | shared binding flags (`--vrf` required) | Create or fully replace a VRF's BGP binding |
| `update` | shared binding flags (`--vrf` required; supports global `--json`) | Patch an existing VRF binding: the CLI fetches the current binding and preserves omitted scalar flags as well as route targets of unspecified families and directions |
| `unbind` | `--vrf` (required) | Remove a VRF's BGP binding |
| `list` | none (supports global `--json`) | List all bindings and print any `pending <vrf> family <fam>: <reason>` lines |
| `rt add` | `--vrf` (required), `--family` (required), `--rt` (required), `--direction` (default `both`: `import \| export \| both`; supports global `--json`) | Add one RT (or extend its direction bitmask) under a family |
| `rt remove` | `--vrf` (required), `--family` (required), `--rt` (required), `--direction` (empty removes the entire RT; `import \| export` strips one direction bit; supports global `--json`) | Remove an RT or direction bit from a family |
| `rt list` | `--vrf` (required), `--family`, `--direction` (`import \| export`; supports global `--json`) | List route targets on a binding |
| `rt batch` | `--vrf` (required), `--from-file` (required, YAML/JSON; supports global `--json`) | Apply a sequence of RT add/remove operations atomically with rollback on failure |
| `family add` | `--vrf` (required), `--family` (required), `--rt` (repeatable `RT[:DIRECTION]`; supports global `--json`) | Add a family entry to a binding (an empty RT set is allowed) |
| `family remove` | `--vrf` (required), `--family` (required; supports global `--json`) | Remove a family entry from a binding |

Flags shared by `vrf-bgp bind` and `vrf-bgp update` (`--rt` is mutually exclusive with `--import-rts` and `--export-rts`):

| Flag | Type | Default | Description |
|---|---|---|---|
| `--vrf` | string | required | Target VRF name |
| `--rt` | string slice | empty | Repeatable `FAMILY:RT[:DIRECTION]` (e.g., `vpnv4:65000:200:both`, `mup_ipv4:100:6000:import`); direction defaults to `both` |
| `--import-rts` | string | empty | Legacy L3VPN CSV shorthand for `vpnv4` and `vpnv6` import RTs (mutually exclusive with `--rt`) |
| `--export-rts` | string | empty | Legacy L3VPN CSV shorthand for `vpnv4` and `vpnv6` export RTs (mutually exclusive with `--rt`) |
| `--default-locator` | string | empty | Locator name for allocating this VRF's local SIDs |
| `--rd` | string | empty | Route distinguisher for auto-advertised local prefixes (e.g., `65100:200`) |
| `--redistribute` | string | empty | Protocols to auto-advertise (CSV: `connected,static`) |
| `--max-prefixes` | uint | `0` | Cap on auto-advertised prefixes for this VRF (`0` = unlimited) |
| `--mup-gtp4-source-prefix` | string | empty | RFC 9433 6.6 GTP4 downlink source-embed prefix for this VRF's RD (IPv6 `/96` or shorter; requires `--rd`; empty = off) |
| `--endpoint-behavior` | string | empty (`0`) | SRv6 endpoint behavior signaled by auto-advertise (decimal or `0x`-prefixed; `0` = built-in `End.DT4`/`End.DT6`; `0x8000`..`0xFFFE` = control-plane plugin claimed codepoint) |
| `--evpn-rt5` | bool | `false` | Auto-advertise VRF-local prefixes as EVPN RT5 (IP Prefix) |
| `--evpn-rt5-dt46` | bool | `false` | Use a single `End.DT46` SID for EVPN RT5 IPv4 and IPv6 prefixes |
| `--evpn-rt5-router-mac` | string | empty | Optional Router's MAC extended community for EVPN RT5 advertisements |

```bash
# Bind a VRF with VPNv4/EVPN RTs and auto-advertise settings
vinbero vbgp bind --vrf vrf100 --rd 65000:100 --default-locator LOC1 \
  --rt vpnv4:65000:100:both --rt evpn:65000:100:both \
  --redistribute connected,static --max-prefixes 1000

# Patch a subset of fields (omitted rd and RTs are preserved)
vinbero vbgp update --vrf vrf100 --evpn-rt5 --evpn-rt5-dt46

# Mutate individual RTs and families
vinbero vbgp rt add --vrf vrf100 --family vpnv6 --rt 65000:100 --direction both
vinbero vbgp rt list --vrf vrf100
vinbero vbgp family add --vrf vrf100 --family mup_ipv4 --rt 100:6000:import
```

Schema of the YAML / JSON file accepted by `vrf-bgp rt batch --from-file`:

```yaml
ops:
  - kind: add
    family: vpnv4
    rt: "65000:200"
    direction: import
  - kind: remove
    family: vpnv4
    rt: "65000:100"
    direction: export
```

### `locator` (alias: `loc`)

Manages SRv6 locators from which local SIDs are allocated.

| Subcommand | Flags | Description |
|---|---|---|
| `create` | `--name` (required), `--prefix` (required), `--block-len` (required), `--node-len` (required), `--function-len` (required), `--argument-len` (default `0`), `--behavior` (default `classic`: `classic \| usid \| replace_csid`), `--function-auto-start`, `--function-auto-end` | Register an SRv6 locator |
| `delete` | `--name` (required), `--force` (bool, drop even if SIDs still reference it) | Delete a locator |
| `get` | `--name` (required; supports global `--json`) | Show one locator |
| `list` | none (supports global `--json`) | List registered locators (`NAME`, `PREFIX`, `BEHAVIOR`, `BLOCK`, `NODE`, `FUNC`, `ARG`, `AUTO_RANGE`) |

When both `--function-auto-start` and `--function-auto-end` are omitted, the daemon applies the behavior default (`0xE000..0xFDFF` for 16-bit `usid`, `0xE0000000..0xFDFFFFFF` for 32-bit `usid`, and `0x10..0xFFFE` otherwise). If only one bound is supplied, the CLI fills the other with `0x10` or `0xFFFE`, so always provide both bounds together when overriding a `usid` locator's range.

```bash
vinbero loc create --name LOC1 --prefix fd00:1:1::/48 \
  --block-len 32 --node-len 16 --function-len 16 --argument-len 64 --behavior classic
vinbero loc create --name LOC1-USID --prefix fc00:0:1::/48 \
  --block-len 32 --node-len 16 --function-len 16 --argument-len 0 --behavior usid
vinbero loc list
vinbero loc get --name LOC1
```

## 6. L2VPN and multi-homing

See [bridge_domain.md](bridge_domain.md) for Bridge Domain forwarding and [bum_mode.md](bum_mode.md) for BUM replication modes.

### `bd-peer` (alias: `peer`)

Manages remote PEs of a Bridge Domain for static L2VPN (`End.DT2`).
Each peer uses one of the Bridge Domain's 32 flood slots (shared with EVPN RT3 peers and plugin flood peers).
Repeating `create` with the same `--src-addr`, `--segments`, `--mode`, and `--esi` keeps the same slot and replaces `--remote-src-addr`.

| Subcommand | Flags | Description |
|---|---|---|
| `create` | `--bd-id` (required), `--src-addr` (required), `--remote-src-addr` (defaults to `--src-addr`), `--segments` (required, CSV), `--mode` (default `H_ENCAPS_L2`: `H_ENCAPS_L2`, `H_ENCAPS_L2_RED`, or `headend_l2` plugin slot `16`..`31`), `--esi` | Register a remote PE. `--remote-src-addr` identifies the outer IPv6 source of frames sent by the peer for dynamic MAC learning |
| `delete` | `--bd-id` (required) | Delete operator-created peers of the Bridge Domain (BGP and plugin flood peers remain) |
| `list` | `--bd-id` (uint, default `0` = all BDs; supports global `--json`) | List BD peers (`BD_ID`, `SRC ADDR`, `REMOTE SRC`, `SEGMENTS`, `MODE`, `ESI`) |
| `flush` | `--yes` (required), `--bd-id` (defaults to all BDs; `0` is refused) | Flush BD peers |

```bash
vinbero peer create --bd-id 100 --src-addr fc00:1::1 \
  --remote-src-addr fc00:2::1 --segments fc00:2::dt2 --mode H_ENCAPS_L2_RED
vinbero peer list --bd-id 100
```

### `es` (alias: `ethernet-segment`)

Manages RFC 7432 Ethernet Segments (ESI master table) and Designated Forwarder (DF) roles.
`--esi` takes 10 colon-separated hex octets starting with the ESI type (for example, `01:aa:bb:cc:00:00:01:00:05:00`).

| Subcommand | Flags | Description |
|---|---|---|
| `create` | `--esi` (required), `--local-attached` (bool), `--local-pe` (required with `--local-attached`), `--df-election` (`legacy` default or `rfc7432`; omit to keep), `--df-link-tracking` (`auto`, `on`, `off`), `--auto-esi-routes` (bool), `--df-pe` (initial DF in legacy mode), `--mode` (default `ALL_ACTIVE`: `SINGLE_HOMING`, `ALL_ACTIVE`, `SINGLE_ACTIVE`), `--rd` (RD for RT4 auto-advertise) | Register an Ethernet Segment. `SINGLE_ACTIVE` is recorded but forwards as `ALL_ACTIVE` (a non-DF PE suppresses only BUM) |
| `delete` | `--esi` (required) | Delete an Ethernet Segment. Delete referencing L2 circuits first |
| `list` | none (supports global `--json`) | List Ethernet Segments and DF state (`rfc7432` adds `N`, `RANK`, `ORIGINS`, `BD`, `V`, `SOURCE`, `ROLE`, `FALLBACK_ESI`, `DF_STATUS`) |
| `df-set` | `--esi` (required), `--pe` (required, IPv6) | Set the legacy DF until the next RT4 election |
| `df-clear` | `--esi` (required) | Clear Designated Forwarder so all attached PEs forward BUM |

`--df-link-tracking` defaults to `auto` for a new segment. Omit it on update to preserve the policy.
With `auto`, RT4 follows known bridge circuits. Use `on` to require a running bridge circuit even after deleting the last one, or `off` to ignore link state.
`--auto-esi-routes` enables automatic Ethernet A-D and the learned ESI on RT2 and cannot be combined with `off`.
The CLI checks daemon support before sending either option.

`vinbero es list` and `vinbero --json es list` show the policy, tracking status and reason, running and total bridge circuits, RT4 advertisement status and pending operations with their errors.
When an election replaces a manual DF, `DF_PE` shows the elected PE and `DF_STATUS` shows `replaced <address>` with the operator's choice (`replaced_df_pe_src_addr` in JSON).
A later election can pick that PE again without restoring the manual choice.
The indication stays until you set or clear the DF, replace the segment or restart the daemon, which recomputes the status.
To keep that choice through link changes, set `--df-link-tracking off` on every PE or omit `--rd` on every PE and operate without RT4. Both options disable automatic link failover.
See [DF failover](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) for the limits.

```bash
vinbero es create --esi 01:aa:bb:cc:00:00:01:00:05:00 \
  --local-attached --local-pe fc00:1::1 --df-election legacy --df-link-tracking on --rd 65000:1
vinbero es list
vinbero es df-set --esi 01:aa:bb:cc:00:00:01:00:05:00 --pe fc00:1::1
vinbero es df-clear --esi 01:aa:bb:cc:00:00:01:00:05:00
```

### `fdb`

Manages Bridge Domain FDB (MAC address table) entries.

| Subcommand | Flags | Description |
|---|---|---|
| `create` | `--bd-id` (required), `--mac` (required), `--oif` (required, output ifindex) | Create a static FDB entry |
| `delete` | `--bd-id` (required), `--mac` (required) | Delete an FDB entry |
| `list` | none (supports global `--json`) | List all FDB entries (`BD_ID`, `MAC`, `OIF`, `TYPE`, `AGE`). `TYPE` is `remote`, `static`, or `dynamic` |
| `flush` | `--yes` (required), `--bd-id` (defaults to all BDs; `0` is refused), `--keep-static` (bool, preserve static entries) | Flush FDB entries |

```bash
vinbero fdb create --bd-id 100 --mac aa:bb:cc:dd:ee:ff --oif 5
vinbero fdb list
vinbero fdb flush --yes --bd-id 100 --keep-static
```

### `vlan-table` (alias: `vt`)

Manages VLAN cross-connect entries used by `End.DX2V`.

| Subcommand | Flags | Description |
|---|---|---|
| `create` | `--table-id` (required), `--vlan-id` (required, `0..4095`), `--interface` (required) | Create a VLAN cross-connect entry |
| `delete` | `--table-id` (required), `--vlan-id` (required) | Delete a VLAN cross-connect entry |
| `list` | `--table-id` (uint, default `0` = all tables; supports global `--json`) | List VLAN cross-connect entries (`TABLE_ID`, `VLAN_ID`, `INTERFACE`) |
| `flush` | `--yes` (required), `--table-id` (defaults to all tables; `0` is refused) | Flush VLAN cross-connect entries |

```bash
vinbero vt create --table-id 1 --vlan-id 100 --interface eth2
vinbero vt list --table-id 1
```

## 7. BGP operations and route origination

Every subcommand under `vinbero bgp` requires `vinberod --bgp-enabled`.
See [bgp_operations.md](bgp_operations.md) and [srv6_bgp.md](srv6_bgp.md) for operational workflows and protocol details.

### `bgp peer`

Manages runtime BGP peers, session resets, and administrative state.

| Subcommand | Flags | Description |
|---|---|---|
| `list` | none (supports global `--json`) | List configured BGP peers and session state (`NEIGHBOR`, `INTERFACE`, `GROUP`, `ASN`, `STATE`, `AUTH`, `BFD`, `FAMILIES`, `OWNER`, `DESCRIPTION`, plus any `pending` lines) |
| `get` | `--neighbor` (alias `--interface`, required; supports global `--json`) | Show status for one BGP peer |
| `add` | peer configuration flags (exactly one of `--neighbor` or `--interface` required; supports global `--json`) | Add a runtime BGP peer |
| `update` | peer configuration flags plus `--do-soft-reset-in` (supports global `--json`) | Update only the supplied settings on a runtime peer via `update_mask` (at least one setting required) |
| `delete` | `--neighbor` (alias `--interface`, required) | Delete a runtime BGP peer |
| `reset` | `--neighbor` (alias `--interface`, required), `--direction` (default `hard`: `hard \| soft-in \| soft-out \| soft-both`), `--communication` (optional RFC 8203) | Hard or soft reset a BGP peer session |
| `enable` | `--neighbor` (alias `--interface`, required) | Administratively enable a BGP peer |
| `disable` | `--neighbor` (alias `--interface`, required), `--communication` (optional RFC 8203) | Administratively disable a BGP peer |

Shared configuration flags for `bgp peer add` and `bgp peer update` (on `update`, omitted flags remain unchanged):

| Flag | Type | `add` default | Description |
|---|---|---|---|
| `--neighbor` | string | empty | Neighbor IP address (mutually exclusive with `--interface`) |
| `--interface` | string | empty | Unnumbered BGP interface name (mutually exclusive with `--neighbor`) |
| `--peer-group` | string | empty | Peer group name to inherit settings from |
| `--peer-asn` | uint | `0` | Peer ASN (optional with `--peer-group` or `--interface`) |
| `--description` | string | empty | Human-readable description |
| `--local-address` | string | empty | Local transport IP address |
| `--remote-port` | uint | `0` | Remote TCP port (`0` = `179`) |
| `--hold-time` | uint | `90` | Hold timer in seconds (omitting `--keepalive` sets keepalive to `hold / 3`) |
| `--keepalive` | uint | `30` | Keepalive interval in seconds |
| `--connect-retry` | uint | `5` | ConnectRetry timer in seconds |
| `--families` | string | empty | CSV address families (`vpnv4`, `vpnv6`, `evpn`, `ipv4_unicast`, `ipv6_unicast`, `sr_policy_ipv6`, `mup_ipv4`, `mup_ipv6`, `ls`). Passing `""` on `update` restores default or group families |
| `--passive` | bool | `false` | Accept inbound TCP connections only (on `update`, `--passive=false` overrides a group setting) |
| `--add-paths-receive` | bool | `false` | Negotiate ADD-PATH receive |
| `--ebgp-multihop` | uint | `0` | eBGP multihop TTL (`0` = disabled) |
| `--admin-down` | bool | `false` | Hold peer administratively down |
| `--auth-mode` | string | `none` | Transport auth mode (`none \| md5 \| tcp_ao`). On `update`, replaces the whole `auth` block so pass credential flags alongside it |
| `--md5-password-ref` | string | empty | TCP-MD5 password reference (`file:/abs/path` or `env:VAR_NAME`) |
| `--tcp-ao-keychain` | string | empty | TCP-AO keychain name |
| `--tcp-ao-send-id` | uint | `0` | Preferred TCP-AO send key ID (`0..255`) |
| `--bfd` | bool | `false` | Enable built-in BFD (on `update`, `--bfd=false` clears the peer's own BFD override) |
| `--bfd-min-tx-ms` | uint | `0` | BFD desired minimum TX interval in ms |
| `--bfd-min-rx-ms` | uint | `0` | BFD required minimum RX interval in ms |
| `--bfd-multiplier` | uint | `0` | BFD detection multiplier |
| `--bfd-multihop` | bool | `false` | Run multihop BFD (RFC 5883) |

```bash
# Add a peer, apply a partial update, soft-reset inbound, and inspect state
vinbero bgp peer add --neighbor 2001:db8::2 --peer-asn 65002 \
  --local-address 2001:db8::1 --families vpnv4,evpn --bfd --bfd-min-tx-ms 100
vinbero bgp peer update --neighbor 2001:db8::2 --hold-time 30 --do-soft-reset-in
vinbero bgp peer reset --neighbor 2001:db8::2 --direction soft-in
vinbero bgp peer list
```

### `bgp peer-group` and `bgp dynamic-neighbor`

Both `peer-group` and `dynamic-neighbor` are direct subcommands of `vinbero bgp`.
`bgp peer-group put` replaces the entire peer group, resetting any omitted settings to their defaults.

| Command | Flags | Description |
|---|---|---|
| `bgp peer-group put` | `--name` (required), `--peer-asn` (`0` = accept any ASN), `--description`, `--local-address`, `--hold-time` (default `90`), `--keepalive` (default `30`), `--connect-retry` (default `5`), `--families`, `--ebgp-multihop`, `--add-paths-receive`, `--passive`, `--auth-mode` (default `none`), `--md5-password-ref`, `--tcp-ao-keychain`, `--tcp-ao-send-id`, `--bfd`, `--bfd-min-tx-ms`, `--bfd-min-rx-ms`, `--bfd-multiplier`, `--bfd-multihop`, `--import-policies` (CSV), `--export-policies` (CSV), `--default-import-action` (`accept \| reject`), `--default-export-action` (`accept \| reject`), supports global `--json` | Create or replace a BGP peer group |
| `bgp peer-group delete` | `--name` (required) | Delete an unused runtime peer group |
| `bgp peer-group list` | none (supports global `--json`) | List peer groups (`NAME`, `ASN`, `FAMILIES`, `IMPORT_POLICIES`, `DEFAULT_IMPORT`, `AUTH`, `OWNER`) |
| `bgp dynamic-neighbor add` | `--prefix` (required, allowed client CIDR), `--peer-group` (required), `--max-dynamic-peers` (uint, default `64`, max `4096`), `--allow-open-import` (bool), supports global `--json` | Add a dynamic neighbor CIDR range bound to a peer group |
| `bgp dynamic-neighbor delete` | `--prefix` (required), `--peer-group` (optional) | Delete a runtime dynamic neighbor CIDR range |
| `bgp dynamic-neighbor list` | none (supports global `--json`) | List dynamic neighbor CIDR ranges (`PREFIX`, `PEER_GROUP`, `MAX_PEERS`, `ALLOW_OPEN_IMPORT`, `OWNER`) |

```bash
vinbero bgp peer-group put --name rr-clients --families vpnv4,evpn \
  --default-import-action reject --import-policies allow-customers --passive
vinbero bgp dynamic-neighbor add --prefix 2001:db8:100::/48 \
  --peer-group rr-clients --max-dynamic-peers 128
vinbero bgp peer-group list
vinbero bgp dynamic-neighbor list
```

### `bgp tcp-ao` and `bgp bfd`

Both `tcp-ao` and `bfd` are direct subcommands of `vinbero bgp`.
`bgp tcp-ao put` supports hitless key rotation on existing keychains.
Running `bgp bfd` without `status` executes the same status display as `bgp bfd status`.

| Command | Flags | Description |
|---|---|---|
| `bgp tcp-ao put` | `--name` (required), `--key` (required, repeatable `send_id:recv_id:algorithm:master_key_ref[:true\|false]`; supports global `--json`) | Create or update a TCP-AO keychain. Algorithms: `hmac-sha-1-96`, `aes-128-cmac-96`, `hmac-sha-256-96`, `hmac-sha-256-128`. Trailing `:true` excludes TCP options |
| `bgp tcp-ao delete` | `--name` (required) | Delete an unused runtime TCP-AO keychain |
| `bgp tcp-ao list` | none (supports global `--json`) | List keychain metadata and AuthRef URIs only (never prints secret material) |
| `bgp bfd [status]` | none (supports global `--json`) | Show built-in BFD peer session states (`NEIGHBOR`, `STATE`, `REMOTE_STATE`, `LOCAL_DIAG`, `TRANSITIONS`, `LOCAL_DISC`, `REMOTE_DISC`) |

```bash
vinbero bgp tcp-ao put --name core-ao \
  --key 1:1:hmac-sha-256-128:file:/etc/vinbero/keys/ao-k1.key \
  --key 2:2:hmac-sha-256-128:file:/etc/vinbero/keys/ao-k2.key
vinbero bgp tcp-ao list
vinbero bgp bfd status
```

### `bgp policy`

Manages declarative BGP route policies across three layers: `defined-set`, route policies, and `assign`.

| Subcommand | Flags | Description |
|---|---|---|
| `defined-set put` | `--type` (required: `prefix \| neighbor \| as_path \| community \| ext_community \| large_community`), `--name` (required), `--entry` (repeatable verbatim string for non-prefix sets, without comma splitting so regexes like `_6500[0-9]{1,2}_` stay intact), `--prefix` (repeatable `CIDR` or `CIDR:min..max` for prefix sets), supports global `--json` | Create or replace a defined set |
| `defined-set delete` | `--type` (required), `--name` (required) | Delete a runtime defined set |
| `defined-set list` | `--type` (optional filter; supports global `--json`) | List defined sets (`TYPE`, `NAME`, `OWNER`, `ENTRIES`) |
| `put` | `--from-file` (YAML/JSON multi-statement policy with strict known-fields decoding) or single-statement flags (`--name` required; supports global `--json`) | Create or replace a route policy |
| `delete` | `--name` (required) | Delete a runtime route policy |
| `list` | none (supports global `--json`) | List route policies (`NAME`, `OWNER`, `STATEMENTS`) |
| `assign set` | `--target` (required: `"global"` or neighbor IP), `--direction` (required: `import \| export`), `--policy` (repeatable in evaluation order), `--default-action` (required: `accept \| reject`), `--soft-reset` (bool), supports global `--json` | Assign policies to global or a neighbor direction |
| `assign delete` | `--target` (required), `--direction` (required), `--soft-reset` (bool) | Delete a runtime policy assignment |
| `assign list` | none (supports global `--json`) | List policy assignments (`TARGET`, `DIRECTION`, `DEFAULT`, `OWNER`, `POLICIES`) |

Flags for single-statement `bgp policy put`:

| Category | Flags and values |
|---|---|
| Identity | `--name` (required without `--from-file`; overrides file name when combined with `--from-file`), `--statement` (default `"10"`) |
| Match conditions | `--prefix-set` / `--prefix-option` (`any \| invert`, default `any`), `--neighbor-set` / `--neighbor-option` (`any \| invert`), `--as-path-set` / `--as-path-option` (`any \| all \| invert`), `--community-set` / `--community-option` (`any \| all \| invert`), `--ext-community-set` / `--ext-community-option`, `--large-community-set` / `--large-community-option`, `--as-path-length` (`eq:<n> \| ge:<n> \| le:<n>`), `--families` (CSV) |
| Actions | `--disposition` (`accept \| reject`, omit to continue), `--local-pref` (uint `>= 1`), `--med-op` (`set \| add`) + `--med` (int64), `--as-prepend-asn` (`0` = leftmost ASN) + `--as-prepend-repeat` (`1..32`), `--community-op` (`add \| remove \| replace`) + `--community-values` (CSV), `--ext-community-op` + `--ext-community-values`, `--large-community-op` + `--large-community-values`, `--next-hop` (`"self"` or IP) |

```bash
vinbero bgp policy defined-set put --type prefix --name cust-pfx \
  --prefix 10.10.0.0/16:16..24
vinbero bgp policy defined-set put --type as_path --name cust-as \
  --entry "_6500[0-9]{1,2}_"
vinbero bgp policy put --name allow-customers --statement 10 \
  --prefix-set cust-pfx --as-path-set cust-as --local-pref 200 --disposition accept
vinbero bgp policy assign set --target 2001:db8::2 --direction import \
  --policy allow-customers --default-action reject --soft-reset
vinbero bgp policy assign list
```

### BGP route origination and withdrawal

Manual route origination and withdrawal subcommands under `vinbero bgp` (VPN and EVPN advertisements originate under `ProducerOperator`, separate from the auto-advertise exporters).

| Subcommand | Required flags | Key optional flags | Description |
|---|---|---|---|
| `advertise-vpn` | `--prefix`, `--rd`, `--sid`, `--next-hop` | `--family` (default `vpnv4`: `vpnv4 \| vpnv6`), `--rts` (CSV), `--color` | Advertise a VPNv4/VPNv6 route with an SRv6 service SID |
| `advertise-unicast` | `--prefix`, `--next-hop` | none | Advertise an IPv6 unicast route |
| `withdraw` | `--family` (`vpnv4 \| vpnv6 \| ipv6_unicast`), `--prefix` | `--rd` (VPN families only) | Withdraw a route advertised with `advertise-vpn` or `advertise-unicast` |
| `advertise-sr-policy` | `--color`, `--endpoint`, `--segments`, `--next-hop` | `--segment-meta` (`behavior:block/node/func/arg` CSV), `--preference`, `--distinguisher`, `--route-target` (repeatable headend IPv4 BGP ID; omitted sends `NO_ADVERTISE`) | Advertise a local SR Policy (SAFI 73) |
| `withdraw-sr-policy` | `--color`, `--endpoint` | `--distinguisher` | Withdraw an advertised SR Policy |
| `advertise-evpn-mac` | `--rd`, `--route-targets`, `--mac`, `--sid`, `--next-hop` | `--ethernet-tag`, `--esi`, `--ip-addr`, `--l3-sid` (requires `--ip-addr`), `--l3-rt`, `--router-mac`, `--l3-endpoint-behavior` | Advertise EVPN RT2 (MAC/IP) with an `End.DT2U` SID and optional IRB L3 SID |
| `withdraw-evpn-mac` | `--rd`, `--mac` | `--ethernet-tag`, `--ip-addr` | Withdraw an EVPN RT2 route |
| `advertise-evpn-imet` | `--rd`, `--route-targets`, `--sid`, `--next-hop` | `--ethernet-tag` | Advertise EVPN RT3 (IMET) with an `End.DT2M` SID |
| `withdraw-evpn-imet` | `--rd` | `--ethernet-tag` | Withdraw an EVPN RT3 route |
| `advertise-evpn-es` | `--rd`, `--esi`, `--es-import-rt`, `--next-hop` | none | Advertise EVPN RT4 (Ethernet Segment; `--es-import-rt` is a MAC string) |
| `withdraw-evpn-es` | `--rd`, `--esi` | none | Withdraw an EVPN RT4 route |
| `advertise-evpn-ad` | `--rd`, `--route-targets`, `--esi`, `--next-hop` | `--per-es` (Ethernet Tag = `0xFFFFFFFF` MAX-ET), `--ethernet-tag`, `--sid` (required for per-EVI), `--single-active` (per-ES) | Advertise EVPN RT1 (Ethernet A-D) |
| `withdraw-evpn-ad` | `--rd`, `--esi` | `--per-es`, `--ethernet-tag` | Withdraw an EVPN RT1 route |
| `advertise-evpn-prefix` | `--rd`, `--route-targets`, `--prefix`, `--next-hop` | `--ethernet-tag`, `--gw-ip`, `--sid`, `--color`, `--router-mac`, `--endpoint-behavior`, `--esi` | Advertise EVPN RT5 (IP Prefix, RFC 9136 / RFC 9252 §6.5) |
| `withdraw-evpn-prefix` | `--rd`, `--prefix` | `--ethernet-tag` | Withdraw an EVPN RT5 route |
| `advertise-mup` | `--route-type` (`isd \| dsd \| t1st \| t2st`), `--rd`, `--next-hop` | `--route-targets`, `--prefix`, `--address`, `--teid`, `--teid-len` (default `32`), `--qfi`, `--rqi`, `--endpoint`, `--source`, `--segment-id2`, `--segment-id4`, `--sid` | Advertise a BGP MUP (SAFI 85) route |
| `withdraw-mup` | `--route-type`, `--rd` | `--prefix`, `--address`, `--teid`, `--teid-len` (default `32`), `--endpoint` | Withdraw a BGP MUP route |

```bash
# Advertise and withdraw a VPNv4 route
vinbero bgp advertise-vpn --family vpnv4 --prefix 10.10.0.0/24 \
  --rd 65000:100 --rts 65000:100 --sid fc00:1::dt4 --next-hop 2001:db8::1 --color 100
vinbero bgp withdraw --family vpnv4 --prefix 10.10.0.0/24 --rd 65000:100

# Advertise EVPN RT3 (IMET) and RT5 (IP Prefix)
vinbero bgp advertise-evpn-imet --rd 65000:100 --route-targets 65000:100 \
  --sid fc00:1::dt2m --next-hop 2001:db8::1
vinbero bgp advertise-evpn-prefix --rd 65000:100 --route-targets 65000:100 \
  --prefix 10.20.0.0/24 --sid fc00:1::dt4 --next-hop 2001:db8::1
```

## 8. SR Policy and MUP

Both command groups require `vinberod --bgp-enabled`.

### `sr-policy` (alias: `srp`)

Manages local SR Policies for color-based steering, installing them into the data plane and optionally advertising them into BGP (SAFI 73).

| Subcommand | Flags | Description |
|---|---|---|
| `create` | `--color` (required), `--endpoint` (required, IPv6), `--segments` (CSV) or `--list` (repeatable `weight@SID[+SID...]`, one required), `--segment-meta`, `--preference` (default `0` = RFC default `100`), `--advertise` (bool, uses `bgp.global.next_hop`), `--route-target` (repeatable headend IPv4 BGP ID; omitted sends `NO_ADVERTISE`) | Define a local SR Policy and install it into the data plane |
| `update` | same as `create` | Fully replace a local SR Policy. Omitting `--advertise` withdraws a previously advertised policy, so pass it again to keep advertising |
| `delete` | `--color` (required), `--endpoint` (required) | Delete a local SR Policy (BGP-learned policies are read-only) |
| `list` | none (supports global `--json`) | List local and BGP-learned SR Policies (`COLOR`, `ENDPOINT`, `POLICY_ID`, `ORIGIN`, `PREF`, `ACTIVE`, `SEGMENTS`, `WEIGHT`, `INSTALLED`, `INVALID_LISTS`) |

```bash
# Create a weighted multi-path local SR Policy and advertise it through a route reflector
vinbero srp create --color 100 --endpoint 2001:db8::2 \
  --list 2@fc00:10::1+fc00:20::1 --list 1@fc00:11::1 \
  --preference 200 --advertise --route-target 192.0.2.1
vinbero srp list
```

### `mup`

Manages local BGP MUP (SAFI 85) routes and automatically advertises, updates, or withdraws them in BGP.
Unlike raw `bgp advertise-mup`, `--next-hop` is optional on `mup create` and `mup update` (defaulting to `bgp.global.next_hop` server-side), and originated routes can be inspected with `mup list`.

| Subcommand | Flags | Description |
|---|---|---|
| `create` | `--route-type` (required: `isd \| dsd \| t1st \| t2st`), `--rd` (required), `--route-targets`, `--prefix`, `--address`, `--teid`, `--teid-len` (default `32`), `--qfi`, `--rqi` (stored locally, not carried in the T1ST NLRI), `--endpoint`, `--source`, `--segment-id2`, `--segment-id4`, `--sid`, `--next-hop` (optional, defaults to `bgp.global.next_hop`) | Define a local MUP route and advertise it into BGP |
| `update` | same as `create` | Replace a local MUP route and re-advertise it |
| `delete` | `--route-type` (required), `--rd` (required), `--prefix` (`isd`/`t1st`), `--address` (`dsd`), `--teid` (`t2st`; ignored for `t1st`, which is keyed on `rd + prefix`), `--teid-len` (default `32`), `--endpoint` (`t2st`) | Delete a local MUP route and withdraw it from BGP |
| `list` | none (supports global `--json`) | List MUP routes originated by this node (`TYPE`, `RD`, `PREFIX/ADDR/ENDPOINT`, `TEID`, `NEXT_HOP`, `SID`, `TEID_LEN`, `RQI`, `ROUTE_TARGETS`, `ROUTE_TARGETS_DERIVED`). The table prints `-` for a missing SID or an empty route target list |

```bash
vinbero mup create --route-type t1st --rd 65000:100 --route-targets 65000:100 \
  --prefix 10.60.0.1/32 --teid 1001 --qfi 9 --endpoint 198.51.100.10 \
  --sid fc00:1::mup
vinbero mup list
vinbero mup delete --route-type t1st --rd 65000:100 --prefix 10.60.0.1/32
```

## 9. Devices, probing, and statistics

See [device_attach.md](device_attach.md) for runtime attachment rules, [observability.md](observability.md) for Prometheus metrics and structured logging, and [troubleshooting.md](troubleshooting.md) for counter-driven diagnosis.

### `device`

Attaches and detaches XDP and TC programs on network interfaces without restarting `vinberod`.

| Subcommand | Flags | Description |
|---|---|---|
| `attach` | `--name` (required), `--mode` (`driver \| generic \| offload`, defaults to `internal.bpf.device_mode`; supports global `--json`) | Attach XDP and TC programs to an interface (persisted across daemon restarts) |
| `detach` | `--name` (required) | Detach programs from an interface attached via `device attach` |
| `list` | `--json-array` for a bare array, global `--json` for an object with a `devices` array | List attached interfaces (`NAME`, `IFINDEX`, `MODE`, `SOURCE` as `config` or `api`, `RX_VLAN_OFFLOAD` as `off`, `turned-off`, `on`, `software`, or `unknown`) |

```bash
vinbero device attach --name eth3 --mode generic
vinbero device list
vinbero device detach --name eth3
```

### `prober`

Inspects the SRv6 liveness prober for ECMP path groups.
Requires `vinberod --bgp-enabled` and `prober.enable: true` in the configuration file.

| Subcommand | Flags | Description |
|---|---|---|
| `status` | none (supports global `--json`) | Show per-path probe status across all ECMP groups (`GROUP`, `PATH`, `DST`, `STATE`, `MISS`, `FLAPS`, `RTT`, `LAST REPLY`), or print `prober is disabled (config prober.enable)` when off |

```bash
vinbero prober status
vinbero --json prober status
```

### `stats`

Shows and resets global XDP packet counters and per-tail-call-slot invocation counters.
Counters stay zero unless `vinberod` is started with `settings.enable_stats: true`.

| Subcommand | Flags | Description |
|---|---|---|
| `show` | none (supports global `--json`) | Display per-counter packet and byte totals (`COUNTER`, `PACKETS`, `BYTES`) |
| `reset` | none | Reset all global counters to zero |
| `slot show` | `--type` (`endpoint \| headend_v4 \| headend_v6 \| headend_l2 \| service_return`, default all), `--all` (include zero-packet slots), `--top` (int, top N slots by packets), `--plugin-only` (`endpoint >= 32`, `headend_* >= 16`), supports global `--json` | Display per-tail-call-slot invocation counters (`MAP`, `SLOT`, `NAME`, `PACKETS`, `BYTES`) |
| `slot reset` | `--type` (same map types as `slot show`, default all) | Reset per-slot counters to zero |

```bash
vinbero stats show
vinbero stats slot show --type endpoint --plugin-only --top 10
vinbero stats reset
vinbero stats slot reset --type endpoint
```

## 10. Plugin management

See [plugin-sdk.md](plugin-sdk.md) for XDP plugin development and contracts, and [cplane-plugin.md](cplane-plugin.md) for control-plane plugin execution and permissions.

### XDP plugins (`validate` / `register` / `unregister` / `list`)

Registrable map types are `endpoint` (slots `32..63`) and `headend_v4`, `headend_v6`, `headend_l2` (slots `16..31`).
The maximum BPF ELF file size accepted by `vinbero` is 4 MiB.

| Subcommand | Flags | Description |
|---|---|---|
| `validate` | `--prog` (required, ELF path), `--program` (required, BPF function name), `--type` (optional slot type) | Validate a plugin ELF locally without contacting `vinberod` (always enforces the read-only map write check). Exit codes: `0` = OK, `1` = contract violation, `2` = file/parse error or unknown `--type` |
| `register` | `--type` (required), `--index` (required, uint), `--prog` (required), `--program` (required) | Register an XDP plugin into a tail-call slot |
| `unregister` | `--type` (required), `--index` (required) | Clear an XDP plugin from a tail-call slot |
| `list` | `--type` (optional filter), `-v` / `--verbose` (show `shared_ro`, `shared_rw`, and `owned` map linkage), supports global `--json` | List registered XDP plugins (`MAP_TYPE`, `SLOT`, `PROGRAM`, `AUX_TYPE`, `REGISTERED`) |

```bash
vinbero plugin validate --type endpoint --prog plugin.o --program plugin_counter
vinbero plugin register --type endpoint --index 32 --prog plugin.o --program plugin_counter
vinbero plugin list --type endpoint --verbose
vinbero plugin unregister --type endpoint --index 32
```

### `plugin aux`

Allocates, updates, reads, and frees standalone `plugin_aux` indices independently of SID creation.
`--map-type` and `--slot` derive the server-side owner tag to prevent cross-slot interference. Maximum raw payload size is 256 bytes.

| Subcommand | Flags | Description |
|---|---|---|
| `alloc` | `--map-type` (required), `--slot` (required), plus exactly one of `--json`, `--json-file`, `--raw` (hex) | Reserve an aux index, write its payload, and print `Allocated plugin_aux_index=<N>` |
| `update` | `--map-type` (required), `--slot` (required), `--index` (required), plus one of `--json`, `--json-file`, `--raw` | Rewrite the payload at an existing aux index |
| `get` | `--map-type` (required), `--slot` (required), `--index` (required) | Show owner, `has_aux_type`, and raw hex bytes for an aux index |
| `free` | `--map-type` (required), `--slot` (required), `--index` (required) | Release an aux index back to the allocator |
| `purge` | `--map-type` (required), `--slot` (required) | Free aux indices owned by `(map-type, slot)` that no SID uses (reports any in-use indices kept) |
| `list` | `--map-type` (optional), `--slot` (honored only with `--match-slot`), `--match-slot` (bool) | List live aux indices and owners (`INDEX`, `OWNER`). Global `--json` prints an array |

```bash
vinbero plugin aux alloc --map-type endpoint --slot 32 --json '{"prefix":"2001:db8::/32"}'
vinbero plugin aux list --map-type endpoint --slot 32 --match-slot
vinbero plugin aux get --map-type endpoint --slot 32 --index 1
vinbero plugin aux purge --map-type endpoint --slot 32
```

### `plugin cplane`

Manages WebAssembly and statically linked native control-plane plugins (requires `vinberod --bgp-enabled`).
Registering a `--name` that is already running upgrades that instance in place.

| Subcommand | Flags | Description |
|---|---|---|
| `register` | `--name` (required) plus the backend, capability, and scope flags below | Register or upgrade a control-plane plugin. Without `--wasm`, uses the native implementation given by `--native` (default `--name`) |
| `unregister` | `--name` (required) | Stop a control-plane plugin and remove all state it owns |
| `list` | none (supports global `--json`) | List registered control-plane plugin names, including stopped ones (unrestored plugins appear in `stats`) |
| `stats` | `--name` (optional single plugin; supports global `--json`) | Report running/stopped status, dropped/restart/quarantine counts, quotas, WASM memory pages, Scopes, input/output status, unrestored plugins, and draining local SIDs |
| `publications` | `--name` (required) | Stream a snapshot of a plugin's publication state and quoted key/value pairs |
| `forget` | `--name` (required), `--force` | Remove an unrestored plugin from the store and release its claimed behaviors and withheld MUP/EVPN routes. Use `unregister` to clean up forwarding state. If headend cleanup fails, `--force` leaves headends and their owner records in the maps. All other checks still apply |

All flags accepted by `plugin cplane register`:

| Flag | Type | Description |
|---|---|---|
| `--name` | string | Required. Plugin name and owner tag for all writes |
| `--wasm` | string | Path to WebAssembly module (mutually exclusive with `--native` and `--native-version`) |
| `--native` | string | Statically linked native implementation ID (defaults to `--name`) |
| `--native-version` | string | Exact native implementation version (defaults to daemon catalog version) |
| `--config` | string | Path to operator config blob handed to the plugin |
| `--input-policy` | string | Path to JSON input context grants and delegation policy (input API v1) |
| `--tick-ms` | uint | Periodic callback interval in ms; omit for purely event-driven execution |
| `--family` | string slice | BGP family to deliver (repeatable). Omit for default families (`ipv4_unicast` is refused) |
| `--behavior` | string slice | SRv6 endpoint behavior codepoint to claim (repeatable, decimal or `0x`-prefixed) |
| `--capability` | string slice | Allowed actions (repeatable: `headend`, `map`, `publish`, `sr_policy`, `advertise`, `local_sid`, `mup`, `evpn`). Omit for observe/log only |
| `--locator` | string slice | Locator the plugin may allocate local SIDs from and advertise IPv6 unicast prefixes within (repeatable) |
| `--vrf` | string slice | VRF the plugin may use for VPN routes, headend entries, and local SID decap (repeatable) |
| `--headend-prefix` | string slice | Destination prefix CIDR within which headend entries may be installed (repeatable) |
| `--headend-v4-slot` | uint slice | `headend_v4` slot grant (`16..31`, repeatable) |
| `--headend-v6-slot` | uint slice | `headend_v6` slot grant (`16..31`, repeatable) |
| `--endpoint-slot` | uint slice | `endpoint` slot grant (`32..63`, repeatable) |
| `--prefix-sid-sub-sub-tlv` | uint slice | Custom SRv6 Prefix-SID Sub-Sub-TLV type (`2..254`, repeatable) |
| `--large-community-admin` | uint slice | RFC 8092 Large Community 4-octet Global Administrator ASN (repeatable) |
| `--opaque-family` | string slice | Operator-defined opaque BGP family name (repeatable) |
| `--advertise-prefix` | string slice | Exact IPv6 prefix outside locator space (repeatable) |
| `--observe` | string slice | Observation grants (`link:<pattern>`, `route:<vrf>:<prefix>`, `peer:<address>`, `map:<slot type>:<slot>/<name>`, `plugin:<name>`, repeatable) |
| `--map` | string slice | Private XDP map grant, e.g. `headend_v4:16/backends` (repeatable) |
| `--probe-dst` | string slice | IPv6 prefix CIDR the plugin may probe (repeatable) |
| `--sr-policy-color` | string slice | SR Policy color or inclusive range, e.g. `100-199` (repeatable) |
| `--sr-policy-endpoint` | string slice | SR Policy IPv6 endpoint prefix (repeatable) |
| `--sr-policy-max-preference` | uint | Maximum SR Policy candidate preference (default `100`) |

```bash
# Register a WASM control-plane plugin and inspect stats and publications
vinbero plugin cplane register --name custom-svc \
  --wasm out/cplane-custom-behavior.wasm --config custom.json \
  --capability local_sid --capability advertise \
  --locator LOC1 --vrf vrf100 --endpoint-slot 32 --behavior 0x8001
vinbero plugin cplane list
vinbero plugin cplane stats --name custom-svc
vinbero plugin cplane publications --name custom-svc
```

## 11. Shell completion (`completion`)

`vinbero completion` prints bash and zsh completion scripts to stdout.
The generated scripts set `VINBERO_COMPLETION_REQUEST` and pass `--generate-bash-completion` so `vinbero` returns only completion candidates and never executes mutating commands during completion.

| Subcommand | Description |
|---|---|
| `bash` | Output the bash completion script |
| `zsh` | Output the zsh completion script |

```bash
# Load bash completion in the current shell
source <(vinbero completion bash)

# Load zsh completion in the current shell
source <(vinbero completion zsh)
```

## 12. Related documents

| Document | Topic |
|---|---|
| [configuration.md](configuration.md) | All `vinberod` YAML configuration fields (`vinbero.yml`) and defaults |
| [api_sequence.md](api_sequence.md) | Recommended CLI / API call sequences for L2VPN, L3VPN, SR Policy, and MUP |
| [rpc_reference.md](rpc_reference.md) | Complete Connect RPC service and message reference |
| [bgp_operations.md](bgp_operations.md) | Operational guide for BGP peers, policies, authentication, BFD, and dynamic neighbors |
| [observability.md](observability.md) | Reference for `/metrics`, `/health`, structured logs, and XDP / slot statistics |
| [troubleshooting.md](troubleshooting.md) | Diagnosis of startup failures, BGP issues, and XDP drop counters |
| [vrf.md](vrf.md) | Design of the VRF object and its device, AC, bridge, and IRB facets |
| [device_attach.md](device_attach.md) | How runtime `device attach` and `detach` work and their constraints |
| [plugin-sdk.md](plugin-sdk.md) | XDP plugin slot ranges, validation contract, and plugin aux design |
| [cplane-plugin.md](cplane-plugin.md) | Control-plane plugin capability model, input policies, and stats interpretation |
