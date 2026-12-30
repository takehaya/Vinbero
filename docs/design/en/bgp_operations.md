# BGP operations: peering, authentication, BFD, and route policies

This guide covers operational procedures and specifications for Vinbero's built-in GoBGP v4 speaker (started with `--bgp-enabled`): BGP peering, transport authentication (TCP-MD5 and TCP-AO), built-in BFD, and declarative route policies.

For how BGP routes map onto SRv6 services (L3VPN, EVPN, SR Policy, and MUP), see [srv6_bgp.md](srv6_bgp.md). For the full YAML schema reference, see [configuration.md](configuration.md). For the complete CLI reference, see [cli.md](cli.md). For restart restoration behavior, see [persistence.md](persistence.md). For Prometheus metrics and monitoring, see [observability.md](observability.md).

## Startup order and ownership model

`vinberod` starts its in-process BGP speaker only when launched with `--bgp-enabled`. `bgp.global.listen_port` defaults to `-1` (do not bind TCP/179) so `vinberod` can coexist with another BGP daemon on the host. Set `bgp.global.listen_port: 179` (or another TCP port) whenever `vinberod` must accept inbound connections from passive peers or dynamic neighbors, or when it owns BGP on the host.

At startup, `vinberod` defers listening (`DeferListen`) until it has installed all defined sets, route policies, policy assignments, TCP-AO keychains, peer groups, static and runtime peers, pending hold neighbors, and dynamic neighbor ranges in dependency order. Only then does it open the TCP listener, ensuring authentication keys and import policies are active before any inbound BGP connection is accepted.

```mermaid
flowchart TD
    S["Start BGP speaker (deferred listen)"] --> DS["1. Install defined_sets"]
    DS --> POL["2. Install policies"]
    POL --> ASG["3. Apply policy_assignments"]
    ASG --> KC["4. Install tcp_ao_keychains"]
    KC --> PG["5. Install peer_groups"]
    PG --> P["6. Add peers and pending holds"]
    P --> DN["7. Add dynamic_neighbors"]
    DN --> L["8. StartListening (accept TCP)"]
```

Every BGP object (peer, peer group, dynamic neighbor range, TCP-AO keychain, defined set, route policy, and policy assignment) has an explicit owner:

- `config` (`config_owned: true`): declared in `vinbero.yml`. Mutation and deletion RPCs (`PeerUpdate`, `PeerDelete`, `PeerGroupPut`, `PeerGroupDelete`, `DynamicNeighborDelete`, `TcpAoKeychainPut`, `TcpAoKeychainDelete`, and mutating `BgpPolicyService` RPCs) return `FailedPrecondition`. Edit `vinbero.yml` and restart `vinberod` to change them.
- `runtime` (`config_owned: false`): created dynamically through the `vinbero` CLI or Connect RPCs. Changes are persisted atomically to `state.json` and restored on restart. If `vinbero.yml` later declares the same name, address, or prefix, startup promotes config ownership and prunes the saved runtime record with a warning.
- `dynamic` (`dynamic: true`): inbound sessions admitted dynamically from a `dynamic_neighbors` CIDR range. They appear with `OWNER` set to `dynamic` in `vinbero bgp peer list`.

Operational session controls (`vinbero bgp peer enable`, `disable`, and `reset`) work on both `config` and `runtime` peers. However, `enable` and `disable` persist `admin_down` to `state.json` only for `runtime` peers; on `config` peers they change only the live FSM state and revert to `vinbero.yml` on restart.

## BGP peering lifecycle and topologies

### Adding, updating, deleting, and inspecting peers

Declare static peers under `bgp.peers[]` in `vinbero.yml` or add runtime peers with `vinbero bgp peer add`. `neighbor` (unicast IPv4 or IPv6 address) and `neighbor_interface` (Linux interface name for unnumbered peering) are mutually exclusive; exactly one must be set.

| YAML field | CLI flag | Default | Validation rules and behavior |
|---|---|---|---|
| `neighbor` | `--neighbor` | none | Unicast IPv4 or IPv6 address; mutually exclusive with `neighbor_interface` |
| `neighbor_interface` | `--interface` | none | 1..15 printable ASCII characters, excluding space, `/`, and `%`; mutually exclusive with `neighbor` |
| `peer_group` | `--peer-group` | none | Existing peer group name to inherit unset settings and policies from |
| `peer_asn` | `--peer-asn` | none | Remote ASN; must be non-zero unless `peer_group` or `neighbor_interface` is set |
| `description` | `--description` | none | Operator note stored outside GoBGP so edits never drop an established session |
| `local_address` | `--local-address` | none | Local transport source IP address |
| `remote_port` | `--remote-port` | `0` (179) | Remote TCP port (`0..65535`; `0` means `179`) |
| `hold_time_sec` | `--hold-time` | `90` | `0` or `3..65535`; `0` in a peer group inherits the group timer |
| `keepalive_sec` | `--keepalive` | `hold / 3` (30) | Must be less than `hold_time_sec`; cannot be set alone when `hold_time_sec` is `0` |
| `connect_retry_sec` | `--connect-retry` | `5` | ConnectRetry timer in seconds; `0` in a peer group inherits the group timer |
| `families` | `--families` | auto | `vpnv4`, `vpnv6`, `evpn`, `ipv4_unicast`, `ipv6_unicast`, `sr_policy_ipv6`, `mup_ipv4`, `mup_ipv6`, `ls`, or configured `bgp.global.opaque_families` names |
| `passive` | `--passive` | `false` | Accept inbound TCP connections only (do not dial out) |
| `ebgp_multihop` | `--ebgp-multihop` | `0` | eBGP multihop TTL (`0..255`; `0` keeps single-hop) |
| `add_paths_receive` | `--add-paths-receive` | `false` | Negotiate RFC 7911 ADD-PATH receive across all configured families |
| `admin_down` | `--admin-down` | `false` | Hold the session administratively down |

When `families` is empty, a peer uses its peer group's non-empty `families` list; otherwise a numbered peer defaults to the unicast family of its neighbor address (`ipv4_unicast` or `ipv6_unicast`), and an unnumbered peer defaults to both `ipv4_unicast` and `ipv6_unicast`.

`vinbero bgp peer update` sends a `google.protobuf.FieldMask` (`update_mask`) so only the flags explicitly named on the command line change. Invoking `update` without any setting flag is rejected.

- Explicitly disabling inherited group settings: pass `--passive=false`, `--add-paths-receive=false`, or `--ebgp-multihop 0` to override a peer group's value on an individual peer.
- Resetting families: pass `--families ""` to clear the peer's own family list and fall back to the group or default families.
- Timer coupling: passing `--hold-time` without `--keepalive` automatically sets `keepalive_sec` to `hold / 3` and includes `keepalive_sec` in the mask.
- Standalone peer joining a group: setting `--peer-group` on a peer previously in no group switches omitted fields that still match standalone defaults (address-derived families, `90/30` timers, `5` s connect-retry, and ADD-PATH receive off) to inherit from the group. Non-default values and settings of a member moving between groups remain intact.
- Partial auth and BFD updates: `--auth-mode` replaces the entire `auth` message, so supply `--md5-password-ref` or `--tcp-ao-keychain` / `--tcp-ao-send-id` alongside it; `--md5-password-ref` alone updates only the reference URI. `--bfd=false` clears the peer's own BFD config (group BFD still applies), while individual `--bfd-*` flags require the peer's own BFD to be enabled (or `--bfd` in the same command).
- Hitless `description` updates: because GoBGP's `NeighborConfig.Equal` includes `Description`, passing it to GoBGP would reset an established session. Vinbero stores `description` out-of-band so description-only updates cause zero session flaps.

```bash
# Add a runtime peer
vinbero bgp peer add \
  --neighbor 2001:db8::2 \
  --peer-asn 65002 \
  --description "rr-tokyo-1" \
  --families vpnv4,vpnv6,evpn \
  --add-paths-receive

# Update only description hitlessly (update_mask contains only description)
vinbero bgp peer update \
  --neighbor 2001:db8::2 \
  --description "rr-tokyo-1-primary"

# List peers and inspect full status (--json exposes family_counts, router_id, flops, and BFD state)
vinbero bgp peer list
vinbero --json bgp peer get --neighbor 2001:db8::2

# Delete a runtime peer
vinbero bgp peer delete --neighbor 2001:db8::2
```

### Reusable peer groups and inheritance rules

Use `bgp.peer_groups[]` or `vinbero bgp peer-group` to share timers, address families, authentication, BFD, and route policies across multiple peers and dynamic neighbor ranges. Group names must be 1..128 bytes and cannot contain `/`, whitespace, or control characters.

Unlike `peer update`, `vinbero bgp peer-group put` replaces the entire group configuration; any omitted flag resets to its default, so pass the complete group specification on updates. `vinbero bgp peer-group delete` refuses to delete a group while any peer (including a pending unnumbered peer) or dynamic neighbor range still references it.

Inheritance and conflict rules:

- `passive`, `ebgp_multihop`, and `add_paths_receive`: omitting any of these on a static peer inherits from the peer group. Writing an explicit `false` or `0` in YAML or over the API overrides the group setting. In `state.json`, `runtime_bgp_peers` records `passive_set`, `ebgp_multihop_set`, and `add_paths_receive_set` to preserve explicit overrides across restarts.
- Timers (`hold_time_sec`, `keepalive_sec`, `connect_retry_sec`): omitting `hold_time_sec` (or setting `0`) on a member inherits the group timer, and `keepalive_sec` cannot be set alone in that case. A non-zero `hold_time_sec` on the member allows an explicit `keepalive_sec` (or defaults to `hold / 3`).
- Authentication (`auth`): omitting `auth` or setting `mode: none` on a member inherits the group's authentication rather than disabling it. When both member and group configure auth, different modes (`md5` vs `tcp_ao`) conflict. A `tcp_ao` member with `tcp_ao_send_id: 0` also conflicts with a group whose `tcp_ao_send_id` is non-zero.
- `description`: stored only on the peer group itself (visible in `PeerGroupList` / `--json`) and never copied to member peers, so editing a group description does not reset member sessions.
- Inline policies: `import_policies`, `export_policies`, `default_import_action`, and `default_export_action` apply to all members (including dynamic neighbors). A per-peer `policy_assignment` for the same neighbor and direction replaces the group's policy list entirely for that direction. Leaving both the policy list and default action empty installs no group assignment (falling back to `global`), whereas a non-empty policy list with no default action accepts unmatched routes.

```yaml
bgp:
  peer_groups:
    - name: spine-rr
      peer_asn: 65000
      local_address: "2001:db8:ffff::1"
      hold_time_sec: 90
      keepalive_sec: 30
      connect_retry_sec: 5
      families: [vpnv4, vpnv6, evpn]
      add_paths_receive: true
      import_policies: [rr-in]
      default_import_action: reject
      bfd:
        enabled: true
        min_tx_ms: 300
        min_rx_ms: 300
        multiplier: 3
        multihop: true
  peers:
    - neighbor: "2001:db8:ffff::10"
      peer_group: spine-rr
      description: "rr-1"
    - neighbor: "2001:db8:ffff::11"
      peer_group: spine-rr
      description: "rr-2"
      passive: true
```

Creating, listing, and deleting a runtime peer group via the CLI:

```bash
vinbero bgp peer-group put \
  --name leaves \
  --peer-asn 65100 \
  --families ipv4_unicast,ipv6_unicast \
  --import-policies allow-leaf \
  --default-import-action reject

vinbero bgp peer-group list
vinbero bgp peer-group delete --name leaves
```

### Numbered and unnumbered (RFC 5549 / RFC 8950) peers

Numbered peers identify their neighbor by unicast IP (`--neighbor`). For point-to-point IPv6 link-local links, configure an unnumbered peer with `--interface <ifname>` (`neighbor_interface` in YAML). Leaving `peer_asn` unset or `0` lets the session learn the remote ASN from the peer's BGP OPEN message.

Key behaviors for unnumbered peering:

- Link-local neighbour discovery and priming: GoBGP resolves the peer address from the Linux IPv6 neighbour table on that interface. On fresh point-to-point links (such as a newly created `veth` pair) whose neighbour cache is still empty, Vinbero sends a best-effort ICMPv6 Echo Request to `ff02::1` to prime the kernel IPv6 neighbour cache and retries briefly (up to 500 ms) during `AddPeer`.
- Default families and RFC 8950 Extended Next Hop: if both the unnumbered peer and its peer group leave `families` empty, Vinbero negotiates both `ipv4_unicast` and `ipv6_unicast`, carrying IPv4 routes over the IPv6 link-local next hop (RFC 5549 / RFC 8950). When a session reaches `established` for `vpnv4` (over any transport) or `ipv4_unicast` over IPv6 and the peer did not advertise Extended Next Hop Encoding (capability 5), `vinberod` logs a warning because RFC 8950 Section 4 forbids advertising IPv4 routes with an IPv6 next hop to that peer (for example, FRR requires `neighbor <peer> capability extended-nexthop`).
- Pending state and retry backoff: if the interface is missing or down, lacks a local link-local IPv6 address, or has no link-local neighbour entry yet, the peer enters `pending` rather than blocking startup or `PeerAdd` and retries every 500 ms in the background. If the interface has two or more non-FAILED link-local neighbour entries (violating the point-to-point constraint), runtime `vinbero bgp peer add` rejects it immediately, while startup restoration (`AddBootPeer`) queues it as `pending` so one interface does not block daemon boot. Lasting errors (multiple neighbours, unreadable MD5 secret, missing TCP-AO keychain or `send_id`) double the retry interval from 500 ms up to 30 s.
- Clearing stale entries and forcing immediate retry: pending unnumbered peers appear below the `vinbero bgp peer list` / `get` table as `pending <interface>: <reason>`. After removing a stale neighbour entry with `ip -6 neigh flush dev <interface>`, run `vinbero bgp peer reset --interface <interface>` (hard reset) to retry immediately without waiting for backoff.
- Protecting live sessions during updates: when an added unnumbered peer or its peer group is updated while the link is down or has lost carrier, Vinbero demotes the peer to `pending` so the change succeeds and re-adds it when the link recovers. If the session is `established` and the link is up with carrier while only the kernel neighbour entry is momentarily missing, Vinbero leaves the session intact and returns an error so you can retry after the next KEEPALIVE repopulates the neighbour cache.

```bash
# Add an unnumbered peer inheriting settings from a peer group
vinbero bgp peer add \
  --interface eth1 \
  --peer-group leaves \
  --description "uplink-leaf-1"

# Inspect, trigger immediate retry (hard reset), or delete using the --interface alias
vinbero bgp peer get --interface eth1
vinbero bgp peer reset --interface eth1 --direction hard
vinbero bgp peer delete --interface eth1
```

### Dynamic neighbor CIDR ranges and safety guards

To accept inbound BGP sessions from a CIDR block without listing each neighbor individually, configure `bgp.dynamic_neighbors[]` or run `vinbero bgp dynamic-neighbor`. Because dynamic neighbors are always inbound (passive), `bgp.global.listen_port` must be set to an active TCP port such as `179`.

- Prefix validation: specify an IPv4 or IPv6 CIDR (canonicalized by masking). IPv4-mapped IPv6 prefixes and duplicate masked prefixes are rejected.
- Admission cap (`--max-dynamic-peers` / `max_dynamic_peers`): bounds concurrent dynamic sessions per range. `0` or omitted defaults to `64`, with a hard ceiling of `4096`. Overlapping ranges under the same peer group match by longest prefix. Once a range reaches its cap, excess peers transitioning to `OPENSENT` or beyond are disconnected asynchronously by the eviction worker via `DeletePeer` (concurrent connection bursts can briefly exceed the cap until eviction runs). Failed handshakes that drop below `OPENSENT` (`idle`, `connect`, or `active`) are also evicted as ghost peers, while sessions retaining RFC 4724 / RFC 9494 Graceful Restart helper state (`PeerRestarting` or active LLGR) are preserved.
- Open-import safety guard (`--allow-open-import` / `allow_open_import`): to guard against unconstrained route floods, the target peer group must have import protection (at least one entry in `import_policies`, or `default_import_action: reject`), unless `--allow-open-import` (`allow_open_import: true` in YAML) is set explicitly. Updating a peer group to remove import protection while an attached dynamic range does not allow open import is also rejected.
- TCP-AO restriction and auth lock: peer groups using `auth.mode: tcp_ao` cannot back dynamic neighbor ranges (TCP-MD5 is supported). Changing a peer group's auth configuration while dynamic ranges are attached is refused; delete the attached ranges first.
- Immediate disconnect on range removal and per-peer policy re-application: `vinbero bgp dynamic-neighbor delete` immediately disconnects live dynamic sessions admitted through that range. If a per-neighbor `policy_assignment` exists for a dynamic peer's IP address, the policy worker reapplies that override on connection or reconnection and triggers a `soft-both` reset.

```yaml
bgp:
  global:
    local_asn: 65000
    router_id: "198.51.100.1"
    listen_port: 179
  dynamic_neighbors:
    - prefix: "2001:db8:100::/48"
      peer_group: leaves
      max_dynamic_peers: 128
```

```bash
# Add a dynamic neighbor range bound to an import-protected peer group
vinbero bgp dynamic-neighbor add \
  --prefix 10.10.0.0/24 \
  --peer-group leaves \
  --max-dynamic-peers 32

# Explicitly opt in to open import on an unfiltered lab peer group
vinbero bgp dynamic-neighbor add \
  --prefix 10.20.0.0/24 \
  --peer-group lab-open \
  --allow-open-import

# List and delete dynamic neighbor ranges
vinbero bgp dynamic-neighbor list
vinbero bgp dynamic-neighbor delete --prefix 10.10.0.0/24 --peer-group leaves
```

### Session control, RFC 8203 shutdown communication, and soft reset

Choose transport and session options according to your topology:

- Passive mode (`passive: true` / `--passive`): listen only without dialing out. Enable passive mode on exactly one side of each iBGP full-mesh pair to avoid TCP connection-collision flaps. Under Graceful Restart, `vinberod` logs a startup warning for passive peers because some helpers wait for the restarting peer to initiate reconnection.
- eBGP multihop (`ebgp_multihop` / `--ebgp-multihop`): sets the IP TTL bound (`1..255`) for non-directly-connected eBGP sessions (such as loopback peering). `0` keeps single-hop TTL 1.
- ADD-PATH receive (`add_paths_receive: true` / `--add-paths-receive`): negotiates RFC 7911 ADD-PATH receive on every configured address family so route reflectors can deliver multiple paths per prefix for ECMP. ADD-PATH send remains disabled because Vinbero originates one path per NLRI.
- Timer negotiation: the effective Hold Time is the smaller of both sides' OPEN values, and a negotiated Hold Time of `0` disables periodic KEEPALIVEs. When the peer offers a shorter Hold Time, KEEPALIVEs run at one third of that shorter interval.

Live sessions are controlled with `disable`, `enable`, and `reset`. Both `disable` and hard `reset` accept `--communication` to carry an RFC 8203 shutdown communication string inside the BGP Cease NOTIFICATION message.

```bash
# Administratively disable a peer with an RFC 8203 shutdown communication
vinbero bgp peer disable \
  --neighbor 2001:db8::2 \
  --communication "planned maintenance #42"

# Re-enable the peer
vinbero bgp peer enable --neighbor 2001:db8::2

# Hard reset with an RFC 8203 message
vinbero bgp peer reset \
  --neighbor 2001:db8::2 \
  --direction hard \
  --communication "re-negotiating capabilities"

# Re-evaluate routes without tearing down TCP (soft-in / soft-out / soft-both)
vinbero bgp peer reset --neighbor 2001:db8::2 --direction soft-in
vinbero bgp peer reset --neighbor 2001:db8::2 --direction soft-out
vinbero bgp peer reset --neighbor 2001:db8::2 --direction soft-both
```

`vinbero bgp peer update` supports coordinated inbound soft resets through `--do-soft-reset-in` and the response field `needs_soft_reset_in`:

- Without `--do-soft-reset-in`: GoBGP reports `needs_soft_reset_in=true` if the peer's policy changed relative to its previous add or update, without running a reset automatically. Run `vinbero bgp peer reset --neighbor <peer> --direction soft-in` when ready.
- With `--do-soft-reset-in`: whenever GoBGP indicates an inbound soft reset is needed, Vinbero runs `soft-in` immediately and returns `needs_soft_reset_in=false`. If the peer update succeeded and was persisted but the soft reset failed, the update stays saved and active, and the RPC returns an error prompting you to re-run `soft-in`.
- Outbound note: `PeerUpdate` never triggers an outbound soft reset automatically. After changing an export policy (such as reassigning `peer_group`), run `vinbero bgp peer reset --neighbor <peer> --direction soft-out` manually regardless of `needs_soft_reset_in`.

## Transport authentication (TCP-MD5 and TCP-AO)

### AuthRef URIs and secret hygiene

Vinbero rejects inline raw passwords and raw master keys in YAML, CLI flags, and RPC requests, and never persists or returns secret bytes in `state.json` or RPC responses. All credentials are supplied exclusively by reference using one of two `AuthRef` URI schemes:

- `file:/abs/path`: absolute path to a secret file on the host (no NUL bytes).
- `env:VAR_NAME`: environment variable in `vinberod`'s environment (`[A-Za-z_][A-Za-z0-9_]*`).

When resolving a `file:` reference, Vinbero opens the file with `openat2` (`RESOLVE_NO_SYMLINKS`) and checks the opened descriptor with `fstat`, failing closed unless every check passes:

1. Regular file with no symbolic links anywhere in the path.
2. Zero group and other permission bits (`mode & 0o077 == 0`, such as `0600` or `0400`).
3. Owned by `root` (UID 0) or `vinberod`'s effective UID.
4. At most 4,096 bytes read; after trimming a single trailing `\r\n` or `\n`, the secret must be non-empty and at most 80 bytes (matching Linux `TCP_MD5SIG_MAXKEYLEN` and `TCP_AO_MAXKEYLEN`).

Resolved key material is held in `auth.Secret` (which always formats and marshals as `[REDACTED]`) and zeroed in place via `Zero()` immediately after handoff to GoBGP and the kernel socket. `state.json`, `vinbero --json bgp peer get`, and `vinbero bgp tcp-ao list` store and report only the `AuthRef` URI.

### Comparing TCP-MD5 and TCP-AO and kernel requirements

Before enabling TCP-MD5 or TCP-AO at startup preflight or over RPC, Vinbero probes the running kernel directly and fails closed with `FailedPrecondition` if unsupported, rather than letting GoBGP silently ignore listener socket errors.

| Aspect | TCP-MD5 (`mode: md5`) | TCP-AO (`mode: tcp_ao`) |
|---|---|---|
| Specification | RFC 2385 | RFC 5925 / RFC 5926 |
| Kernel probe | `setsockopt(TCP_MD5SIG_EXT)` | `setsockopt(TCP_AO_ADD_KEY)` (Linux 6.7+, requires `CONFIG_TCP_AO`) |
| MAC algorithms | MD5 only | `hmac-sha-1-96`, `aes-128-cmac-96`, `hmac-sha-256-96`, `hmac-sha-256-128` |
| Key management | Single `md5_password_ref` per peer or peer group | Named `tcp_ao_keychain` holding multiple keys (`send_id` / `receive_id`) |
| Hitless key rotation | Not supported (single key usually drops the session on rollover) | Supported (add new key -> switch `tcp_ao_send_id` -> retire old key) |
| Dynamic neighbors | Supported | Not supported (dynamic ranges cannot bind to a TCP-AO peer group) |

Each auth mode accepts only its own fields: `none` forbids both `md5_password_ref` and `tcp_ao_keychain`; `md5` accepts only `md5_password_ref`; `tcp_ao` requires `tcp_ao_keychain` and takes `tcp_ao_send_id` (`0..255`, default `0`). A non-zero `tcp_ao_send_id` with `none` or `md5` logs a warning and is ignored. For `tcp_ao`, the peer or group's `tcp_ao_send_id` (including the default `0`) must exist as a `send_id` in the referenced keychain.

```yaml
bgp:
  tcp_ao_keychains:
    - name: core-ao
      keys:
        - send_id: 1
          receive_id: 1
          algorithm: hmac-sha-256-96
          master_key_ref: "file:/etc/vinbero/secrets/ao-key1"
          exclude_tcp_options: false
  peers:
    - neighbor: "2001:db8::2"
      peer_asn: 65002
      auth:
        mode: md5
        md5_password_ref: "file:/etc/vinbero/secrets/md5-rr1"
    - neighbor: "2001:db8::3"
      peer_asn: 65003
      auth:
        mode: tcp_ao
        tcp_ao_keychain: core-ao
        tcp_ao_send_id: 1
```

### Managing TCP-AO keychains and hitless key rotation

Manage runtime TCP-AO keychains with `vinbero bgp tcp-ao`. Each repeatable `--key` flag uses the syntax `send_id:recv_id:algorithm:master_key_ref[:true|false]` (a trailing `:true` sets `exclude_tcp_options: true`). Within a keychain, every `send_id` (`0..255`) must be unique and every `receive_id` (`0..255`) must be unique.

Safety guards prevent broken key references: `TcpAoKeychainPut` returns `FailedPrecondition` if an update would drop a `send_id` still used by any config or runtime peer or peer group (including a pending peer), and `TcpAoKeychainDelete` refuses to delete any keychain still referenced by a peer or peer group.

When updating an existing keychain via `vinbero bgp tcp-ao put`, Vinbero diffs keys against in-memory SHA-256 digests and calls GoBGP's `UpdateTcpAoKeychain` (`AddKeys` / `DeleteKeys`) in place without dropping live TCP sessions. This enables hitless key rotation from key 1 to key 2 with zero session flaps:

```mermaid
sequenceDiagram
    participant L as Local PE (vinberod)
    participant R as Remote PE
    Note over L,R: Established session (send_id=1, key 1 active)
    L->>L: 1. tcp-ao put (install key 1 and key 2 together)
    R->>R: 1. Add key 2 on remote peer for RX
    Note over L,R: Both ends accept key 1 and key 2
    L->>L: 2. peer update --tcp-ao-send-id 2
    R->>R: 2. Switch remote peer TX key to 2
    L->>R: BGP KEEPALIVE / UPDATE signed with key 2
    R->>L: BGP KEEPALIVE / UPDATE signed with key 2
    L->>L: 3. tcp-ao put (keep key 2 only, retire key 1)
    R->>R: 3. Retire key 1 on remote peer
```

CLI commands for the rotation workflow:

```bash
# 0. Stage the new secret file with 0600 permissions (identical content on both peers)
install -m 0600 -o root /dev/null /etc/vinbero/secrets/ao-key2
printf '%s\n' 'new-strong-master-key-2' > /etc/vinbero/secrets/ao-key2

# 1. Add key 2 alongside key 1 on both peers
vinbero bgp tcp-ao put \
  --name core-ao \
  --key 1:1:hmac-sha-256-96:file:/etc/vinbero/secrets/ao-key1 \
  --key 2:2:hmac-sha-256-96:file:/etc/vinbero/secrets/ao-key2

# 2. Switch active TX key to send_id 2 (in-place update, session stays up)
vinbero bgp peer update \
  --neighbor 2001:db8::3 \
  --tcp-ao-send-id 2

# 3. Verify both sides stay established with unchanged flops and send_id=2
vinbero --json bgp peer get --neighbor 2001:db8::3

# 4. Once no peer or peer group uses send_id 1, retire key 1 from the keychain
vinbero bgp tcp-ao put \
  --name core-ao \
  --key 2:2:hmac-sha-256-96:file:/etc/vinbero/secrets/ao-key2

# List keychains and delete an unused runtime keychain
vinbero bgp tcp-ao list
vinbero bgp tcp-ao delete --name unused-ao
```

## Fast failure detection with built-in BFD

### Configuring single-hop (RFC 5881) and multihop (RFC 5883) BFD

Vinbero runs BFD inside GoBGP with no external BFD daemon required. It supports both single-hop BFD (RFC 5881, UDP port 3784) for directly connected peers and multihop BFD (RFC 5883, UDP port 4784) for loopback iBGP or multihop eBGP peers.

| YAML field | CLI flag | Default | Range and inheritance |
|---|---|---|---|
| `bfd.enabled` | `--bfd` | `false` | Enables BFD on the session; range checks apply only when `true` |
| `bfd.min_tx_ms` | `--bfd-min-tx-ms` | `0` (group value or `1000`) | Desired minimum TX interval in milliseconds (`0..4294967`) |
| `bfd.min_rx_ms` | `--bfd-min-rx-ms` | `0` (group value or `1000`) | Required minimum RX interval in milliseconds (`0..4294967`) |
| `bfd.multiplier` | `--bfd-multiplier` | `0` (group value or `3`) | Detection multiplier (`0..255`) |
| `bfd.multihop` | `--bfd-multihop` | `false` | `true` selects RFC 5883 multihop BFD (UDP 4784); `false` inherits `true` from a peer group |

Intervals are passed to GoBGP in microseconds (`ms * 1000`), giving a maximum of `4,294,967` ms (`uint32` max / 1000). A peer in a BFD-enabled peer group inherits the group's BFD settings when `bfd` is omitted. When `bfd.enabled: true` is set on the peer itself, any `0` value for `min_tx_ms`, `min_rx_ms`, or `multiplier` inherits the peer group's non-zero value first and otherwise defaults to GoBGP's defaults (`1000 ms`, `1000 ms`, multiplier `3`).

```yaml
bgp:
  peers:
    - neighbor: "10.200.1.2"
      peer_asn: 65002
      bfd:
        enabled: true
        min_tx_ms: 100
        min_rx_ms: 100
        multiplier: 3
        multihop: false
    - neighbor: "2001:db8:ffff::10"
      peer_asn: 65000
      local_address: "2001:db8:ffff::1"
      bfd:
        enabled: true
        min_tx_ms: 300
        min_rx_ms: 300
        multiplier: 3
        multihop: true
```

Adding and tuning BFD peers from the CLI:

```bash
# Add a peer with single-hop BFD (100 ms x 3 = 300 ms detection)
vinbero bgp peer add \
  --neighbor 10.200.1.2 \
  --peer-asn 65002 \
  --local-address 10.200.1.1 \
  --families ipv4_unicast \
  --bfd \
  --bfd-min-tx-ms 100 \
  --bfd-min-rx-ms 100 \
  --bfd-multiplier 3

# Update only the BFD timers on a peer that already has BFD enabled (in-place)
vinbero bgp peer update \
  --neighbor 10.200.1.2 \
  --bfd-min-tx-ms 200 \
  --bfd-min-rx-ms 200

# Enable multihop BFD on an existing peer
vinbero bgp peer update \
  --neighbor 2001:db8:ffff::10 \
  --bfd \
  --bfd-multihop \
  --bfd-min-tx-ms 300 \
  --bfd-min-rx-ms 300 \
  --bfd-multiplier 3
```

### Fast peer teardown and status inspection

Relying solely on BGP's default 90-second Hold Time leaves silent link or intermediate-hop failures undetected for up to 90 seconds. With built-in BFD enabled, failure detection completes in roughly `max(local_min_rx_ms, remote_min_tx_ms) * multiplier` (for example `100 ms * 3 = 300 ms`), immediately tearing down the BGP session so routes are withdrawn and forwarding converges rapidly.

Inspect live BFD sessions with:

```bash
# Show all BFD peer sessions (vinbero bgp bfd prints the same table)
vinbero bgp bfd status

# JSON output including remote_diagnostic, last_failure_time, and remote_min_rx_usec
vinbero --json bgp bfd status

# Also visible in the BFD column of peer list
vinbero bgp peer list
```

`vinbero bgp bfd status` prints `NEIGHBOR`, `STATE`, `REMOTE_STATE`, `LOCAL_DIAG`, `TRANSITIONS`, `LOCAL_DISC`, and `REMOTE_DISC`. When Prometheus metrics are enabled, `vinbero_bgp_bfd_session_up` and `vinbero_bgp_bfd_session_state_info` expose BFD health alongside `vinbero_bgp_peer_established`, `vinbero_bgp_peer_state_info`, and `vinbero_bgp_peer_received_paths`; see [observability.md](observability.md).

## Declarative BGP route policies

Vinbero models BGP route policies in three layers: named `defined_sets`, ordered-statement `policies`, and `policy_assignments` (plus inline policies on `peer_groups[]`). Identifiers for defined sets, policies, and statements must be 1..128 bytes with no `/`, whitespace, or control characters (`/` is reserved because GoBGP namespaces statements internally as `<policy_name>/<stmt_name>`).

### The six defined-set types

Declare reusable match sets under `bgp.defined_sets[]` or manage them with `vinbero bgp policy defined-set`. Every set must contain at least one entry, and `(type, name)` pairs must be unique. The CLI `--type` flag accepts both underscore and hyphen spellings (such as `as_path` or `as-path`).

| `type` | YAML field | CLI flag | Entry syntax and validation rules |
|---|---|---|---|
| `prefix` | `prefixes[]` | `--prefix` | `CIDR` or `CIDR:min..max`. One address family per set (no IPv4/IPv6 mix); IPv4-mapped IPv6 refused. For prefix length `P`, requires `P <= min <= max <= 32` (`128` for IPv6). Omitting both gives `min=max=P`; omitting `min` gives `P`; omitting `max` gives `32` or `128` |
| `neighbor` | `list[]` | `--entry` | IP address (normalized to `/32` or `/128`) or CIDR prefix. Link-local IPv6 entries may include an interface zone (such as `fe80::1%eth0` or `fe80::%eth0/64`) for unnumbered peers |
| `as_path` | `list[]` | `--entry` | Regular expression where `_` expands to `(^|[,{}() ]|$)`. CLI `--entry` does not split on commas, so regex quantifiers like `_6500[0-9]{1,2}_` are passed verbatim |
| `community` | `list[]` | `--entry` | `ASN:local`, `uint32`, well-known names (`no-export`, `no-advertise`, `no-export-subconfed`, `no-peer`, `blackhole`, `internet`, `planned-shut`, `accept-own`, `llgr-stale`, `no-llgr`, `route-filter-*`), or regular expressions |
| `ext_community` | `list[]` | `--entry` | Exact value or regex prefixed with `rt:`, `soo:`, `encap:`, or `lb:`. Matches transitive extended communities only. Valid single RT / SoO values are anchored and dot-escaped so decimal (`rt:70000:100`) and dotted (`rt:1.4464:100`) 4-octet AS forms match identically; unmatchable non-dotted forms are rejected by the API |
| `large_community` | `list[]` | `--entry` | Exact `global:local1:local2` (three `uint32` fields) or regular expressions |

For full details on 4-octet AS RD / RT formatting and non-transitive extended community behavior, see [srv6_bgp.md](srv6_bgp.md).

Deleting a defined set referenced by any policy returns `FailedPrecondition`. Updating a referenced defined set via `put` atomically rebuilds GoBGP's policy references with `SetPolicies` without dropping any BGP session.

```bash
# 1. Prefix set (CIDR and mask length range)
vinbero bgp policy defined-set put \
  --type prefix --name customer-v4 \
  --prefix 10.0.0.0/8:16..24 \
  --prefix 192.0.2.0/24

# 2. Neighbor set (unicast IP, CIDR, and zoned link-local)
vinbero bgp policy defined-set put \
  --type neighbor --name uplink-peers \
  --entry 2001:db8::2 \
  --entry fe80::%eth1/64

# 3. AS-path set (comma regex quantifiers preserved verbatim)
vinbero bgp policy defined-set put \
  --type as_path --name transit-as \
  --entry '_6500[0-9]{1,2}_'

# 4. community set
vinbero bgp policy defined-set put \
  --type community --name scrub-tags \
  --entry '65001:100' \
  --entry no-export

# 5. ext_community set
vinbero bgp policy defined-set put \
  --type ext_community --name tenant-rts \
  --entry 'rt:65000:100' \
  --entry 'rt:70000:200'

# 6. large_community set
vinbero bgp policy defined-set put \
  --type large_community --name region-lc \
  --entry '65000:1:100'

# List (optionally filtered by --type) and delete
vinbero bgp policy defined-set list --type prefix
vinbero bgp policy defined-set delete --type prefix --name customer-v4
```

### Policy statement conditions, actions, and evaluation order

A route policy contains an ordered list of named statements. All conditions specified on a statement are ANDed together; empty `conditions` match every route.

| Condition (`conditions`) | CLI flag | Values and constraints |
|---|---|---|
| `prefix_set` | `--prefix-set` / `--prefix-option` | `option` is `any` (default) or `invert` (`all` is disallowed) |
| `neighbor_set` | `--neighbor-set` / `--neighbor-option` | `option` is `any` (default) or `invert` (`all` is disallowed) |
| `as_path_set` | `--as-path-set` / `--as-path-option` | `option` is `any`, `all`, or `invert` |
| `community_set` | `--community-set` / `--community-option` | `option` is `any`, `all`, or `invert` |
| `ext_community_set` | `--ext-community-set` / `--ext-community-option` | `option` is `any`, `all`, or `invert` |
| `large_community_set` | `--large-community-set` / `--large-community-option` | `option` is `any`, `all`, or `invert` |
| `as_path_length` | `--as-path-length` | `op` is `eq` (`=`), `ge` (`>=`), or `le` (`<=`); CLI syntax `le:5` |
| `families` | `--families` | List of BGP families (no duplicates) |

When a statement matches, its `actions` mutate the route's attributes before deciding whether evaluation stops or continues:

| Action (`actions`) | CLI flag | Values and constraints |
|---|---|---|
| `disposition` | `--disposition` | `accept`, `reject`, or omitted to continue to the next statement (shown as `continue` in `list`) |
| `local_pref` | `--local-pref` | `1..4294967295` (`0` is rejected because GoBGP silently ignores `0`) |
| `med` | `--med-op` / `--med` | `set` (`0..4294967295`) or `add` (non-zero delta within `-4294967295..4294967295`) |
| `as_prepend` | `--as-prepend-asn` / `--as-prepend-repeat` | `repeat` is `1..32`; `asn: 0` prepends the leftmost ASN already in `AS_PATH` (`use_left_most`) |
| `community` | `--community-op` / `--community-values` | `add`, `remove`, or `replace` (non-empty values); `add` / `replace` take exact values, `remove` accepts regex |
| `ext_community` | `--ext-community-op` / `--ext-community-values` | `add`, `remove`, or `replace`; `add` / `replace` accept `rt:`, `soo:`, `encap:`, `lb:`, or `valid` / `not-found` / `invalid` |
| `large_community` | `--large-community-op` / `--large-community-values` | `add`, `remove`, or `replace`; `add` / `replace` take `global:local1:local2`, `remove` accepts regex |
| `next_hop` | `--next-hop` | `self` or an unzoned unicast IP address |

Statements evaluate sequentially from first to last. On a match, an `accept` or `reject` disposition ends evaluation immediately. Leaving `disposition` omitted (next / `continue` semantics) retains all attribute modifications and proceeds to the next statement (and then the next policy in the assignment). If no statement decides the route, the assignment's `default_action` applies.

```mermaid
flowchart TD
    R["Candidate route (import or export)"] --> P1{"Per-neighbor assignment exists?"}
    P1 -->|yes| L1["Apply per-neighbor policy list"]
    P1 -->|no| P2{"Peer group has policy or default?"}
    P2 -->|yes| L2["Apply peer-group policy list"]
    P2 -->|no| L3["Apply global assignment"]
    L1 --> EV["Evaluate statements in order"]
    L2 --> EV
    L3 --> EV
    EV --> M{"Conditions match?"}
    M -->|no| NXT["Advance to next statement or policy"]
    M -->|yes| ACT["Apply attribute actions (LP / MED / AS prepend / community / next-hop)"]
    ACT --> DISP{"Disposition set?"}
    DISP -->|accept| ACC["Accept route (done)"]
    DISP -->|reject| REJ["Reject route (done)"]
    DISP -->|omitted next| NXT
    NXT --> END{"More statements or policies?"}
    END -->|yes| EV
    END -->|no| DEF["Decide via assignment default_action"]
```

Create multi-statement policies from a YAML or JSON file using `--from-file` (decoded strictly with `KnownFields(true)`; passing `--name` overrides the `name` field in the file), or create single-statement policies directly with CLI flags.

```yaml
# /etc/vinbero/policies/inbound-peer.yaml
name: inbound-peer
statements:
  - name: "10-tag-and-continue"
    conditions:
      community_set:
        name: scrub-tags
        option: any
    actions:
      local_pref: 250
      community:
        op: add
        values: ["65000:999"]
  - name: "20-accept-customer"
    conditions:
      prefix_set:
        name: customer-v4
        option: any
      families: [ipv4_unicast]
    actions:
      disposition: accept
  - name: "30-reject-other"
    actions:
      disposition: reject
```

```bash
# Create or replace a multi-statement policy from YAML or JSON
vinbero bgp policy put --from-file /etc/vinbero/policies/inbound-peer.yaml

# Create or replace a single-statement policy using CLI flags
vinbero bgp policy put \
  --name export-prepend \
  --statement 10 \
  --prefix-set customer-v4 \
  --as-path-length le:5 \
  --families ipv4_unicast,vpnv4 \
  --as-prepend-asn 65000 \
  --as-prepend-repeat 2 \
  --med-op set --med 50 \
  --next-hop self \
  --disposition accept

# List and delete policies (deletion fails if referenced by an assignment or peer group)
vinbero bgp policy list
vinbero bgp policy delete --name export-prepend
```

### Policy assignment scopes, precedence, and soft reset

Policy assignments operate at three scopes, with precedence ordered as per-neighbor assignment > peer-group inline policy > `global` assignment:

- Per-neighbor (`target: <unicast IP>`): replaces the peer group's entire policy list for that neighbor and direction (`import` or `export`). Repeat any group policies you want to keep. Zoned link-local addresses (`%eth0`) are rejected. Assignments may be pre-staged before `PeerAdd` or before a dynamic neighbor connects. Deleting a per-neighbor assignment automatically restores the peer group's policy for that direction if the peer belongs to a group that defines one.
- Peer group (`import_policies`, `export_policies`, `default_import_action`, `default_export_action`): applies to every static and dynamic member without a per-neighbor override in that direction.
- Global (`target: global`): fallback whenever neither a per-neighbor nor a peer-group assignment exists for that direction. Deleting the `global` assignment resets GoBGP's global default to `accept` rather than leaving it in a drop-all state.

Passing `--soft-reset` to `vinbero bgp policy assign set` or `delete` triggers an immediate soft reset in the assigned direction (`soft-in` for `import`, `soft-out` for `export`) so existing routes are re-evaluated without dropping sessions. If the assignment change succeeds and persists but the soft reset fails (for example if a dynamic neighbor disconnected mid-call), the assignment remains active and saved while the RPC returns the reset error; re-run `vinbero bgp peer reset --direction soft-in` (or `soft-out`) on the affected peers.

```bash
# Assign an import policy to one neighbor and immediately run soft-in
vinbero bgp policy assign set \
  --target 2001:db8::2 \
  --direction import \
  --policy inbound-peer \
  --default-action reject \
  --soft-reset

# Assign a global export policy
vinbero bgp policy assign set \
  --target global \
  --direction export \
  --policy export-prepend \
  --default-action accept \
  --soft-reset

# List and delete assignments
vinbero bgp policy assign list
vinbero bgp policy assign delete \
  --target 2001:db8::2 \
  --direction import \
  --soft-reset
```

Declaring defined sets, policies, and assignments together in `vinbero.yml` validates the full dependency DAG at config load time (rejecting unknown set or policy references and duplicate names):

```yaml
bgp:
  defined_sets:
    - type: prefix
      name: customer-v4
      prefixes:
        - cidr: "10.0.0.0/8"
          mask_length_min: 16
          mask_length_max: 24
    - type: ext_community
      name: tenant-rts
      list:
        - "rt:65000:100"
  policies:
    - name: allow-customer
      statements:
        - name: "10-mark-lp"
          conditions:
            ext_community_set:
              name: tenant-rts
              option: any
          actions:
            local_pref: 200
        - name: "20-accept-v4"
          conditions:
            prefix_set:
              name: customer-v4
              option: any
            families: [ipv4_unicast]
          actions:
            disposition: accept
  policy_assignments:
    - target: "192.0.2.2"
      direction: import
      policies: [allow-customer]
      default_action: reject
```

## Persistence, restarts, and pending-record recovery

Runtime BGP objects created through the CLI or RPC are saved in `settings.state_path` (default `/var/lib/vinbero/state.json`) regardless of `settings.pin_maps.enabled`, under the following keys:

- `runtime_bgp_peers`, `runtime_bgp_peer_groups`, `runtime_bgp_dynamic_neighbors`
- `runtime_tcp_ao_keychains`
- `runtime_bgp_defined_sets`, `runtime_bgp_policies`, `runtime_bgp_policy_assignments`

Authentication entries persist only `AuthRef` URIs and never raw secrets. Starting `vinberod` without `--bgp-enabled` leaves these fields untouched.

If a saved runtime record references a dependency that is absent on a subsequent startup (such as a removed opaque family, missing TCP-AO keychain or `send_id`, missing peer group, defined set, or policy), `vinberod` keeps the record in `state.json` and marks it `pending` with a warning rather than aborting boot, while failing closed:

- Pending peers: GoBGP installs an administratively down hold neighbor at the peer's address so no dynamic neighbor range can claim it.
- Pending policy assignments: block all traffic even when their saved `default_action` is `accept`. A pending assignment on a peer address holds that address administratively down (blocking peer add, update, delete, enable, disable, and reset), whereas a pending `global` or link-local assignment installs a reject-all replacement in that direction.
- Waiting dynamic neighbor ranges: any config or runtime dynamic neighbor range covering a pending range or an address whose hold neighbor could not be added waits rather than admitting peers that should remain closed.

Restore the missing policy or peer group in `vinbero.yml` or over the API and restart `vinberod` to activate pending records automatically. For full recovery steps (including safely replacing a pending peer covered by dynamic ranges) and downgrade compatibility notes, see [persistence.md](persistence.md).

## Related documents

- [srv6_bgp.md](srv6_bgp.md): SRv6 services over BGP (L3VPN, EVPN, SR Policy, MUP) and RD / RT / extended community rules
- [configuration.md](configuration.md): complete `bgp.*` schema reference for `vinbero.yml`
- [cli.md](cli.md): complete `vinbero` CLI command tree and global flags
- [persistence.md](persistence.md): `state.json` restoration order, pending-record recovery procedures, and Graceful Restart interaction
- [observability.md](observability.md): Prometheus metrics and logging for BGP peers, BFD sessions, and route counts
