# API usage sequences

The examples show one item at a time and abbreviate enum names. In a JSON request, use the full enum name, for example `SRV6_LOCAL_ACTION_END_DT2` for End.DT2, `SRV6_LOCAL_FLAVOR_PSP` for PSP, and `SRV6_HEADEND_BEHAVIOR_H_ENCAPS` for H.Encaps.
For each RPC below, send an array in the indicated request field, even for a single item.
Check the result and any item errors before setting up the next resource.

Connect ignores unknown JSON fields and unknown enum names without reporting an error. With `"flavor":"PSP"`, `SidFunctionCreate` succeeds but creates the SID without PSP.
For example, a `VrfCreate` item with `"member":"eth0"` can succeed without adding the port. Use `"members":["eth0"]`.

| RPC | Request field | Result fields |
|---|---|---|
| `SidFunctionCreate` | `sid_functions` | `created`, `errors` |
| `VrfCreate` | `vrfs` | `created`, `errors` |
| `LocatorCreate` | `locators` | `created`, `errors` |
| `Headendv4Create` | `headendv4s` | `created`, `errors` |
| `Headendv6Create` | `headendv6s` | `created`, `errors` |
| `HeadendL2Create` | `headend_l2s` | `created`, `errors` |
| `BdPeerCreate` | `peers` | `created`, `errors` |
| `VlanTableCreate` | `entries` | `created`, `errors` |
| `VrfBgpBind` | `bindings` | `bound`, `errors` |
| `BgpAdvertiseVpn` | `routes` | `advertised`, `errors` |
| `SrPolicyCreate` | `policies` | `errors` |
| `BgpAdvertiseSrPolicy` | `policies` | `advertised`, `errors` |

## Contents

- [L2VPN (P2MP) setup](#l2vpn-p2mp-setup)
- [L2VPN (P2P) setup](#l2vpn-p2p-setup)
- [L3VPN setup](#l3vpn-setup)
- [BGP L3VPN (VPNv4/VPNv6) setup](#bgp-l3vpn-vpnv4vpnv6-setup)
- [SR Policy (color steering)](#sr-policy-color-steering)
- [L3VPN + SR Policy (BGP-learned)](#l3vpn--sr-policy-bgp-learned)
- [L3 Headend (IPv4)](#l3-headend-ipv4)
- [L3 Headend (IPv6)](#l3-headend-ipv6)
- [End.DX4 / End.DX6 (L3 cross-connect)](#enddx4--enddx6-l3-cross-connect)
- [End.X (nexthop cross-connect)](#endx-nexthop-cross-connect)
- [End.B6 / End.B6.Encaps (policy binding)](#endb6--endb6encaps-policy-binding)
- [GTP-U/SRv6 integration (RFC 9433)](#gtp-usrv6-integration-rfc-9433)
- [FDB dynamic learning flow](#fdb-dynamic-learning-flow)
- [Managing static FDB entries](#managing-static-fdb-entries)
- [Plugin extensions](#plugin-extensions)
- [Observing statistics](#observing-statistics)
- [Error handling and bulk operations](#error-handling-and-bulk-operations)
- [L2 VLAN cross-connect (End.DX2V) setup](#l2-vlan-cross-connect-enddx2v-setup)
- [Deleting resources](#deleting-resources)
- [Reconcile at restart](#reconcile-at-restart)

## L2VPN (P2MP) setup

A multipoint L2VPN built on a Bridge Domain. MAC learning plus BUM flooding lets several PEs share one L2 segment.

On each router, use its column below and make the calls in order.

1. Call `VrfBridgeAttach` with `vrf_name=evi-100`. In the nested `bridge` object set `name=br100`, `bd_id=100` and `members` to a list containing the local port. Vinbero attaches the port, registers the bridge with FDBWatcher and returns the bridge ifindex in `vrf.bridge.ifindex`.
2. Register the local `trigger_prefix` with `SidFunctionCreate` using `action=End.DT2`, `bd_id=100` and `bridge_name=br100`.
3. Add the circuit with `HeadendL2Create`. Set `interface_name` to the local port, `vlan_id=100` and `bd_id=100`. Omitting `bd_id` selects a P2P circuit.
4. Add the remote PE with `BdPeerCreate`. Use `bd_id=100` and the last three rows for `src_addr`, `remote_src_addr` and `segments`.

| Setting | R1 | R3 |
|---|---|---|
| Local port (`bridge.members` and `interface_name`) | `eth0` | `eth1` |
| Local `trigger_prefix` | `fc00:1::2/128` | `fc00:3::3/128` |
| `src_addr` | `fc00:1::1` | `fc00:3::3` |
| `remote_src_addr` | `fc00:3::3` | `fc00:1::1` |
| `segments` | `fc00:2::1` → `fc00:3::3` | `fc00:2::2` → `fc00:1::2` |

A circuit with `bd_id > 0` encapsulates using the `src_addr` and `segments` of the BD peers rather than its own, and `remote_src_addr` registers the remote PE's outer source in `bd_peer_reverse_map` so End.DT2 learns MACs arriving from that PE.

Check that each list ends at the other PE's local SID. Without the SID on R1, traffic from R3 reaches `fc00:1::2` but cannot be decapsulated there.

## L2VPN (P2P) setup

With `bd_id=0`, you get a simple P2P L2VPN that uses no BD and no MAC learning. Every frame is encapsulated straight into SRv6.

On each router, call `SidFunctionCreate` with `action=End.DX2` and the `trigger_prefix` and `oif` in the second column.
The `oif` is the receiving router's output ifindex, stored in the SID's aux entry.
Then use `HeadendL2Create` with `vlan_id=0`, `bd_id=0` and the last two columns to install the untagged circuit.

| Router | `trigger_prefix` and `oif` | `interface_name` and `src_addr` | `segments` |
|---|---|---|---|
| R1 | `fc00:1::2/128`, 5 | `eth0`, `fc00:1::1` | `fc00:2::1` → `fc00:3::3` |
| R3 | `fc00:3::3/128`, 3 | `eth1`, `fc00:3::3` | `fc00:2::2` → `fc00:1::2` |

Compared with P2MP:

- No Bridge or FDBWatcher needs to be created.
- End.DX2 with a fixed OIF is used instead of End.DT2, which looks up the MAC learning table.
- No BdPeer needs to be registered because there is no BUM replication.
- `HeadendL2Create` encapsulates directly with the circuit's own `src_addr` and `segments`. Omitting `src_addr` sends from `::`.

## L3VPN setup

An L3VPN built on a VRF. Packets decapsulated by End.DT4/DT6/DT46 are forwarded through the VRF's routing table.

On R3, call `VrfCreate` with `name=vrf100`, `table_id=100`, `members=["eth0"]` and `enable_l3mdev_rule=true`.
Vinbero sets up the Linux VRF device, unreachable default and rule.
The response distinguishes the Vinbero `vrf_id` from the device's `ifindex`.

Use `SidFunctionCreate` to register `trigger_prefix=fc00:3::3/128` with `action=End.DT4` and `vrf_name=vrf100`.
Vinbero resolves the name to the device ifindex for decapsulation.

End.DT6 / End.DT46 follow the same flow; only `action` changes.

## BGP L3VPN (VPNv4/VPNv6) setup

This setup automates the L3VPN of the previous section with BGP. Vinbero has an in-process BGP speaker (gobgp), started with `--bgp-enabled`. It peers over iBGP with a remote PE, FRR in this example, and exchanges VPNv4/VPNv6 routes. Received VPN routes carry an SRv6 service SID (End.DT4/DT6), and the applier turns them into encap entries in the `headend_v4` / `headend_v6` maps. This is the SRv6 L3VPN of RFC 9252.

Routes carry an RD and route targets, and the service SID is carried with the transposition of RFC 9252 §4. Vinbero undoes the transposition when it decodes a route and encapsulates toward the full SID.

On pe-tokyo, call `LocatorCreate` with `name=LOC1`, `prefix=fd00:100::/48` and `behavior=CLASSIC`.
Set `block_len=32`, `node_len=16`, `function_len=16` and `argument_len=64`, all in bits.
Set `bgp.global.source_locator` to `LOC1` for encapsulation.

Create the `vrf-cust` device first. Then call `SidFunctionCreate` with `trigger_prefix=fd00:100:0:1::/128`, `action=End.DT4` and `vrf_name=vrf-cust`.
Use `VrfAcAdd` with `name=vrf-cust` and the CE circuit's `ac.interface_name` and `ac.vlan`.
In `VrfBgpBind` set `vrf_name=vrf-cust`. Under `families["vpnv4"]` add a `route_targets` item with `rt` matching the remote export RT and `direction=import`.
The two PEs use iBGP in AS 65100 and negotiate VPNv4 for this example.

```mermaid
sequenceDiagram
    participant T as pe-tokyo
    participant O as pe-osaka
    T->>O: OPEN
    O->>T: OPEN
    T->>O: KEEPALIVE
    O->>T: KEEPALIVE
    T->>O: VPNv4 · 10.1.0.0/24
    O->>T: VPNv4 · 10.2.0.0/24
```

Once the session is established, use `BgpAdvertiseVpn` to advertise `prefix=10.1.0.0/24`.
Set `family=vpnv4`, the route distinguisher in `rd`, the export RTs in `route_targets`, the advertising PE's IPv6 address in `next_hop` and `srv6_sid=fd00:100:0:1::`.
On receipt of `10.2.0.0/24`, the applier [writes the ECMP group before the headend entry](srv6_bgp.md#implementation-in-vinbero).
Traffic from ce-tokyo then follows the remote service SID.

With no RT configured for the family, import defaults to global VRF 0.
Once any RT is configured, even for export alone, only matching import VRFs qualify.
For IPv6, enable VPNv6 on both peers and configure the `vpnv6` family in the binding. Advertise an IPv6 prefix with `family=vpnv6` and an End.DT6 SID.

## SR Policy (color steering)

This setup forwards VPN routes carrying a color extended community (RFC 9012) over the transport segment list of an SR Policy under RFC 9256 and RFC 9830. An SR Policy is identified by `{color, endpoint}`, and candidates can come from the operator, BGP, or a [control-plane plugin](cplane-plugin.md). This section shows an operator-defined policy; the next section covers learning through BGP.

Following RFC 9252 §8 and RFC 9256 §8, XDP uses `policy_id` to look up transport SIDs and prepend them to the service SID.
Changing the transport updates the policy maps without rewriting the routes.

First establish the BGP L3VPN session from the previous section. Even for local steering, `SrPolicyCreate` requires the in-process BGP speaker (`--bgp-enabled`).
Set `color=100`, `endpoint` to pe-osaka's IPv6 loopback and `segments` to the transport SIDs.
When pe-osaka advertises `10.2.0.0/24` with that next hop and color, the applier takes a reference to the policy before adding the path.
It releases the new reference on refusal and keeps the old one until the forwarding entries that use it have been replaced.
The ECMP path carries the policy ID, as does the headend entry if this is the first path.

To advertise separately, pass `color`, `endpoint`, `segments`, `distinguisher` and `next_hop` to `BgpAdvertiseSrPolicy`.

If the SR Policy has not arrived yet or has been withdrawn, the `sr_policy_map` lookup misses and the route falls back to the bare service SID. A `policy_id` keeps a reference count of the steering routes and is reclaimed for reuse once neither references nor candidates remain.

`SrPolicyCreate` also accepts `advertise: true` to advertise the local policy as distinguisher 0 over BGP directly. For distinguisher 0 of the same `{color, endpoint}`, `SrPolicyCreate{advertise: true}` and `BgpAdvertiseSrPolicy` (including `BgpWithdrawSrPolicy`) reject each other so only one service manages the advertisement. Advertising requires `--bgp-enabled` and a valid IPv6 `bgp.global.next_hop`.

If the first advertisement fails after vinberod installs the local policy, the policy stays local and vinberod saves it without route targets.
If `SrPolicyCreate` or `SrPolicyUpdate` fails to replace or withdraw an existing advertisement, vinberod restores the previous local candidate and keeps its saved segments, preference and route targets.
A restart then advertises the previous policy to the same headends.

The first segment is the outer destination at a headend that installs the policy. If it is an unreachable address such as loopback, link-local, or multicast, the advertisement still goes out and vinberod logs a warning at most once per address. Later segments may be packed C-SID containers and are not checked this way.

> FRR 10.2, the peer used here, does not receive SR Policy (SAFI 73). Interop for `BgpAdvertiseSrPolicy` works with peers that can receive SR Policy, such as Cisco IOS XR, Nokia SR OS, GoBGP, or Vinbero.

## L3VPN + SR Policy (BGP-learned)

In this setup an external controller advertises an SR Policy over BGP (SAFI 73), and the Vinbero PE receives it (origin BGP) and steers with it. Any implementation that speaks SR Policy can be the controller; here Vinbero plays that role. This setup verifies the receive and decode path as the counterpart to the locally defined policy above.

Start vinberod with `--bgp-enabled`. Negotiate VPNv4 (VPNv6 for IPv6 routes) with FRR and `sr_policy_ipv6` (SAFI 73) with the controller.

The controller advertises a distinguisher, color 100 and the IPv6 endpoint in the SR Policy NLRI, with preference and a Type B segment list in the Tunnel Encapsulation attribute.
The FRR peer advertises `10.2.0.0/24` with color 100, its loopback as next hop and a service SID.
Both orders work. If the VPN arrives first, XDP uses the service SID alone until the [matching policy](srv6_bgp.md#policy_id-as-an-indirection) supplies the transport.

Best-path selection on receipt first prefers non-stale candidates over `LLGR_STALE` ones under RFC 9494 §4.4, and then follows RFC 9256 §2.9. Candidates are compared in this order, and the highest-priority candidate becomes active:

1. Higher Preference
2. Higher protocol-origin priority (local > BGP > PCEP > plugin)
3. Lower originator (AS number and address)
4. Higher distinguisher

Operator-defined policies (origin local) and BGP-learned policies (origin BGP) compete in the same `{color, endpoint}` table under the same rules.

## L3 Headend (IPv4)

Steers IPv4 traffic into the SRv6 backbone. IPv4 packets that match `trigger_prefix` get an SRv6 header.

Use `Headendv4Create` with `src_addr=fc00:1::1` and `segments` in the order `fc00:2::1`, `fc00:3::3`. Set `trigger_prefix` and `mode` for each item.
For `10.0.0.0/24` use H.Encaps, which includes both SIDs in the SRH.
For `10.1.0.0/24` use H.Encaps.Red, which puts the first SID only in the outer destination and omits the SRH for a single SID.
Check both modes in `Headendv4List.headendv4s`.

`mode` accepts only values that have a built-in program in the map's `PROG_ARRAY`, plus the plugin slots `16-31`. `UNSPECIFIED`, `H.Insert` on IPv4, L2 modes, and other unsupported modes are rejected at create time. Whether a plugin is registered in the slot is not checked at create time.

The following describes the default [`auto` action](configuration.md#settingsempty_plugin_slots). While a slot is empty, global-VRF packets that the kernel would forward are dropped with `SLOT_EMPTY_DROP` so they do not leave unencapsulated, whereas packets the kernel does not forward (addresses of this node or destinations with no route) go to the kernel. Packets matching a tenant-VRF entry also go to the kernel to be routed in that VRF, except IRB traffic, which is dropped with `PKT_PARSE_DROP` when the tail call fails. See [troubleshooting.md](troubleshooting.md#ingress-vrf--parsing--srh--hop-limit) for counter details.

| Service and `mode` | `segments` count | `src_addr` check |
|---|---|---|
| `Headendv4`: `H.Encaps`, `H.Encaps.Red`, `H.M.GTP4.D`<br/>`Headendv6`: `H.Encaps`, `H.Encaps.Red`, `H.M.GTP6.D` | 1 to 10 | IPv6 node unicast (IPv4, IPv4-mapped, loopback, link-local, multicast and zones are rejected; reachability is not checked), or empty / `::` (packets then leave with source `::`) |
| `Headendv6`: `H.Insert` | 1 to 9 (original DA also enters the SRH) | Not written into the packet (original source is kept); only checked to be empty or parseable as an IP address |
| `Headendv6`: `H.Insert.Red` | 1 to 10 | Same as `H.Insert` |
| `Headendv4`: `H.M.GTP4.D` (F-TEID)<br/>`Headendv6`: `H.M.GTP6.D` (F-TEID) | 0 to 10 (session supplies segments) | Not written into the packet (session supplies source); only checked to be empty or parseable as an IP address |
| Plugin slots (`16-31`, `Headendv4` / `Headendv6`) | 0 to 10 (`--segments` may be omitted) | Same as `H.Encaps` (empty and `::` are accepted) |

In `segments`, empty entries and `::` are always rejected. The first entry is the outer destination and must be an IPv6 unicast address that other nodes can reach (IPv4, IPv4-mapped, loopback, link-local, multicast and zones are rejected); the API checks its type and scope, so the operator must verify reachability. Any later entry goes only into the SRH, where RFC 9800 allows a packed REPLACE-C-SID container whose 128 bits can read as any of those ranges, so only IPv4, `::` and zones are rejected. `Get` returns the entry for the exact prefix (`NotFound` when only a wider covering prefix exists), and `Delete` returns an error starting with `not found` when no entry exists for that prefix.

Headend entries are distinguished by `{vrf_id, prefix}`. A request without `vrf_name`, List and Flush included, works on the entries of the global VRF (`vrf_id` 0), and `all_vrfs` selects every VRF. Naming a VRF selects that VRF's entries, and a VRF that does not exist is rejected without creating a new VRF. As described in [vrf.md](vrf.md#vrfs-of-headend-entries), the data plane looks up a packet in the entries of its ingress AC's VRF.

Keep the global `10.0.0.0/24` above. Once `tenant-a` exists, repeat `Headendv4Create` for that prefix with `vrf_name=tenant-a`.
Vinbero holds the VRF through the write to `headend_v4_map`. If the VRF has ID 3, the entry in `created` carries `vrf_id=3`.
If `tenant-x` is unknown, a create for that name returns an item error.
`Headendv4List` with no fields returns just the global entry for that prefix.
`all_vrfs=true` returns both and cannot be combined with `vrf_name`.
`Headendv4Delete` with `vrf_name=tenant-a` and that prefix in `trigger_prefixes` returns it in `deleted_trigger_prefixes` and leaves the global entry intact.

## L3 Headend (IPv6)

Adds SRv6 to IPv6 traffic. H.Insert inserts an SRH into the existing IPv6 header, and H.Encaps fully encapsulates the packet in an outer IPv6 header.

H.Insert and H.Insert.Red place the SRH immediately after the IPv6 header, even when the packet carries Hop-by-Hop Options. For such a packet to reach its destination, enable PSP on the last SID in the policy. PSP removes the SRH so the Hop-by-Hop Options header again follows the IPv6 header. If the SRH remains, the destination discards the packet under RFC 8200 Section 4.1 because the options follow another extension header. H.Encaps carries the original packet inside an outer IPv6 header and has no such restriction.

In `Headendv6Create` set each item's `trigger_prefix` and `mode`. Give both entries the same `segments`, `fc00:2::1` followed by `fc00:3::3`.
H.Insert for `2001:db8::/32` preserves the original source, while H.Encaps for `2001:db8:1::/48` uses `src_addr=fc00:1::1`.
`Headendv6Get` with `trigger_prefix=2001:db8::/32` returns the H.Insert entry in `headendv6`. Asking for an absent /64 under it gives `NotFound`.

## End.DX4 / End.DX6 (L3 cross-connect)

An L3 cross-connect that decapsulates SRv6 packets and forwards them directly to a specific next hop, without a VRF. `vrf_name` is not used: a SID given one is still created if it names an existing device, but it is not stored, and vinberod logs a warning when it creates such a SID. Use End.DT4 or End.DT6 to look the packet up in a VRF table.

On R3, pass the last three columns to `SidFunctionCreate` for each row.
On R1, use the RPC and `trigger_prefix` in the first column. Set `mode=H.Encaps` and `src_addr=fc00:1::1`. In `segments` put `fc00:2::1` first and the R3 SID without `/128` second.

| R1 RPC and `trigger_prefix` | R3 `trigger_prefix` | `action` | `nexthop` |
|---|---|---|---|
| `Headendv4Create` · `192.168.0.0/24` | `fc00:3::10/128` | End.DX4 | `192.0.2.1` |
| `Headendv6Create` · `2001:db8:a::/48` | `fc00:3::20/128` | End.DX6 | `fc00:34::4` |

Whereas End.DT4/DT6 route the destination in a VRF table, End.DX4/DX6 use no VRF. Under RFC 8986 Sec.4.4 and 4.5, they send the inner packet to the adjacency named by `nexthop`. End.DX4 takes an IPv4 nexthop and End.DX6 takes an IPv6 nexthop. A link-local End.DX6 nexthop names its interface, as for End.X.

Adjacency lookup works the same way as End.X's USD flavor; see [Forwarding to an adjacency](forwarding_model.md#forwarding-to-an-adjacency). An unresolved neighbour is handed to tc, while a nexthop with no route or an inner packet of the wrong IP version is dropped.

A nexthop the data plane cannot forward to is accepted with a warning in the log and not stored. This covers a link-local address without an interface, multicast, loopback, reserved addresses, and addresses of the wrong family. In those cases, as when `nexthop` is omitted or set to `::` or `0.0.0.0`, the inner packet is looked up on the ingress interface. Create rejects only values that are not valid IP addresses, or a zone or `oif` that names a missing interface or two different interfaces.

## End.X (nexthop cross-connect)

A cross-connect that forwards SRv6 packets to a specific nexthop. A flavor (PSP/USP/USD) can be applied as well.

Call `SidFunctionCreate` with `trigger_prefix=fc00:1::a/128`, `action=End.X` and `nexthop=fe80::1%eth0`.
Use the same `trigger_prefix` in `SidFunctionGet`. If eth0 has ifindex 2, `sid_function` gives `action=End.X`, `nexthop=fe80::1`, `oif=2` and the default `flavor=UNSPECIFIED`.
For PSP, register `trigger_prefix=fc00:1::b/128` with `action=End.X`, `nexthop=fc00:12::2` and `flavor=PSP`.

Flavors:

- PSP (Penultimate Segment Pop): removes the SRH at SL=1 and forwards the packet.
- USP (Ultimate Segment Pop): removes the SRH at SL=0 and leaves the next header to the kernel.
- USD (Ultimate Segment Decapsulation) removes the outer headers of an IPv4 or IPv6 payload at SL=0. The kernel receives other payloads such as ICMPv6 echo requests. As without USD, Vinbero drops an encapsulated Ethernet frame if the packet would only bounce back to the node it came from (`DECAP_PROTO_DROP`).

A global nexthop is looked up with `bpf_fib_lookup`. A link-local nexthop specifies its interface via a zone (`fe80::1%eth0`, or `%2` by ifindex) or via `oif`, and every packet to it is handed to tc to be sent with `bpf_redirect_neigh`; see [Forwarding to an adjacency](forwarding_model.md#forwarding-to-an-adjacency). Get and List return `nexthop` without the zone and `oif` with the ifindex.

uA and End.X(REP) accept `nexthop` in the same way. Unforwardable nexthops, such as link-local without an interface, multicast, or loopback, are accepted with a warning in the log. End.X and a uA that is the last uSID of its container hand those packets to the kernel to follow the DA's route, whereas a shifting uA, End.X(REP), and the USD flavor drop them. A zone on a global nexthop is rejected.

## End.B6 / End.B6.Encaps (policy binding)

Binds another SRv6 policy to a SID for a hierarchical SRv6 setup, primarily to switch SRv6 policies at a domain boundary in inter-domain SRv6.

In `SidFunctionCreate` set `trigger_prefix` and `action` as shown below. Use the same `segments` for both SIDs, `fc00:4::1` followed by `fc00:5::1`.
The SID's aux entry holds the policy.

- `trigger_prefix=fc00:2::b6/128` with End.B6.Encaps, `headend_mode=H.Encaps` and `src_addr=fc00:2::1` advances the original SRH and wraps the packet in a new IPv6 header and SRH.
- `trigger_prefix=fc00:2::b7/128` with End.B6 and `headend_mode=H.Insert` inserts an SRH ahead of the existing one and keeps the source.

The inserted SRH ends at the next segment of the SRH it was put in front of. The policy may end without PSP: a SID that receives an SRH with Segments Left 0 followed by another SRH pops the spent one and serves the one behind it, as RFC 8986 Sec.4.1 goes on to the next header. So the last segment of the inserted policy can be End.DT4, or an End that goes on along the original SRH. This holds for a packet that reaches the SID from the network and for one an End, or a uN shift, on this node hands to it. One spent SRH is popped; a second one behind it is left to the SID's behavior. A compressed binding SID (uB6) pops the first SRH only after checking that it has no C-SID left to process. The other C-SID behaviors (uN, uA, uT, REPLACE-CSID), whose DA can still hold segments at Segments Left 0, and plugin SIDs get the packet as it arrived, so a policy that ends at one of them ends with PSP.

Checks at create time: End.B6 accepts only 1 to 9 segments with `H_INSERT` or `H_INSERT_RED`, and End.B6.Encaps accepts only 1 to 10 segments with `H_ENCAPS` or `H_ENCAPS_RED`. `UNSPECIFIED` works as `H_INSERT` or `H_ENCAPS` respectively. Creating a SID with too few or too many segments, or with a mode the action does not run, fails. End.DX2 requires a non-zero `oif` for the same reason.

End.B6.Encaps writes `src_addr` as the source of the outer IPv6 header, so it requires an IPv6 address other than `::`. End.B6 insert does not read `src_addr`, so it can be omitted. The first segment is the outer destination and must be an IPv6 address: IPv4, IPv4-mapped, `::`, and zones are rejected. Later segments travel only in the SRH, where RFC 9800 allows packed REPLACE-C-SID containers, so only IPv4, `::`, and zones are rejected there. `Get` and `List` return such containers in IPv4-mapped form (`::ffff:0.3.0.2`), which `Create` accepts back. The segments of End.AS and End.M.GTP6.D follow the same rule.

For a [compressed binding SID (uB6)](usid.md), send `END_B6_ENCAPS_NEXT` or `END_B6_ENCAPS_REPLACE` with the same policy fields as End.B6.Encaps. Use the prefix and lengths of uA or End(REPLACE), respectively, or pass `locator_ref` to allocate a function. Get and List report the action and both lengths in bits.

## GTP-U/SRv6 integration (RFC 9433)

Converts between the GTP-U tunnels of a mobile backhaul and SRv6. `args_offset` gives the position of the GTP session information within the SID.

These are independent examples for each direction.
For both uplink examples use `src_addr=fc00:1::1` and put `fc00:2::1` and `fc00:3::3` in `segments` in that order.
Use `Headendv4Create` with `mode=H.M.GTP4.D`, `trigger_prefix=10.0.0.0/24` and `args_offset=7`, or `SidFunctionCreate` with `action=End.M.GTP6.D`, `trigger_prefix=fc00:1::6d/128` and `args_offset=8`.

For downlink, set `trigger_prefix` in `SidFunctionCreate` to match the SID that carries the arguments.
For `action=End.M.GTP6.E` use `fc00:1:6e::/64`, `args_offset=8`, `src_addr=fc00:1::1` and `dst_addr=fc00:3::1`.
For `action=End.M.GTP4.E` use `fc00:1:4e::/56`, `args_offset=7` and `gtp_v4_src_addr=10.0.0.1`.

`Args.Mob.Session` (TEID and session fields) is placed starting at byte `args_offset` of a 128-bit SID; values outside the accepted range are rejected at create time.

| Behavior / mode | `Args.Mob.Session` | Accepted `args_offset` | Where `Args.Mob.Session` is written or read | `trigger_prefix` rule |
|---|---|---|---|---|
| `H.M.GTP4.D` (`Headendv4`) | 9 bytes | `1` to `7` (`0` is rejected so the target SID's locator is not overwritten) | Written into the last SID of `segments` (`SRH[0]`), and into the outer DA only when there is 1 segment | IPv4 prefix |
| `H.M.GTP6.D` (`Headendv6`) | 5 bytes | `1` to `11` (`0` is rejected) | Same as `H.M.GTP4.D` | IPv6 prefix |
| `End.M.GTP6.D` (`SidFunction`) | 5 bytes | `1` to `11` (`0` is rejected) | Written into the last SID (`SRH[0]`), and into the outer DA only when the next SID is the last; never written into its own SID | May be `/128` |
| `End.M.GTP4.E` / `End.M.GTP6.E` (`SidFunction`) | 9 bytes (`GTP4.E`) / 5 bytes (`GTP6.E`) | `0` to `7` (`GTP4.E`) / `0` to `11` (`GTP6.E`) | Read from its own DA | At most `args_offset × 8` bits (`/56` or shorter for `7`, `/64` or shorter for `8`) |
| `End.M.GTP6.D.Di` (`SidFunction`) and headend modes that do not write `Args.Mob.Session` | Not used | `0` to `11` (`GTP6.D.Di`, `Headendv6`) / `0` to `15` (`Headendv4`) | Ignored | Normal prefix rules |
| F-TEID gates: `H.M.GTP4.D` (F-TEID, `Headendv4`) / `H.M.GTP6.D` (F-TEID, `Headendv6`) | Not used from the gate | `0` to `15` (`Headendv4`) / `0` to `11` (`Headendv6`) | Ignored: the session entry supplies the source, segments and offset, and `MUP_ARGS_OFFSET_NONE` skips the patch | IPv4 / IPv6 prefix |

Earlier SIDs ahead of `SRH[0]` are sent as configured and still match a `/128` SID. In the example above, `fc00:3::3` receives the arguments while the outer destination `fc00:2::1` stays unchanged.

End.M.GTP6.D accepts two forms of input. The first is GTP-U/IPv6 without an SRH sent by a legacy gNB to the SID under RFC 9433 §6.3. In this case, as H.M.GTP6.D does for a headend entry, it encapsulates into the SR policy given by `segments` from source `src_addr`, with the first SID as the destination and the arguments written into the last SID. A SID created without `segments` leaves such packets to the kernel or to an H.M.GTP6.D headend whose prefix covers the SID.

The second is Vinbero's own form, carrying GTP-U behind an SRH with Segments Left 1 or more. With or without `segments`, the SID removes the UDP and GTP-U headers and forwards the packet to the next SID of that SRH. A packet behind such an SRH that it does not convert (another payload, or an SRH over 160 bytes) goes to the kernel, or is dropped when the kernel would send it back where it came from (`SEGMENTS_LEFT_DROP`). A GTP-U packet behind an SRH with Segments Left 0 is not converted. End.M.GTP6.D.Di has no SR policy: it accepts `segments` and `src_addr` without using them, and `SidFunctionCreate` logs a warning.

## FDB dynamic learning flow

Suppose a frame from `aa:bb:cc:dd:ee:01` arrives on eth1 in BD 100.
Learning updates the row keyed by `(100, aa:bb:cc:dd:ee:01)`.
The [destination MAC](srv6_bgp.md#data-plane-responsibilities) determines where the frame goes.

- On the circuit, XDP learns a unicast source directly in `fdb_map`. It refreshes `last_seen` and updates the output port if the local MAC moves.
- On decap, End.DT2 can learn a remote unicast source from the peer identified by the BD and outer source. It preserves static entries and remote entries pointing to Ethernet Segment peers.
- Independently, FDBWatcher filters `RTM_NEWNEIGH` events for registered bridges (`AF_BRIDGE`) and calls `LearnFdb` with the port ifindex. Its timer sweeps stale dynamic entries.

`fdb_map` stores an `fdb_entry`. The `is_remote` flag selects the forward target, and either kind can be learned or provisioned before any frame arrives via `FdbCreate`, BGP RT2, or a control-plane plugin:

- `is_remote=0`: holds a local port `oif` (learned by H.Encaps.L2 or FDBWatcher, or written by `FdbCreate`), and in the place of `peer_index` holds the VLAN of the egress circuit; see [bridge_domain.md](bridge_domain.md#a-frame-from-the-core-gets-the-tag-of-its-circuit).
- `is_remote=1`: holds a `peer_index`, learned by End.DT2 when the outer source matches `bd_peer_reverse_map` or written by BGP RT2 or a plugin. For EVPN peers the reverse-map key is the service SID masked to its locator length, or `/48` when the SID carries no usable structure, so a PE that sources outside its SID locator does not match. `BdPeerCreate` registers `remote_src_addr` and falls back to `src_addr` when omitted.

New dynamic entries, local and remote, also need room under the bridge domain's learning cap (`settings.l2.bridge_domains[].max_learned_macs`): once the BD holds that many, a frame from a new MAC is still forwarded, but the MAC is not learned and frames to it are flooded. End.DT2 skips plugin-owned peers whose owner tag starts with `plugin:`. The exemption follows the owner tag rather than the peer's dispatch mode, so an operator-created peer that uses a plugin slot is still learned from.

`settings.fdb_aging_seconds` defaults to 300 seconds. At `0` the full sweep is off, but a 30-second pass still ages local dynamic entries older than 300 seconds in XDP-mode BDs and in TC-mode BDs whose bridge is registered with FDBWatcher, preserving entries the kernel bridge still holds. A TC-mode BD with no registered bridge is outside that pass.

## Managing static FDB entries

The operator adds and deletes FDB entries by hand. Aging does not remove static entries. Vinbero accepts a static entry for a group MAC and logs a warning. Frames to that address still flood.

Use `FdbCreate` for `bd_id=100`, `mac=aa:bb:cc:dd:ee:01` and `oif=5`, where 5 is an existing interface.
In `FdbList`, the row in `entries` has `is_static=true`, `is_remote=false`, `last_seen=0` and no `age_ns`.
A learned remote MAC such as `aa:bb:cc:dd:ee:02` can show `is_static=false`, `is_remote=true` and `age_ns=5000000000`, which is five seconds.
Pass `bd_id` and `mac` to `FdbDelete`.

The two time fields are:

- `last_seen`: the value of `bpf_ktime_get_ns()`. It counts from the boot of the host vinberod runs on, so it cannot be compared with another host's clock.
- `age_ns`: the time since the MAC was last seen, in nanoseconds. vinberod computes it with its own host's clock when building the response, and omits it for entries not subject to aging such as static entries with `last_seen=0`.

The AGE column of `vinbero fdb list` shows `age_ns`. When there is no `age_ns`, which includes connecting to an older vinberod that lacks this field, the column shows `-`.

## Plugin extensions

Registers user-defined BPF plugins at run time through the tail call dispatch of the XDP data plane.

1. Call `PluginRegister` with `map_type=endpoint`, `index=32`, the ELF bytes in `bpf_elf` and `program=my_counter`. Vinbero validates the program, replaces shared maps such as `tailcall_ctx_map` and `stats_map`, loads the program and installs its FD in slot 32.
2. Use `SidFunctionCreate` with `trigger_prefix=fd00:2::4/128` and `action=32`. When an SRH packet for this SID arrives in the global VRF, [XDP calls the program in slot 32](cplane-plugin.md#what-it-is-for).
3. Remove the SID with `SidFunctionDelete`, using `trigger_prefixes=["fd00:2::4/128"]`. Call `PluginUnregister` with `map_type=endpoint` and `index=32`. This removes the program from the slot and leaves standalone aux entries in place.
4. Call `PluginAuxList` with `map_type=endpoint`, `slot=32` and `match_slot=true`. Without that flag, `entries` covers all endpoint slots.
5. Once the slot is empty, call `PluginAuxPurge` with `map_type=endpoint` and `slot=32`. It frees the indices that no SID references and reports the rest in `in_use_indices`.

Slot ranges:

- `endpoint`: 32-63 (dispatch target chosen by a SID's action)
- `headend_v4`: 16-31 (dispatch target chosen by an IPv4 headend entry's mode)
- `headend_v6`: 16-31 (dispatch target chosen by an IPv6 headend entry's mode)
- `headend_l2`: 16-31 (dispatch target chosen by a BD peer's mode)

At every exit, a plugin must either return through `tailcall_epilogue()`, which records the stats, or hand the packet via `bpf_tail_call` to a `PROG_ARRAY` of the same kind as its slot. The server checks this at registration, but the check is a simple static one and can miss a bare return; see [plugin-sdk.md](plugin-sdk.md#return-contract).

`PluginUnregister` does not refuse while SIDs, L3 headend entries, or BD peers still refer to the slot, and it does not free standalone aux entries allocated for the slot. If standalone aux entries remain, it logs a warning; free them with `PluginAuxFree` or `PluginAuxPurge`.

The following describes the default [`auto` action](configuration.md#settingsempty_plugin_slots). While a slot is empty, a failed initial dispatch drops packets the kernel would forward with `SLOT_EMPTY_DROP`. On a headend entry, packets the kernel does not forward go to the kernel; on a SID, they first continue through the global VRF's `headend_v6_map` lookup before going to the kernel. Without an SRH, only IPv4, IPv6, and Ethernet payloads enter an endpoint plugin slot. A failed hand-off to a local SID from a behavior drops the packet and counts `LOCAL_HANDOFF_DROP`. Tenant-VRF L3 headend entries pass ordinary packets to the kernel in that VRF, except IRB traffic, which is dropped with `PKT_PARSE_DROP` when the tail call fails. Known unicast to a BD peer using an empty `headend_l2` slot is also dropped with `PKT_PARSE_DROP`.

### Plugin aux (per-SID configuration)

When the plugin author declares `struct <program>_aux { ... };` in C and anchors it with the `VINBERO_PLUGIN_AUX_TYPE` macro, the type stays in BTF. When a SID is created, the server encodes the JSON into bytes through the BTF and writes them to `sid_aux_entry.plugin_raw`.

To pass plugin settings in `SidFunctionCreate`, choose one of these three fields.

| RPC field | Type and value | `vinbero sid create` option |
|---|---|---|
| `plugin_aux_json` | string (the server encodes the JSON using BTF) | `--plugin-aux-json` or `--plugin-aux-json-file` |
| `plugin_aux_raw` | bytes (up to 256 bytes) | `--plugin-aux-hex` |
| `plugin_aux_index` | uint32 (the standalone aux index returned by `PluginAuxAlloc`) | `--plugin-aux-index` |

With `--plugin-aux-hex` the CLI decodes the hexadecimal string before calling the RPC.
The size limit applies to the decoded bytes.

For example, use `PluginRegister` with `map_type=endpoint`, `index=32`, `program=my_plugin` and the ELF bytes in `bpf_elf`. The program declares the BTF type `my_plugin_aux`.
In `SidFunctionCreate` set `trigger_prefix=fc00:1::100/128` and `action=32`. Pass `{"limit": 100, "src_mac": "aa:bb:cc:dd:ee:ff"}` as a string in `plugin_aux_json`.
The server looks up the type by map type and slot. Missing BTF or a struct larger than the limit for `plugin_aux_raw` makes that SID creation fail.

For the well-known typedefs (`vinbero_mac_t`, `vinbero_ipv4_t`, `vinbero_ipv6_t`, `vinbero_ipv4_prefix_t`, and `vinbero_ipv6_prefix_t`), the encoder parses string forms such as `"aa:bb:cc:dd:ee:ff"` and `"10.0.0.0/24"` automatically.

## Observing statistics

Reads and resets the XDP packet processing counters. This needs `enable_stats: true` in the configuration.

`StatsShow` sums packets and bytes across CPUs for each key and returns the totals in `counters`.
For example, an entry with `name=RX_PACKETS` can report `packets=10000` and `bytes=1500000`.
`StatsReset` clears the keys on every CPU in `stats_map` and leaves the slot counters intact.

`StatsShow` returns every counter in `stats_map`: the five overall per-action counters (`RX_PACKETS`, `PASS`, `DROP`, `REDIRECT`, and `ABORTED` for BPF runtime failures) together with all per-cause drop, hand-off, and BUM counters; see [troubleshooting.md](troubleshooting.md). Invocation counts per tail-call target slot are retrieved with `StatsSlotShow` or `vinbero stats slot show`, for both builtins and plugins.

## Error handling and bulk operations

In a batch, check successes and errors separately.

Send three items to `Headendv4Create` with `trigger_prefix` set to `10.0.0.0/24`, `INVALID` and `10.2.0.0/24` in that order. Both valid entries appear in `created`.
`errors` identifies the bad prefix.
If `Headendv4Delete` then receives the first prefix and an absent `10.99.0.0/24` in `trigger_prefixes`, `deleted_trigger_prefixes` contains only the first. The missing prefix gets a reason starting with `not found`.

Pass the VRFs to `VrfDelete` in `names`. A reference to `vrf100` from SID `fc00:3::3/128` or a remaining headend in `tenant-a` appears in `errors` for that name.
For the operator's IPv4 entry, use `vinbero headend-v4 delete --trigger-prefix 10.0.0.0/24 --vrf tenant-a`.
To flush all operator and ownerless IPv4 entries in this VRF use `vinbero headend-v4 flush --yes --vrf tenant-a`.
Without a VRF, both commands target global.

`VrfBridgeDetach` with `vrf_name=evi-100` checks SID references by following the SID entries to their aux data.
A blocking reference to `br100` fails the RPC with `FailedPrecondition`.

`VrfDelete` is rejected while any of the following remain:

- An ingress AC, `vrf-bgp` binding, or attached bridge facet
- An IRB facet attached to this VRF, or an IRB facet on another VRF referencing this L3 VRF
- A headend entry in this VRF, a SID reference, or a plugin decap-VRF grant

Clear those references first with `VrfAcRemove`, `VrfBgpUnbind`, `VrfIrbDetach`, `VrfBridgeDetach`, `Headendv4/v6Delete` or `Flush`, `SidFunctionDelete`, or by updating the control-plane plugin's declaration or calling `CplanePluginUnregister`; see [vrf.md](vrf.md#deletion). A headend entry can be gone while its RPC or plugin owner record remains, and that record alone still blocks deletion. Clear RPC records with a scoped flush (`Headendv4Flush` / `Headendv6Flush`), and clear plugin records through the owning plugin.

Error response structure:
```
OperationError {
  trigger_prefix: string  // identifier of the failed entry
  reason: string          // reason for the error
}
```

## L2 VLAN cross-connect (End.DX2V) setup

End.DX2V cross-connects several VLANs to different output ports with a single SID. Under RFC 8986 Sec.4.10, it does no MAC address learning, no FDB, and no flooding.

On R3, call `VlanTableCreate` with two items in `entries`. Both use `table_id=1`. Set `vlan_id=100` with `interface_name=eth1` and `vlan_id=200` with `interface_name=eth2`.
Vinbero resolves the names to ifindexes in `dx2v_map`.
Call `SidFunctionCreate` with `trigger_prefix=fc00:3::3/128`, `action=End.DX2V` and `table_id=1`.
An untagged frame or an unknown VLAN drops.

## Deleting resources

Remove the references on each PE before deleting the bridge.

1. `BdPeerDelete` with BD 100 in `bd_ids` removes the operator's peers. BGP and plugin peers remain.
2. Use `HeadendL2Delete` with one item in `targets` giving `vlan_id=100` and the local `interface_name`: `eth0` on R1, `eth1` on R3.
3. Use `SidFunctionDelete` with the local SID in `trigger_prefixes`: `fc00:1::2/128` on R1, `fc00:3::3/128` on R3.
4. `VrfBridgeDetach` with `vrf_name=evi-100` checks references, deletes the bridge and unregisters it from FDBWatcher. Then pass `evi-100` in `names` to `VrfDelete`.

`VrfBridgeDetach` deletes the bridge facet and leaves the VRF object itself; call `VrfDelete` afterwards when removing the VRF altogether. The SID calls resolve `bridge_name` and `vrf_name` against Linux by interface name, so only a missing interface fails, except that `uT` and `End.T(REP)` also reject a non-VRF link. A headend `vrf_name` must be a known VRF ID.

| Out-of-order call | Error returned |
|---|---|
| `SidFunctionCreate` (`End.DT2` / `End.DT2M`) with a `bridge_name` that no interface has | Per-entry error: `bridge "<name>": ...` (interface not found) |
| `SidFunctionCreate` (`End.DT4` / `DT6` / `DT46` / `End.T` / `uT` / `End.T(REP)`) with a `vrf_name` that no interface has | Per-entry error: `vrf "<name>": ...` (interface not found); `uT` / `End.T(REP)` also reject a non-VRF link with `"<name>" is a <type> device, not a vrf` |
| `Headendv4Create` / `Headendv6Create` with a `vrf_name` that is not a known VRF | Per-entry error: `unknown VRF "<name>"` |
| `SidFunctionCreate` with `plugin_aux_json` before `PluginRegister` | Per-entry error: `plugin at slot <N> does not declare <program>_aux BTF; register a plugin that uses VINBERO_PLUGIN_AUX_TYPE` |
| `VrfBridgeDetach` while an IRB facet remains, a non-exporter End.DT2/DT2M SID references the bridge by ifindex, or a runtime port (`VrfBridgeMemberAdd`) is still enslaved | `FailedPrecondition` naming the IRB facet, the referencing SID, or the remaining runtime ports |
| `VrfDelete` while any AC, binding, bridge, IRB, headend entry, SID, or plugin decap-VRF grant remains, or an RPC/plugin owner record is left with no headend value | Per-entry error naming the remaining reference (and, for ACs, bindings, facets and headend entries, how to clear it) |

### Bulk deletion (Flush)

`SidFunctionFlush` lists SIDs first, then removes eligible entries one by one.
It frees their built-in aux data and leaves standalone aux in place.
On success, `deleted_count` counts the removed SIDs.
A failure on one SID does not stop later removals or a requested release of operator holds.
The RPC can therefore return an error after some changes have taken effect.

Scoped flushes are supported: `Headendv4Flush` and `Headendv6Flush` take `vrf_name` or `all_vrfs` (defaulting to the global VRF and removing RPC-owned and ownerless entries, leaving BGP and plugin entries intact), `SidFunctionFlush` removes RPC-owned and ownerless SIDs (and ends operator holds when `release_holds` is set), `FdbFlush` can be narrowed by `bd_id` and `keep_static`, `BdPeerFlush` by `bd_id`, and `VlanTableFlush` by `table_id`. In the CLI, `--yes` is required, as in `vinbero sid flush --yes`.

## Reconcile at restart

`state.json` restores the following resources:

- Managed kernel devices: Bridges, VRFs, IRB facets, and runtime-attached devices
- VRF IDs, runtime ACs and ingress policy, and API-created L2 headend circuits (`HeadendL2Create`)
- Ethernet Segments (`EsCreate`), runtime locators, and runtime `vrf-bgp` bindings
- When started with `--bgp-enabled`, auto-advertised service SIDs, local SR Policies, MUP routes, explicit BGP advertisements, and runtime BGP peers, keychains, and policies

Missing managed bridges and VRFs are recreated. A runtime-attached device that still exists is reattached, and one that is gone is forgotten. A saved L2 circuit comes back only on the interface that has its saved ifindex, name, and MAC; if any of them changed, its record and entry are removed and the circuit must be created again, even with `settings.pin_maps.enabled` active. With `settings.pin_maps.enabled`, pinned control BPF maps are also reused from `settings.pin_maps.path` (default `/sys/fs/bpf/vinbero`), carrying over map-only entries: SIDs, L3 headends, static FDB entries, operator BD peers, VLAN tables, and SID holds.

1. Open pinned control maps or create fresh maps. Recover aux indices and SID holds.
2. Read `state.json`. Restore Ethernet Segments in `esi_map`, then write the circuits that reference them from `runtime_l2_circuits` to `headend_l2_map`.
3. Reconcile managed devices with Linux and save the refreshed ifindexes. Empty state needs no save. A failure to restore a required resource or persist the result stops startup.
4. Restore ACs from `vrf_objects`, then bindings, then locators from `runtime_locators`, then BGP state if enabled.

See [persistence.md](persistence.md) for details. With pinning disabled, entries written directly to BPF maps without a `state.json` record start empty and must be pushed again by an external controller: `sid create`, `hv4` / `hv6 create`, `peer create`, `vt create`, `fdb create`, and SID holds.

`settings.sid_hold_time_sec` defaults to `0`, which disables holds; a positive value holds a deleted `/48` or longer SID for that duration. A hold lasts through a restart only with `pin_maps`, and the restart counts a pinned hold's interval again from the start. An unpinned hold lapses on restart and cannot be replayed by an external controller.
