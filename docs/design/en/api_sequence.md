# API usage sequences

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

---

## L2VPN (P2MP) setup

A multipoint L2VPN built on a Bridge Domain. MAC learning plus BUM flooding lets several PEs share one L2 segment.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant R1 as Router1 (Vinbero)
    participant R3 as Router3 (Vinbero)

    Note over Op,R3: Phase 1: create network resources

    Op->>R3: VrfBridgeAttach<br/>{vrf_name: "evi-100",<br/>bridge: {name: "br100", bd_id: 100, members: ["eth1"]}}
    R3-->>R3: netlink: create bridge + enslave members<br/>+ record it as the VRF's L2 facet + register FDBWatcher
    R3-->>Op: Vrf {bridge: {ifindex, ...}}

    Note over Op,R3: Phase 2: register the SID

    Op->>R3: SidFunctionCreate<br/>{trigger_prefix: "fc00:3::3/128", action: End.DT2,<br/>bd_id: 100, bridge_name: "br100"}
    R3-->>R3: bridge_name → resolve ifindex → write BPF map
    R3-->>Op: Created

    Note over Op,R3: Phase 3: configure Headend L2 (both ends)

    Op->>R1: HeadendL2Create<br/>{vlan_id: 100, interface_name: "eth0", bd_id: 100}
    R1-->>Op: Created

    Op->>R3: HeadendL2Create<br/>{vlan_id: 100, interface_name: "eth1", bd_id: 100}
    R3-->>Op: Created

    Note over Op,R3: Phase 4: register the remote PEs (both ends)

    Op->>R1: BdPeerCreate<br/>{bd_id: 100, src_addr: "fc00:1::1",<br/>remote_src_addr: "fc00:3::3",<br/>segments: ["fc00:2::1","fc00:3::3"]}
    R1-->>Op: Created

    Op->>R3: BdPeerCreate<br/>{bd_id: 100, src_addr: "fc00:3::3",<br/>remote_src_addr: "fc00:1::1",<br/>segments: ["fc00:2::2","fc00:1::2"]}
    R3-->>Op: Created

    Note over Op,R3: L2VPN Ready
```

A circuit with `bd_id > 0` encapsulates using the `src_addr` and `segments` of the BD peers rather than its own, and `remote_src_addr` registers the remote PE's outer source in `bd_peer_reverse_map` so End.DT2 learns MACs arriving from that PE.

The sequence registers a SID on R3 only. For traffic in the other direction, give R1 the same setup: attach a BD 100 bridge and register `fc00:1::2/128` there as its `End.DT2` for that bridge. Without it, the frames R3 sends to `fc00:1::2` find no SID on R1 and are not decapsulated.

---

## L2VPN (P2P) setup

With `bd_id=0`, you get a simple P2P L2VPN that uses no BD and no MAC learning. Every frame is encapsulated straight into SRv6.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant R1 as Router1 (Vinbero)
    participant R3 as Router3 (Vinbero)

    Note over Op,R3: Phase 1: register endpoint SIDs (receiving side)

    Op->>R1: SidFunctionCreate<br/>{trigger_prefix: "fc00:1::2/128", action: End.DX2,<br/>oif: 5}
    R1-->>R1: oif(ifindex) → write aux map
    R1-->>Op: Created

    Op->>R3: SidFunctionCreate<br/>{trigger_prefix: "fc00:3::3/128", action: End.DX2,<br/>oif: 3}
    R3-->>R3: oif(ifindex) → write aux map
    R3-->>Op: Created

    Note over Op,R3: Phase 2: configure Headend L2 (both ends, bd_id=0)

    Op->>R1: HeadendL2Create<br/>{vlan_id: 0, interface_name: "eth0", bd_id: 0,<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"]}
    R1-->>R1: interface_name → resolve ifindex → write BPF map
    R1-->>Op: Created

    Op->>R3: HeadendL2Create<br/>{vlan_id: 0, interface_name: "eth1", bd_id: 0,<br/>src_addr: "fc00:3::3",<br/>segments: ["fc00:2::2","fc00:1::2"]}
    R3-->>Op: Created

    Note over Op,R3: P2P L2VPN Ready (no MAC learning, no BUM flooding)
```

Compared with P2MP:
- No Bridge or FDBWatcher needs to be created
- End.DX2 (fixed OIF) is used instead of End.DT2 (which looks up the MAC learning table)
- No BdPeer needs to be registered (no BUM replication)
- `HeadendL2Create` encapsulates directly with the circuit's own `src_addr` and `segments` (leaving `src_addr` out sends from `::`)

---

## L3VPN setup

An L3VPN built on a VRF. Packets decapsulated by End.DT4/DT6/DT46 are forwarded through the VRF's routing table.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant R3 as Router3 (Vinbero)

    Note over Op,R3: Phase 1: create the VRF (VrfService)

    Op->>R3: VrfCreate<br/>{name: "vrf100", table_id: 100,<br/>members: ["eth0"], enable_l3mdev_rule: true}
    R3-->>R3: netlink: create VRF + unreachable default + enslave members<br/>+ l3mdev rule + allocate vrf_id (first-class VRF object)
    R3-->>Op: Created {vrf_id, ifindex}

    Note over Op,R3: Phase 2: register the SID

    Op->>R3: SidFunctionCreate<br/>{trigger_prefix: "fc00:3::3/128",<br/>action: End.DT4, vrf_name: "vrf100"}
    R3-->>R3: vrf_name → resolve ifindex → write BPF map
    R3-->>Op: Created

    Note over Op,R3: L3VPN Ready
```

End.DT6 / End.DT46 follow the same flow; only `action` changes.

---

## BGP L3VPN (VPNv4/VPNv6) setup

This setup automates the L3VPN of the previous section with BGP. Vinbero has an in-process BGP speaker (gobgp), started with `--bgp-enabled`. It peers over iBGP with a remote PE, FRR in this example, and exchanges VPNv4/VPNv6 routes. Received VPN routes carry an SRv6 service SID (End.DT4/DT6), and the applier turns them into encap entries in the headend_v4/v6 maps. This is the SRv6 L3VPN of RFC 9252.

Routes carry an RD and route targets, and the service SID is carried with the transposition of RFC 9252 §4. Vinbero undoes the transposition when it decodes a route and encapsulates toward the full SID.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant VB as pe-tokyo (Vinbero)
    participant FRR as pe-osaka (FRR)

    Note over Op,FRR: Phase 1: local configuration (locator + VRF + End.DT4)

    Op->>VB: LocatorCreate<br/>{name: LOC1, prefix: fd00:100::/48}
    VB-->>Op: Created
    Op->>VB: SidFunctionCreate<br/>{trigger_prefix: fd00:100:0:1::/128,<br/>action: End.DT4, vrf_name: vrf-cust}
    VB-->>Op: Created

    Note over Op,FRR: Phase 2: establish iBGP (VPNv4/VPNv6)

    VB->>FRR: BGP OPEN (AS 65100, families: vpnv4/vpnv6)
    FRR-->>VB: OPEN / Established

    Note over Op,FRR: Phase 3: advertise a local customer route

    Op->>VB: BgpAdvertiseVpn<br/>{family: vpnv4, prefix: 10.1.0.0/24, rd, route_targets,<br/>srv6_sid: fd00:100:0:1::, next_hop}
    VB->>FRR: UPDATE (VPNv4 NLRI + PrefixSID + RT)

    Note over Op,FRR: Phase 4: receive a remote route → apply it to the data plane

    FRR->>VB: UPDATE (10.2.0.0/24, service SID, RT)
    VB-->>VB: decode → RT import filter → buildHeadendEntry<br/>(H.Encaps, segments=[service SID])
    VB-->>VB: CreateHeadendV4 → headend_v4_map

    Note over Op,FRR: Data plane: traffic from ce-tokyo to 10.2.0.0/24<br/>is encapsulated with H.Encaps toward the service SID
```

VPNv6 follows the same flow, with `family` set to vpnv6 and End.DT6 as the service SID. The RT import filter is configured through VrfBgpService, and routes that match no import RT are discarded.

---

## SR Policy (color steering)

This setup forwards VPN routes that carry a color extended community (RFC 9012) over the transport segment list of an SR Policy (RFC 9256 / RFC 9830). An SR Policy is identified by {color, endpoint}; candidates can come from the operator, BGP or a [control-plane plugin](cplane-plugin.md). This section shows an operator-defined policy, and the next section covers learning through BGP.

The applier assigns an opaque policy_id to each SR Policy and stamps it on headend entries. When forwarding, XDP looks up sr_policy_map and puts the transport SIDs in front of the service SID (RFC 9252 §8 / RFC 9256 §8). Because the reference goes through policy_id, changing an SR Policy rewrites a single map and leaves the route entries alone.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant VB as pe-tokyo (Vinbero)
    participant FRR as pe-osaka (FRR)

    Note over Op,FRR: Prerequisite: BGP L3VPN is established (previous section)

    Note over Op,FRR: Phase 1: define a local SR Policy

    Op->>VB: SrPolicyCreate<br/>{color: 100, endpoint: FRR-loopback,<br/>segments: [transport SID]}
    VB-->>VB: applier: assign a policy_id to {color, endpoint}<br/>sr_policy_map[policy_id] = [transport SID]
    VB-->>Op: Created

    Note over Op,FRR: Phase 2: receive a colored route → resolve it

    FRR->>VB: UPDATE (10.2.0.0/24, color 100,<br/>next_hop = FRR-loopback, service SID)
    VB-->>VB: color 100 + next_hop match {color, endpoint}<br/>→ reserveID → stamp policy_id on the headend entry
    VB-->>VB: after createHeadend succeeds, steer() commits the reference

    Note over Op,FRR: Phase 3: composition at forwarding time (XDP)

    Note over VB: headend lookup → policy_id != 0<br/>→ look up sr_policy_map → segments = transport ++ service<br/>→ H.Encaps → outer DA = transport SID

    Note over Op,FRR: Advertising (optional): send the SR Policy to BGP

    Op->>VB: BgpAdvertiseSrPolicy<br/>{color, endpoint, segments,<br/>distinguisher, next_hop}
    VB->>FRR: UPDATE (SR Policy NLRI + Tunnel Encap)
```

If the SR Policy has not arrived yet or has been withdrawn, the sr_policy_map lookup misses and the route falls back to the bare service SID. A policy_id keeps a reference count of the steering routes, and is reclaimed for reuse once neither references nor candidates are left.

`SrPolicyCreate` also accepts `advertise: true` to advertise the local policy (as distinguisher 0) over BGP directly. For distinguisher 0 of the same `{color, endpoint}`, `SrPolicyCreate{advertise: true}` and `BgpAdvertiseSrPolicy` (as well as `BgpWithdrawSrPolicy`) refuse each other so only one service manages the advertisement. Advertising requires the in-process BGP speaker (`--bgp-enabled`) and a valid IPv6 `bgp.global.next_hop`. The local policy is applied before the advertisement is validated, so an advertisement error can be returned while the local policy stays installed. The first segment is the outer destination at a headend that installs the policy; when it is an address no other node can be reached at, such as a loopback, link-local or multicast address, the advertisement still goes out, and vinberod logs a warning at most once per address. A later segment may be a packed C-SID container and is not checked this way.

> Note: FRR 10.2, the peer the advertisement is sent to here, does not receive SR Policy (SAFI 73). Interop for `BgpAdvertiseSrPolicy` works when the peer is an implementation that can receive SR Policy (Cisco IOS XR / Nokia SR OS / GoBGP / Vinbero).

---

## L3VPN + SR Policy (BGP-learned)

In this setup the operator does not define the SR Policy locally. Instead, a separate controller advertises it over BGP (SAFI 73), and the Vinbero PE receives it (origin BGP) and steers with it. Any implementation that speaks SR Policy can be the controller; here Vinbero plays that role. This setup tests the receive and decode path, as a counterpart to the locally defined version of the previous section.

```mermaid
sequenceDiagram
    participant SC as srctl (SR Policy controller)
    participant VB as pe-tokyo (Vinbero PE)
    participant FRR as pe-osaka (FRR)

    Note over SC,FRR: Prerequisite: VPNv4/VPNv6 between VB↔FRR, SR Policy (SAFI 73) between VB↔SC

    Note over SC,FRR: Phase 1: the controller advertises the SR Policy

    SC->>VB: UPDATE (SR Policy NLRI {distinguisher, color, endpoint}<br/>+ Tunnel Encap: Preference + Segment List(Type B))
    VB-->>VB: decode → store in the SR Policy table (origin BGP)<br/>select best path → sr_policy_map[policy_id] = transport

    Note over SC,FRR: Phase 2: FRR advertises a colored VPN route

    FRR->>VB: UPDATE (10.2.0.0/24, color 100,<br/>next_hop = FRR-loopback, service SID)
    VB-->>VB: {color, endpoint} matches a BGP-learned policy<br/>→ stamp policy_id on the headend entry

    Note over SC,FRR: Phase 3: composition at forwarding time (XDP)

    Note over VB: headend → policy_id → sr_policy_map<br/>→ H.Encaps with transport ++ service
```

Best-path selection on receipt prefers non-stale candidates over `LLGR_STALE` ones first (RFC 9494 §4.4), and then follows RFC 9256 §2.9: highest Preference, preferred protocol-origin (local > BGP > PCEP > plugin), lowest originator (AS number and address), and highest distinguisher. Operator-defined policies (origin local) and BGP-learned ones (origin BGP) compete in the same {color, endpoint} table and are selected by the same rules.

---

## L3 Headend (IPv4)

Steers IPv4 traffic into the SRv6 backbone. IPv4 packets that match `trigger_prefix` get an SRv6 header.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Note over Op,V: H.Encaps: full encapsulation with an outer IPv6 header + SRH

    Op->>V: Headendv4Create<br/>{mode: H.Encaps, trigger_prefix: "10.0.0.0/24",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"]}
    V-->>V: parse prefix → parse segments → write BPF headend_v4_map
    V-->>Op: Created [{trigger_prefix: "10.0.0.0/24"}]

    Note over Op,V: H.Encaps.Red: reduced SRH (the first segment is set as the DA and left out of the SRH)

    Op->>V: Headendv4Create<br/>{mode: H.Encaps.Red, trigger_prefix: "10.1.0.0/24",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"]}
    V-->>Op: Created

    Note over Op,V: Check

    Op->>V: Headendv4List
    V-->>Op: [{mode: H.Encaps, trigger_prefix: "10.0.0.0/24"},<br/>{mode: H.Encaps.Red, trigger_prefix: "10.1.0.0/24"}]
```

`mode` accepts only values that have a built-in program in the map's `PROG_ARRAY`, plus the plugin slots (`16-31`); `UNSPECIFIED`, `H.Insert` on IPv4, L2 modes and other unsupported modes are rejected at create time. Whether a plugin is registered in the slot is not checked at create time. While the slot is empty, packets in the global VRF that the kernel would forward are dropped (`SLOT_EMPTY_DROP`) so they do not leave unencapsulated, and packets the kernel does not forward (an address of this node, a destination with no route) go to the kernel. Packets matching a tenant-VRF entry also go to the kernel to be routed in that VRF, except IRB traffic, which drops (`PKT_PARSE_DROP`) when it reaches the failed tail call ([troubleshooting.md](troubleshooting.md#ingress-vrf--parsing--srh--hop-limit)).

| Service and `mode` | `segments` count | `src_addr` check |
|---|---|---|
| `Headendv4`: `H.Encaps`, `H.Encaps.Red`, `H.M.GTP4.D`<br/>`Headendv6`: `H.Encaps`, `H.Encaps.Red`, `H.M.GTP6.D` | 1 to 10 | IPv6 node unicast (IPv4, IPv4-mapped, loopback, link-local, multicast and zones are rejected; reachability is not checked), or empty / `::` (packets then leave with source `::`) |
| `Headendv6`: `H.Insert` | 1 to 9 (original DA also enters the SRH) | Not written into the packet (original source is kept); only checked to be empty or parseable as an IP address |
| `Headendv6`: `H.Insert.Red` | 1 to 10 | Same as `H.Insert` |
| `Headendv4`: `H.M.GTP4.D` (F-TEID)<br/>`Headendv6`: `H.M.GTP6.D` (F-TEID) | 0 to 10 (session supplies segments) | Not written into the packet (session supplies source); only checked to be empty or parseable as an IP address |
| Plugin slots (`16-31`, `Headendv4` / `Headendv6`) | 0 to 10 (`--segments` may be omitted) | Same as `H.Encaps` (empty and `::` are accepted) |

In `segments`, empty entries and `::` are always rejected. The first entry is the outer destination and must be an IPv6 unicast address that other nodes can reach (IPv4, IPv4-mapped, loopback, link-local, multicast and zones are rejected); the API checks its type and scope, so the operator must verify reachability. Any later entry goes only into the SRH, where RFC 9800 allows a packed REPLACE-C-SID container whose 128 bits can read as any of those ranges, so only IPv4, `::` and zones are rejected. `Get` returns the entry for the exact prefix (`NotFound` when only a wider covering prefix exists), and `Delete` returns an error starting with `not found` when no entry exists for that prefix.

Headend entries are told apart by `{vrf_id, prefix}`. A request without `vrf_name`, List and Flush included, works on the entries of the global VRF (vrf_id 0), and `all_vrfs` selects every VRF. Naming a VRF selects that VRF's entries, and a VRF that does not exist is rejected (no VRF is created). The data plane looks a packet up in the entries of its ingress AC's VRF ([vrf.md](vrf.md#vrfs-of-headend-entries)).

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Op->>V: Headendv4Create<br/>{trigger_prefix: "10.0.0.0/24", vrf_name: "tenant-a", ...}
    V-->>V: tenant-a → vrf_id (VRF deletion cannot start until the write finishes)<br/>write headend_v4_map {vrf_id, 10.0.0.0/24}
    V-->>Op: Created [{trigger_prefix: "10.0.0.0/24", vrf_name: "tenant-a", vrf_id: 3}]

    Op->>V: Headendv4Create<br/>{trigger_prefix: "10.0.0.0/24", vrf_name: "tenant-x", ...}
    V-->>Op: errors: [{trigger_prefix: "10.0.0.0/24", reason: "unknown VRF \"tenant-x\""}]

    Op->>V: Headendv4List {}
    V-->>Op: [{trigger_prefix: "10.0.0.0/24"}] (global VRF)

    Op->>V: Headendv4List {all_vrfs: true}
    V-->>Op: [{trigger_prefix: "10.0.0.0/24"},<br/>{trigger_prefix: "10.0.0.0/24", vrf_name: "tenant-a", vrf_id: 3}]

    Op->>V: Headendv4Delete<br/>{trigger_prefixes: ["10.0.0.0/24"], vrf_name: "tenant-a"}
    V-->>Op: {deleted_trigger_prefixes: ["10.0.0.0/24"]} (the global VRF entry remains)
```

---

## L3 Headend (IPv6)

Adds SRv6 to IPv6 traffic. H.Insert inserts an SRH into the existing IPv6 header, and H.Encaps fully encapsulates the packet in an outer IPv6 header.

H.Insert and H.Insert.Red place the SRH immediately after the IPv6 header, even when the packet carries Hop-by-Hop Options. For such a packet to reach its destination, enable PSP on the last SID in the policy. PSP removes the SRH so the Hop-by-Hop Options header again follows the IPv6 header. If the SRH remains, the destination discards the packet because the options follow another extension header (RFC 8200, Section 4.1). H.Encaps carries the original packet inside an outer IPv6 header and has no such restriction.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Note over Op,V: H.Insert: insert an SRH into the existing IPv6 header

    Op->>V: Headendv6Create<br/>{mode: H.Insert, trigger_prefix: "2001:db8::/32",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"]}
    V-->>V: write BPF headend_v6_map
    V-->>Op: Created

    Note over Op,V: H.Encaps: encapsulate in an outer IPv6 header

    Op->>V: Headendv6Create<br/>{mode: H.Encaps, trigger_prefix: "2001:db8:1::/48",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"]}
    V-->>Op: Created

    Note over Op,V: Get a specific entry

    Op->>V: Headendv6Get<br/>{trigger_prefix: "2001:db8::/32"}
    V-->>Op: {mode: H.Insert, trigger_prefix: "2001:db8::/32",<br/>segments: ["fc00:2::1","fc00:3::3"]}
```

---

## End.DX4 / End.DX6 (L3 cross-connect)

An L3 cross-connect that decapsulates SRv6 packets and forwards them directly to a specific next hop, without a VRF. `vrf_name` is not used: a SID given one is still created (it must name an existing device), but it is not stored, and vinberod logs a warning when it creates such a SID. Use End.DT4 / End.DT6 to look the packet up in a VRF's table.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant R1 as Router1 (Headend)
    participant R3 as Router3 (Endpoint)

    Note over Op,R3: Phase 1: register endpoint SIDs

    Op->>R3: SidFunctionCreate<br/>{trigger_prefix: "fc00:3::10/128", action: End.DX4,<br/>nexthop: "192.0.2.1"}
    R3-->>R3: write aux map (nexthop)<br/>→ write BPF sid_function_map
    R3-->>Op: Created

    Op->>R3: SidFunctionCreate<br/>{trigger_prefix: "fc00:3::20/128", action: End.DX6,<br/>nexthop: "fc00:34::4"}
    R3-->>R3: write aux map (nexthop)<br/>→ write BPF sid_function_map
    R3-->>Op: Created

    Note over Op,R3: Phase 2: configure headend rules

    Op->>R1: Headendv4Create<br/>{mode: H.Encaps, trigger_prefix: "192.168.0.0/24",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::10"]}
    R1-->>Op: Created

    Op->>R1: Headendv6Create<br/>{mode: H.Encaps, trigger_prefix: "2001:db8:a::/48",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::20"]}
    R1-->>Op: Created

    Note over Op,R3: Packet flow
    Note right of R3: End.DX4: SRv6 decap → send the inner IPv4 to 192.0.2.1<br/>End.DX6: SRv6 decap → send the inner IPv6 to fc00:34::4
```

Compared with End.DT4/DT6: the DT behaviors route the destination in a VRF table, while the DX behaviors send the inner packet to the adjacency `nexthop` names, with no VRF (RFC 8986 Sec.4.4 and 4.5). End.DX4 takes an IPv4 nexthop and End.DX6 an IPv6 one; a link-local End.DX6 nexthop names its interface, as for End.X. The adjacency is looked up as for End.X's USD flavor ([Forwarding to an adjacency](forwarding_model.md#forwarding-to-an-adjacency)): an unresolved neighbour goes to tc, a nexthop without a route is dropped, and an inner packet of the other IP version is dropped. A nexthop the data plane cannot forward to (a link-local one without its interface, a multicast, loopback or reserved one, or one of the other family) is accepted with a warning in the log and not kept, so that the inner packet is looked up on the ingress interface, as without `nexthop` and with `::` or `0.0.0.0` (no nexthop, as in Linux); only a value that is no IP address, or a zone or `oif` that names no interface or two different ones, is refused. Until this change, a nexthop given at create was not kept and such a SID forwarded by that lookup; it sends to the nexthop once it is created again (a SID kept across a restart keeps its earlier entry until then). A DX SID that a daemon of v0.1.1 or earlier created with `plugin_aux_raw` or `plugin_aux_json` must be created again: those bytes would now be read as its nexthop.

---

## End.X (nexthop cross-connect)

A cross-connect that forwards SRv6 packets to a specific nexthop. A flavor (PSP/USP/USD) can be applied as well.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Note over Op,V: Basic End.X

    Op->>V: SidFunctionCreate<br/>{trigger_prefix: "fc00:1::a/128", action: End.X,<br/>nexthop: "fe80::1%eth0"}
    V-->>V: parse nexthop → eth0 to its ifindex (2)<br/>→ write aux map (nexthop variant, nexthop + oif)<br/>→ write sid_function_map (aux_index!=0)
    V-->>Op: Created

    Note over Op,V: End.X with a flavor (PSP: Penultimate Segment Pop)

    Op->>V: SidFunctionCreate<br/>{trigger_prefix: "fc00:1::b/128", action: End.X,<br/>nexthop: "fc00:12::2", flavor: PSP}
    V-->>V: set the flavor flag → write BPF map
    V-->>Op: Created

    Note over Op,V: Check

    Op->>V: SidFunctionGet<br/>{trigger_prefix: "fc00:1::a/128"}
    V-->>Op: {action: End.X, nexthop: "fe80::1", oif: 2,<br/>flavor: UNSPECIFIED}
```

Flavors:
- PSP (Penultimate Segment Pop): removes the SRH at SL=1 and forwards the packet
- USP (Ultimate Segment Pop): removes the SRH at SL=0 and leaves the next header to the kernel
- USD (Ultimate Segment Decapsulation): at SL=0, removes the whole outer header of an IPv4 or IPv6 payload; any other payload, such as an ICMPv6 echo request to the SID, goes to the kernel as without USD

A global nexthop is looked up with `bpf_fib_lookup`. A link-local nexthop names its interface, with a zone (`fe80::1%eth0`, or `%2` by ifindex) or with `oif`, and every packet to it is handed to tc, which sends it with `bpf_redirect_neigh` ([Forwarding to an adjacency](forwarding_model.md#forwarding-to-an-adjacency)). Get and List report it as `nexthop` without the zone and `oif` with the ifindex. uA and End.X(REP) take the nexthop the same way. A nexthop the data plane cannot forward to (a link-local one without its interface, a multicast or loopback one) is accepted with a warning in the log, as before: End.X and a uA that is the last uSID of its container hand its packets to the kernel, which sends them along the DA's route, and a uA that shifts, End.X(REP) and the USD flavor drop them. A zone on a global nexthop is refused.

---

## End.B6 / End.B6.Encaps (policy binding)

Binds another SRv6 policy to a SID, for a hierarchical SRv6 setup.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero (Transit)

    Note over Op,V: End.B6.Encaps: encapsulate in a new outer IPv6 + SRH

    Op->>V: SidFunctionCreate<br/>{trigger_prefix: "fc00:2::b6/128",<br/>action: End.B6.Encaps,<br/>src_addr: "fc00:2::1",<br/>segments: ["fc00:4::1","fc00:5::1"],<br/>headend_mode: H.Encaps}
    V-->>V: build the policy entry (HeadendEntry)<br/>→ write aux map (b6_policy variant)<br/>→ write sid_function_map (aux_index!=0)
    V-->>Op: Created

    Note over Op,V: End.B6 (Insert): insert a new SRH in front of the existing SRH

    Op->>V: SidFunctionCreate<br/>{trigger_prefix: "fc00:2::b7/128",<br/>action: End.B6,<br/>src_addr: "fc00:2::1",<br/>segments: ["fc00:4::1","fc00:5::1"],<br/>headend_mode: H.Insert}
    V-->>Op: Created

    Note over Op,V: Packet flow
    Note right of V: The SID of a received SRv6 packet matches End.B6.Encaps<br/>→ advance the SRH to the next segment, update the destination, and wrap the whole packet in a new outer header<br/>→ forward along the segment list of the bound policy
```

Use case: switching SRv6 policies at a domain boundary (inter-domain SRv6).

The inserted SRH ends at the next segment of the SRH it was put in front of. The policy may end without PSP: a SID that receives an SRH with Segments Left 0 followed by another SRH pops the spent one and serves the one behind it, as RFC 8986 Sec.4.1 goes on to the next header. So the last segment of the inserted policy can be End.DT4, or an End that goes on along the original SRH. This holds for a packet that reaches the SID from the network and for one an End, or a uN shift, on this node hands to it. One spent SRH is popped; a second one behind it is left to the SID's behavior. A compressed binding SID (uB6) pops the first SRH only after checking that it has no C-SID left to process. The other C-SID behaviors (uN, uA, uT, REPLACE-CSID), whose DA can still hold segments at Segments Left 0, and plugin SIDs get the packet as it arrived, so a policy that ends at one of them ends with PSP.

Checks at create time: End.B6 accepts only 1 to 9 segments with `H_INSERT` or `H_INSERT_RED`, and End.B6.Encaps only 1 to 10 segments with `H_ENCAPS` or `H_ENCAPS_RED` (`UNSPECIFIED` works as `H_INSERT` / `H_ENCAPS`). For a SID with no segments, too many segments, or a mode the action does not run, the data plane would drop every packet or run in a different mode, so the create fails. End.DX2 requires a non-zero `oif` for the same reason. End.B6.Encaps writes `src_addr` as the source of the outer IPv6 header, so it requires an IPv6 address other than `::`. The End.B6 insert does not read `src_addr`, so it can be left out. The first segment is the outer destination and must be an IPv6 address: IPv4, IPv4-mapped, `::` and zones are rejected. A later segment travels only in the SRH, where it may be a packed REPLACE-C-SID container whose 128 bits can read as an IPv4-mapped address, so only IPv4, `::` and zones are rejected there, and `Get` and `List` return such a container in IPv4-mapped form (`::ffff:0.3.0.2`), which `Create` accepts back. The segments of End.AS and of End.M.GTP6.D follow the same rule.

For a [compressed binding SID (uB6)](usid.md), send `END_B6_ENCAPS_NEXT` or `END_B6_ENCAPS_REPLACE` with the same policy fields as End.B6.Encaps. Use the prefix and lengths of uA or End(REPLACE), respectively, or pass `locator_ref` to allocate a function. Get and List report the action and both lengths in bits.

---

## GTP-U/SRv6 integration (RFC 9433)

Converts between the GTP-U tunnels of a mobile backhaul and SRv6. `args_offset` gives the position of the GTP session information within the SID.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant GW as GTP-U Gateway (Vinbero)

    Note over Op,GW: Uplink: GTP-U/IPv4 → SRv6 (H.M.GTP4.D)

    Op->>GW: Headendv4Create<br/>{mode: H.M.GTP4.D,<br/>trigger_prefix: "10.0.0.0/24",<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"],<br/>args_offset: 7}
    GW-->>GW: write BPF headend_v4_map (including args_offset)
    GW-->>Op: Created

    Note over Op,GW: Uplink: GTP-U/IPv6 → SRv6 (End.M.GTP6.D)

    Op->>GW: SidFunctionCreate<br/>{trigger_prefix: "fc00:1::6d/128",<br/>action: End.M.GTP6.D,<br/>src_addr: "fc00:1::1",<br/>segments: ["fc00:2::1","fc00:3::3"],<br/>args_offset: 8}
    GW-->>GW: write aux map (gtp6d variant)
    GW-->>Op: Created

    Note over Op,GW: Downlink: SRv6 → GTP-U/IPv6 (End.M.GTP6.E)

    Op->>GW: SidFunctionCreate<br/>{trigger_prefix: "fc00:1:6e::/64",<br/>action: End.M.GTP6.E,<br/>src_addr: "fc00:1::1",<br/>dst_addr: "fc00:3::1",<br/>args_offset: 8}
    GW-->>GW: write aux map (gtp6e variant)
    GW-->>Op: Created

    Note over Op,GW: Downlink: SRv6 → GTP-U/IPv4 (End.M.GTP4.E)

    Op->>GW: SidFunctionCreate<br/>{trigger_prefix: "fc00:1:4e::/56",<br/>action: End.M.GTP4.E,<br/>gtp_v4_src_addr: "10.0.0.1",<br/>args_offset: 7}
    GW-->>GW: write aux map (gtp4e variant)
    GW-->>Op: Created

    Note over Op,GW: GTP-U ↔ SRv6 conversion Ready
```

`Args.Mob.Session` (TEID and session fields) is placed starting at byte `args_offset` of a 128-bit SID; values outside the accepted range are rejected at create time.

| Behavior / mode | `Args.Mob.Session` | Accepted `args_offset` | Where `Args.Mob.Session` is written or read | `trigger_prefix` rule |
|---|---|---|---|---|
| `H.M.GTP4.D` (`Headendv4`) | 9 bytes | `1` to `7` (`0` is rejected so the target SID's locator is not overwritten) | Written into the last SID of `segments` (`SRH[0]`), and into the outer DA only when there is 1 segment | IPv4 prefix |
| `H.M.GTP6.D` (`Headendv6`) | 5 bytes | `1` to `11` (`0` is rejected) | Same as `H.M.GTP4.D` | IPv6 prefix |
| `End.M.GTP6.D` (`SidFunction`) | 5 bytes | `1` to `11` (`0` is rejected) | Written into the last SID (`SRH[0]`), and into the outer DA only when the next SID is the last; never written into its own SID | May be `/128` |
| `End.M.GTP4.E` / `End.M.GTP6.E` (`SidFunction`) | 9 bytes (`GTP4.E`) / 5 bytes (`GTP6.E`) | `0` to `7` (`GTP4.E`) / `0` to `11` (`GTP6.E`) | Read from its own DA | At most `args_offset × 8` bits (`/56` or shorter for `7`, `/64` or shorter for `8`) |
| `End.M.GTP6.D.Di` (`SidFunction`) and headend modes that do not write `Args.Mob.Session` | Not used | `0` to `11` (`GTP6.D.Di`, `Headendv6`) / `0` to `15` (`Headendv4`) | Ignored | Normal prefix rules |
| F-TEID gates: `H.M.GTP4.D` (F-TEID, `Headendv4`) / `H.M.GTP6.D` (F-TEID, `Headendv6`) | Not used from the gate | `0` to `15` (`Headendv4`) / `0` to `11` (`Headendv6`) | Ignored: the session entry supplies the source, segments and offset, and `MUP_ARGS_OFFSET_NONE` skips the patch | IPv4 / IPv6 prefix |

Earlier SIDs ahead of `SRH[0]` are sent as configured and still match a `/128` SID (in the example above, `fc00:3::3` receives the arguments while the outer destination `fc00:2::1` is unchanged).

End.M.GTP6.D takes two forms of input. GTP-U/IPv6 without an SRH, sent by a legacy gNB to the SID (RFC 9433 §6.3), is encapsulated into the SR policy given by `segments` from the source `src_addr`, as H.M.GTP6.D does for a headend entry: the destination is the first SID and the arguments go into the last SID. A SID created without `segments` leaves such packets to the kernel, or to an H.M.GTP6.D headend whose prefix covers the SID, as before. GTP-U carried behind an SRH with Segments Left 1 or more is Vinbero's own form: the SID removes the UDP and GTP-U headers and sends the packet to the next SID of that SRH, with or without `segments`. A GTP-U packet behind an SRH with Segments Left 0 is not converted. End.M.GTP6.D.Di has no SR policy: it accepts `segments` and `src_addr` but does not use them, and `SidFunctionCreate` logs a warning that names each such SID it creates.

---

## FDB dynamic learning flow

How MAC learning works inside an L2VPN (P2MP) setup. The BPF data plane and FDBWatcher manage the FDB together.

```mermaid
sequenceDiagram
    participant CE as CE device
    participant XDP as XDP (data plane)
    participant FDB as BPF fdb_map
    participant FW as FDBWatcher
    participant BR as Linux Bridge

    Note over CE,BR: Local MAC learning (at H.Encaps.L2 encap)

    CE->>XDP: L2 frame (src=AA:BB:CC:DD:EE:01)
    XDP->>FDB: MAC lookup (bd_id, src_mac)
    alt not learned yet (non-group MAC)
        XDP->>FDB: CreateFdb(bd_id, mac, {oif, is_remote=0})
        Note right of FDB: last_seen = bpf_ktime_get_ns()
    else dynamic local entry
        XDP->>FDB: refresh last_seen (and update oif if port moved)
    end
    XDP->>XDP: SRv6 encap → forward

    Note over CE,BR: Remote MAC learning (at End.DT2 decap)

    XDP->>XDP: receive SRv6 packet → decap
    XDP->>XDP: bd_peer_reverse_map(bd_id, outer_src) → peer_index
    XDP->>FDB: MAC lookup (bd_id, inner_src_mac)
    alt known non-plugin peer and non-group MAC
        XDP->>FDB: write or move {peer_index, is_remote=1}, refresh last_seen
        Note right of FDB: static entries and ES peers (32..63) are not overwritten
    end
    XDP->>BR: forward the decapsulated L2 frame to the bridge

    Note over CE,BR: Netlink FDB sync

    BR->>FW: RTM_NEWNEIGH (bridge FDB update)
    FW->>FW: AF_BRIDGE? registered bridge? → filter
    FW->>FDB: CreateFdb(bd_id, mac, {oif=link_ifindex})

    Note over CE,BR: Aging

    FW->>FW: periodic timer (settings.fdb_aging_seconds)
    FW->>FDB: AgeFdbEntries(max_age_ns, keep)
    FDB-->>FW: deleted: N entries
    Note right of FDB: entries with is_static=1 are not deleted
```

`fdb_map` stores an `fdb_entry`. The `is_remote` flag selects the forward target, and either kind can be learned or provisioned before any frame arrives (`FdbCreate`, BGP RT2, a control-plane plugin):
- `is_remote=0`: a local port `oif` (learned by H.Encaps.L2 or FDBWatcher, or written by `FdbCreate`), and in the place of `peer_index` the VLAN of the circuit behind it ([bridge_domain.md](bridge_domain.md#a-frame-from-the-core-gets-the-tag-of-its-circuit))
- `is_remote=1`: a `peer_index` (learned by End.DT2 when the outer source matches `bd_peer_reverse_map`, or written by BGP RT2 or a plugin). For EVPN peers the reverse-map key is the service SID masked to its locator length, or `/48` when the SID carries no usable structure, so a PE that sources outside its SID locator does not match; `BdPeerCreate` registers `remote_src_addr`, falling back to `src_addr` when it is omitted

New dynamic entries, local and remote, also need room under the bridge domain's learning cap (`settings.l2.bridge_domains[].max_learned_macs`): once the BD holds that many, a frame from a new MAC is still forwarded, but the MAC is not learned and frames to it are flooded. End.DT2 skips plugin-owned peers (the owner tag starts with `plugin:`); the exemption follows the owner tag, not the peer's dispatch mode, so an operator-created peer that uses a plugin slot is still learned from.

`settings.fdb_aging_seconds` defaults to 300 seconds. At `0` the full sweep is off, but a 30-second pass still ages local dynamic entries older than 300 seconds in XDP-mode BDs and in TC-mode BDs whose bridge is registered with FDBWatcher, preserving entries the kernel bridge still holds. A TC-mode BD with no registered bridge is outside that pass.

---

## Managing static FDB entries

The operator adds and deletes FDB entries by hand. Aging does not remove static entries.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Op->>V: FdbCreate<br/>{bd_id: 100, mac: "aa:bb:cc:dd:ee:01", oif: 5}
    V-->>V: parse MAC → write BPF fdb_map (is_static=1)
    V-->>Op: Created

    Op->>V: FdbList
    V-->>Op: [{bd_id: 100, mac: "aa:bb:cc:dd:ee:01",<br/>oif: 5, is_static: true, is_remote: false},<br/>{bd_id: 100, mac: "aa:bb:cc:dd:ee:02",<br/>oif: 0, is_static: false, is_remote: true,<br/>last_seen: 123456789, age_ns: 5000000000}]

    Op->>V: FdbDelete<br/>{bd_id: 100, mac: "aa:bb:cc:dd:ee:01"}
    V-->>Op: Deleted
```

The two time fields are:
- `last_seen`: the value of `bpf_ktime_get_ns()`. It counts from the boot of the host vinberod runs on, so it cannot be compared with another host's clock
- `age_ns`: the time since the MAC was last seen, in nanoseconds. vinberod computes it with its own host's clock when it builds the response. It is omitted for entries that are not subject to aging (static entries, `last_seen=0`)

The AGE column of `vinbero fdb list` shows `age_ns`. When there is no `age_ns`, which includes connecting to an older vinberod that lacks this field, the column shows `-`.

---

## Plugin extensions

Registers user-defined BPF plugins at run time through the tail call dispatch of the XDP data plane.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero
    participant PA as PROG_ARRAY (BPF map)

    Note over Op,PA: Register a plugin

    Op->>V: PluginRegister<br/>{map_type: "endpoint", index: 32,<br/>bpf_elf: <compiled_elf_bytes>,<br/>program: "my_counter"}
    V-->>V: parse ELF → validate the program
    V-->>V: check for a tailcall_epilogue call or a bpf_tail_call
    V-->>V: replace shared maps (tailcall_ctx_map, stats_map, etc.)
    V-->>V: load the BPF program
    V->>PA: PROG_ARRAY[32] = loaded_program_fd
    V-->>Op: Registered

    Note over Op,PA: Packet processing flow
    Note right of PA: XDP main → pick the action → tail_call(PROG_ARRAY, 32)<br/>→ run my_counter → tailcall_epilogue()

    Note over Op,PA: Unregister the plugin

    Op->>V: PluginUnregister<br/>{map_type: "endpoint", index: 32}
    V->>PA: delete PROG_ARRAY[32]
    V-->>Op: Unregistered
```

Slot ranges:
- endpoint: 32-63 (dispatch target chosen by a SID's action)
- headend_v4: 16-31 (dispatch target chosen by an IPv4 headend entry's mode)
- headend_v6: 16-31 (dispatch target chosen by an IPv6 headend entry's mode)
- headend_l2: 16-31 (dispatch target chosen by a BD peer's mode)

At every exit, a plugin must either return through `tailcall_epilogue()`, which records the stats, or hand the packet with `bpf_tail_call` to a PROG_ARRAY of the same kind as its slot. The server checks this at registration, but the check is a simple static one and can miss a bare return ([plugin-sdk.md](plugin-sdk.md#return-contract)).

`PluginUnregister` does not refuse while SIDs, L3 headend entries or BD peers still refer to the slot, and it does not free standalone aux entries allocated for the slot (it logs a warning if any remain; free them with `PluginAuxFree` or `PluginAuxPurge`). While the slot is empty, a failed initial dispatch drops packets the kernel would forward (`SLOT_EMPTY_DROP`); on a headend entry, packets the kernel does not forward go to the kernel, and on a SID they first continue through the global VRF's `headend_v6_map` lookup before going to the kernel. Without an SRH, only IPv4, IPv6 and Ethernet payloads enter an endpoint plugin slot; a failed hand-off to a local SID from a behavior drops the packet and counts `LOCAL_HANDOFF_DROP`. Tenant-VRF L3 headend entries pass ordinary packets to the kernel in that VRF, except IRB traffic, which drops (`PKT_PARSE_DROP`) when it reaches the failed tail call, and known unicast to a BD peer using an empty `headend_l2` slot is dropped (`PKT_PARSE_DROP`).

### Plugin aux (per-SID configuration)

When the plugin author declares `struct <program>_aux { ... };` in C and anchors it with the `VINBERO_PLUGIN_AUX_TYPE` macro, the type stays in BTF. When a SID is created, the server encodes the JSON into bytes through the BTF and writes them to `sid_aux_entry.plugin_raw`.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero
    participant PS as PluginServer (registry)
    participant AM as sid_aux_map

    Op->>V: PluginRegister {map_type: "endpoint", index: 32,<br/>bpf_elf, program: "my_plugin"}
    V-->>PS: store spec.Types.TypeByName("my_plugin_aux")
    V-->>Op: Registered

    Op->>V: SidFunctionCreate<br/>{trigger_prefix: "fc00:1::100/128", action: 32,<br/>plugin_aux_json: '{"limit": 100, "src_mac": "aa:bb:cc:dd:ee:ff"}'}
    V->>PS: AuxType(slot=32) → *btf.Struct
    V-->>V: BTF walk → bytes (at most 256B)
    V->>AM: sid_aux_map[idx] = bytes (plugin_raw variant)
    V-->>Op: Created
```

For the well-known typedefs (`vinbero_mac_t` / `vinbero_ipv4_t` / `vinbero_ipv6_t` / `vinbero_ipv4_prefix_t` / `vinbero_ipv6_prefix_t`), the encoder parses the string forms (`"aa:bb:cc:dd:ee:ff"` / `"10.0.0.0/24"` and so on) automatically. This is mutually exclusive with `plugin_aux_raw` (raw hex).

---

## Observing statistics

Reads and resets the XDP packet processing counters. This needs `enable_stats: true` in the configuration.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero
    participant BPF as stats_map (per-CPU)

    Op->>V: StatsShow
    V->>BPF: read the per-CPU stats_map
    BPF-->>V: counters of each CPU
    V-->>V: sum across CPUs
    V-->>Op: [{name: "RX_PACKETS", packets: 10000, bytes: 1500000},<br/>{name: "PASS", packets: 8450, bytes: 1267500},<br/>{name: "DROP", packets: 50, bytes: 7500},<br/>{name: "REDIRECT", packets: 1500, bytes: 225000},<br/>{name: "ABORTED", packets: 0, bytes: 0},<br/>... (all STATS_MAX counters)]

    Op->>V: StatsReset
    V->>BPF: zero all keys on all CPUs
    V-->>Op: Reset OK
```

`StatsShow` returns every counter in `stats_map`: the five overall per-action counters (`RX_PACKETS`, `PASS`, `DROP`, `REDIRECT`, `ABORTED`, where `XDP_ABORTED` marks a BPF runtime failure) together with all per-cause drop, hand-off and BUM counters ([troubleshooting.md](troubleshooting.md)). The number of invocations per tail-call target slot comes from `StatsSlotShow` / `vinbero stats slot show`, for builtins and plugins alike.

---

## Error handling and bulk operations

The Create/Delete APIs take many entries in one call and report errors per entry (partial success).

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Note over Op,V: Bulk Create (partial success)

    Op->>V: Headendv4Create<br/>{headendv4s: [<br/>  {trigger_prefix: "10.0.0.0/24", ...},<br/>  {trigger_prefix: "INVALID", ...},<br/>  {trigger_prefix: "10.2.0.0/24", ...}<br/>]}
    V-->>V: 10.0.0.0/24 → success
    V-->>V: INVALID → parse error (skip it and continue)
    V-->>V: 10.2.0.0/24 → success
    V-->>Op: {created: [{trigger_prefix: "10.0.0.0/24", ...},<br/>{trigger_prefix: "10.2.0.0/24", ...}],<br/>errors: [{trigger_prefix: "INVALID", reason: "parse error"}]}

    Note over Op,V: Bulk Delete (partial success)

    Op->>V: Headendv4Delete<br/>{trigger_prefixes: ["10.0.0.0/24","10.99.0.0/24"]}
    V-->>V: 10.0.0.0/24 → success
    V-->>V: 10.99.0.0/24 → key not found
    V-->>Op: {deleted_trigger_prefixes: ["10.0.0.0/24"],<br/>errors: [{trigger_prefix: "10.99.0.0/24", reason: "not found"}]}

    Note over Op,V: Resource reference check (deletion blocked)

    Op->>V: VrfDelete {names: ["vrf100"]}
    V-->>V: scan the whole SID map: "fc00:3::3/128" refers to vrf100
    V-->>Op: {errors: [{trigger_prefix: "vrf100",<br/>reason: "VRF is referenced by SID fc00:3::3/128"}]}

    Op->>V: VrfDelete {names: ["tenant-a"]}
    V-->>V: scan the headend maps: entries remain under the vrf_id of tenant-a
    V-->>Op: {errors: [{trigger_prefix: "tenant-a",<br/>reason: "headend entries remain in this VRF: 1 of the operator (headend-v4 / headend-v6 delete or flush --vrf tenant-a)"}]}

    Op->>V: VrfBridgeDetach {vrf_name: "evi-100"}
    V-->>V: scan the SID aux map: "fc00:3::3/128" refers to br100
    V-->>Op: FailedPrecondition:<br/>"bridge is referenced by SID fc00:3::3/128"
```

`VrfDelete` is rejected while any ingress AC, `vrf-bgp` binding, attached bridge facet, attached IRB facet (or an IRB facet on another VRF referencing this L3 VRF), headend entry in this VRF, SID reference, or plugin decap-VRF grant remains. Clear those references first (`VrfAcRemove`, `VrfBgpUnbind`, `VrfIrbDetach`, `VrfBridgeDetach`, `Headendv4/v6Delete` or `Flush`, `SidFunctionDelete`, or by removing them from the control-plane plugin's declaration / `CplanePluginUnregister`), then delete the VRF ([vrf.md](vrf.md#deletion)). A headend entry can be gone while its RPC or plugin owner record remains, and that record alone still refuses the delete: clear RPC records with a scoped flush (`Headendv4Flush` / `Headendv6Flush`) and plugin records through the owning plugin.

Error response structure:
```
OperationError {
  trigger_prefix: string  // identifier of the failed entry
  reason: string          // reason for the error
}
```

---

## L2 VLAN cross-connect (End.DX2V) setup

End.DX2V cross-connects several VLANs to different output ports with a single SID. It does no MAC address learning, no FDB and no flooding (RFC 8986 Sec.4.10).

```mermaid
sequenceDiagram
    participant Op as Operator
    participant R3 as Router3 (Vinbero)

    Note over Op,R3: Phase 1: create the VLAN table

    Op->>R3: VlanTableCreate<br/>{table_id: 1, vlan_id: 100, interface_name: "eth1"}
    R3-->>R3: interface_name → resolve ifindex → write BPF dx2v_map
    R3-->>Op: Created

    Op->>R3: VlanTableCreate<br/>{table_id: 1, vlan_id: 200, interface_name: "eth2"}
    R3-->>R3: interface_name → resolve ifindex → write BPF dx2v_map
    R3-->>Op: Created

    Note over Op,R3: Phase 2: register the SID

    Op->>R3: SidFunctionCreate<br/>{trigger_prefix: "fc00:3::3/128", action: End.DX2V,<br/>table_id: 1}
    R3-->>R3: write BPF sid_function_map + sid_aux_map
    R3-->>Op: Created

    Note over Op,R3: VLAN Cross-connect Ready
```

---

## Deleting resources

Delete resources in the reverse order of registration. A delete fails while something still depends on the resource.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero

    Op->>V: BdPeerDelete {bd_ids: [100]}
    V-->>Op: Deleted

    Op->>V: HeadendL2Delete {targets: [{interface_name: "eth0", vlan_id: 100}]}
    V-->>Op: Deleted

    Op->>V: SidFunctionDelete {trigger_prefixes: ["fc00:3::3/128"]}
    V-->>Op: Deleted

    Op->>V: VrfBridgeDetach {vrf_name: "evi-100"}
    V-->>V: check SID references → none → OK
    V-->>V: unregister FDBWatcher + netlink: delete bridge
    V-->>Op: Deleted

    Op->>V: VrfDelete {names: ["evi-100"]}
    V-->>Op: Deleted
```

`VrfBridgeDetach` deletes the bridge facet and leaves the VRF object itself; call `VrfDelete` afterwards when removing the VRF altogether. The SID calls resolve `bridge_name` and `vrf_name` against Linux by interface name, so only a missing interface fails (or, for `uT` / `End.T(REP)`, a link that is not a VRF); a headend `vrf_name` must be a known VRF ID.

| Out-of-order call | Error returned |
|---|---|
| `SidFunctionCreate` (`End.DT2` / `End.DT2M`) with a `bridge_name` that no interface has | Per-entry error: `bridge "<name>": ...` (interface not found) |
| `SidFunctionCreate` (`End.DT4` / `DT6` / `DT46` / `End.T` / `uT` / `End.T(REP)`) with a `vrf_name` that no interface has | Per-entry error: `vrf "<name>": ...` (interface not found); `uT` / `End.T(REP)` also reject a non-VRF link with `"<name>" is a <type> device, not a vrf` |
| `Headendv4Create` / `Headendv6Create` with a `vrf_name` that is not a known VRF | Per-entry error: `unknown VRF "<name>"` |
| `SidFunctionCreate` with `plugin_aux_json` before `PluginRegister` | Per-entry error: `plugin at slot <N> does not declare <program>_aux BTF; register a plugin that uses VINBERO_PLUGIN_AUX_TYPE` |
| `VrfBridgeDetach` while an IRB facet remains, a non-exporter End.DT2/DT2M SID references the bridge by ifindex, or a runtime port (`VrfBridgeMemberAdd`) is still enslaved | `FailedPrecondition` naming the IRB facet, the referencing SID, or the remaining runtime ports |
| `VrfDelete` while any AC, binding, bridge, IRB, headend entry, SID, or plugin decap-VRF grant remains, or an RPC/plugin owner record is left with no headend value | Per-entry error naming the remaining reference (and, for ACs, bindings, facets and headend entries, how to clear it) |

### Bulk deletion (Flush)

Each control resource service has a `*Flush` RPC that clears its maps in one call. The server runs List → iterate → Delete one entry at a time, in two phases so that it never mutates a BPF map while iterating over it, and returns `deleted_count`.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant V as Vinbero
    participant BPF as BPF map

    Op->>V: SidFunctionFlush {}
    V->>BPF: ListSidFunctions → keys[]
    loop each key
        V->>BPF: RemoveSidFunction(key, OwnerRPC)<br/>(SIDs owned by BGP or a plugin stay)
        V-->>V: a removed SID with built-in aux only:<br/>auxAlloc.FreeOwner(idx, AuxOwnerBuiltin)
    end
    V-->>Op: {deleted_count: N}
```

Scoped flushes are supported: `Headendv4Flush` and `Headendv6Flush` take `vrf_name` or `all_vrfs` (defaulting to the global VRF and removing RPC-owned and ownerless entries, leaving BGP and plugin entries intact), `SidFunctionFlush` removes RPC-owned and ownerless SIDs (and ends operator holds when `release_holds` is set), `FdbFlush` can be narrowed by `bd_id` / `keep_static`, `BdPeerFlush` by `bd_id`, and `VlanTableFlush` by `table_id`. The CLI requires `--yes` (`vinbero sid flush --yes`).

---

## Reconcile at restart

`state.json` restores managed kernel devices (Bridges, VRFs, IRB facets, runtime-attached devices), VRF IDs, runtime ACs and ingress policy, API-created L2 headend circuits (`HeadendL2Create`), Ethernet Segments (`EsCreate`), runtime locators, and runtime `vrf-bgp` bindings, plus (when started with `--bgp-enabled`) auto-advertised service SIDs, local SR Policies, MUP routes, explicit BGP advertisements, and runtime BGP peers, keychains and policies. Missing managed bridges and VRFs are recreated; a runtime-attached device that still exists is reattached and one that is gone is forgotten. A saved L2 circuit comes back only on the interface that has its saved ifindex, name and MAC; if any of them changed, its record and its entry are removed and the circuit must be created again, even with `pin_maps` enabled. With `settings.pin_maps.enabled`, the pinned control BPF maps are also reused from `settings.pin_maps.path` (default `/sys/fs/bpf/vinbero`), carrying over map-only entries (SIDs, L3 headends, static FDB entries, operator BD peers, VLAN tables and SID holds).

```mermaid
sequenceDiagram
    participant V as Vinbero
    participant P as settings.pin_maps.path
    participant S as state.json
    participant K as Linux Kernel

    V->>P: open or create the control maps (PinByName reuses the pinned ones with pin_maps.enabled)
    P-->>V: control maps (SID / Headend / FDB / BD peer / ...)
    V-->>V: RecoverAuxIndices + RecoverSidHolds

    V->>S: read the state file
    S-->>V: {vrfs, bridges, irbs, devices, vrf_objects,<br/>runtime_l2_circuits, runtime_locators, ...}
    V->>V: restore Ethernet Segments (esi_map) and L2 circuits (headend_l2_map)

    loop each managed kernel resource
        V->>K: netlink: LinkByName(name)
        alt exists
            K-->>V: ifindex=42
            V->>V: adopt and update ifindex
        else does not exist
            K-->>V: not found
            V->>K: netlink: recreate
            K-->>V: ifindex=55
        end
    end

    V->>S: save the reconciled state
    V->>V: restore ACs, locators, bindings,<br/>and (with BGP) service SIDs, SR Policies and routes
```

See [persistence.md](persistence.md) for details. With pinning disabled, entries written directly to BPF maps without a `state.json` record (`sid create`, `hv4` / `hv6 create`, `peer create`, `vt create`, `fdb create`, and SID holds) start empty and must be pushed again by an external controller. `settings.sid_hold_time_sec` defaults to `0`, which disables holds; a positive value holds a deleted `/48` or longer SID for that long. A hold lasts through a restart only with `pin_maps`, and the restart counts a pinned hold's interval again from the start; an unpinned hold lapses and the controller cannot replay it.
