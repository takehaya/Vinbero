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

    Op->>R1: HeadendL2Create<br/>{vlan_id: 100, interface_name: "eth0",<br/>segments: ["fc00:2::1","fc00:3::3"], bd_id: 100}
    R1-->>Op: Created

    Op->>R3: HeadendL2Create<br/>{vlan_id: 100, interface_name: "eth1",<br/>segments: ["fc00:2::2","fc00:1::2"], bd_id: 100}
    R3-->>Op: Created

    Note over Op,R3: Phase 4: register the remote PEs (both ends)

    Op->>R1: BdPeerCreate<br/>{bd_id: 100, segments: ["fc00:2::1","fc00:3::3"]}
    R1-->>Op: Created

    Op->>R3: BdPeerCreate<br/>{bd_id: 100, segments: ["fc00:2::2","fc00:1::2"]}
    R3-->>Op: Created

    Note over Op,R3: L2VPN Ready
```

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

    Op->>R1: HeadendL2Create<br/>{vlan_id: 0, interface_name: "eth0", bd_id: 0,<br/>segments: ["fc00:2::1","fc00:3::3"]}
    R1-->>R1: interface_name → resolve ifindex → write BPF map
    R1-->>Op: Created

    Op->>R3: HeadendL2Create<br/>{vlan_id: 0, interface_name: "eth1", bd_id: 0,<br/>segments: ["fc00:2::2","fc00:1::2"]}
    R3-->>Op: Created

    Note over Op,R3: P2P L2VPN Ready (no MAC learning, no BUM flooding)
```

Compared with P2MP:
- No Bridge or FDBWatcher needs to be created
- End.DX2 (fixed OIF) is used instead of End.DT2 (which looks up the MAC learning table)
- No BdPeer needs to be registered (no BUM replication)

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

This setup forwards VPN routes that carry a color extended community (RFC 9012) over the transport segment list of an SR Policy (RFC 9256 / RFC 9830). An SR Policy is identified by {color, endpoint}; the operator either defines it locally or it is learned through BGP. This section shows an operator-defined policy, and the next section covers learning through BGP.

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

Best-path selection on receipt follows RFC 9256 §2.9. The active candidate is the one with the highest Preference, then the one with the preferred protocol-origin (local > BGP > PCEP), then the one with the lowest originator (AS number and address), and finally the one with the highest distinguisher. Operator-defined policies (origin local) and BGP-learned ones (origin BGP) compete in the same {color, endpoint} table and are selected by the same rules.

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

`mode` accepts only the values for which the map's PROG_ARRAY has a built-in program, plus the plugin slots. Whether a plugin is registered in the slot is not checked. Until one is, a packet the kernel would forward is dropped and counted as `SLOT_EMPTY_DROP`, so that it does not leave without encap; a packet the kernel does not forward (one to an address of this node, one it has no route for) goes on to the kernel, and so does any packet of an entry in a tenant VRF, which the kernel routes in that VRF ([troubleshooting.md](troubleshooting.md#ingress-vrf--parsing--srh--hop-limit)). Headendv4 accepts H.Encaps, H.Encaps.Red, H.M.GTP4.D, H.M.GTP4.D (F-TEID) and the plugin slots (16-31). Headendv6 adds H.Insert and H.Insert.Red to these, and its GTP modes are H.M.GTP6.D and its F-TEID version. With UNSPECIFIED, H.Insert for IPv4, an L2 mode and so on, the tail call would fail for every packet, so such requests are rejected at create time. The first entry of `segments` is the outer destination and must be an IPv6 unicast address that other nodes can reach; IPv4, IPv4-mapped, loopback, link-local and multicast addresses are rejected there. A later entry only goes into the SRH, where RFC 9800 lets it be a REPLACE-C-SID container in packed format, whose 128 bits can read as any of these, so it only has to be IPv6: IPv4, `::` and a zone are rejected. Empty segments are rejected. `src_addr` gets the same check in the modes that write it into the packet as its source. H.Insert and H.Insert.Red keep the packet's own source, and the F-TEID modes use the session's source, so these modes do not write `src_addr` into the packet and only check that it parses as an address. Built-in modes need at least one segment, except the F-TEID modes, which use the session's segments. A plugin slot entry can be created without segments (leave out `--segments` on the CLI). H.Insert also puts the original destination into the SRH, so it allows up to 9 segments. Get returns the entry for exactly the given prefix, and returns NotFound when only an entry for a wider prefix that contains it exists. Delete likewise returns an error starting with `not found` when there is no entry for the prefix.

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

Adds SRv6 to IPv6 traffic. H.Insert inserts an SRH into the existing IPv6 header, and H.Encaps fully encapsulates the packet in an outer IPv6 header. H.Insert and H.Insert.Red hand a packet with a Hop-by-Hop Options header to the kernel unchanged, which forwards it by its own routes for the ingress (the VRF's table for an AC enslaved to a VRF device), without the policy; with no route there, as under the unreachable default of a VRF vinberod manages, it answers with an ICMPv6 Destination Unreachable. RFC 8200 Sec.4.1 keeps that header right after the IPv6 header, so the SRH would have to go behind it, where Vinbero's SIDs do not look for one: they read an SRH only right after the IPv6 header ([usid.md](usid.md)). H.Encaps carries such a packet whole.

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
    V-->>Op: {action: End.X, nexthop: "fe80::1", oif: 2,<br/>flavor: NONE}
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

The inserted SRH ends at the next segment of the SRH it was put in front of. The policy may end without PSP: a SID that receives an SRH with Segments Left 0 followed by another SRH pops the spent one and serves the one behind it, as RFC 8986 Sec.4.1 goes on to the next header. So the last segment of the inserted policy can be End.DT4, or an End that goes on along the original SRH. This holds for a packet that reaches the SID from the network and for one an End, or a uN shift, on this node hands to it. One spent SRH is popped; a second one behind it is left to the SID's behavior. The C-SID behaviors (uN, uA, uT, REPLACE-CSID), whose DA can still hold segments at Segments Left 0, and plugin SIDs get the packet as it arrived, so a policy that ends at one of them ends with PSP.

Checks at create time: End.B6 accepts only 1 to 9 segments with `H_INSERT` or `H_INSERT_RED`, and End.B6.Encaps only 1 to 10 segments with `H_ENCAPS` or `H_ENCAPS_RED` (`UNSPECIFIED` works as `H_INSERT` / `H_ENCAPS`). For a SID with no segments, too many segments, or a mode the action does not run, the data plane would drop every packet or run in a different mode, so the create fails. End.DX2 requires a non-zero `oif` for the same reason. End.B6.Encaps writes `src_addr` as the source of the outer IPv6 header, so it requires an IPv6 address other than `::`. The End.B6 insert does not read `src_addr`, so it can be left out.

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

About `args_offset`: Args.Mob.Session (the TEID and so on) is stored from byte `args_offset` of the 128-bit SID. Args.Mob.Session is 9 bytes for GTP4 (End.M.GTP4.E, H.M.GTP4.D) and 5 bytes for GTP6 (End.M.GTP6.D, End.M.GTP6.D.Di, End.M.GTP6.E, H.M.GTP6.D), so to keep it inside the SID, specify 0-7 for GTP4 and 0-11 for GTP6. The API rejects values outside these ranges. End.M.GTP6.D, H.M.GTP4.D and H.M.GTP6.D write the arguments into a SID the packet is sent to, so `args_offset` cannot be omitted for them and 0 is rejected: a SID starts with its locator, and arguments written from byte 0 would overwrite it and send the packet nowhere. End.M.GTP6.D.Di does not read `args_offset`. Headend modes that do not write Args.Mob.Session, such as H.Encaps, do not use `args_offset`; Headendv4 accepts 0-15 and Headendv6 0-11. H.M.GTP4.D and H.M.GTP6.D write the arguments into the last SID of `segments` (SRH[0]), and into the outer destination only when there is one segment. The SIDs before it are sent as configured, so they still match a /128 SID. In the example above, the arguments go into `fc00:3::3`, and the destination `fc00:2::1` is left unchanged. End.M.GTP4.E and End.M.GTP6.E read the arguments from their own destination address, so the length of `trigger_prefix` must be at most `args_offset`×8 bits (/56 or shorter for `args_offset` 7, /64 or shorter for 8). End.M.GTP6.D writes the arguments into the last SID (SRH[0]), and into the destination too only when the next SID is the last one. It never writes them into its own SID, so its own SID can be registered as a /128.

End.M.GTP6.D takes two forms of input. GTP-U/IPv6 without an SRH, sent by a legacy gNB to the SID (RFC 9433 §6.3), is encapsulated into the SR policy given by `segments` from the source `src_addr`, as H.M.GTP6.D does for a headend entry: the destination is the first SID and the arguments go into the last SID. A SID created without `segments` leaves such packets to the kernel, or to an H.M.GTP6.D headend whose prefix covers the SID, as before. GTP-U carried behind an SRH with Segments Left 1 or more is Vinbero's own form: the SID removes the UDP and GTP-U headers and sends the packet to the next SID of that SRH, with or without `segments`. A GTP-U packet behind an SRH with Segments Left 0 is not converted.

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
    alt not learned yet
        XDP->>FDB: CreateFdb(bd_id, mac, {oif, is_remote=0})
        Note right of FDB: last_seen = bpf_ktime_get_ns()
    end
    XDP->>XDP: SRv6 encap → forward

    Note over CE,BR: Remote MAC learning (at End.DT2 decap)

    XDP->>XDP: receive SRv6 packet → decap
    XDP->>FDB: MAC lookup (bd_id, inner_src_mac)
    alt not learned yet
        XDP->>FDB: CreateFdb(bd_id, mac, {peer_index, is_remote=1})
    end
    XDP->>BR: forward the decapsulated L2 frame to the bridge

    Note over CE,BR: Netlink FDB sync

    BR->>FW: RTM_NEWNEIGH (bridge FDB update)
    FW->>FW: AF_BRIDGE? registered bridge? → filter
    FW->>FDB: CreateFdb(bd_id, mac, {oif=link_ifindex})

    Note over CE,BR: Aging

    FW->>FW: periodic timer (aging_seconds)
    FW->>FDB: AgeFdbEntries(max_age_ns, keep)
    FDB-->>FW: deleted: N entries
    Note right of FDB: entries with is_static=1 are not deleted
```

What the is_remote flag means:
- `is_remote=0`: a MAC learned from a local CE (recorded by H.Encaps.L2)
- `is_remote=1`: a MAC received from a remote PE over SRv6 (recorded by End.DT2)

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
    V-->>Op: [{name: "RX_PACKETS", packets: 10000, bytes: 1500000},<br/>{name: "PASS", packets: 8450, bytes: 1267500},<br/>{name: "DROP", packets: 50, bytes: 7500},<br/>{name: "REDIRECT", packets: 1500, bytes: 225000},<br/>{name: "ABORTED", packets: 0, bytes: 0}]

    Op->>V: StatsReset
    V->>BPF: zero all keys on all CPUs
    V-->>Op: Reset OK
```

The global per-action counters are RX_PACKETS, PASS, DROP, REDIRECT and ABORTED (XDP_ABORTED is the action taken when a BPF program fails). The number of invocations per tail-call target slot comes from `StatsSlotShow` / `vinbero stats slot show`, for builtins and plugins alike.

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

Besides SID references, VrfDelete is also rejected while ingress ACs remain or a vrf-bgp binding exists. Remove those first with `VrfAcRemove` / `VrfBgpUnbind`, then delete the VRF (see the lifecycle in [vrf.md](vrf.md)).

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
```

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

Partial flushes are supported: `FdbFlush` can be narrowed by `bd_id` / `keep_static`, `BdPeerFlush` by `bd_id`, and `VlanTableFlush` by `table_id`. The CLI requires `--yes` (`vinbero sid flush --yes`).

---

## Reconcile at restart

The network resources (Bridge / VRF) are restored from `state.json` through netlink. With `settings.pin_maps.enabled`, the control BPF maps themselves are also reused from `/sys/fs/bpf/<path>/`, so the SID / Headend / FDB / BD peer entries and the rest carry over as well.

```mermaid
sequenceDiagram
    participant V as Vinbero
    participant K as Linux Kernel
    participant S as state.json
    participant P as /sys/fs/bpf/vinbero/

    V->>S: read the state file
    S-->>V: {bridges: [...], vrfs: [...]}

    loop each managed resource
        V->>K: netlink: LinkByName(name)
        alt exists
            K-->>V: ifindex=42
            V->>V: update ifindex
        else does not exist
            K-->>V: not found
            V->>K: netlink: recreate
            K-->>V: ifindex=55
        end
    end

    V->>S: save the state

    opt pin_maps.enabled
        V->>P: open-or-create the existing maps (PinByName)
        P-->>V: 25 control-state maps (SID/Headend/FDB/...)
        V-->>V: RecoverAuxIndices (restore the allocator state)
    end
```

See [persistence.md](persistence.md) for details. With pinning disabled, the SID / Headend and other entries all start empty, so an external controller has to push them again.
