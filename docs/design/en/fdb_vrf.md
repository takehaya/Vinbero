# L2VPN / L3VPN data plane design

## Overview

This document describes the data plane design for L2VPN and L3VPN over SRv6.
Packets are forwarded on the XDP hot path, while the kernel bridge serves as the slow path and supports MAC learning.

## L3VPN (End.DT4/DT6/DT46)

### How it works

Vinbero uses `bpf_fib_lookup(params.ifindex=VRF)` on a Linux VRF.
VRF devices are created with the `VrfService/VrfCreate` API as the kernel facet of a first-class VRF object, assigning a `vrf_id` at the same time. When a SID is registered, its `ifindex` is resolved from `vrf_name`. For the VRF object as a whole, see [vrf.md](vrf.md).

```
VrfCreate API → netlink: create VRF + unreachable default in the table (+ assign vrf_id)
SidFunctionCreate API → vrf_name → resolve ifindex → write BPF map

Packet processing:
  SRv6 packet → SID match → sid_aux_entry.l3vrf.vrf_ifindex
    → decapsulate → bpf_fib_lookup(ifindex=VRF) → redirect
      (a destination missing from the VRF table hits the unreachable default and is dropped)
```

## L2VPN (End.DT2 + H.Encaps.L2)

### Bridge Domain (BD)

The FDB is scoped by Bridge Domain ID. Namespacing the FDB by BD ID instead of by VLAN prevents collisions when VLANs overlap.

For a detailed explanation of BDs themselves, see [bridge_domain.md](bridge_domain.md).

### Data flow

```
H.Encaps.L2 sender (customer port)

  XDP:
    ① headend_l2_map[(ifindex, vlan_id)] → headend_entry (includes bd_id)
    ② src MAC learning: fdb_map[(bd_id, src_MAC)] = {oif=ingress_ifindex}
       a dynamic local entry on the same circuit refreshes only last_seen
       remote and static entries are not overwritten
    ③ dst MAC check
       ├─ broadcast/multicast → tc mode: BUM meta + XDP_PASS → TC clone flood / xdp mode: devmap flood
       ├─ IRB gateway MAC → route in the L3 VRF
       ├─ fdb_map hit, local → tc mode: XDP_PASS (bridge) / xdp mode: redirect to oif
       ├─ fdb_map hit, remote → bd_peer_map → SRv6 encap → redirect
       └─ fdb_map miss → tc mode: BUM meta + XDP_PASS → TC clone flood / xdp mode: devmap flood

  When bd_id == 0:
    No MAC learning. Every frame is SRv6-encapsulated directly with H.Encaps.L2 (for P2P)

End.DT2 receiver

  XDP:
    ① SID match → sid_aux_entry.l2.bd_id, bridge_ifindex
    ② decapsulate → inner L2 frame
    ③ learn the inner src MAC as a remote entry
       At End.DT2M, if split horizon excluded some ports, skip learning and go to ④
       bd_peer_reverse_map resolves outer src → peer_index in O(1)
       skip plugin peers and preserve static entries and entries pointing at an ES peer (32 to 63)
       End.DT2U and End.DT2M keep a local learn under 30 s old from the same automatic segment when the sender matches an RT4 member
       If End.DT2M keeps that entry and src_MAC equals dst_MAC, flood and skip step ④
    ④ fdb_map[(bd_id, dst_MAC)] lookup
       ├─ local hit → redirect to oif, or drop if End.DT2M excluded that port
       └─ remote hit, miss or group destination → flood
       End.DT2M with partial exclusions sends floods to tc for the remaining ports.
       A local hit outside the port table also goes to tc. If metadata cannot fit, the first segment decides for the BD.
       With no exclusions, floods use the devmap (xdp mode) or bridge_ifindex and drop without either.

FDB watcher (auxiliary)
  registered dynamically with FDBWatcher when the VrfBridgeAttach API is called
  Netlink RTM_NEWNEIGH → identify the bridge by MasterIndex → sync to fdb_map tagged with bd_id
```

### BUM forwarding

In the default `tc` mode (`settings.l2.bum_mode: tc`), XDP returns only one action per packet and hands BUM replication to TC BPF. For `xdp` mode, which floods through a devmap in XDP, see [bum_mode.md](bum_mode.md).

TC makes one clone per populated flood slot, skipping any peer with `HEADEND_FLAG_FLOOD_EXCLUDE` set, any peer on the source AC's Ethernet Segment, and any empty slot. If the frame cannot carry the BUM metadata, TC makes no clone and only the bridge's local flood remains.

An `xdp`-mode BD whose devmap is missing, either because it is not built yet or because the control plane cannot serve it in `xdp` mode, behaves like a `tc`-mode BD: BUM uses TC replication and local unicast goes to the bridge. When the devmap is present, `xdp` mode redirects local unicast to another port and drops frames whose destination MAC was learned on the ingress port itself (`L2_HAIRPIN_DROP`).

Processing proceeds in three steps:

1. XDP detects a BUM frame, writes `vlan_id` into the metadata with `bpf_xdp_adjust_meta`, and returns `XDP_PASS`.
2. TC Mode 1 reads the metadata and, for each PE in `bd_peer_map` that the frame should be flooded to, injects a clone into the ingress of the copy device (`vinbero-bum`) with `clone_redirect`.
3. TC Mode 2 adds the SRv6 header to each clone, writes the frame's VLAN tags back into the inner frame, and redirects it.

The tags must be written back because, before tc runs, the kernel moves the outer VLAN tag out of the packet data into `skb->vlan_tci` under both generic and native XDP. When `bpf_skb_vlan_pop` removes it, the next tag (the inner tag of a QinQ frame) moves into `skb->vlan_tci` in the same way. Any tag left there would go out on the SRv6 packet, so TC Mode 2 removes that one as well. The inner frame receives its original tags back with their TPID and TCI, including priority, matching how `xdp` mode and known unicast carry frames. This includes a priority tag (VID 0) on a frame from an untagged circuit. A tag removed by the NIC before XDP (RX VLAN offload) also lives in `skb->vlan_tci` and is written back the same way, even though XDP never saw it. Frames with more than two tags are not copied.

The copy device (`vinbero-bum`) is a veth pair created by vinberod at startup. Its peer (`vinbero-bum-p`) stays down, so the copy device transmits nothing on its own and receives nothing except clones. It carries `vinbero_tc_ingress` on TCX ingress and has no XDP program attached.

The copy device prevents re-classification under generic XDP. If a clone were injected back into the ingress port, generic XDP would run the XDP program a second time after the kernel had already moved the outer VLAN tag into `skb->vlan_tci`. A clone from a tagged circuit would then look like a frame from the port's untagged circuit (`{ifindex, 0}`), and a QinQ clone would match the circuit of its inner tag: default-deny would drop it, or another customer's circuit on that key would encapsulate it to that customer's peer. Clones injected into the copy device bypass XDP, so encapsulation works identically under generic and native XDP.

Clone request handling and transitions work as follows:

- TC Mode 2 reads the source AC from `skb->cb` and looks up that AC's ingress VRF and FIB. It accepts the request in `skb->cb` only on the copy device or on the source AC named in the request, where clones are sent while no copy device is available.
- On any other device, those bytes in `skb->cb` belong to another subsystem such as a qdisc, GRO, or a veth peer's stack, so the frame continues unchanged unless it also carries the BUM metadata of vinberod's XDP program, in which case it is treated as an unaccepted copy and dropped.
- Each encapsulated copy leaves with the request cleared so that a veth peer's tc program, either on this node or on another node running generic XDP, does not treat it as a request again.
- A copy already in flight back to the source AC when the copy device becomes active is still accepted on that AC. A copy in flight to the copy device when the copy device is deactivated is not accepted, and because the copy device's peer is down, it goes nowhere.
- During a `graceful_restart`, vinberod passes the copy device name to its own programs before replacing the earlier program on the copy device, so copies still emitted by the earlier programs on the ACs are accepted. A copy created by an older program from before the copy device existed, sent back to its source AC with the old marker, is also accepted there as long as it carries its frame's BUM metadata and names that AC's circuit.
- A request accepted on an AC must name that AC's own circuit, BD, VLAN, and a peer targeted by the flood, because a sender behind a veth can set arbitrary bytes in `skb->cb`. Any unaccepted copy with either marker that carries its frame's BUM metadata is dropped and counted in `BUM_TC_COPY_DROP` to prevent double flooding; without BUM metadata, it continues as an ordinary frame.

Copy device lifecycle and failure fallback work as follows:

- vinberod tags the veth it creates with an interface alias and never uses or deletes any device of the same name that lacks that alias.
- When the copy device cannot be set up or is deleted while vinberod is running, vinberod logs a warning and falls back to injecting clones into the ingress port. Setup can fail if a non-vinberod device or a device carrying an XDP program already exists with that name, if another TCX program is attached to its ingress (such as from a second vinberod in the same namespace), if its peer is not `vinbero-bum-p` in the same namespace, or if the TCX program cannot be attached.
- Clones also fall back to the ingress port with a warning while the copy device is down, has an XDP program attached, has its peer in another namespace, or has lost vinberod's TCX link. A 1-minute sweep in the device watch catches deletions or state changes whose notifications were missed while subscribed.
- During a `graceful_restart`, the earlier process's programs keep their own copy device setting until `TakeOverPrograms`. vinberod keeps the copy device's peer down even when reusing an existing device or if something brings the peer up, and deletes the device only when no TCX program remains on its ingress.
- `vinbero device attach` refuses any copy device, including one tagged by another vinberod and under any name. An unrelated interface named `vinbero-bum` still attaches as before, which works under native XDP while leaving the generic XDP re-classification problem in place.
- vinberod deletes the copy device on shutdown, except under `graceful_restart`. See [Attaching the XDP program](persistence.md#attaching-the-xdp-program).

### Port VLAN

The key of `headend_l2_map` is `(ifindex, vlan_id)`.
The same VLAN can be bound to a different BD on each port, and untagged traffic uses `vlan_id=0`.

| Case | Key | Meaning |
|--------|------|------|
| tagged | `(eth1, VLAN=100)` | Make VLAN 100 on eth1 an L2VPN |
| untagged | `(eth1, VLAN=0)` | Make untagged traffic on eth1 an L2VPN |
| Same VLAN, different BDs | `(eth1, 100)` and `(eth2, 100)` | Bound to different BDs |

### XDP MAC learning

Because XDP sees frames before the bridge does, H.Encaps.L2 writes the source MAC into `fdb_map` directly in XDP. The FDB can be populated by XDP alone without relying on the bridge, while the FDB watcher assists by learning from frames handed to the kernel via `XDP_PASS`.

Local learning in XDP never overwrites remote entries, preventing local learning on the H.Encaps.L2 path from clobbering remote MACs learned by End.DT2. A local frame does not refresh a remote entry's age either, so traffic from a host that moved locally does not keep its core-learned entry alive; the control plane takes the MAC over or the entry ages out.

A source MAC with the group bit set (broadcast or multicast) is not learned, and a frame addressed to a group MAC is flooded without an FDB lookup. A MAC that the kernel bridge reports learning on a port replaces a remote entry and supersedes a received RT2 via MAC Mobility; see [srv6_bgp.md](./srv6_bgp.md#mac-mobility).

In tc mode XDP can report a returning MAC held by an RT2 even if the bridge silently refreshes its entry.
The AC port must belong to the BD's bridge.
On an Ethernet Segment the report also requires `--auto-esi-routes` and an RT2 with the same nonzero ESI.
With this option, a local frame can also reclaim a dynamic remote entry learned from the core in either mode.
In both modes End.DT2U and End.DT2M preserve a dynamic local entry for 30 seconds after the last local learn if the circuit has this option and the outer source matches a member's RT4 next hop.

### BPF maps

| Map | Key | Value | Purpose |
|--------|------|-----|------|
| `sid_function_map` | IPv6 prefix (LPM) | action, flavor, aux_index | SID → endpoint function |
| `sid_aux_map` | aux_index | vrf_ifindex, bd_id, bridge_ifindex | Per-behavior parameters of a SID |
| `headend_l2_map` | (ifindex, vlan_id) | segments, src_addr, bd_id | Port+VLAN → L2 encap settings |
| `fdb_map` | (bd_id, MAC) | oif, is_remote, is_static, peer_index (local: the circuit's VLAN), bd_id (legacy), last_seen, esi | MAC in a BD → where to send it |
| `bd_peer_map` | (bd_id, index) | headend_entry | Remote PEs in a BD. Index 0 to 31 are flood slots, 32 to 63 are Ethernet Segment peers, and 64 to 127 are unicast-only peers such as those from RT2 |
| `bd_peer_reverse_map` | (bd_id, src_addr) | index (peer_index), esi | Reverse lookup from outer src to peer_index |

For the index ranges of `bd_peer_map` and the per-BD node limit (32 remote PEs, 33 nodes total), see [bum_mode.md](bum_mode.md#flood-slots-and-the-number-of-nodes-in-a-bd). Remote learning updates dynamic entries in the flood and unicast ranges alike. It skips peers owned by control plane plugins. Neither local nor remote XDP learning overwrites static entries (from `FdbCreate`, BGP RT2 or control plane plugins) or entries pointing to an Ethernet Segment peer. Forwarding uses the BD ID in the key and ignores the legacy copy in the value.

## IRB forwarding

In the [RT5 and IRB example](srv6_bgp.md#routing-between-subnets-with-rt5-and-irb), `10.1.0.10` sends packets for `10.2.0.20` to the gateway MAC of BD 100.
XDP identifies the BD from the L2 headend circuit and routes in `blue` before consulting the FDB if the destination MAC matches the BD's gateway.

In both symmetric and asymmetric IRB, XDP checks the TTL or Hop Limit after selecting the headend route or remote BD peer.
It drops the packet with `HOP_LIMIT_DROP` if the value is 1 or less and decrements it by 1 otherwise.

### Symmetric IRB

PE 1 looks up the headend route in `blue` even if the destination matches a local SID, bypassing SID processing.
It uses `10.2.0.20/32` (RT2) if present, otherwise `10.2.0.0/24` (RT5), and encapsulates to PE 2's End.DT4 SID.
PE 2 decapsulates and consults its own FIB for `blue`, so PE 1 needs no FDB for BD 200.

If no headend route matches or [a local route takes precedence](vrf.md#connected-prefixes-and-own-addresses), XDP passes the packet unchanged to the kernel.
If the selected route's program slot is empty, XDP drops the packet with `SLOT_EMPTY_DROP`.

### Asymmetric IRB

To route on PE 1 and bridge on PE 2, use `irb-attach` with `--mode asymmetric` on ingress BD 100 on PE 1.
On PE 1, also create egress BD 200 and use `irb-attach` to connect it to `blue` with a gateway in `10.2.0.0/24`.
Import its RT2s with RT `65000:200`.

PE 1 looks up the egress SVI and destination MAC in the kernel FIB for `blue`.
To install imported MAC+IP pairs in the SVI neighbour table, set `--mode asymmetric` on BD 200 too, or keep it symmetric and set `--arp-nd-suppression`.

Asymmetric IRB passes non-IP frames, priority-tagged frames (VLAN ID 0) and frames with multiple VLAN tags to the kernel unchanged.
XDP handles untagged IP frames and IP frames with one nonzero VLAN ID. If the FDB in BD 200 points to a remote PE and the BD peer exists, XDP removes the ingress tag if present, rewrites both MACs and encapsulates at L2.
If the ECMP group or selected path cannot be resolved, XDP uses the peer's own segments. BGP records the first member's SID on each ES peer for this fallback.
Only an unresolved reference with no fallback segments causes `ECMP_DEAD_DROP`. An empty L2 headend slot causes `SLOT_EMPTY_DROP`. XDP passes the frame unchanged to the kernel in these cases:

- The neighbour is unresolved
- The FDB entry is missing or points locally
- The BD peer is missing

If the lookup hits the [unreachable default that closes the table](vrf.md#kernel-device-facet) for `blue`, returns `blackhole` or `prohibit`, or selects an interface with no SVI-to-BD mapping, XDP tries the L3 headend lookup and can use RT5.
A miss in an open table passes the packet to the kernel. A BD with an IRB gateway uses `tc` for [BUM forwarding](bum_mode.md).

## Resource management

Both VRF devices and bridges are managed through the `VrfService` API as facets of a first-class VRF object; see [vrf.md](vrf.md). Vinbero creates the resources over netlink and persists them in a JSON state file. On restart, Reconcile restores the state, and at boot the resources are seeded into the VRF objects as facets.

Calling `VrfBridgeAttach` also registers the bridge with FDBWatcher. FDBWatcher behaves and recovers from errors as follows:

- At registration, any FDB entries the bridge already holds are loaded into `fdb_map`. At daemon startup, all bridges and bridge facets from state are registered before FDBWatcher starts, so MACs learned by the bridge before restart return to `fdb_map`.
- FDBWatcher subscribes to neighbour events first and then reads the existing FDB with a separate request. It requests a 1 MiB receive buffer using `SO_RCVBUFFORCE` to exceed `net.core.rmem_max` when permitted, and falls back to the kernel limit otherwise.
- When the subscription ends, for example due to a receive buffer overflow, it resubscribes using the same backoff and logging as the encap next-hop keeper and reads the existing FDB again. See [vrf.md](vrf.md#neighbours-of-encap-next-hops) for backoff and logging details.
- MACs learned or moved while unsubscribed enter `fdb_map` on that reread, while MACs removed by the bridge in the meantime remain in `fdb_map` until an ageing pass removes them. Replaying a bridge entry refreshes its timestamp in `fdb_map`, so a bridge expiry (`NUD_STALE`) within the next 30 seconds leaves the entry and its RT2 intact even if XDP has seen no frames from that MAC.
- When reading the existing FDB fails, including when the kernel interrupts the dump, FDBWatcher retries with the same backoff as resubscription and logs `netlink listing incomplete; retrying` only when the error changes.

Persistence and deletion guards for L2 circuits, Ethernet Segments, and EVPN entries work as follows:

- Circuits created with `HeadendL2Create` (`headend_l2_map` and the ESI) are saved in the state file and restored on restart. A saved circuit is restored only if the interface still has the saved ifindex, name, and MAC; if any changed, its record and entry are removed and it must be recreated, even with `pin_maps`.
- Ethernet Segments created with `EsCreate` (`esi_map`, including the operator-chosen DF and RT4 RD) are also saved in the state file and restored before circuits regardless of `pin_maps`. See [Ethernet Segment](persistence.md#ethernet-segment).
- The ESI of a manually created BD peer survives only with `pin_maps`. Peers and ES members created from BGP RT2, RT3, and RT4 return as routes are received again.
- EVPN FDB entries and peers written by the previous BGP applier are removed before XDP attaches, whether BGP is enabled or not. The exception is `settings.graceful_restart.enabled` with BGP enabled, which keeps current-layout entries of the same local ASN until the restart sweep after removing legacy flood-range ES peers of that ASN and unowned ES peers in either range (0–31 or 32–63), together with their FDB entries. See [vrf.md](vrf.md#removing-bgp-entries-at-startup). When BGP is enabled, routes are rewritten as they arrive; see [L2 headend circuits](persistence.md#l2-headend-circuits) and [Persistence and boot](vrf.md#persistence-and-boot).
- On delete or detach, both operations verify that no SID refers to the resource and return an error if one does. Bridge detach ignores the EVPN exporter's own SIDs.
- `VrfBridgeDetach` refuses while an IRB facet remains, a non-exporter End.DT2/DT2M SID references the bridge by ifindex, or a runtime port is still enslaved to it.
- `VrfDelete` refuses while any ingress AC, `vrf-bgp` binding, attached bridge, IRB facet on this VRF or referencing this L3 VRF, headend entry in that VRF (including an RPC or plugin owner record left without an entry), or plugin decap-VRF grant remains.

For API call dependencies and ordering, see [api_sequence.md](api_sequence.md).
