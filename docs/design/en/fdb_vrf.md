# L2VPN / L3VPN data plane design

## Overview

This document describes the data plane design for L2VPN/L3VPN over SRv6.
Packets are forwarded on the XDP hot path, and the kernel bridge serves as the slow path and for learning.

## L3VPN (End.DT4/DT6/DT46)

### How it works

Vinbero uses `bpf_fib_lookup(params.ifindex=VRF)` on a Linux VRF.
VRF devices are created with the `VrfService/VrfCreate` API. The device is created as the kernel facet of a first-class VRF object (a vrf_id is assigned at the same time), and the ifindex is resolved from `vrf_name` when the SID is registered. For the VRF object as a whole, see [vrf.md](vrf.md).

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

The FDB is scoped by Bridge Domain ID. Namespacing the FDB by BD ID instead of by VLAN avoids collisions when VLANs overlap.

For a detailed explanation of BDs themselves, see [bridge_domain.md](bridge_domain.md).

### Data flow

```
H.Encaps.L2 sender (customer port)

  XDP:
    ① headend_l2_map[(ifindex, vlan_id)] → headend_entry (includes bd_id)
    ② src MAC learning: fdb_map[(bd_id, src_MAC)] = {oif=ingress_ifindex}
       read-before-write skips the write if the existing entry is the same
       a remote entry (is_remote=1) is not overwritten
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
       bd_peer_reverse_map resolves outer src → peer_index in O(1)
       an entry that points at an Ethernet Segment peer (index 32 to 63) is not rewritten
    ④ fdb_map[(bd_id, dst_MAC)] lookup
       ├─ hit, local → redirect to oif (fast path)
       ├─ hit, remote → flood: devmap (xdp mode) or bridge_ifindex; drop if neither
       └─ miss (or group dst) → flood: devmap (xdp mode) or bridge_ifindex; drop if neither

FDB watcher (auxiliary)
  registered dynamically with FDBWatcher when the VrfBridgeAttach API is called
  Netlink RTM_NEWNEIGH → identify the bridge by MasterIndex → sync to fdb_map tagged with bd_id
```

### BUM forwarding

In the default `tc` mode (`settings.l2.bum_mode: tc`; for `xdp` mode, which floods through a devmap in XDP, see [bum_mode.md](bum_mode.md)), XDP returns only one action per packet and hands BUM replication to TC BPF. TC makes one clone per populated flood slot, skipping a peer with `HEADEND_FLAG_FLOOD_EXCLUDE` set and a peer on the source AC's Ethernet Segment; a slot with no peer gets none. If the frame cannot carry the BUM metadata, TC makes no clone and only the bridge's local flood remains. An xdp-mode BD whose devmap is missing (not built yet, or a BD the control plane cannot serve in xdp mode) keeps the TC path for BUM and leaves local unicast to the bridge, like a tc-mode BD. With a devmap, xdp mode redirects local unicast to another port and drops a frame whose MAC was learned on the ingress port itself (`L2_HAIRPIN_DROP`).

Processing goes like this.
1. XDP detects a BUM frame, writes vlan_id into the metadata with `bpf_xdp_adjust_meta`, and returns XDP_PASS
2. TC Mode 1 reads the metadata and, for each PE in bd_peer_map the frame is flooded to, injects a clone into the ingress of the copy device (`vinbero-bum`) with clone_redirect
3. TC Mode 2 adds the SRv6 header to each clone, writes the frame's VLAN tags back into the inner frame, and redirects it

The tags have to be written back because, before tc, the kernel moves the outer VLAN tag out of the packet data into `skb->vlan_tci`, after generic and native XDP alike. When `bpf_skb_vlan_pop` removes it, the next tag, the inner tag of a QinQ frame, moves into `skb->vlan_tci` the same way. A tag left there would go out on the SRv6 packet, so TC Mode 2 removes that one too. The inner frame gets the tags back with their TPID and TCI, priority included, which is how xdp mode and known unicast carry the frame. This includes a priority tag (VID 0) on a frame of an untagged circuit. A tag that the NIC removed before XDP (RX VLAN offload) is in `skb->vlan_tci` too and is written back the same way, although XDP did not see it. A frame with more than two tags is not copied.

The copy device is a veth that vinberod makes at start. Its other end (`vinbero-bum-p`) stays down, so the copy device sends nothing of its own and receives nothing but the clones. It carries `vinbero_tc_ingress` on TCX ingress and no XDP program. A clone injected back into the ingress port would pass the XDP program again under generic XDP. By then the kernel has moved the outer VLAN tag into `skb->vlan_tci`, so a clone from a tagged circuit is taken for a frame of the port's untagged circuit (`{ifindex, 0}`), and a clone of a QinQ frame for one of the circuit of its inner tag: default-deny drops it, and another customer's circuit there encapsulates it to that circuit's peer. A clone injected into the copy device does not pass XDP, so it is encapsulated the same way under generic and native XDP. TC Mode 2 reads the source AC from `skb->cb` and looks up that AC's ingress VRF and FIB. It takes the request in `skb->cb` only on the copy device, or on the source AC the request names, where the clones go while there is no copy device. On any other device those bytes are someone else's (a qdisc, GRO or the stack of a veth peer leave their own there), and the frame goes on as it is, unless it also carries the BUM metadata of vinbero's XDP program: then it is a copy that is not taken, and is dropped (below). The encapsulated copy leaves with the request cleared, so the tc program of a veth peer, on this node or on another node in generic XDP, does not take it again. A copy on its way back to the source AC when the copy device is named is still taken there. A copy on its way to the copy device when the device is unnamed is not taken, and the device, whose other end is down, sends it nowhere. During a graceful restart vinberod names the copy device to its own programs before its program replaces the earlier one there, so the copies the earlier programs on the ACs still make are taken. A copy that a program built before the copy device made, back on its source AC with the earlier marker, is taken there as long as it carries the BUM metadata of its frame and names the circuit of its AC. A request taken on an AC must name that AC's own circuit, its BD and VLAN, and a peer the flood sends to: a sender behind a veth can choose those bytes. A copy that is not taken, with either marker, is dropped and counted in `BUM_TC_COPY_DROP` when it carries the BUM metadata of its frame, so it is not flooded a second time; without it, it goes on as an ordinary frame. vinberod marks the veth it makes with an interface alias and uses or deletes no device of that name without it. When the copy device cannot be set up (a device of that name exists that vinberod did not make or that carries an XDP program, another TCX program runs on its ingress because a second vinberod in the namespace uses it, its peer is not `vinbero-bum-p` in the same namespace, the TCX program cannot be attached, and so on), or is deleted while vinberod runs, vinberod logs a warning and injects the clones back into the ingress port. While the copy device is down, carries an XDP program, has its peer in another namespace or has lost vinberod's TCX link, the clones go back to the ingress port too, with a warning. The device watch's sweep, which runs every minute while the watch is subscribed, catches a deletion or a change vinberod was not notified of. During a graceful restart, until `TakeOverPrograms`, the earlier process's programs keep their own copy device setting. vinberod keeps the copy device's peer down, also on a device it reuses and when something brings the peer up, and deletes the device only when no TCX program is left on its ingress. `vinbero device attach` refuses a copy device, also one another vinberod marked and under any name of it; another interface named `vinbero-bum` attaches as before. That works under native XDP; under generic XDP the problem above remains. vinberod deletes the copy device when it stops, except with `graceful_restart` ([persistence.md](persistence.md#attaching-the-xdp-program)).

### Port VLAN

The key of `headend_l2_map` is `(ifindex, vlan_id)`.
The same VLAN can be bound to a different BD on each port. Untagged traffic is expressed as `vlan_id=0`.

| Case | Key | Meaning |
|--------|------|------|
| tagged | `(eth1, VLAN=100)` | Make VLAN 100 on eth1 an L2VPN |
| untagged | `(eth1, VLAN=0)` | Make untagged traffic on eth1 an L2VPN |
| Same VLAN, different BDs | `(eth1, 100)` and `(eth2, 100)` | Bound to different BDs |

### XDP MAC learning

XDP sees frames before the bridge does, so during H.Encaps.L2 processing XDP writes the src MAC into `fdb_map` itself. The FDB can be built by XDP alone, without relying on the bridge. The FDB watcher helps by learning from the frames that XDP handed to the kernel with XDP_PASS.

Local learning in XDP does not overwrite remote entries. This keeps local learning on the H.Encaps.L2 side from clobbering remote MACs learned by End.DT2. A local frame does not refresh a remote entry's age either, so the frames of a host that moved here do not keep its entry learned from the core alive: the control plane takes the MAC over, or the entry ages out. A source MAC with the group bit (broadcast or multicast) is not learned, and a frame to a group MAC is flooded without an FDB lookup. A MAC the kernel bridge reports learning on a port does replace them, and takes the place of a received RT2 by MAC Mobility (see [srv6_bgp.md](./srv6_bgp.md#mac-mobility)).
In tc mode, XDP can report a returning source held by a received RT2 even when the bridge silently refreshes its entry.
This requires the AC port itself to belong to the BD's bridge and the AC to be outside any local Ethernet Segment.
On a segment, only a live bridge learning notification can trigger takeover.

### BPF maps

| Map | Key | Value | Purpose |
|--------|------|-----|------|
| `sid_function_map` | IPv6 prefix (LPM) | action, flavor, aux_index | SID → endpoint function |
| `sid_aux_map` | aux_index | vrf_ifindex, bd_id, bridge_ifindex | Per-behavior parameters of a SID |
| `headend_l2_map` | (ifindex, vlan_id) | segments, src_addr, bd_id | Port+VLAN → L2 encap settings |
| `fdb_map` | (bd_id, MAC) | oif, is_remote, peer_index (local: the circuit's VLAN), bd_id | MAC in a BD → where to send it |
| `bd_peer_map` | (bd_id, index) | headend_entry | Remote PEs in a BD. Index 0 to 31 are flood slots, 32 to 63 are Ethernet Segment peers, and 64 to 127 are unicast-only peers such as those from RT2 |
| `bd_peer_reverse_map` | (bd_id, src_addr) | peer_index | Reverse lookup from outer src to peer_index |

For the index ranges of `bd_peer_map` and the number of nodes that fit in one BD (32 remote PEs, 33 nodes in total), see [bum_mode.md](bum_mode.md#flood-slots-and-the-number-of-nodes-in-a-bd). MAC learning rewrites an FDB entry in the same way whether the peer it learned from is in a flood slot or in the unicast range. The only entries it does not rewrite are those the control plane pointed at an Ethernet Segment peer.

## IRB forwarding

In the [RT5 and IRB example](srv6_bgp.md#routing-between-subnets-with-rt5-and-irb), `10.1.0.10` sends packets for `10.2.0.20` to the gateway MAC of BD 100.
XDP identifies the BD from the L2 headend circuit and routes in `blue` before consulting the FDB if the destination MAC matches the BD's gateway.

In both modes, XDP checks the TTL or Hop Limit after selecting the headend route or remote BD peer.
It drops the packet with `HOP_LIMIT_DROP` if the value is 1 or less and decrements it by one otherwise.

### Symmetric IRB

PE 1 looks up the headend route in `blue` even if the destination matches a local SID, bypassing SID processing.
It uses `10.2.0.20/32` (RT2) if present, otherwise `10.2.0.0/24` (RT5), and encapsulates to PE 2's End.DT4 SID.
PE 2 decapsulates and consults its own FIB for `blue`, so PE 1 needs no FDB for BD 200.

If no headend route matches or [a local route takes precedence](vrf.md#connected-prefixes-and-own-addresses), XDP passes the packet unchanged to the kernel.
If the selected route's program slot is empty, XDP drops the packet with `PKT_PARSE_DROP`.

### Asymmetric IRB

To route on PE 1 and bridge on PE 2, use `irb-attach` with `--mode asymmetric` on ingress BD 100 on PE 1.
On PE 1, also create egress BD 200 and use `irb-attach` to connect it to `blue` with a gateway in `10.2.0.0/24`.
Import its RT2s with RT `65000:200`.

PE 1 looks up the egress SVI and destination MAC in the kernel FIB for `blue`.
To install imported MAC+IP pairs in the SVI neighbour table, set `--mode asymmetric` on BD 200 too, or keep it symmetric and set `--arp-nd-suppression`.

If the FDB in BD 200 points to a remote PE and the BD peer exists, XDP rewrites both MACs and encapsulates at L2.
It passes the frame unchanged to the kernel for an unresolved neighbour, a missing or local FDB entry or a missing BD peer.
If the lookup hits the [unreachable default that closes the table](vrf.md#kernel-device-facet) for `blue`, XDP tries the L3 headend lookup and can use RT5.
A miss in an open table passes the packet to the kernel.

A BD with an IRB gateway uses tc for [BUM forwarding](bum_mode.md).

## Resource management

Both VRF devices and bridges are managed through the `VrfService` API as facets of a first-class VRF object (see [vrf.md](vrf.md)). Vinbero creates the resources over netlink and persists them in a JSON state file. On restart, Reconcile restores the state, and at boot the resources are seeded into the VRF objects as facets.

Calling VrfBridgeAttach also registers the bridge with FDBWatcher. At registration, the FDB entries the bridge already has go into `fdb_map` as well. At daemon startup, all bridges and bridge facets in the state are registered before FDBWatcher starts, so the MACs the bridge learned before the restart also return to `fdb_map`. FDBWatcher subscribes to neighbour events first and then reads the existing FDB with a separate request. FDBWatcher requests a 1 MiB receive buffer. It uses `SO_RCVBUFFORCE` to exceed `net.core.rmem_max` when permitted and falls back to the kernel limit otherwise. When the subscription ends (for example because the receive buffer overflowed), it subscribes again with the same backoff and logging as the keeper of the encap next hops ([vrf.md](vrf.md#neighbours-of-encap-next-hops)) and reads the existing FDB again. MACs learned or moved in the meantime enter `fdb_map` on that reread. MACs the bridge removed in the meantime stay in `fdb_map` until an ageing pass removes them. Replaying a bridge entry refreshes its timestamp in `fdb_map`, so a bridge expiry (`NUD_STALE`) within the next 30 seconds leaves the entry and its RT2 in place even if XDP has seen no frames from that MAC. When reading the existing FDB fails (including when the kernel interrupts the dump), it reads again with the same backoff as the resubscription, and logs a warning (`netlink listing incomplete; retrying`) only when the error changes.

Circuits created with `HeadendL2Create` (`headend_l2_map` and the ESI) are also saved in the state file and restored on restart. A saved circuit is restored only on the interface that still has its saved ifindex, name and MAC; if any changed, its record and its entry are removed and it must be created again, even with `pin_maps`. Ethernet Segments created with `EsCreate` (`esi_map`, including the DF and the RT4 RD chosen by the operator) are saved in the state file too and restored before the circuits, with or without `pin_maps` ([persistence.md](persistence.md#ethernet-segment)). The ESI of a BD peer created by hand survives only with `pin_maps`; peers and ES members created from BGP RT2 / RT3 / RT4 come back as the routes are received. The EVPN FDB entries and peers written by the previous BGP applier are removed before XDP is attached, with or without BGP, except under `settings.graceful_restart.enabled` with BGP enabled, where current-layout entries of the same local ASN are kept until the restart sweep, after earlier-layout flood-range ES peers of that ASN or with no owner (and the FDB entries pointing at them) are purged ([vrf.md](vrf.md#removing-bgp-entries-at-startup)). When BGP is enabled, routes are written again as they are received. For details on both, see [persistence.md](persistence.md#l2-headend-circuits) and [vrf.md](vrf.md#persistence-and-boot). On delete or detach, both check that no SID refers to them (ignoring the EVPN exporter's own SIDs on bridge detach) and return an error if one does: `VrfBridgeDetach` also refuses while an IRB facet remains, a non-exporter End.DT2/DT2M SID references the bridge by ifindex, or a runtime port is still attached to it, and `VrfDelete` also refuses while any ingress AC, `vrf-bgp` binding, attached bridge, IRB facet (on this VRF or referencing this L3 VRF), headend entry in that VRF (or an RPC/plugin owner record left without one), or plugin decap-VRF grant remains.

For the dependencies between API calls and the order in which to use them, see [api_sequence.md](api_sequence.md).
