# Bridge Domain (BD)

## What a BD is

A BD is a group ID that decides which MAC address table (FDB) to use.

Think of an L2 switch that keeps a separate MAC address table for each BD. Only ports with the same BD ID can talk to each other at L2.

## Why the VLAN ID is not enough

```
router1 eth0 ──── VLAN 100 ──── customer A host1
router1 eth1 ──── VLAN 100 ──── customer B host3
```

Different ports of the same router can use VLAN 100 for different customers. If the FDB key were `(VLAN, MAC)`, the MACs of customer A and customer B would end up in the same table.

With a BD ID, they can be separated like this.

```
eth0/VLAN 100 → BD 100 (customer A)
eth1/VLAN 100 → BD 200 (customer B)
```

The FDB is keyed by `(bd_id, MAC)`, so the tables of customers A and B are fully separate.

In a simple setup, VLAN ID = BD ID is fine, for example VLAN 100 → BD 100.

## bd_id=0 versus bd_id>0

```
bd_id=0:   SRv6-encapsulate every frame as is (for P2P)
bd_id>0:   learn MACs and forward efficiently (for P2MP)
```

### With bd_id=0, every frame is encapsulated

```
host1 → [every frame] → SRv6 encap → remote PE → decap → host2
```

Use this for one-to-one connections. Every incoming frame is wrapped in SRv6 and sent. There is no MAC learning and no BUM flooding.

### With bd_id>0, MACs are learned to pick the destination

```
① First exchange (ARP broadcast)
   host1 → router1: MAC unknown → flood to every PE → reaches host2

② Unicast after learning
   host1 → router1: host2's MAC is known to be behind PE3 → encap to PE3 only → host2
```

Thanks to MAC learning, unicast traffic from the second packet on is not sent to PEs that do not need it.

## How the three APIs use it

### ① HeadendL2Create puts a port into a BD

```json
{
  "headend_l2s": [
    {
      "vlan_id": 100,
      "interface_name": "eth0",
      "bd_id": 100
    }
  ]
}
```

Frames that arrive on VLAN 100 of `eth0` are handled as BD 100. A port of a VRF that Vinbero manages and closes with an unreachable default cannot be used here. Looking up the outer route of encapsulated packets or BUM copies in that port's VRF table stops forwarding, so `HeadendL2Create` returns an error. See [vrf.md](vrf.md#outer-route-of-an-encap) for details.

- With `bd_id: 100`, MAC learning and FDB lookups are enabled. Encapsulation uses the `src_addr` and segments of the BD's peers, so you can omit both fields on the circuit. Values set on the circuit have no effect on encapsulation.
- With `bd_id: 0` (the default), the circuit encapsulates every frame directly. Set `segments` to 1-9 entries for H.Encaps.L2 (the default) or 1-10 for H.Encaps.L2.Red. With 10 segments, H.Encaps.L2 needs 222 bytes for the Ethernet, IPv6 and SRH headers. Generic XDP and drivers with 256 bytes of headroom leave only 216 bytes, so XDP drops every such frame.
- For direct encapsulation, set `src_addr` to this PE's IPv6 address. If omitted or set to `::`, the outer source is `::`. The first segment and any nonzero `src_addr` must be SRv6 node addresses: IPv6 unicast addresses without a zone, excluding loopback, link-local and IPv4-mapped addresses. Later segments can be IPv6 addresses or packed REPLACE-C-SID containers per RFC 9800. Neither `::` nor a zone is allowed in any segment.
- `bd_id` is 0-65535 and `vlan_id` is 0-4095. Values out of range are rejected rather than truncated into another BD or VLAN.
- `mode` is H.Encaps.L2 (the default) or H.Encaps.L2.Red. The dispatcher treats a circuit in any other mode as no circuit at all, so other modes and plugin slots are rejected.

### ② SidFunctionCreate names the BD to use after decap

```json
{
  "sid_functions": [
    {
      "trigger_prefix": "fc00:3::3/128",
      "action": "SRV6_LOCAL_ACTION_END_DT2",
      "bd_id": 100,
      "bridge_name": "br100"
    }
  ]
}
```

After the SRv6 packet is decapsulated, the destination is looked up in the FDB of BD 100.

- `bd_id` selects the FDB table in which the dst MAC of the inner frame is looked up. It is 0-65535; values out of range are rejected.
- `bridge_name` is the Linux bridge device to flood the frame on when its destination MAC is not in the FDB. It may be left out: an xdp-mode BD floods through its port map. With neither, such a frame is dropped and counted as `L2_NO_FLOOD_DROP`; see [Why the decap side needs a bridge](#why-the-decap-side-needs-a-bridge).

### ③ BdPeerCreate registers remote PEs in a BD

```json
{
  "peers": [{
    "bd_id": 100,
    "src_addr": "fc00:1::1",
    "remote_src_addr": "fc00:3::3",
    "segments": ["fc00:2::1", "fc00:3::3"]
  }]
}
```

This adds a remote PE to BD 100. When BUM traffic occurs, a copy is sent to every PE registered here.

- `bd_id` is 1-65535. BD 0 is for circuits that use no BD and does not look up peers, so it is rejected.
- Set `segments` to 1–10 entries for BUM encapsulation.
  The same address checks apply as for a direct circuit.
- With 10 segments in H.Encaps.L2, vinberod warns when an operator adds the peer or a plugin applies an EVPN forwarding entry.
  With 216 bytes of usable headroom, XDP drops unicast frames and xdp-mode BUM copies because the headers need 222 bytes.
  A BD in tc mode can still flood to this peer.
  H.Encaps.L2.Red fits all 10 segments in either mode.
- `mode` takes H.Encaps.L2 (the default), H.Encaps.L2.Red or a `headend_l2` plugin slot (16-31). A plugin slot handles only unicast. Vinbero accepts an empty slot and drops unicast to this peer until a plugin registers there. BUM copies use H.Encaps.L2, so with 10 segments the warning applies only to XDP flood copies, which are counted in `BUM_EGRESS_DROP` when dropped.
- Set `src_addr` to this PE's outer source address and `remote_src_addr` to the far PE's. Use SRv6 node addresses for both. If `src_addr` is omitted or set to `::`, this PE sends from `::`.
- End.DT2 looks up the incoming frame's outer source to learn the inner source MAC and apply the peer's `esi`. The reverse key is `remote_src_addr`, even if only that address is set. If `remote_src_addr` is omitted or set to `::`, the key is `src_addr`. If both addresses are unset, the key is `::`.
- Do not give as `remote_src_addr` a PE whose routes BGP EVPN imports into the same bridge domain, or a PE a plugin installs a peer with MACs for: there is one reverse entry per PE, it belongs to whichever wrote it first, and the later one (this create, the RT2 peer of that PE, or the plugin's peer) is not written.
- When an operator peer with the same `src_addr`, `segments`, `mode` and `esi` already exists, the create succeeds without taking another flood slot and writes that peer's slot again. The slot's reverse entry is then the request's `remote_src_addr` (`src_addr` when it is omitted or set to `::`) alone; a source given before is removed. A client retry, or a setup script run again over maps kept by `pin_maps`, takes no new slot.
- `peer delete --bd-id` (`BdPeerDelete`) removes the operator's peers of the BD. The flood peers that BGP (IMET routes) or a plugin installed in the BD stay, and are not reported as errors, as with `peer flush`.
- `peer delete` and `peer flush` also remove the remote MACs that End.DT2 learned behind the peers they delete, with one read of the FDB per command. Left there, they would send known unicast to whichever peer takes the slot next. Entries written with `FdbCreate` and static entries stay. The MACs are learned again behind the peer that now sends them, and vinberod runs the bridge FDB through EVPN again for a MAC that moved to a local port meanwhile.
- Until those remote MACs are removed, a new peer (an operator's, a plugin's or one of BGP EVPN) is given such a slot only when no other slot in that range is free. A removal that fails is tried again before the next peer is placed in that range, and by the next `peer delete` or `peer flush`. `peer delete` reports an error on failure, and `peer flush` reports the count of peers it removed.

`FdbCreate` requires the `oif` of a static entry to identify an interface on this host. It rejects zero, values above 2,147,483,647 and missing interfaces with `InvalidArgument`. MAC learning cannot repair a static entry that points at the wrong port.

A static entry in BD 0 can be created, because End.DT2 with `bd_id` 0 looks it up. A group MAC (with the group bit set in the first octet) is accepted with a warning: frames to a group address are flooded and never steered by the entry, so the entry has no effect.

When the interface of a static entry is deleted, vinberod removes the entry and logs `Removed a static FDB entry of a deleted interface` with the BD, MAC and ifindex, so that learning can take the MAC on a port that exists. The link watcher runs this cleanup on the deletion event or in its next sweep, which runs once a minute while the watch is subscribed. This covers entries `FdbCreate` wrote and local static entries with no owner, such as one an XDP plugin wrote into `fdb_map`. The watcher walks the FDB for unowned entries once after startup and then only when the interface of an entry found in that walk or written by `FdbCreate` since is deleted. Entries of EVPN and control-plane plugins are removed by their own owners. An interface recreated with the same name gets a new ifindex, so create the entry again for it. An interface moved to another network namespace (`ip link set X netns N`) counts as deleted here: once the watcher finds it gone, its entries are removed, and moving it back does not restore them.

## Relationship with the Linux bridge

A BD itself is an ID for scoping the FDB and conceptually needs no Linux bridge. In practice, though, End.DT2 (the decap side) needs a Linux bridge.

### Why the decap side needs a bridge

On an FDB miss, there has to be a way to deliver the decapsulated frame to the local customer ports. Decapsulated frames are received on the uplink (the SRv6 transit interface), so passing them up with `XDP_PASS` does not get them to the customer ports.

Handing them to the uplink's stack instead treats the tenant's frame as if the underlay had sent it. A broadcast ARP or a multicast Neighbor Advertisement naming the underlay next hop's address could then rewrite this node's neighbour entry for it.

Without a bridge, outside an xdp-mode BD, such a frame is therefore dropped and counted as `L2_NO_FLOOD_DROP`; a known unicast to a local FDB entry is still sent to its port. With a bridge, frames on an FDB miss can be flooded to the customer ports that are bridge members.

```
without bridge: decap → XDP_DROP (L2_NO_FLOOD_DROP) → never reaches the customer port
with bridge:    decap → bpf_redirect(bridge_ifindex) → bridge floods → reaches the customer port
```

### The headend side works without a bridge

On the headend (H.Encaps.L2) side, XDP processes frames directly on the customer port, so it works without a bridge. The original packet of a BUM flood goes to the kernel stack with TC_ACT_OK, but with only one customer port there is no need for local flooding.

If the same BD has several customer ports and you also want L2 forwarding between them locally, the headend side needs a bridge too.

### Summary

| Location | Bridge | Reason |
|------|--------|------|
| End.DT2 (decap side) | Required | To flood decapsulated frames to the customer ports on an FDB miss |
| H.Encaps.L2 (headend side) | Not needed with one customer port | Needed for local L2 forwarding between several ports |

In a BD with `settings.l2.bum_mode: xdp`, local flooding and known unicast are also done in XDP, and the bridge is not on the path. In exchange, bridge features such as STP and IGMP snooping do not take effect. For details, see [bum_mode.md](bum_mode.md).

### How to create the bridge

The bridge is created with the `VrfService/VrfBridgeAttach` API as the L2 facet of a VRF object; see [vrf.md](vrf.md) for the specification. The API creates the bridge over netlink, enslaves the member interfaces, records the bridge as a facet of the owning VRF, and registers it with FDBWatcher automatically. Each `bd_id` belongs to exactly one VRF.

### The bridge's L3 role and the host stack

The bridge of a bridge domain is L2 only. Do not give it an IP address or a gateway. A bridge device has an IP input path into the host, so when a device on a bridge port (such as a CNI L2 pod) sends a frame to the bridge's MAC, the frame reaches the host stack. With forwarding enabled, frames addressed to a SID of another PE or to an address of the node go out to the underlay or are delivered locally, and tenant isolation breaks.

This is one case of an AC that is not enslaved to a VRF device; see [vrf.md](vrf.md#local-sids-and-acs). In a setup where the bridge is not enslaved to the tenant's VRF device, block IP input on the bridge device for both families with sysctls such as `disable_ipv6`, `ipv4.*.forwarding=0`, `rp_filter=1`, and `arp_ignore=8`.

Sysctls alone still let through broadcasts with source `0.0.0.0` and frames to the reserved group addresses `01:80:c2:00:00:0X`. Dropping everything in the bridge's tc ingress and setting the ports' `group_fwd_mask` to `0xfffd` stops both. CNI L2 mode sets this up automatically when it attaches a pod and verifies it on CHECK. For the list of settings and the reasons for them, see [cni.md](cni.md#keeping-l3-off-the-bridge-host-stack-isolation).

### DF failover across bridge domains

For [RT4 link tracking](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon), give each AC the same ESI as its segment.
If the DF's VLAN 100 circuit stops while its VLAN 101 circuit still runs, the PE retains RT4.
Remote BUM on VLAN 100 is then lost even if a second PE has a working circuit for that VLAN.
Vinbero cannot transfer only that service without negotiated AC-influenced election.
Use `vinbero es list` to check the running and total bridge circuit counts.
Point-to-point circuits (BD 0) do not count.

### Setups the data plane cannot serve

vinberod accepts the two setups below, but the data plane cannot serve them. Each works in part, so nothing is refused, and vinberod logs a warning instead.

The first setup is a BD whose ACs are split across different Ethernet Segments, or mix ACs on a segment with ACs on none, through the `esi` setting of `HeadendL2Create`, in a way the per-port filter cannot handle. This happens when the ACs of the BD do not all have the same VLAN ID, when the BD has more than 32 ACs, or when it has ports on more than 8 segments. Two ACs on the same port that belong to different segments, or one on a segment and one on none, always hit this because they differ in VLAN ID.

A BD that mixes ports on no segment with ports on a segment, or that has ports on several segments, needs a port table to apply split horizon and the DF filter per port; see [srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon). Without a port table, the verdict of one AC's segment applies to every port of the BD, so a BUM frame from a remote PE leaves either all ports of the BD or none of them. A multi-homed CE can then receive duplicate frames, and a host behind another port can receive none.

To avoid this, give every AC of the BD the same VLAN ID, place each AC on its own port, and keep the BD within 32 ACs and 8 segments. When a circuit creation produces this setup or startup detects one, vinberod logs a warning starting with `bridge domain mixes ports of an Ethernet Segment` that names the BD, the reason, and the segment whose verdict applies. In `rfc7432` mode, `es list` names that first segment in `FALLBACK_ESI`, and `V`, `SOURCE` and `ROLE` on every segment row for the BD follow that segment. `DF_STATUS`, `N` and `RANK` still describe each listed segment.

The second setup is adding an AC's VLAN device as a bridge member, for example using `eth0.100` in the bridge for the AC `{eth0, 100}`. A frame decapsulated from a remote PE keeps the AC's tag 100, and `eth0.100` adds a second tag when the frame leaves through it. Hosts behind that port then receive no broadcast traffic from remote PEs, such as ARP.

In tc BUM mode, this affects every BUM frame the bridge floods and any known unicast while the FDB entry the bridge learned points at `eth0.100`. In xdp BUM mode, XDP floods directly to the AC ports and ignores bridge FDB notifications for the BD, so only frames that fall back to the bridge (`BUM_XDP_FALLBACK`) are affected, for example while the BD has no devmap; see [bum_mode.md](bum_mode.md#the-xdp-mode-path). On a kernel where xdp BUM replication is unavailable, a BD set to xdp mode runs in tc mode and hits the same behavior as tc mode; see [bum_mode.md](bum_mode.md#kernels-where-copies-share-a-buffer).

Make the port itself (`eth0`) the bridge member instead of its VLAN device. When creating a circuit (`HeadendL2Create`) or adding a bridge member (`VrfBridgeAttach`, `VrfBridgeMemberAdd`) produces this setup, or when startup detects one, vinberod logs a warning starting with `the VLAN device of an L2 headend circuit is a bridge port`.

## How MAC learning works

### Local learning records the MACs on customer ports

```
host1 → eth0 → XDP:
  record that src MAC = AA:BB:CC:DD:EE:FF is on this port (eth0)
  → fdb_map[(BD100, AA:BB:CC:DD:EE:FF)] = { oif=eth0, local }
```

### Remote learning records the MACs behind SRv6

```
SRv6 packet → End.DT2 decap → inner frame:
  record that src MAC = 02:22:33:44:55:66 is behind PE3 (peer_index=0)
  → fdb_map[(BD100, 02:22:33:44:55:66)] = { remote, peer_index=0 }
```

The next time unicast to this MAC arrives, it is SRv6-encapsulated straight to PE3 instead of being flooded as BUM.

End.DT2 can learn a remote MAC only if the frame's outer source matches a reverse key in the BD. For an EVPN peer, RT2 writes the key using the locator base derived from the advertised SRv6 SID. Without a SID Structure, the receiver assumes a `/48` locator. RT3 supplies a flood slot without writing a reverse key.

End.DT2M skips learning when split horizon excludes any port, because the frame may come from a host on that segment, which is local here. If an operator peer on the shared segment sends no RT2 for a single-homed host, End.DT2 can still learn the host's unicast source MAC from a frame it receives. Frames to that host are flooded until then. End.DT2M can learn from BUM frames sent by peers that share no segment with this PE.

When the ACs of a BD span several segments and cannot fit in the port table, the first segment decides forwarding for the whole BD.
This happens with more than 32 ACs, more than 8 segments or different VLAN IDs on the ACs.
A BUM frame from a member of another segment can therefore reach the learner.
End.DT2M and End.DT2U both keep a dynamic local entry less than 30 seconds old if the recorded circuit has `--auto-esi-routes` and the outer source matches an RT4 member of that circuit's segment.
Only a local learn renews this interval, including a replay of the bridge FDB in tc mode.
If the two inner MAC addresses match, End.DT2M still floods the frame that would have replaced the entry.

For End.DT2 learning, match the sending PE's `source_locator` base to its `default_locator` base. If they differ, vinberod can warn and still advertise the route. The receiver can install the RT2 MAC in the FDB even when the frame's source misses the reverse key.

### A frame from the core gets the tag of its circuit

A local entry also records the VLAN of the circuit its MAC is behind, stored in the two bytes where a remote entry keeps its `peer_index`. The value is 0 for an untagged circuit or when there is no circuit. XDP learning writes the VLAN of the circuit the frame came in on, and writes it again when the host moves to another circuit of the same port. Only a move to another port is reported to the control plane, because the advertised MAC stays the same.

A bridge learn, an RT2 takeover through an xdp-mode report and a static entry created with `FdbCreate` identify only the port and BD. If the port has exactly one circuit in that BD, they record its VLAN; otherwise they record 0. This also applies when the watcher replays a bridge entry. For example, if a host sends untagged frames on a port whose only circuit in the BD uses VLAN 200, a bridge entry for that host selects VLAN 200 too. Write a static entry again to pick up a change in the port's circuits.
On a segment with `--auto-esi-routes`, the watcher records the ingress VLAN even on a port with several circuits when a tc report takes over a matching RT2 or when a report in either mode replaces a core learn.

When End.DT2U, or End.DT2M on an FDB hit, sends a frame without a tag to a local entry whose VLAN is not 0, and `{port, VLAN}` is still a circuit of the BD, it adds an 802.1Q tag with that VLAN and priority 0 before the redirect. This is how a host behind a `{port, VLAN}` circuit receives what another PE sends untagged: a frame routed by asymmetric IRB, which leaves the ingress PE without a tag, or a frame from an untagged circuit of the BD on the other PE.

The tag belongs to the circuit, and only the PE holding the circuit knows it. RFC 7432 section 6.1 likewise places VLAN translation on the PE that delivers the frame. A frame that already carries a tag is sent as it is without removing or replacing the tag, so a frame from a circuit of another VLAN keeps that VLAN. A frame flooded after an FDB miss gets no tag, and neither does a frame XDP switches between circuits of one PE. The tag type of a circuit is not recorded, so a circuit that takes 802.1ad or QinQ frames gets an 802.1Q tag too. An untagged circuit costs End.DT2U one more compare, and adding a tag costs one lookup of the circuit.

### Protecting what was learned

Local learning in XDP does not overwrite remote entries. This keeps local learning on the H.Encaps.L2 side from clobbering what End.DT2 learned about a MAC behind PE3. Local frames do not refresh a remote entry's age either, so frames from a host that moved here do not keep its remote entry alive.

How the control plane takes a MAC over depends on the mode. An xdp-mode BD uses the held-MAC notification from XDP, and a tc-mode BD uses a bridge notification or an XDP report for a received RT2. On a segment with `--auto-esi-routes`, both modes also use an XDP report to reclaim a dynamic remote entry when the host sends locally again. If takeover does not occur and `fdb_aging_seconds` is above 0, a dynamically learned remote entry ages out and the host's next frame learns it as local.

With `fdb_aging_seconds: 0`, a learned remote entry never ages out. It keeps its place until the control plane takes the MAC over, removes it with the peer behind it, or overwrites it with another PE's RT2, and it counts against the BD's `max_learned_macs` while it stays. Remote entries installed by BGP or control plane plugins are static. They never age out or count toward this limit, regardless of `fdb_aging_seconds`. A BD that fills with learned remote entries takes no new local MAC into `fdb_map`: an xdp-mode BD floods frames to that MAC, and neither mode advertises its RT2.

A source MAC with the group bit set (broadcast or multicast) names no single host and is not learned, locally or from the core. A frame addressed to a group MAC is flooded without an FDB lookup.

In tc mode a live bridge learn can replace a remote entry learned by End.DT2 or take over a received RT2 through [MAC Mobility](./srv6_bgp.md#mac-mobility).
If the bridge refreshes its entry silently, XDP can still report the return when the AC port itself belongs to the BD's bridge.
On an Ethernet Segment this requires `--auto-esi-routes`. A static remote entry must also have the same nonzero ESI as the circuit.

### Local entries of the bridge and ageing

In a tc-mode BD, the FDB watcher copies entries from the kernel bridge's FDB into `fdb_map`.
With EVPN auto-advertisement enabled for the BD, vinberod advertises learned MACs as RT2 routes.

At startup, the watcher skips bridges with `bd_id` zero because Vinbero cannot learn MACs in BD zero.
If several bridges in the state file share a nonzero `bd_id`, the watcher registers all of them.
In tc mode, this lets a static End.DT2 SID with no bridge forward to a host known only to one of those bridges.
Before deleting a learned MAC in that BD, the watcher makes one link lookup to check which bridge owns the port.

Vinberod warns once per bridge with a zero or duplicate `bd_id` and skips restoring its VRF bridge facet from the state file.
Without a bridge facet for the BD, EVPN cannot advertise those MACs.
Vinberod still registers bridge facets declared in the configuration.
Correct the affected records in the state file.

- The MACs of the bridge's ports and the bridge's own MAC are copied into `fdb_map` but are not advertised as RT2. Decapsulated frames are redirected to the bridge's transmit path, so they never reach the host. A MAC that the operator placed on a port, as with `bridge fdb add MAC dev tap0 master`, is advertised as RT2.
- When a bridge adopts a port's MAC, Linux may report the deletion of the permanent entry only on the bridge.
  To keep the next ageing pass from advertising the port's MAC, vinberod checks the recorded port.
  If the port is gone, or has left this bridge and still has that MAC as its own address, vinberod removes the port's dynamic local entry from `fdb_map`.
  If the port has moved to a replacement bridge registered for the same BD, vinberod keeps the entry and ignores the old bridge's delete.
  A MAC that XDP learned on a live port outside the bridge stays if it differs from that port's own address.
- While two bridges are registered for the same BD, vinberod checks which bridge the port belongs to before acting on a delete for a learned MAC.
  If the port has moved to the other bridge, vinberod keeps the local FDB entry and its RT2.
  If a remote route has already replaced the local entry, vinberod leaves that route in place and withdraws the old local advertisement.
  If the port is gone, normal deletion applies.
  If the lookup fails for another reason, vinberod keeps the entry, which can still age out.
  The FDB watcher logs at most one such warning every 30 seconds across all ports and BDs.
  This limit applies only to logging.
- Both ageing passes keep a local MAC while the bridge holds it on the port recorded in `fdb_map`. If the host moves to another bridge port, the old entry ages normally even if XDP does not watch the new port. Ageing withdraws the RT2. The bridge can report the MAC again when it relearns it or when vinberod replays the FDB.
- When the bridge expires a MAC, vinberod keeps its local entry and RT2 if `fdb_map` was refreshed within the last 30 seconds. This covers hosts that send only to remote hosts through XDP. A bridge FDB replay also refreshes the timestamp. Without further updates, the entry ages out.
- For an older entry on the same port, bridge expiry withdraws the RT2. If XDP learns the MAC again, the next ageing cycle restores the RT2.
- When a host moves to another port and talks only to remote hosts, XDP rewrites its `fdb_map` entry to the new port while the bridge still holds the MAC on the old one. When the bridge removes the MAC from the old port because the port goes down or ages out, the `fdb_map` entry stays on the new port, and so does the RT2.

In a BD of either mode, when a MAC whose RT2 this PE advertises is no longer a local entry of `fdb_map`, the RT2 is withdrawn at the next cycle: every 30 seconds with `fdb_aging_seconds: 0`, and otherwise every `fdb_aging_seconds`. That happens when the host moves to another PE and the data plane learns the MAC again as remote from a frame coming through the core, or when a received RT2 writes over the MAC. Neither sends a notification, and local ageing does not look at remote entries. A remote entry removed by ageing also withdraws an RT2 still advertised for its MAC.

When an attachment circuit stops running (its carrier is lost or it is set down) or its interface is deleted, vinberod removes the MACs learned on its port from `fdb_map` at once and withdraws their RT2 in a BD of either mode. This matches how the kernel bridge flushes a port it stops forwarding to. Without this, an xdp-mode BD has no bridge to flush the port, so those MACs would stay until ageing while frames from other PEs for them are lost.

Three kinds of entries stay: static entries except those of a deleted interface (described above), entries written by a route, and in a tc-mode BD entries the bridge still holds on that port. The bridge keeps its static entries over a loss of carrier, and removes its dynamic ones itself and reports it. An entry the bridge holds on another port is removed: the host moved to the lost port without the bridge seeing it, so the bridge's removal of the MAC from the old port would otherwise leave the `fdb_map` entry and its RT2 behind. A circuit that runs again learns its MACs from its next frames.

The link watcher checks this for interfaces with XDP attached. After each burst of link notifications, it reads each interface's state again and clears every lost port in one pass over `fdb_map`. A sweep checks for missed losses every minute and whenever the link watcher subscribes or resubscribes.
If the FDB watcher has yet to start, the next notification pass or sweep can handle the removal once it starts. After a failed removal, the link watcher retries on the next sweep.

## Configuration examples

In each router's shell, set `API` to the base URL of that router's vinberod before running the `curl` commands.
The Connect RPC API returns HTTP 415 with an empty body if the JSON request omits the `Content-Type` header.

```bash
API=http://127.0.0.1:8080
```

Both examples use VLAN 100.
If a customer host sends tagged frames over a veth pair, [disable TX VLAN offload on its parent veth](getting_started.md#l2vpn-p2mp-setup-example) so XDP can read the tag.

### Minimal P2P setup without a BD

On router3, enable `seg6_enabled=1` both under `net.ipv6.conf.all` and on the SRv6 ingress interface. Install the SID as a local route.

```bash
# router1: SRv6-encapsulate all VLAN 100 traffic (bd_id left out, so it is 0)
curl -X POST $API/vinbero.v1.HeadendL2Service/HeadendL2Create -H 'Content-Type: application/json' -d '{
  "headend_l2s": [{"vlan_id":100, "interface_name":"eth0",
    "src_addr":"fc00:1::1", "segments":["fc00:3::3"]}]
}'

# router3: decapsulate and output directly (Linux native)
ip -6 route add local fc00:3::3/128 encap seg6local action End.DX2 oif eth0 dev lo
```

### P2MP setup with a BD

Follow the [P2MP setup instructions](getting_started.md#l2vpn-p2mp-setup-example) to enable IPv6 forwarding and configure the underlay on all three routers.

```bash
# === router1 (headend side) ===

# bind eth0/VLAN100 to BD100
curl -X POST $API/vinbero.v1.HeadendL2Service/HeadendL2Create -H 'Content-Type: application/json' -d '{
  "headend_l2s": [{"vlan_id":100, "interface_name":"eth0",
    "src_addr":"fc00:1::1", "segments":["fc00:2::1","fc00:3::3"],
    "bd_id":100}]
}'

# register the remote PE (router3) in BD100
curl -X POST $API/vinbero.v1.BdPeerService/BdPeerCreate -H 'Content-Type: application/json' -d '{
  "peers": [{"bd_id":100, "src_addr":"fc00:1::1",
    "remote_src_addr":"fc00:3::3",
    "segments":["fc00:2::1","fc00:3::3"]}]
}'

# decap the return path from router3: the bridge and End.DT2, as on router3 below
curl -X POST $API/vinbero.v1.VrfService/VrfBridgeAttach -H 'Content-Type: application/json' -d '{
  "vrf_name": "evi-100",
  "bridge": {"name":"br100", "bd_id":100, "members":["eth0"]}
}'
curl -X POST $API/vinbero.v1.SidFunctionService/SidFunctionCreate -H 'Content-Type: application/json' -d '{
  "sid_functions": [{"trigger_prefix":"fc00:1::2/128",
    "action":"SRV6_LOCAL_ACTION_END_DT2",
    "bd_id":100, "bridge_name":"br100"}]
}'

# === router2 (transit) ===

curl -X POST $API/vinbero.v1.SidFunctionService/SidFunctionCreate -H 'Content-Type: application/json' -d '{
  "sid_functions": [
    {"trigger_prefix":"fc00:2::1/128", "action":"SRV6_LOCAL_ACTION_END"},
    {"trigger_prefix":"fc00:2::2/128", "action":"SRV6_LOCAL_ACTION_END"}]
}'

# === router3 (decap side) ===

# attach the bridge as the VRF's L2 facet (also registered with FDBWatcher automatically)
curl -X POST $API/vinbero.v1.VrfService/VrfBridgeAttach -H 'Content-Type: application/json' -d '{
  "vrf_name": "evi-100",
  "bridge": {"name":"br100", "bd_id":100, "members":["eth1"]}
}'

# decap with End.DT2 and forward with the FDB of BD100; on a miss, flood to br100
curl -X POST $API/vinbero.v1.SidFunctionService/SidFunctionCreate -H 'Content-Type: application/json' -d '{
  "sid_functions": [{"trigger_prefix":"fc00:3::3/128",
    "action":"SRV6_LOCAL_ACTION_END_DT2",
    "bd_id":100, "bridge_name":"br100"}]
}'

# configure the return path from router3 to router1
curl -X POST $API/vinbero.v1.HeadendL2Service/HeadendL2Create -H 'Content-Type: application/json' -d '{
  "headend_l2s": [{"vlan_id":100, "interface_name":"eth1",
    "src_addr":"fc00:3::3", "segments":["fc00:2::2","fc00:1::2"],
    "bd_id":100}]
}'
curl -X POST $API/vinbero.v1.BdPeerService/BdPeerCreate -H 'Content-Type: application/json' -d '{
  "peers": [{"bd_id":100, "src_addr":"fc00:3::3",
    "remote_src_addr":"fc00:1::1",
    "segments":["fc00:2::2","fc00:1::2"]}]
}'
```
