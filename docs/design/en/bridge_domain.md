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
  "vlan_id": 100,
  "interface_name": "eth0",
  "src_addr": "fc00:1::1",
  "segments": ["fc00:2::1", "fc00:3::3"],
  "bd_id": 100
}
```

Frames that arrive on VLAN 100 of eth0 are handled as BD 100. A port of a VRF that Vinbero manages and closes with an unreachable default cannot be used as the port, and `HeadendL2Create` returns an error (the outer header of the encap and of the BUM copies would be looked up in the VRF table through that interface and stop there; see [vrf.md](vrf.md#outer-route-of-an-encap)).

- With `bd_id: 100`, MAC learning and FDB lookups are enabled. Encapsulation uses the `src_addr` and segments of the BD's peers, so the circuit's `segments` can be left out, and the circuit's `src_addr` and `segments` are not used for encap.
- With `bd_id: 0` (the default), the circuit encapsulates every frame directly.
  Set `segments` to 1–9 entries for H.Encaps.L2 (the default) or 1–10 for H.Encaps.L2.Red.
  With 10 segments, H.Encaps.L2 needs 222 bytes for the Ethernet, IPv6 and SRH headers.
  Generic XDP and drivers with 256 bytes of headroom leave only 216 bytes, so XDP drops every such frame.
  If an earlier version saved a circuit over the limit, vinberod restores it with a warning.
  Delete it and recreate it with fewer segments.
- For direct encapsulation, set `src_addr` to this PE's IPv6 address.
  If omitted or set to `::`, the outer source is `::`.
  The first segment and any nonzero `src_addr` must be SRv6 node addresses (IPv6 unicast without a zone, excluding loopback, link-local and IPv4-mapped addresses).
  Later segments can be IPv6 addresses or packed REPLACE-C-SID containers (RFC 9800).
  Neither `::` nor a zone is allowed in any segment.
- `bd_id` is 0-65535 and `vlan_id` is 0-4095. Values out of range are rejected rather than truncated into another BD or VLAN. Circuits that an earlier version saved with a `vlan_id` above 4095 can be removed with `hl2 delete`.
- `mode` is H.Encaps.L2 (the default) or H.Encaps.L2.Red. The dispatcher treats a circuit in any other mode as no circuit at all, so other modes and plugin slots are rejected.

### ② SidFunctionCreate names the BD to use after decap

```json
{
  "trigger_prefix": "fc00:3::3/128",
  "action": "SRV6_LOCAL_ACTION_END_DT2",
  "bd_id": 100,
  "bridge_name": "br100"
}
```

After the SRv6 packet is decapsulated, the destination is looked up in the FDB of BD 100.

- `bd_id` selects the FDB table in which the dst MAC of the inner frame is looked up. It is 0-65535; values out of range are rejected.
- `bridge_name` is the Linux bridge device to flood the frame on when its destination MAC is not in the FDB. It may be left out: an xdp-mode BD floods through its port map. With neither, such a frame is dropped and counted as `L2_NO_FLOOD_DROP` ([why](#why-the-decap-side-needs-a-bridge)).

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
- Set `mode` to H.Encaps.L2 (the default), H.Encaps.L2.Red or a headend_l2 plugin slot (16–31).
  A plugin slot handles only unicast.
  Vinbero accepts an empty slot and drops unicast to this peer until a plugin registers there.
  BUM copies use H.Encaps.L2, so with 10 segments the warning applies only to XDP flood copies (`BUM_EGRESS_DROP`).
- Set `src_addr` to this PE's outer source address and `remote_src_addr` to the far PE's.
  Use SRv6 node addresses for both.
  If `src_addr` is omitted or set to `::`, this PE sends from `::`.
- End.DT2 looks up the incoming frame's outer source to learn the inner source MAC and apply the peer's `esi`.
  The reverse key is `remote_src_addr`, even if only that address is set.
  If `remote_src_addr` is omitted or set to `::`, the key is `src_addr`.
  If both addresses are unset, the key is `::`.
- Do not give as `remote_src_addr` a PE whose routes BGP EVPN imports into the same bridge domain, or a PE a plugin installs a peer with MACs for: there is one reverse entry per PE, it belongs to whichever wrote it first, and the later one (this create, the RT2 peer of that PE, or the plugin's peer) is not written.
- When an operator peer with the same `src_addr`, `segments`, `mode` and `esi` already exists, the create succeeds without taking another flood slot and writes that peer's slot again. The slot's reverse entry is then the request's `remote_src_addr` (`src_addr` when it is omitted or set to `::`) alone; a source given before is removed. An identical peer with no owner record, as left in maps pinned by a version that kept none, counts as an operator peer. A client retry, or a setup script run again over maps kept by `pin_maps`, takes no new slot. A peer that an earlier version already put in two slots keeps both: only the lower slot is written again. Remove all of the BD's operator peers with `peer delete --bd-id` and create them again.
- `peer delete --bd-id` (`BdPeerDelete`) removes the operator's peers of the BD. The flood peers that BGP (IMET routes) or a plugin installed in the BD stay, and are not reported as errors, as with `peer flush`.
- `peer delete` and `peer flush` also remove the remote MACs that End.DT2 learned behind the peers they delete, with one read of the FDB per command. Left there, they would send known unicast to whichever peer takes the slot next. Entries written with `FdbCreate` and static entries stay. The MACs are learned again behind the peer that now sends them, and vinberod runs the bridge FDB through EVPN again for a MAC that moved to a local port meanwhile. Until those MACs are removed, a peer (an operator's, a plugin's or one of BGP EVPN) is given such a slot only when no other slot of the range is free. A removal that fails is tried again before the next such peer is placed in that range, and by the next `peer delete` or `peer flush`. `peer delete` reports it; `peer flush` reports the peers it removed.

The `oif` of a static entry created with `FdbCreate` must be the ifindex of an interface on this host. Static entries are not replaced by learning, so if you write an ifindex that does not exist, frames to that MAC received by End.DT2 are redirected to that ifindex and discarded until the entry is deleted. Unicast frames that come in from a local port are discarded in the same way in an xdp-mode BD that has a devmap. In a tc-mode BD, and in a BD without a devmap, they are passed to the bridge and follow the bridge's forwarding from there. A static entry in BD 0 can be created, because End.DT2 with `bd_id` 0 looks it up. A group MAC (the group bit set in the first octet) is accepted with a warning: frames to a group address are flooded and never steered by the entry, so the entry has no effect. When the interface of a static entry is deleted, vinberod removes the entry (the link watcher, on the deletion or in its next sweep, which runs once a minute while the watch is subscribed) and logs `Removed a static FDB entry of a deleted interface` with the BD, MAC and ifindex, so that learning can take the MAC on a port that exists. This covers the entries `FdbCreate` wrote. A local static entry with no owner, such as one an XDP plugin wrote into `fdb_map`, is removed too when the watcher walks the FDB, which it does once after a start and then only when the interface of an entry it found in that walk or that `FdbCreate` wrote since is deleted. The entries of EVPN and of control-plane plugins are their owners' to remove. An interface created again with the same name has another ifindex, so create the entry again for it. An interface moved to another network namespace (`ip link set X netns N`) counts as deleted here: once the watcher finds it gone, its entries are removed, and moving it back (it usually keeps its ifindex) does not bring them back.

## Relationship with the Linux bridge

A BD itself is an ID for scoping the FDB and conceptually needs no Linux bridge. In practice, though, End.DT2 (the decap side) needs a Linux bridge.

### Why the decap side needs a bridge

On an FDB miss, there has to be a way to deliver the decapsulated frame to the local customer ports. Decapsulated frames are received on the uplink (the SRv6 transit interface), so passing them up with XDP_PASS would not get them to the customer ports. It would hand the tenant's frame to the uplink's own stack instead, as if the underlay had sent it, where a broadcast ARP or a multicast Neighbor Advertisement naming the underlay next hop's address could rewrite this node's neighbour entry for it. Without a bridge, outside an xdp-mode BD, such a frame is therefore dropped and counted as `L2_NO_FLOOD_DROP`; a known unicast to a local FDB entry is still sent to its port. With a bridge, they can be flooded to the customer ports that are bridge members.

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

The bridge is created with the `VrfService/VrfBridgeAttach` API as the L2 facet of a VRF object (see [vrf.md](vrf.md)). The API creates the bridge over netlink, enslaves the member interfaces, records the bridge as a facet of the owning VRF, and registers it with FDBWatcher automatically. Each bd_id belongs to exactly one VRF.

### The bridge's L3 role and the host stack

The bridge of a bridge domain is L2 only. Do not give it an IP address or a gateway. A bridge device has an IP input path into the host, so when a device on a bridge port (such as a CNI L2 pod) sends a frame to the bridge's MAC, the frame reaches the host stack. With forwarding enabled, frames addressed to a SID of another PE or to an address of the node go out to the underlay or are delivered locally, and tenant isolation breaks. This is one case of "an AC that is not enslaved to a VRF device" ([vrf.md](vrf.md#local-sids-and-acs)). In a setup where the bridge is not enslaved to the tenant's VRF device, block IP input on the bridge device for both families (`disable_ipv6`, `ipv4.*.forwarding=0`, `rp_filter=1`, `arp_ignore=8`, and so on). Sysctls alone still let through broadcasts with source 0.0.0.0 and frames to the reserved group addresses (`01:80:c2:00:00:0X`). Dropping everything in the bridge's tc ingress and setting the ports' `group_fwd_mask` to 0xfffd stops both. CNI L2 mode sets this up automatically when it attaches a pod and verifies it on CHECK. For the list of settings and the reasons for them, see [cni.md](cni.md#keeping-l3-off-the-bridge-host-stack-isolation).

### Setups the data plane cannot serve

vinberod accepts the two setups below, but the data plane cannot serve them. Nothing is refused: each of them works in part.

- **A BD whose ACs are on different Ethernet Segments, or on a segment and on none, and that the per-port filter cannot take** (the `esi` of `HeadendL2Create`): the ACs of the BD do not all have the same VLAN ID, or the BD has more than 32 ACs or ports on more than 8 segments. Two ACs of one port on different segments, or on a segment and on none, always make such a BD, since they differ in VLAN ID. A BD that mixes ports on no segment with ports on a segment, or that has ports on several segments, gets the verdicts of split horizon and the DF filter per port only from a port table ([srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon)). Without one, the verdict of the segment of one AC applies to every port of the BD: a BUM frame from a remote PE leaves all of the BD's ports or none of them. A multi-homed CE can then get the frame twice, and a host behind another port not at all. Give every AC of the BD the same VLAN ID, each on a port of its own, with at most 32 ACs and 8 segments. vinberod logs a warning when a circuit create makes a BD such a BD, and at startup for each one it finds. The warning starts with `bridge domain mixes ports of an Ethernet Segment` and names the BD, the reason and the segment whose verdict applies.
  In RFC mode `es list` names that first segment in `FALLBACK_ESI`. For every port in the BD, `V`, `SOURCE` and `ROLE` follow that segment. `DF_STATUS`, N and rank still describe the listed segment.
- **A VLAN device of an AC as a bridge member**, for example the AC `{eth0, 100}` with `eth0.100` in the bridge. A frame decapsulated from a remote PE keeps the AC's tag 100, and `eth0.100` adds a second one when the frame leaves through it. In tc BUM mode that is every BUM frame the bridge floods, and a known unicast while the FDB entry the bridge learned points at `eth0.100`. In xdp BUM mode XDP floods to the ACs' ports and the bridge's FDB notifications of the BD are ignored, so it is only the frames that fall back to the bridge (counted in `BUM_XDP_FALLBACK`), for example while the BD has no devmap ([bum_mode.md](bum_mode.md#the-xdp-mode-path)). On a kernel where xdp BUM replication is unavailable, a BD set to xdp mode runs in tc mode and is affected as in tc mode ([bum_mode.md](bum_mode.md#kernels-where-copies-share-a-buffer)). Hosts behind the port then get no broadcast from remote PEs, such as ARP. Make the port itself (`eth0`) the bridge member. vinberod logs a warning when a circuit (`HeadendL2Create`) or a bridge member (`VrfBridgeAttach`, `VrfBridgeMemberAdd`) makes one, and at startup for each one it finds. The warning starts with `the VLAN device of an L2 headend circuit is a bridge port`.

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

End.DT2 can learn a remote MAC only if the frame's outer source matches a reverse key in the BD.
For an EVPN peer, RT2 writes the key using the locator base derived from the advertised SRv6 SID.
Without a SID Structure, the receiver assumes a /48 locator.
RT3 supplies a flood slot without writing a reverse key.
End.DT2M does not learn from a PE that shares an Ethernet Segment of the BD with this PE, because the frame may come from a host on that segment, which is local here.
End.DT2M learns no MAC from such a PE.
A single-homed host behind an operator peer that sends no RT2 is learned only from a unicast frame that arrives through End.DT2, and frames to it are flooded until then.

For End.DT2 learning, match the sending PE's `source_locator` base to its `default_locator` base.
If they differ, vinberod can warn and still advertise the route.
The receiver can install the RT2 MAC in the FDB even when the frame's source misses the reverse key.

### A frame from the core gets the tag of its circuit

A local entry also records the VLAN of the circuit its MAC is behind, in the two bytes where a remote entry keeps its `peer_index` (0 for an untagged circuit, or none).
XDP learning writes the VLAN of the circuit the frame came in on, and writes it again when the host moves to another circuit of the same port; only a move to another port is reported, as the advertised MAC stays the same.
The bridge watcher in tc mode, a MAC takeover and a static entry created with `FdbCreate` identify only the port and BD.
If the port has exactly one circuit in that BD, they record its VLAN. Otherwise they record 0.
This also applies when the watcher replays a bridge entry. If a host sends untagged on a port whose only circuit in the BD uses VLAN 200, a bridge entry for that host selects VLAN 200 too.
Entries from earlier versions hold 0. XDP learning or bridge replay updates a dynamic entry. Write a static entry again to pick up a change in the port's circuits.

When End.DT2U, or End.DT2M on an FDB hit, sends a frame without a tag to a local entry whose VLAN is not 0, and `{port, VLAN}` is still a circuit of the BD, it adds an 802.1Q tag with that VLAN and priority 0 before the redirect.
This is how a host behind a `{port, VLAN}` circuit receives what another PE sends untagged: a frame routed by asymmetric IRB, which leaves the ingress PE without a tag, or a frame from an untagged circuit of the BD on the other PE.
The tag belongs to the circuit, and only the PE the circuit is on knows it; RFC 7432 section 6.1 likewise places the VLAN translation on the PE that delivers the frame.
A frame that carries a tag is sent as it is: no tag is removed or replaced, so a frame from a circuit of another VLAN keeps that VLAN, as before.
A frame flooded after an FDB miss gets no tag, and neither does a frame XDP switches between the circuits of one PE.
The tag type of a circuit is not recorded, so a circuit that takes 802.1ad or QinQ frames gets an 802.1Q tag too.
An untagged circuit costs End.DT2U one more compare; the tag costs one lookup of the circuit.

### Protecting what was learned

Local learning in XDP does not overwrite remote entries. This keeps local learning on the H.Encaps.L2 side from clobbering what End.DT2 learned ("this MAC is behind PE3"). Nor does a local frame refresh a remote entry's age, so the frames of a host that moved here do not keep its remote entry learned from the core alive: the control plane takes the MAC over on the held report of an xdp mode BD or the bridge's notification of a tc mode BD, and otherwise the entry ages out (with `fdb_aging_seconds` above 0) and the host's next frame learns it as local. With `fdb_aging_seconds: 0` a remote entry never ages out: it keeps its place until the control plane takes the MAC over or removes it with the peer behind it, or another PE's RT2 replaces it, and it counts against the BD's `max_learned_macs` while it stays. A BD that fills with remote entries then takes no new local MAC into `fdb_map`: an xdp-mode BD floods frames to that MAC, and neither mode advertises its RT2. A source MAC with the group bit (broadcast or multicast) names no single host and is not learned, locally or from the core, and a frame to a group MAC is flooded without an FDB lookup. A MAC that the kernel bridge of a tc-mode BD reports learning on a port does replace a remote entry that End.DT2 learned, and takes the place of the entry of a received RT2 by MAC Mobility (see [srv6_bgp.md](./srv6_bgp.md#mac-mobility)).
In tc mode, XDP can report a returning source held by a received RT2 even when the bridge silently refreshes its entry.
This requires the AC port itself to belong to the BD's bridge and the AC to be outside any local Ethernet Segment.
On a segment, only a live bridge learning notification can trigger takeover.

### Local entries of the bridge and ageing

In a tc-mode BD, the kernel bridge's FDB is copied into `fdb_map`, and EVPN auto-advertisement turns it into RT2 routes.

- The MACs of the bridge's ports and the bridge's own MAC are copied into `fdb_map` but are not advertised as RT2. Decapsulated frames are redirected to the bridge's transmit path, so they never reach the host. A MAC that the operator placed on a port, as with `bridge fdb add MAC dev tap0 master`, is advertised as RT2
- Both ageing passes keep a local MAC while the bridge holds it on the port recorded in `fdb_map`. If the host moves to another bridge port, the old entry ages normally even if XDP does not watch the new port. Ageing withdraws the RT2. The bridge can report the MAC again when it relearns it or when vinberod replays the FDB.
- When the bridge expires a MAC, vinberod keeps its local entry and RT2 if `fdb_map` was refreshed within the last 30 seconds. This covers hosts that send only to remote hosts through XDP. A bridge FDB replay also refreshes the timestamp. Without further updates, the entry ages out.
- For an older entry on the same port, bridge expiry withdraws the RT2. If XDP learns the MAC again, the next ageing cycle restores the RT2.
- When a host moves to another port and talks only to remote hosts, XDP rewrites its `fdb_map` entry to the new port while the bridge still holds the MAC on the old one. When the bridge removes the MAC from the old port (the port goes down, or ageing), the `fdb_map` entry stays, as it is on the new port, and so does the RT2

In a BD of either mode, when a MAC whose RT2 this PE advertises is no longer a local entry of `fdb_map`, the RT2 is withdrawn at the next cycle (every 30 seconds with `fdb_aging_seconds: 0`, otherwise every `fdb_aging_seconds`). That happens when the host moves to another PE and the data plane learns the MAC again as remote from a frame that came through the core, or when a received RT2 writes over the MAC. Neither sends a notification, and local ageing does not look at remote entries. A remote entry removed by ageing also withdraws an RT2 still advertised for its MAC.

When an attachment circuit stops running (its carrier is lost or it is set down) or its interface is deleted, vinberod removes the MACs learned on its port from `fdb_map` at once and withdraws their RT2, in a BD of either mode, as the kernel bridge flushes a port it stops forwarding to. In an xdp mode BD no bridge does this, and those MACs stayed until ageing, with the frames other PEs sent for them lost. Static entries (except those of a deleted interface, see above), those a route wrote, and in a tc mode BD those the bridge still holds on that port stay: the bridge keeps its static entries over a loss of carrier, and removes its dynamic ones itself and reports it. One the bridge holds on another port goes: the host moved to the lost port without the bridge seeing it, so the bridge's removal of the MAC from the old port leaves the `fdb_map` entry and its RT2. A circuit that runs again learns its MACs from its next frames. The link watcher checks this for the interfaces XDP is attached to after each burst of link notifications, in one pass over `fdb_map` for every port lost in it and after reading each interface's state again, and every minute, so a loss it missed is caught then. Before the FDB watcher runs, and after a failed pass, the removal waits for the next pass or the minute check.

## Configuration examples

The `curl` commands call the Connect RPC API of the vinberod on each router. Set its base URL first. A request without the `Content-Type` header gets HTTP 415 with an empty body.

```bash
API=http://127.0.0.1:8080
```

### Minimal P2P setup without a BD

```bash
# router1: SRv6-encapsulate all VLAN 100 traffic (bd_id left out, so it is 0)
curl -X POST $API/vinbero.v1.HeadendL2Service/HeadendL2Create -H 'Content-Type: application/json' -d '{
  "headend_l2s": [{"vlan_id":100, "interface_name":"eth0",
    "src_addr":"fc00:1::1", "segments":["fc00:3::3"]}]
}'

# router3: decapsulate and output directly (Linux native)
ip -6 route add fc00:3::3/128 encap seg6local action End.DX2 oif eth0 dev lo
```

### P2MP setup with a BD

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
