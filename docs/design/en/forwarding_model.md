# A mental model of the forwarding tables

## Overview

This document sets out a mental model of how Vinbero forwards a packet: which tables it looks up, in what order, and what divides each table. It focuses on how the tables relate to each other and on their scope, not on the implementation details of individual maps. For how SRv6 services are carried in BGP, see [srv6_bgp.md](./srv6_bgp.md); for the L2VPN/L3VPN data plane, see [fdb_vrf.md](./fdb_vrf.md); for spreading a headend over several paths, see [ecmp.md](./ecmp.md).

Two things are worth grasping first. The tables are split into two layers, the control plane and the data plane. And the forwarding tables have two owners, the kernel and eBPF.

The control plane (Go, in memory) decides what to install, and the data plane (eBPF maps and the kernel FIB) carries it out fast. The control plane tables take BGP routes and RPCs, hold the resulting policy, and write the outcome into the data plane tables.

The forwarding tables have two owners. The kernel owns the per-VRF L3 FIB, and eBPF owns the SRv6 service tables (local SID, headend, F-TEID) and the L2 tables (FDB, bridge domain). The per-VRF tables on the eBPF side are the headend and F-TEID tables, which decide which SID to encapsulate toward. The L3 lookup that delivers to a destination inside the VRF (after End.DT4/DT6/DT46 hands the packet to the kernel VRF, and for packets that matched no headend) is left to the kernel. IPv6 unicast routes learned over BGP are also injected into the kernel FIB (`pkg/fib`).

## The forwarding lookup chain

A received packet is classified in XDP by its outer header and walks through the tables in order until its destination is decided.

```mermaid
flowchart TD
    PKT["Received packet (XDP)"]
    FD["ingress front door<br/>ingress_vrf_map {ifindex, vlan} → vrf_id<br/>(kept in tailcall_ctx.vrf_id)"]
    SR["service-return front door<br/>service_ingress_map {ifindex, vlan}"]
    L2["L2 circuit lookup<br/>headend_l2_map {ifindex, vlan}"]
    Q{"Classify L3 header"}
    PKT --> FD
    FD --> SR
    SR -->|"miss"| L2
    L2 -->|"BD / P2P"| L2F["fdb_map {bd, MAC} / bd_peer_map / encap"]
    L2 -->|"IRB gateway MAC<br/>(symmetric or asymmetric fallback: vrf_id = IRB VRF)"| Q
    L2 -->|"no circuit"| Q
    Q -->|"IPv6, vrf_id 0, non-IRB"| SIDT["sid_function_map (LPM)<br/>SID prefix → behavior + aux_index / held"]
    Q -->|"IPv4, or IPv6 not taken by SID"| HE["headend_v4/v6_map (LPM)<br/>{vrf_id, prefix} → H.Encaps entry / gate"]

    SIDT -->|"held SID"| HDROP["XDP_DROP"]
    SIDT --> AUX["sid_aux_map (aux_index)<br/>per-behavior parameters"]
    AUX --> BHV{"behavior"}
    BHV -->|"End.DT4/6/46"| KVRF["kernel VRF (vrf_ifindex)<br/>per-VRF FIB lookup"]
    BHV -->|"End.DT2 / DT2M"| BD["fdb_map {bd, MAC} / flood"]
    BHV -->|"End / End.X / GTP*.E"| GLOB["global next hop / GTP re-encap"]

    HE --> HEK{"entry mode"}
    HEK -->|"H.Encaps (with color)"| SRP["sr_policy_map (policy_id)<br/>compose transport SIDs"]
    HEK -->|"MUP gate"| FTE["mup_uplink_v4/v6_map<br/>{vrf_id, endpoint, TEID} → direct SID"]
```

A packet first passes through the ingress front door. The front door looks up `ingress_vrf_map` by `{ifindex, vlan}` to decide `vrf_id`, puts it in `tailcall_ctx.vrf_id`, and carries it to the stages that follow. If the front door is disabled, every packet belongs to the global VRF (`vrf_id` 0, the underlay). Under default-deny (`vrfs.default_deny: true`), an unclassified AC follows `vrfs.deny_action`: it is dropped (`VRF_DENY_DROP`) by default, or passed to the kernel (`XDP_PASS`) when `deny_action` is `pass`. Without default-deny, an unclassified AC gets `vrf_id` 0, except for a VLAN tag with no AC on a port whose untagged AC belongs to a tenant VRF: only a configured service-return or L2 circuit may take that frame, and otherwise it is dropped (`VLAN_UNMAPPED_DROP`; [vrf.md](vrf.md#ingress-facet)).

Next come two per-circuit lookups keyed by `{ifindex, vlan}`. First, `try_service_return` checks `service_ingress_map`; a proxy `IFACE-IN` return circuit takes precedence over the L2 and headend stages, but only a frame of the circuit's payload type enters the proxy — other frames (ARP on an IPv4 circuit, LLDP) go to the kernel, and an L3 circuit also sends IPv6 Neighbor Discovery, link-local and multicast destinations, and IPv4 destinations from 224.0.0.0 up, to the kernel ([service_programming.md](service_programming.md)). Second, `try_l2_headend` checks `headend_l2_map`. A circuit with `bd_id` 0 encapsulates every frame directly, while a bridge-domain circuit learns the source MAC (up to the BD's learning cap) and looks up `fdb_map`. When a unicast frame in a bridge domain is addressed to that BD's EVPN IRB anycast gateway MAC, symmetric IRB switches `vrf_id` to the IRB L3 VRF and goes straight to the L3 headend stage; asymmetric IRB resolves the packet in the VRF FIB and forwards it through the egress SVI, but on an UNREACHABLE, BLACKHOLE or PROHIBIT result, or an egress with no SVI mapping, it also switches to the IRB L3 VRF and enters the L3 headend stage, where a matching RT5 can encapsulate it. A blackhole route in the IRB VRF therefore does not stop a packet that an RT5 matches.

Only non-IRB IPv6 packets with `vrf_id` 0 look up `sid_function_map`. An IPv6 packet from an access circuit of a tenant VRF, or one routed by symmetric IRB, goes on to the headend lookup without consulting the SID table, even if its destination is a local SID of this node ([vrf.md](vrf.md#local-sids-and-acs)). If the matched entry in `sid_function_map` is in the held state (kept for `settings.sid_hold_time_sec` after deleting a SID of `/48` or longer; the default `0` disables holds; inspect or end holds with `vinbero sid hold list` / `release`), the packet is dropped before any behavior or covering headend runs ([troubleshooting.md](troubleshooting.md)). Otherwise a packet to a local SID gets its behavior from `sid_function_map`, and the per-behavior parameters in `sid_aux_map` decide where it goes. The decap behaviors (End.DT4/DT6/DT46) hand the packet to the kernel VRF that `vrf_ifindex` in the aux points at, and from there the kernel's per-VRF FIB forwards it ([Forwarding after decap](#forwarding-after-decap)). End.DT2/DT2M go to a bridge domain, and End, End.X and the GTP behaviors go to a global next hop. The uSID `uN`, `uA` and `uT` live in the same `sid_function_map` as entries for locator prefixes rather than `/128`, and they forward while rewriting the DA: for F3216, F4816 and F3232 respectively, `uN` / `uT` use `/48`, `/64`, `/64` and `uA` uses `/64`, `/80`, `/96` ([usid.md](usid.md)).

When the DA after advancing the segment is a local SID of this node, End, End.T, End.AN and End.M.GTP6.D tail-call that SID's behavior without a FIB lookup. So do End.B6, when the first segment of its policy is a SID of this node, and the return path of End.AS, End.AD and End.AM on an IFACE-IN of the global VRF ([service_programming.md](service_programming.md#next-segment-on-this-node)). This is the case for a segment list such as `[End of this node, End.DT4 of this node]`. Looking up a DA that belongs to this node in the FIB would either hand the packet to the kernel or send it out of the node along a route, and the next SID's behavior would not run. If this node's PSP removes the SRH and no other SRH follows, the packet goes to the next SID as a packet without an SRH. If its payload is not IPv4, IPv6 or Ethernet, and the next SID is neither a uSID nor a REPLACE-C-SID, the packet is handed to the kernel without running a behavior. The conditions for running the behavior are the same as for a packet without an SRH that arrives from outside, but unlike such a packet, the headend tables are not looked up. The shift of uN and the advance of REPLACE-CSID look up again in the same way ([usid.md](usid.md)). End.X is a behavior that sends to an adjacency, so it does not look up again even if the next segment is a SID of this node. Each SID run this way costs a tail call; a next SID that is held for removal, or a hand-off that fails (the kernel allows 33 tail calls per packet, or the slot has no program), drops the packet and counts `LOCAL_HANDOFF_DROP`. The shift of uN counts these as `USID_DROP`.

A packet that reaches the L3 headend stage looks up `headend_v4/v6_map` by `{vrf_id, prefix}`, using the `vrf_id` from the front door (or the IRB L3 VRF for symmetric IRB and for an asymmetric IRB packet that fell back to it). A packet in a tenant VRF matches only entries of that VRF and never retries in the global VRF; an ingress with no AC uses the global VRF (`vrf_id` 0). The BGP applier writes imported VPN routes into each importing VRF, and RPCs and plugins write into the VRF they name (the global VRF when omitted; [vrf.md](vrf.md#vrfs-of-headend-entries)), so the same prefix can have a different destination in each VRF. A matched entry may also be a reference to an ECMP group: the packet's flow hash picks a path by weight, preferring the live ones, and a pure group reference that cannot be resolved drops the packet (`ECMP_DEAD_DROP`) ([ecmp.md](ecmp.md)).

An H.Encaps entry encapsulates toward the service SID. When a color is attached, H.Encaps and H.Encaps.Red look up `sr_policy_map` by `policy_id` and prepend the transport SIDs only for a valid policy hit and a combined list of at most ten segments; otherwise the entry's own list stands. An MUP gate entry looks up `mup_uplink_v4/v6_map` by `{vrf_id, endpoint, TEID}` for the direct SID, so VRFs that share an N3 endpoint and TEID space do not collide. A packet that matches no headend entry goes to the kernel (`XDP_PASS`); if its ingress is enslaved to a VRF device, the kernel looks up that VRF's table. The table ends in an unreachable default on a managed VRF, so a missing destination does not fall through to the main table, unless TBID is off, the VRF opts out, or the boot holds the table open for an L2 circuit; without that default the lookup can fall through to the main table.

The entry's mode decides the outer header.

| Part of the outer header | Decided by |
|---|---|
| Source address | The entry's `src_addr` (H.Encaps, H.Encaps.Red); the packet's own source (H.Insert, H.Insert.Red); the session's source (F-TEID headend modes) |
| Destination and segment list | The entry's `segments` (an F-TEID gate uses the session's); H.Insert and H.Insert.Red insert a new SRH directly after the IPv6 header; a color prepends the `sr_policy_map` transport list for a valid policy hit within the segment limit |
| Next hop | The main-table FIB lookup of the outer destination (the table below) |

Ordinary GTP modes (H.M.GTP4.D, H.M.GTP6.D) use the entry's source and segments. An F-TEID gate ignores its own source, segments and offset (the API accepts `0` to `15` on Headendv4 and `0` to `11` on Headendv6): the session entry found by `{vrf_id, endpoint, TEID}` supplies the source and segments, and `MUP_ARGS_OFFSET_NONE` on that session skips the argument patch.

The next hop of the outer IPv6 header is looked up in the main table as follows ([vrf.md](vrf.md#outer-route-of-an-encap), [vrf.md](vrf.md#ip-rule-and-the-cost-of-fib-lookups)).

| Packet VRF and kernel support | How the outer FIB lookup runs |
|---|---|
| `vrf_id` 0 (global VRF) | On the ingress interface (through `ip rule`, or directly while `internal.bpf.fib_lookup_global: "auto"` confirms both give the same answer) |
| Tenant VRF on a kernel with `BPF_FIB_LOOKUP_TBID` | Directly in the main table, bypassing `ip rule` |
| Tenant VRF on a kernel without `BPF_FIB_LOOKUP_TBID` (or `fib_lookup_tbid: "off"`) | On the ingress interface through `ip rule`, which can select a table other than main |

vinberod tries to keep each discoverable encap next hop resolved: it makes the neighbour a managed entry, recreates it if a link flap deletes it, and resolves it again when carrier returns ([vrf.md](vrf.md#neighbours-of-encap-next-hops)). It leaves PERMANENT and NOARP neighbours alone, and a next hop behind a nexthop object can be unreadable, so it may not be found at all.

The headend routes the packet it encapsulates in the ingress VRF, so a built-in L3 encapsulation (H.Encaps, H.Encaps.Red, H.Insert, H.Insert.Red) decrements the packet's TTL (the Hop Limit for IPv6) by 1 before encapsulating it, as an IP router does when it forwards a packet and an MPLS VPN PE does before it pushes its labels. Linux's own seg6 encapsulation route does not: it encapsulates the packet on input, before the kernel's forwarding, and leaves the inner TTL alone. The PE therefore costs one hop of the customer's packet at the ingress and one at the egress ([Forwarding after decap](#forwarding-after-decap)), and a traceroute through the VPN shows both PEs. H.Insert decrements the packet itself, and when the inserted packet is handed to the kernel the decrement is undone, because the kernel decrements it again. A packet whose TTL or Hop Limit is 1 or less is not encapsulated. The kernel's table for the ingress (the VRF's table for an AC enslaved to a VRF device) is looked up first, as the kernel looks up the route before it checks the TTL. If that table has a route with a next hop for the destination, the packet is handed to the kernel as it is, and the kernel returns an ICMP Time Exceeded, so a traceroute shows this PE as a hop. A packet to a local address is handed to the kernel as well, which delivers it; so is one for which the table has no route at all, which the lookup does not tell apart from a local address. It is dropped and counted under `HOP_LIMIT_DROP` when the route is a blackhole, unreachable or prohibit route, such as the VRF's unreachable default, whose ICMP unreachable would end the traceroute at this PE, and when the route encapsulates, because the kernel may encapsulate on input without checking the TTL. Only an expiring packet pays for that lookup. A VLAN-tagged packet is handed to the kernel as it is without that lookup: the kernel receives it on the port's VLAN device, whose table a lookup on the port cannot name. Such a packet is counted under `HOP_LIMIT_KERNEL`, because on a `{port, vlan}` AC without a VLAN device the kernel drops it as a frame for another host, without an ICMP Time Exceeded, and counts it only in the port's `rx_otherhost_dropped`. When the TTL or Hop Limit expires on the IRB path, XDP drops the packet and counts it under `HOP_LIMIT_DROP`. The decrement is made by these built-in programs, so it is made too when one of them is registered in a plugin slot or a plugin hands the packet to one. The GTP-U conversions (H.M.GTP4.D, H.M.GTP6.D) do not decrement, and a plugin headend decrements only what it decrements itself.

Before the headend tables are looked up, link-scoped, multicast and limited-broadcast packets meant for this node's kernel go directly to the kernel (`XDP_PASS`), even when a VRF has a `::/0` or `0.0.0.0/0` entry (so CE Neighbor Solicitations and multicast OSPF hellos are not encapsulated toward a remote PE, and global-scope multicast is left to kernel multicast routing).

| Family | Packets handed to the kernel before headend lookup |
|---|---|
| IPv6 (also used by L3 service-proxy return circuits; [service_programming.md](service_programming.md)) | Multicast destinations (`ff00::/8`), link-local destinations (`fe80::/10`), and Neighbor Discovery messages (ICMPv6 types 133 to 137, including those preceded by up to two Hop-by-Hop or Destination Options headers) regardless of destination |
| IPv4 | Multicast destinations (`224.0.0.0/4`) and limited broadcast (`255.255.255.255`) |

XDP skips the local lookup unless the matching headend entry has `HEADEND_FLAG_COVERS_LOCAL`.
For a marked entry, XDP checks the VRF's connected subnets, the node's own addresses and directed broadcasts in `local_prefix_v4_map` or `local_prefix_v6_map`.
The longer prefix wins.
Even an operator's default route yields to a connected subnet, while an imported host route can still reach a remote host within it.
On a tie, an operator entry, plugin entry or MUP gate wins, followed by the [local prefix](vrf.md#connected-prefixes-and-own-addresses), then the BGP route.
If the local prefix wins, XDP hands the packet unchanged to the kernel.
Other kernel routes, including static routes to a CE, still follow the headend lookup.

### Cost of the local lookup

XDP skips the lookup for a route marked as covering no local prefix.
A default route covers every local prefix of its address family in the VRF.
The table shows the time per H.Encaps packet in nanoseconds for a route between two local subnets and for the default route.
Each pair compares the same route on `f81c074c7` (before local maps) and with the flag.

`BenchmarkXDPHeadendLocalPrefixes` passes a packet with a non-local destination to `vinbero_main` in the global VRF.
Half the local prefixes are even-numbered IPv4 `/24` or IPv6 `/64` subnets and half are host addresses in those subnets.
The destination (`10.0.1.1` or `2001:db8:0:1::1`) lies in the first gap, so a lookup follows the trie deep into a shared prefix before missing.
Each value is the median of five interleaved runs of 100,000 single-packet `BPF_PROG_TEST_RUN` calls on an AMD EPYC 7282, using the kernel's program duration.

| Family | Local prefixes | Disjoint, before | Disjoint, with flag | Default, before | Default, with flag |
|---|---:|---:|---:|---:|---:|
| IPv4 | 0 | 340.4 | 334.3 | 340.4 | 334.4 |
| IPv4 | 10 | 340.9 | 333.1 | 336.9 | 351.1 |
| IPv4 | 1,000 | 338.1 | 336.4 | 342.3 | 396.9 |
| IPv4 | 10,000 | 338.2 | 339.0 | 337.8 | 431.1 |
| IPv6 | 0 | 380.1 | 374.3 | 379.8 | 371.8 |
| IPv6 | 10 | 381.3 | 371.7 | 375.8 | 398.5 |
| IPv6 | 1,000 | 387.0 | 375.8 | 375.9 | 449.0 |
| IPv6 | 10,000 | 378.7 | 375.2 | 376.3 | 489.6 |

## Scope axes

The forwarding tables are divided along the following axes. The axis a table belongs to decides what goes into its key and who separates the tenants.

- global: one per node. It has no tenant dimension. `sid_function_map` and `sr_policy_map` are of this kind. The local SID space is shared across the node. Local SIDs can be used only by non-IRB packets that come in on a `vrf_id` 0 ingress.
- VRF (vrf_id): the identity of a routing/forwarding instance. In the control plane, a first-class object in `pkg/vrf` holds the name, the numeric vrf_id (0 = global/underlay) and the ingress membership ({interface, VLAN}). In the data plane, the front door classifies each ingress access circuit to a vrf_id, and the headend lookup (`headend_v4/v6_map`) and the MUP F-TEID lookup (`mup_uplink_v4/v6_map`) include that vrf_id in their keys, so several VRFs can use the same destination prefix, or the same N3 endpoint and TEID space, without colliding. BGP RT policy (`vrfbgp`), MUP and EVPN are facets bound to a VRF by name. For the design of the object as a whole, see [vrf.md](vrf.md).
- kernel VRF: the L3 facet of a VRF. End.DT4/DT6/DT46 hand the packet to the kernel VRF given by the vrf_ifindex in the aux, and the kernel owns the per-VRF L3 FIB. The eBPF side only decides which VRF to hand the packet to. This kernel device is a facet of the VRF object whose lifecycle `vrf.Manager` owns, and one VRF holds the vrf_id, the table_id and the ifindex together. It is created and deleted with `vinbero vrf create` / `vinbero vrf delete` or through `vrfs.entries[].table_id` in the config, and `pkg/netresource` carries out the netlink operations and the persistence to the JSON state as the mechanism layer. Deletion is refused while any ingress AC, vrf-bgp binding, bridge facet, IRB facet on this VRF or referencing this L3 VRF, headend entry with that vrf_id (or an RPC/plugin owner record left without one), SID reference, or plugin decap-VRF grant remains ([vrf.md](vrf.md#deletion)). Removing an entry from the config does not delete the device (the config is additive, and deletion is an explicit `vinbero vrf delete`). The data plane lookup key is the ifindex (a kernel requirement). Vinbero adds an unreachable default to the table of each device it creates or adopts, unless TBID is off, the VRF opts out, or the boot holds the table open for an L2 circuit; with the default, the per-VRF lookup does not fall through to the main table for a destination missing from the table. A packet decapsulated by End.DT4/DT6/DT46 is also dropped if its destination is not in the VRF table.
- bridge domain (bd): the L2 tenant. `fdb_map` is looked up by {bd, MAC}, and BUM is flooded per bd.

## Forwarding after decap

After decap, Vinbero looks up the destination of the inner packet with `bpf_fib_lookup`. If the aux has a VRF, the lookup is done on the VRF device (in the VRF's table); otherwise it is done on the ingress interface. Every behavior that decapsulates and then looks up the FIB, such as End.DT4/DT6/DT46, End.DX4/DX6 without a nexthop and the USD flavor, handles the result as in the table below. Only the FIB mode of the service proxy is handled differently, as described later.

| Lookup result | Looked up on the ingress interface | Looked up on the VRF device |
|---|---|---|
| Success | Redirect to the egress in XDP ([through tc](#redirects-to-devices-that-take-no-xdp-redirect) for a device that takes no XDP redirect) | Same |
| blackhole, unreachable or prohibit route (including the VRF's unreachable default) | Drop | Same |
| Neighbour unresolved | Hand to the kernel | Hand to tc with the lookup answer attached |
| Destination not forwarded (local address, no route, broadcast and so on), IP forwarding disabled, LWT route | Hand to the kernel | Drop |
| Lookup error (no VRF device and so on) | Drop | Same |

A lookup on the ingress interface is the same lookup the kernel would do on receiving the packet. Results that XDP does not handle are therefore handed to the kernel with XDP_PASS, and the kernel looks up the route again and resolves the neighbour or returns ICMP.

The kernel cannot redo a lookup made on the VRF device. The ingress interface does not belong to the VRF, so the kernel would look up the main table. When the neighbour is unresolved, XDP writes the egress device and next hop from the lookup answer into the XDP metadata and returns XDP_PASS, and `vinbero_tc_ingress` on TCX ingress reads them and sends the packet to the egress with `bpf_redirect_neigh`. Until the kernel resolves the neighbour, the packet waits in the neighbour queue. Packets after resolution are sent by the XDP redirect. GRO merges only packets with the same metadata, so a merged skb can also be sent to the egress as is.

Before it processes a packet, `vinbero_main` replaces the metadata the packet arrived with by 4 zero bytes of its own, too short for tc to read as a hand-over. In native XDP that drops the metadata of a frame redirected from another XDP program. In generic XDP, and on a veth's skb path, the program cannot see a metadata length the skb already carries, for example from a frame another XDP program on the same host redirected into the veth, and the kernel keeps that length unless the program leaves metadata of its own; the 4 bytes replace it. They move with the packet's head through every tail call target, plugins included, and a hand-over or a BUM marker replaces them. So tc does not mistake foreign metadata, or the outer headers a decap removed, for an answer Vinbero wrote. Plugins that run after that cannot change its length either (a plugin that calls `bpf_xdp_adjust_meta` is refused at registration); what a plugin may store into the 4 bytes is too short to be read. However, a frame that another tc program redirected to ingress with `BPF_F_INGRESS` does not pass through `vinbero_main`, so any metadata it carries remains. Only a privileged BPF program can send such frames, and such a program can call `bpf_redirect_neigh` itself.

The FIB mode of the service proxy (End.AS/End.AD) sends the payload only toward the service. If the neighbour is unresolved, it hands the packet to the kernel to resolve it, and drops on every other result. Handing those to the kernel could deliver them to a local socket or send them along another route.

Packets are dropped in the following cases.

- A packet looked up on the VRF device whose result is a destination not forwarded, IP forwarding disabled, or an LWT route. The kernel would receive or forward such a packet inside the VRF. Handing it to the kernel would need a way to redirect the packet into the ingress of the VRF device, and a per-VRF MAC map for rewriting the destination MAC to the VRF device's MAC
- A packet looked up on the VRF device with an unresolved neighbour, on a driver whose native XDP has no metadata area. Writing metadata has been confirmed with native XDP on veth. It has not been confirmed on mlx5

The lookup after decap is not given the packet length, so neither the XDP redirect nor `bpf_redirect_neigh` from tc checks the egress MTU. For an inner packet larger than the egress MTU, Vinbero neither fragments it nor returns ICMP (fragmentation needed, Packet Too Big) the way kernel forwarding does. For packets handed to the kernel, the kernel checks the MTU as usual.

The inner packet is forwarded by this node, so it spends one hop of its lifetime, as in kernel forwarding. A packet that leaves by the XDP redirect or through tc has its TTL (the Hop Limit for IPv6) decremented by 1 in XDP; for a packet handed to the kernel, the kernel decrements it. A packet whose TTL or Hop Limit is 1 or less is not forwarded. If the lookup is done on the ingress interface, the packet is handed to the kernel as it is, and the kernel returns an ICMP Time Exceeded (an ICMPv6 Time Exceeded for IPv6), so a traceroute through the VPN shows this PE as a hop, as with a Linux PE. If the lookup is done on another device (the VRF device or other device the SID is bound to), the kernel cannot redo it, so the packet is dropped and counted under `HOP_LIMIT_DROP`; a traceroute then shows this PE as a hop that does not answer (`* * *`). The FIB mode of the service proxy does not decrement on the way to the service.

`vinbero stats show` (with `enable_stats: true`) gains the following counters.

| Counter | Meaning |
|---|---|
| `DECAP_REDIRECT` | Redirected to the egress after decap, in XDP or, for a device that takes no XDP redirect, through tc |
| `DECAP_FIB_DROP` | Dropped because the route was blackhole, unreachable or prohibit |
| `DECAP_KERNEL` | Handed to the kernel (including packets looked up on the VRF device and handed to tc) |
| `DECAP_NOT_HANDED` | Dropped on a result that can be handed to neither the kernel nor tc |
| `DECAP_META_FAIL` | Dropped because the driver did not allow writing metadata |
| `DECAP_TC_NEIGH` | tc read the lookup answer and handed the packet to `bpf_redirect_neigh` (an skb merged by GRO counts as one) |

## Forwarding to an adjacency

uA, End.X(REP), the End.X-family USD (the USD flavor of End.X, uA and End.X(REP)), and End.DX4 and End.DX6 with a nexthop send packets to the nexthop (adjacency) set in the SID's aux. Vinbero looks up the nexthop address on the ingress interface with `bpf_fib_lookup` (End.DX4's IPv4 nexthop with the inner IPv4 source, the others with the inner IPv6 source, if any) and handles the result as follows.

| Lookup result | Handling |
|---|---|
| Success | Redirect to the egress in XDP ([through tc](#redirects-to-devices-that-take-no-xdp-redirect) for a device that takes no XDP redirect) |
| Neighbour unresolved | Hand to tc with the lookup answer attached |
| Anything else (no route, an address of the node itself, blackhole, unreachable, prohibit, IP forwarding disabled, LWT route) | Drop |

Handing a packet with an unresolved neighbour to the kernel with XDP_PASS would not get it to the adjacency. The kernel looks up the route by the packet's destination, so it would send uA and End.X(REP) packets along the route of the rewritten DA, and USD packets along the route of the decapsulated inner packet's destination. Vinbero therefore uses the same mechanism as for forwarding after decap. XDP writes the egress device and next hop from the lookup answer (the adjacency, or the gateway of the route to the adjacency) into the XDP metadata and returns XDP_PASS, and `vinbero_tc_ingress` sends the packet to the egress with `bpf_redirect_neigh`. Until the kernel resolves the neighbour, the packet waits in the neighbour queue. Packets after resolution are sent by the XDP redirect. The handling of metadata, GRO and the egress MTU is the same as in [Forwarding after decap](#forwarding-after-decap).

A packet handed to tc has had the same processing as a redirected one. uA and End.X(REP) advance the DA and decrement the hop limit by 1, and USD decapsulates and decrements the hop limit of the inner packet (the TTL for IPv4) by 1. `bpf_redirect_neigh` does not go through the kernel's forwarding path, so the hop limit is not decremented further.

A link-local nexthop (`fe80::/10`) cannot be looked up with `bpf_fib_lookup`: the kernel always answers `BPF_FIB_LKUP_RET_NOT_FWDED` for a link-local destination. A link-local nexthop therefore names its egress interface, with a zone as in `nexthop: "fe80::1%eth0"` or with its ifindex in `oif` (when both are given they name the same interface). The interface must exist at create time, and its ifindex is kept in the aux next to the nexthop. Packets to such an adjacency, whether from End.X, uA, End.X(REP), the USD flavor of any of them or End.DX6, are not looked up: each is handed to tc with that interface and nexthop. `bpf_redirect_neigh` resolves the neighbour and sends it, so it reaches the same adjacency as a Linux seg6local End.X with `nh6 fe80::1 oif eth0`. Every packet gets a kernel skb and goes through tc, a heavier path than the XDP redirect. If the interface is removed later, tc cannot send the packet and drops it. A driver that gives XDP no room for metadata drops every such packet (`ADJ_META_FAIL`), not only the first ones as for an unresolved neighbour. A nexthop the lookup never answers, a link-local one without an interface or a multicast or loopback one, is accepted with a warning in the log, as before. End.X, and a uA that is the last uSID of its container and so runs End.X, send its packets along the DA's route with the classic End.X handling in the next paragraph; a uA that shifts, End.X(REP) and the USD flavor drop them. End.DX4 and End.DX6 do not keep such a nexthop and look the inner packet up on the ingress interface. An `oif` given with a global nexthop is not used, as before.

Classic End.X (End.X that advances the SRH segment and sends to the adjacency) is handled differently. A packet whose nexthop cannot be looked up, including when the neighbour is unresolved, gets its hop limit restored and is handed to the kernel. Only blackhole, unreachable and prohibit routes are dropped. The kernel looks up the route by the DA (the next segment), so if the DA has a route the packet arrives along the DA's route instead of through the adjacency, and if not, an ICMPv6 unreachable is returned. The adjacency's neighbour is not resolved. Linux seg6local End.X either sends to the adjacency or drops, so this is a known limitation where Vinbero differs from Linux. The behavior is kept so as not to break traffic that arrives along the DA's route.

`vinbero stats show` (with `enable_stats: true`) gains the following counters. Of classic End.X, only the packets sent to a link-local adjacency are counted.

| Counter | Meaning |
|---|---|
| `ADJ_HANDED` | The adjacency's neighbour was unresolved; handed to tc with the lookup answer attached. A link-local adjacency hands over every packet, with its egress interface and nexthop |
| `ADJ_DROP` | The adjacency could not be looked up for a reason other than an unresolved neighbour; dropped |
| `ADJ_META_FAIL` | The adjacency's neighbour was unresolved, but the driver did not allow writing metadata; dropped |
| `ADJ_TC_NEIGH` | tc read the adjacency answer and handed the packet to `bpf_redirect_neigh` (an skb merged by GRO counts as one) |

## Sending the GTP-U packets of End.M.GTP4.E and End.M.GTP6.E

End.M.GTP4.E and End.M.GTP6.E replace the outer IPv6 header (and SRH) of the packet they receive with an IPv4 or IPv6 header, UDP and GTP-U towards the gNB. The Ethernet header in front keeps the addresses of the received frame until the lookup of the new outer header gives the next hop's. The lookup runs on the ingress interface, and its result is handled as follows.

| Lookup result | Handling |
|---|---|
| Success | Redirect to the egress in XDP ([through tc](#redirects-to-devices-that-take-no-xdp-redirect) for a device that takes no XDP redirect) |
| Neighbour unresolved | Hand to tc with the lookup answer attached, as in [Forwarding to an adjacency](#forwarding-to-an-adjacency) |
| Blackhole, unreachable, prohibit | Drop |
| Anything else (no route, an address of the node itself, IP forwarding disabled) | Hand to the kernel with XDP_PASS, with the MAC addresses of the received frame (so addressed to this node) and without its VLAN tags |

The kernel would not send a packet with an unresolved neighbour either: its source is usually an address of this node, and IPv4 forwarding drops such a packet as a martian. So `vinbero_tc_ingress` sends it with `bpf_redirect_neigh`, which resolves the neighbour by ARP or NDP. The counters are `ENCAP_NO_NEIGH_PASS` when the packet is handed to tc, `GTP_DROP` when the driver did not allow writing metadata, and `DECAP_TC_NEIGH` when tc sends it.

## Redirects to devices that take no XDP redirect

Native XDP sends a redirected frame with the egress device's `ndo_xdp_xmit`. A bridge, a VLAN device, a macvlan and other virtual devices have none, nor has a veth whose peer has no XDP program and no GRO: their `xdp_features` lack `NETDEV_XDP_ACT_NDO_XMIT`, and the kernel drops a frame redirected to them. This happens, for example, when End.DT2M or End.DT2 sends a frame with an unknown destination MAC to the bridge of its BD, when End.DX2 sends to a bridge or a VLAN device, or when the lookup after decap answers a VLAN device that is a member of a VRF.

vinberod keeps the set of such devices in `redirect_tc_dev_map`, one bit per ifindex, from the netdev generic netlink family: a dump of every device at start and every minute, however many notifications come, and its notifications in between, so a veth whose peer gets an XDP program leaves the set. A dump that fails, that the kernel marks as interrupted, or whose map write fails is tried again, and so is a failed lookup of the family. A redirect to a device in the set, from a port vinberod attached in native XDP (`driver`; the ports are in `redirect_native_in_map`), is handed to tc. XDP writes the egress device into the XDP metadata and returns XDP_PASS, and `vinbero_tc_ingress` sends the frame with `bpf_redirect`, through the device's own transmit. The frame is the one XDP would have redirected, with its MACs written and its ingress tags removed.

- A port in generic XDP sends to these devices itself, as before. A frame tc redirected would not pass the generic XDP program of a veth peer that runs one (the kernel skips a redirected skb there), so a chain of nodes in generic XDP over veth keeps working. Under generic XDP a tag the NIC took off the ingress frame stays in `skb->vlan_tci` on a redirect, as before.
- A device whose ifindex is 2^20 or more is not in the set, and vinberod logs a warning once. A port in native XDP whose ifindex is 2^20 or more is not in `redirect_native_in_map` either, with a warning at its attach: its redirects go through XDP. On a kernel without the netdev family (before 6.3) the set stays empty, with a warning.
- When there is no room for the XDP metadata (a driver that gives none, or a headroom a long encapsulation used up), the frame is redirected in XDP as before, which native XDP drops, and `REDIRECT_TC_META_FAIL` counts it.
- As with the other hand-overs to tc, `vinbero_tc_ingress` has to run on the ingress port: a TCX program before it that ends the chain, or a driver that gives room for XDP metadata but does not carry it into the skb (ixgbe with `legacy-rx`, for example), passes the frame into the ingress port's stack instead.
- Frames handed to tc count as `PASS` in the per-action counters.
- tc removes the hand-over's marker before it sends the frame. Otherwise the metadata could stay with the frame to the far end of a veth, where a generic XDP program does not run on a frame tc redirected, and that end's tc program would take the hand-over again. The same holds for the packets tc sends with `bpf_redirect_neigh`.
- A VLAN tag the NIC took off the ingress frame (RX VLAN offload) is in `skb->vlan_tci`, and XDP did not see it. tc removes it, so it does not go out on the egress; the frame's own tags stay (told apart for frames of up to four tags). A known local unicast of an xdp-mode BD sends the frame on as it arrived, and keeps the tag in `skb->vlan_tci`, as a redirect of generic XDP does. tc also removes the tags in `skb->vlan_tci` from the packets it sends with `bpf_redirect_neigh`, which builds the Ethernet header anew.
- With xdp-mode BUM in native XDP, the bit is tested before `bum_tx_map`, so unicast to a device of an xdp-mode BD that takes no XDP redirect goes through tc too. The BD devmap's copies to such a device are still dropped ([bum_mode.md](bum_mode.md)).
- Cost: every redirect in XDP looks up one entry of an array map and tests a bit; a redirect to a device in the set looks up a second one for the ingress port. A redirect to a device in the set pays for the pass from XDP to tc (an skb, GRO and the tc program, which reads up to four EtherTypes for the tags) where it was dropped before.

| Counter | Meaning |
|---|---|
| `REDIRECT_TC_HANDED` | A redirect to a device that takes no XDP redirect was handed to tc |
| `REDIRECT_TC_META_FAIL` | Such a redirect could not be handed to tc, as the driver did not allow writing metadata; it was redirected in XDP |
| `REDIRECT_TC_TX` | tc sent a handed-over redirect with `bpf_redirect` (an skb merged by GRO counts as one) |

## VLAN-tagged ingress

When the ingress link receives frames with a VLAN tag (802.1Q, QinQ), Vinbero still processes the IPv6 or IPv4 header inside the tag. The tag belongs to the ingress link, so it is removed from frames that XDP redirects to the egress. Vinbero does not add a tag to suit the egress link; only asymmetric IRB gives a frame the tag of the bridge domain it routes it into (below).

- Behaviors that decapsulate (End.DT4/DT6/DT46, End.DX4/DX6, the USD flavor) remove the tag together with the outer header, and set the EtherType of the Ethernet header to that of the inner packet (0x0800 for IPv4, 0x86DD for IPv6). The same goes for frames handed to tc.
- Behaviors that rewrite and send the packet (End, End.T, End.AN, End.X, the shift of uN and uA, REPLACE-CSID) remove the tag before redirecting to the egress. The same goes for frames that uA and End.X(REP) hand to tc because they could not resolve the adjacency's neighbour, for SRH insertion by H.Insert and End.B6, and for End.AM's forwarding to the service and the traffic returning from the service.
- Frames that a rewrite-and-send behavior hands to the kernel after the FIB lookup, for example because there is no route, are handed over with the tag still on. The kernel receives the frame on the ingress VLAN device. Frames after decap and frames handed to tc have no tag.
- The L3 return circuits from a service process frames with at most one tag. A QinQ frame is handed to the kernel as a frame whose payload type does not match.
- The headends that remove GTP-U (H.M.GTP4.D, H.M.GTP6.D) remove the tags together with the outer IP, UDP and GTP-U headers, as H.Encaps does; a frame they have transformed and hand to the kernel has no tag either. End.M.GTP6.D removes the tags before a redirect and hands a frame to the kernel with its tags, as the other behaviors that rewrite and forward the packet do, for GTP-U behind an SRH; GTP-U without an SRH it converts as H.M.GTP6.D does, removing the tags with the outer headers. End.M.GTP4.E and End.M.GTP6.E remove the tags with the outer IPv6 header; the GTP-U frame they build has none, also when it goes to tc or to the kernel, which then receives it on the parent device, not on the ingress VLAN device.
- The L2 headend, which carries whole frames, and Ethernet-type service return circuits are out of scope; they carry the tag as part of the frame.
- Asymmetric IRB, which routes a frame sent to the anycast gateway MAC into another bridge domain and sends it to a remote PE, removes the ingress tag and gives the frame the 802.1Q tag of the destination bridge domain, with priority 0. Its VLAN ID is the one that all of that bridge domain's circuits on this node share, so the remote End.DT2U, which delivers the frame as it is, delivers it with the tag that a frame switched from those circuits carries. That holds for circuits whose frames carry one 802.1Q tag: a frame switched from a circuit keeps its tags as they are, an 802.1ad tag or two tags included, while a routed frame gets the one 802.1Q tag. When the destination bridge domain has no circuit on this node, or circuits of different VLAN IDs, the frame leaves untagged.

## The common default / explicit pattern

Every scope axis has a default fallback that needs no configuration and an explicit form that separates tenants explicitly. The default is the behavior when nothing is configured, and it acts the same as before instances or VRFs were introduced.

- kernel routing: the main table is the default; a named VRF is explicit.
- VRF classification: the global VRF (`vrf_id` 0) is the default; a named VRF whose access circuits were declared with `vinbero vrf ac-add` is explicit. Without default-deny, an access circuit not classified into any VRF falls into `vrf_id` 0, except a VLAN tag with no AC on a port whose untagged AC belongs to a tenant VRF (which only a configured circuit may take, and is otherwise dropped). Under default-deny, an unclassified AC follows `vrfs.deny_action` (dropped by default, or passed to the kernel when `deny_action` is `pass`). To let underlay or control interfaces through under default-deny, add ACs to the VRF with the reserved name `global` and classify them explicitly into `vrf_id` 0. `global` is a reserved name: it cannot be used for a tenant VRF, and its id is always 0.
- SR Policy steering: color 0 is the default and goes straight to the service SID; with a color, traffic is steered into an SR Policy.
- RT import: a family with no binding gets the default behavior (default-allow for L3VPN and MUP; drop for EVPN, which needs a bd), and declaring a binding narrows the import explicitly. For L3VPN and MUP, when a binding change changes what is imported, the routes already received are re-evaluated, so routes that went into the global VRF under default-allow also move to the importing VRF with the first binding.

With this pattern in mind, adding a new service comes down to two decisions: how to define its default, and what to classify its explicit tenants by.

## Table quick reference

These are the main tables that decide where packets go. owner says whether the kernel or eBPF owns the table, and writer says who in the control plane writes it.

| Table | Key | Value | Scope | owner | writer |
|------|------|------|------|------|------|
| sid_function_map | IPv6 SID prefix (LPM) | behavior + aux_index | global | eBPF | SidFunctionService / BGP exporter (service SIDs) / control-plane plugins |
| sid_aux_map | aux_index | behavior parameters (vrf_ifindex / bd / GTP args and others) | global | eBPF | SidFunctionService / PluginAuxService / BGP exporter / control-plane plugins |
| headend_v4/v6_map | {vrf_id, IP prefix} (LPM, exact match on vrf_id) | H.Encaps entry / gate / policy_id / group_id | VRF | eBPF | Headend*Service / BGP applier / control-plane plugins |
| ecmp_group_map / ecmp_path_map | group_id / {group_id, path_index} | weighted path set (headend_entry) | global | eBPF | BGP applier (ECMP groups) |
| ecmp_live_map | group_id | liveness bitmap | global | eBPF | prober |
| sr_policy_map | policy_id | transport SID list | global | eBPF | SrPolicyService / BGP applier |
| ingress_vrf_map | {ifindex, vlan} | vrf_id | VRF (vrf_id) | eBPF | VrfService / config (`vrf.Manager`) |
| mup_uplink_v4/v6_map | {vrf_id, endpoint, TEID prefix} (LPM) | direct SID | VRF (vrf_id) | eBPF | BGP applier (MUP T2ST; v4 and v6) / control-plane plugins (v4 only) |
| headend_l2_map | {ifindex, vlan} | H.Encaps.L2 entry (bd, segments for direct encap) | port | eBPF | HeadendL2Service (saved in the state file and restored on restart) |
| fdb_map | {bd, MAC} | `fdb_entry` (is_remote 0: local oif; 1: peer_index) | bridge domain | eBPF | FdbService / BGP applier (EVPN RT2) / FDBWatcher (bridge FDB) / XDP learning / control-plane plugins |
| bd_peer_map and others | bd / peer | End.DT2U/DT2M peer, flood, DF | bridge domain | eBPF | BdPeerService / BGP applier (EVPN) / control-plane plugins |
| kernel VRF FIB | inner dst | next hop | kernel VRF | kernel | kernel (after decap) + `pkg/fib` (BGP IPv6 unicast) |

The in-memory tables on the control plane side populate the data plane tables above. The identity of a VRF (name, vrf_id, ingress membership, global default-deny policy) is held by `vrf.Manager`, which is the only writer of `ingress_vrf_map`. VRF↔RT bindings are held by `vrfbgp.Manager` (a facet that holds the per-family RT policy and RD and the MUP source prefix, and Ensures the VRF object; the EVPN bridge domain is derived from the VRF's bridge facet). SR Policies are held in a table keyed by {color, endpoint}, locator pools by `locator.Manager`, and MUP segment discovery and sessions by tables inside the applier.

## Auxiliary tables that do not decide forwarding

The following maps do not decide where packets go. They are listed separately to avoid confusion. The owner_map family (`sid_function_owner_map`, `headend_v4/v6_owner_map`, `aux_owner_map` and others) records the owner of each entry and is used to withdraw exactly the routes of one owner. `*_progs` (PROG_ARRAY) are for tail-call dispatch, `scratch_map` and `tailcall_ctx_map` are per-CPU work areas and the hand-off between tail calls, and `stats_map` and `slot_stats_*` are counters.
