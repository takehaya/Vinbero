# A mental model of the forwarding tables

## Overview

This document lays out a mental model of how Vinbero forwards a packet: which tables it looks up, in what order, and how each table is scoped. It focuses on how the tables relate to each other and on their scope rather than on individual map internals. For related specifications, see the dedicated documents:

- Carrying SRv6 services over BGP: [srv6_bgp.md](./srv6_bgp.md)
- L2VPN and L3VPN data plane: [fdb_vrf.md](./fdb_vrf.md)
- Spreading a headend over multiple paths: [ecmp.md](./ecmp.md)

Two structural splits shape the forwarding architecture. First, the tables are divided into two layers: the control plane and the data plane. Second, ownership of the forwarding tables is divided between the kernel and eBPF.

The control plane runs in Go using in-memory tables and decides what to install. It ingests BGP routes and RPCs, maintains the resulting policy, and writes the outcome into the data plane's eBPF maps and the kernel FIB. The data plane forwards packets at line rate based on those installed entries.

The kernel and eBPF split ownership of the forwarding tables by role. The kernel owns the per-VRF L3 FIB. eBPF owns the SRv6 service tables (local SID, headend, and F-TEID) and the L2 tables such as the FDB and bridge domain tables. The per-VRF tables on the eBPF side are the headend and F-TEID tables, which decide which SID to encapsulate toward. The L3 lookup that delivers to a destination inside the VRF, both after End.DT4/DT6/DT46 hands the packet to the kernel VRF and for packets that match no headend, is left to the kernel. IPv6 unicast routes learned over BGP are also injected into the kernel FIB through `pkg/fib`.

## The forwarding lookup chain

A received packet is classified in XDP by its outer header and walks through the tables in order until its destination is decided.

![A packet on eth1, VLAN 100, follows group 7 in VRF 3 to fd00:2::4.](packet-lookup.svg)

This diagram traces a packet to `10.2.0.7` arriving on `eth1`, VLAN 100. Ingress classification selects VRF 3, so the `/32` entry in VRF 0 never enters the lookup. Inside VRF 3, both `/8` and `/24` match the destination, and the longer `/24` selects group 7. See [Importing the VPN route](srv6_bgp.md#implementation-in-vinbero) for how group 7 gets populated.

A packet first passes through the ingress front door. The front door looks up `ingress_vrf_map` by `{ifindex, vlan}` to decide `vrf_id`, stores it in `tailcall_ctx.vrf_id`, and carries it to the stages that follow. When the front door is disabled, every packet belongs to the global VRF, which is the underlay with `vrf_id` 0.

Under default-deny (`vrfs.default_deny: true`), an unclassified AC follows `vrfs.deny_action`: it is dropped as `VRF_DENY_DROP` by default, or passed to the kernel with `XDP_PASS` when `deny_action` is `pass`. Without default-deny, an unclassified AC gets `vrf_id` 0, with one exception: when a VLAN tag with no AC arrives on a port whose untagged AC belongs to a tenant VRF, only a configured service-return or L2 circuit may accept the frame, and otherwise XDP drops it as `VLAN_UNMAPPED_DROP`. See [vrf.md](vrf.md#ingress-facet) for details.

Next come two per-circuit lookups keyed by `{ifindex, vlan}`:

- First, `try_service_return` checks `service_ingress_map`. A service proxy `IFACE-IN` return circuit takes precedence over the L2 and headend stages, but only frames matching the circuit's payload type enter the proxy. Other frames such as ARP on an IPv4 circuit or LLDP go to the kernel. An L3 circuit also sends IPv6 Neighbor Discovery, link-local and multicast destinations, and IPv4 destinations from `224.0.0.0` up to the kernel. See [service_programming.md](service_programming.md) for the service proxy specification.
- Second, `try_l2_headend` checks `headend_l2_map`. A circuit with `bd_id` 0 encapsulates every frame directly, while a bridge-domain circuit learns the source MAC up to the BD's learning cap and looks up `fdb_map`.
- When a unicast frame in a bridge domain is addressed to that BD's EVPN IRB anycast gateway MAC, handling depends on the IRB mode. Symmetric IRB switches `vrf_id` to the IRB L3 VRF and goes straight to the L3 headend stage. Asymmetric IRB resolves the packet in the VRF FIB and forwards it through the egress SVI; however, on an UNREACHABLE, BLACKHOLE, or PROHIBIT result, or an egress with no SVI mapping, it also switches to the IRB L3 VRF and enters the L3 headend stage so a matching RT5 can encapsulate it. A blackhole route in the IRB VRF therefore does not stop a packet that an RT5 matches.

When End, End.X, End.T, End.AN or End.B6 advances an incoming SRH, the next segment can lie beyond the first ten entries.
The SID checks the index against Last Entry, the list against Hdr Ext Len and the entire SRH against both the received frame and the IPv6 Payload Length ([RFC 8986 §4.1](https://www.rfc-editor.org/rfc/rfc8986.html#section-4.1)).
The limits on locally configured policies, REPLACE-C-SID containers and service proxies still apply.

Only non-IRB IPv6 packets with `vrf_id` 0 look up `sid_function_map`. An IPv6 packet from an access circuit of a tenant VRF, or one routed by symmetric IRB, skips the SID table and goes directly to the headend lookup even if its destination is a local SID of this node. See [vrf.md](vrf.md#local-sids-and-acs) for how ACs interact with local SIDs.

Deleting a SID of `/48` or longer keeps a held entry in `sid_function_map` for `settings.sid_hold_time_sec`. The default `0` disables holds. A packet matching a held entry is dropped before any SID behavior or covering headend runs. Inspect or end holds with `vinbero sid hold list` and `vinbero sid hold release`; see [troubleshooting.md](troubleshooting.md) for operational procedures.

Otherwise, `sid_function_map` supplies the behavior, and XDP reads `sid_aux_map` only when the behavior needs auxiliary parameters. Each behavior group forwards as follows:

- Decap behaviors such as End.DT4/DT6/DT46 hand the packet to the kernel VRF pointed to by `vrf_ifindex` in the aux, and the kernel's per-VRF FIB handles forwarding. See [Forwarding after decap](#forwarding-after-decap).
- End.DT2 and End.DT2M forward into a bridge domain.
- End, End.X, and GTP behaviors forward to a global next hop.
- The uSID behaviors `uN`, `uA`, and `uT` live in the same `sid_function_map` as locator prefix entries rather than `/128` entries and forward while rewriting the DA. For F3216, F4816, and F3232 respectively, `uN` and `uT` use `/48`, `/64`, and `/64`, while `uA` uses `/64`, `/80`, and `/96`. See [usid.md](usid.md) for uSID design details.

The following behaviors tail-call the next SID's behavior without a FIB lookup when the DA after advancing the segment is a local SID of this node:

- End, End.T, End.AN, and End.M.GTP6.D
- End.B6 when the first segment of its policy is a SID of this node
- The return path of End.AS, End.AD, and End.AM on an `IFACE-IN` of the global VRF; see [service_programming.md](service_programming.md#next-segment-on-this-node)

This handles segment lists such as `[End of this node, End.DT4 of this node]`. Looking up a DA that belongs to this node in the FIB would either hand the packet to the kernel or send it out of the node along a route, preventing the next SID's behavior from running. If this node's PSP removes the SRH and no other SRH follows, the packet moves to the next SID as a packet without an SRH.

When handing off a packet without an SRH, XDP passes the packet to the kernel without running a behavior unless at least one of these conditions holds:

- The payload is IPv4, IPv6, or Ethernet
- The next SID is a uSID or REPLACE-C-SID
- The packet is GTP-U addressed to an End.M.GTP6.D entry that has `segments`

The conditions for running the behavior match those for an external packet without an SRH, except that the headend tables are not looked up. The shift of `uN` and the advance of REPLACE-CSID re-lookup in the same way; see [usid.md](usid.md). End.X sends directly to an adjacency, so it does not re-lookup even when the next segment is a local SID of this node.

Each SID executed this way costs one tail call. If the next SID is held for removal, or if the hand-off fails because the kernel limit of 33 tail calls per packet is reached or the program slot is empty, XDP drops the packet and increments `LOCAL_HANDOFF_DROP`. Failures on a `uN` shift increment `USID_DROP`.

A packet that reaches the L3 headend stage looks up `headend_v4/v6_map` by `{vrf_id, prefix}`. The `vrf_id` comes from the front door, or from the IRB L3 VRF for symmetric IRB and for asymmetric IRB packets that fall back to L3 headend lookup. A packet in a tenant VRF matches only entries of that VRF and never retries in the global VRF. An ingress with no AC looks up the global VRF (`vrf_id` 0).

The BGP applier writes imported VPN routes into each importing VRF. RPCs and plugins write into the VRF they name, defaulting to the global VRF when omitted; see [vrf.md](vrf.md#vrfs-of-headend-entries). The same prefix can therefore map to different destinations in different VRFs.

When a matched entry references an ECMP group, the packet's flow hash picks a path by weight while preferring live paths. If the group or path lookup fails, a headend entry that still carries its own segments falls back to them. A pure group reference that cannot be resolved drops the packet and counts `ECMP_DEAD_DROP`; see [ecmp.md](ecmp.md). A packet that matches no entry in the headend table is passed to the kernel.

An H.Encaps entry encapsulates toward the service SID. When a color is attached, H.Encaps and H.Encaps.Red look up `sr_policy_map` by `policy_id` and prepend the transport SIDs only when the policy is valid and the combined list has at most 10 segments; otherwise the entry's own segment list is used.

An MUP gate entry looks up `mup_uplink_v4/v6_map` by `{vrf_id, endpoint, TEID}` to obtain the direct SID. Including `vrf_id` in the key allows multiple VRFs to share an N3 endpoint and TEID space without collision.

A packet that matches no headend entry goes to the kernel with `XDP_PASS`. If its ingress is enslaved to a VRF device, the kernel looks up that VRF's table. A Vinbero-managed VRF table ends in an unreachable default so missing destinations do not fall through to the main table, except in three cases where the unreachable default is omitted and lookups can fall through to main:

- TBID is disabled
- The VRF opts out of the unreachable default
- Startup holds the table open for an L2 circuit

The entry's mode determines each part of the outer header:

| Part of the outer header | Decided by |
|---|---|
| Source address | The entry's `src_addr` for H.Encaps and H.Encaps.Red; the packet's own source for H.Insert and H.Insert.Red; the session's source for F-TEID headend modes |
| Destination and segment list | The entry's `segments`, or the session's for an F-TEID gate; H.Insert and H.Insert.Red insert a new SRH directly after the IPv6 header; a color prepends the `sr_policy_map` transport list for a valid policy hit within the segment limit |
| Next hop | The main-table FIB lookup of the outer destination, shown in the table below |

Ordinary GTP modes (H.M.GTP4.D and H.M.GTP6.D) use the entry's source and segments. An F-TEID gate ignores its own source, segments, and offset: although the API accepts offsets `0` to `15` on `Headendv4` and `0` to `11` on `Headendv6`, the session entry found by `{vrf_id, endpoint, TEID}` supplies the actual source and segments, and `MUP_ARGS_OFFSET_NONE` on that session skips patching arguments.

The next hop of the outer IPv6 header is looked up in the main table according to the packet's VRF and kernel support. For background and lookup costs, see [Outer route of an encap](vrf.md#outer-route-of-an-encap) and [ip rule and the cost of FIB lookups](vrf.md#ip-rule-and-the-cost-of-fib-lookups).

| Packet VRF and kernel support | How the outer FIB lookup runs |
|---|---|
| `vrf_id` 0 (global VRF) | On the ingress interface through `ip rule`, or directly while `internal.bpf.fib_lookup_global: "auto"` confirms both give the same answer |
| Tenant VRF on a kernel with `BPF_FIB_LOOKUP_TBID` | Directly in the main table, bypassing `ip rule` |
| Tenant VRF on a kernel without `BPF_FIB_LOOKUP_TBID`, or with `fib_lookup_tbid: "off"` | On the ingress interface through `ip rule`, which can select a table other than main |

vinberod keeps each discoverable encap next hop resolved by turning the neighbour into a managed entry, recreating it if a link flap deletes it, and resolving it again when carrier returns; see [Neighbours of encap next hops](vrf.md#neighbours-of-encap-next-hops). It leaves PERMANENT and NOARP neighbours untouched. A next hop behind a nexthop object can be unreadable, in which case vinberod may not discover it.

The headend routes the encapsulated packet in the ingress VRF. Built-in L3 encapsulations (`H.Encaps`, `H.Encaps.Red`, `H.Insert`, `H.Insert.Red`) therefore decrement the packet's TTL (Hop Limit for IPv6) by 1 before encapsulating, matching a standard IP router or an MPLS VPN PE. Linux's own seg6 encapsulation runs on input before forwarding and leaves the inner TTL untouched. In Vinbero, a customer packet spends one hop at the ingress PE and one at the egress PE, so a traceroute across the VPN shows both PEs. See [Forwarding after decap](#forwarding-after-decap) for egress handling.

TTL and Hop Limit handling works as follows:

- H.Insert decrements the packet itself. When an inserted packet is handed to the kernel, XDP undoes the decrement because the kernel decrements it again.
- A packet whose TTL or Hop Limit is 1 or less is not encapsulated. XDP first looks up the kernel's table for the ingress, which is the VRF's table for an AC enslaved to a VRF device. Only expiring packets pay for that lookup.
- If that table has a route with a next hop for the destination, XDP hands the packet to the kernel unchanged, and the kernel returns ICMP Time Exceeded so traceroute shows this PE as a hop.
- A packet to a local address is also handed to the kernel for delivery. A packet with no route in the table cannot be distinguished from a local address by the lookup, so it is handed to the kernel as well.
- When the route is blackhole, unreachable, or prohibit (including the VRF's unreachable default), XDP drops the packet and counts `HOP_LIMIT_DROP` so an ICMP unreachable from the kernel does not terminate the traceroute at this PE. When the route encapsulates, XDP likewise drops and counts it because the kernel may encapsulate on input without checking TTL.
- A VLAN-tagged packet skips that lookup, goes unchanged to the kernel, and counts under `HOP_LIMIT_KERNEL`: the kernel receives it on the port's VLAN device, whose table a lookup on the parent port cannot address. On a `{port, vlan}` AC without a VLAN device, the kernel drops it as a frame for another host without sending ICMP Time Exceeded and counts it only in the port's `rx_otherhost_dropped`.
- When TTL or Hop Limit expires on the IRB path, XDP drops the packet and counts `HOP_LIMIT_DROP`.
- Because these built-in programs perform the decrement, it also happens when one is registered in a plugin slot or called from a plugin. GTP-U conversions (H.M.GTP4.D and H.M.GTP6.D) do not decrement, and a plugin headend decrements only what it explicitly decrements itself.

Before consulting the headend tables, XDP hands link-scoped, multicast, and limited-broadcast packets intended for this node's kernel directly to the kernel with `XDP_PASS`. Even when a VRF has a `::/0` or `0.0.0.0/0` entry, CE Neighbor Solicitations and multicast OSPF hellos are not encapsulated toward a remote PE, and global-scope multicast stays with kernel multicast routing.

| Family | Packets handed to the kernel before headend lookup |
|---|---|
| IPv6 (also used by L3 service-proxy return circuits; see [service_programming.md](service_programming.md)) | Multicast destinations (`ff00::/8`), link-local destinations (`fe80::/10`), and Neighbor Discovery messages (ICMPv6 types 133 to 137, including those preceded by up to two Hop-by-Hop or Destination Options headers) regardless of destination |
| IPv4 | Multicast destinations (`224.0.0.0/4`) and limited broadcast (`255.255.255.255`) |

When the matching headend entry has `HEADEND_FLAG_COVERS_LOCAL` set, XDP looks up `local_prefix_v4_map` or `local_prefix_v6_map`. These maps hold the VRF's connected subnets, the node's own addresses, and directed broadcasts.

The longer prefix wins, so a connected subnet beats an operator's default route, while an imported host route can still reach a remote host inside that subnet. On a tie, an operator entry, plugin entry, or MUP gate wins, followed by the [local prefix](vrf.md#connected-prefixes-and-own-addresses), then the BGP route. When the local prefix wins, XDP passes the packet unchanged to the kernel. Other kernel routes, such as static routes to a CE, still consult the headend table first.

### Cost of the local lookup

When a route covers no local prefix, `HEADEND_FLAG_COVERS_LOCAL` stays unset and XDP skips looking up `local_prefix_v4_map` or `local_prefix_v6_map` completely. Routes that do not overlap connected subnets or node addresses incur no extra lookup cost.

When a route such as a default route covers local prefixes in the same VRF and address family, the flag is set. XDP then performs one additional LPM trie lookup whose cost scales with the number of registered local prefixes. Even with 10,000 local prefixes, the overhead stays around tens to roughly 100 ns per packet.

## Scope axes

The forwarding tables are divided along four axes. A table's axis determines what goes into its key and what enforces tenant isolation.

- global: one per node, with no tenant dimension. `sid_function_map` and `sr_policy_map` belong here. The local SID space is shared across the node, and only non-IRB packets entering on a `vrf_id` 0 ingress can invoke local SIDs.
- VRF (`vrf_id`): the identity of a routing and forwarding instance. In the control plane, a first-class object in `pkg/vrf` holds the name, the numeric `vrf_id` (0 for global/underlay), and the ingress membership (`{interface, VLAN}`). In the data plane, the front door classifies each ingress access circuit to a `vrf_id`, and both `headend_v4/v6_map` and `mup_uplink_v4/v6_map` include `vrf_id` in their keys so multiple VRFs can share destination prefixes or N3 endpoint and TEID spaces without collision. BGP RT policy (`vrfbgp`), MUP, and EVPN attach to a VRF as facets by name. See [vrf.md](vrf.md) for the overall object design.
- kernel VRF: the L3 facet of a VRF. End.DT4/DT6/DT46 pass packets to the kernel VRF named by `vrf_ifindex` in the aux, and the kernel owns the per-VRF L3 FIB while eBPF decides which VRF receives the packet. `vrf.Manager` owns this device's lifecycle, keeping `vrf_id`, `table_id`, and `ifindex` together on one VRF object. Devices are created and deleted through `vinbero vrf create`, `vinbero vrf delete`, or `vrfs.entries[].table_id` in the config, with `pkg/netresource` performing netlink operations and JSON state persistence. The data plane lookup key is `ifindex`, as required by the kernel.
- bridge domain (`bd`): the L2 tenant. `fdb_map` is keyed by `{bd, MAC}`, and BUM traffic is flooded per `bd`.

Kernel VRF deletion and routing tables follow three rules:

- Configuration is additive, so removing an entry from the config does not delete the device. Deletion requires an explicit `vinbero vrf delete`.
- Deletion is refused while any ingress AC, `vrf-bgp` binding, bridge facet, IRB facet on this VRF or referencing this L3 VRF, headend entry with that `vrf_id` (including an RPC or plugin owner record left without an entry), SID reference, or plugin decap-VRF grant remains. See [vrf.md](vrf.md#deletion).
- Vinbero adds an unreachable default route to the table of each device it creates or adopts, except when TBID is off, the VRF opts out, or startup holds the table open for an L2 circuit. With the unreachable default in place, a per-VRF lookup for a missing destination does not fall through to the main table, and packets decapsulated by End.DT4/DT6/DT46 are dropped if their destination is absent from the VRF table.

## Forwarding after decap

After decap, Vinbero looks up the inner packet's destination with `bpf_fib_lookup`. If the aux specifies a VRF, the lookup runs on the VRF device in that VRF's table; otherwise it runs on the ingress interface. Every behavior that decapsulates and then looks up the FIB (End.DT4/DT6/DT46, End.DX4/DX6 without a nexthop, and the USD flavor) handles the result as shown below. Only the FIB mode of the service proxy behaves differently, as described further down.

| Lookup result | Looked up on the ingress interface | Looked up on the VRF device |
|---|---|---|
| Success | Redirect to the egress in XDP, or [through tc](#redirects-to-devices-that-take-no-xdp-redirect) for a device that takes no XDP redirect | Same |
| Blackhole, unreachable, or prohibit route, including the VRF's unreachable default | Drop | Same |
| Neighbour unresolved | Hand to the kernel | Hand to tc with the lookup answer attached |
| Destination not forwarded (local address, no route, broadcast, and so on), IP forwarding disabled, or LWT route | Hand to the kernel | Drop |
| Lookup error, such as a missing VRF device | Drop | Same |

A unicast lookup can return a default gateway for a multicast destination, the IPv4 limited broadcast address (`255.255.255.255`), a loopback address (`127.0.0.0/8`, `::1`) or an unspecified address (`0.0.0.0`, `::`).
Vinbero treats a resolved or unresolved next hop for any of these destinations as `NOT_FWDED`.
It leaves the TTL or Hop Limit intact and hands the packet to the kernel on ingress (`DECAP_KERNEL`), or drops it for a lookup on a VRF device or a service proxy in FIB mode (`DECAP_NOT_HANDED`).
This check applies to lookups of the inner destination. A configured adjacency still selects the next hop directly.

A lookup on the ingress interface matches the lookup the kernel performs on receiving the packet. Results that XDP does not handle are therefore handed to the kernel with `XDP_PASS`, letting the kernel redo the route lookup and resolve the neighbour or return ICMP.

The kernel cannot redo a lookup made on a VRF device because the ingress interface does not belong to that VRF, so the kernel would consult the main table instead. When the neighbour is unresolved, XDP writes the egress device and next hop from the lookup answer into XDP metadata and returns `XDP_PASS`. `vinbero_tc_ingress` on TCX ingress reads that metadata and sends the packet to the egress with `bpf_redirect_neigh`. The packet waits in the neighbour queue until the kernel resolves the neighbour, and subsequent packets take the XDP redirect path. Because GRO only merges packets with identical metadata, merged skbs can also be sent to the egress as is.

To prevent metadata confusion, `vinbero_main` replaces any incoming packet metadata with 4 zero bytes before processing begins, which is too short for tc to interpret as a hand-over. In native XDP, this discards metadata from frames redirected by another XDP program. In generic XDP and on a veth skb path, the program cannot inspect an existing metadata length carried by the skb, such as from another XDP program on the same host redirecting into the veth, and the kernel preserves that length unless the program writes metadata of its own; the 4 zero bytes overwrite it.

Those 4 bytes move with the packet head across every tail-call target, including plugins, and a hand-over or BUM marker replaces them. As a result, tc never mistakes foreign metadata or outer headers stripped by decap for an answer written by Vinbero. Downstream plugins cannot alter the metadata length either because plugins calling `bpf_xdp_adjust_meta` are rejected at registration, and anything written into the 4 bytes remains too short for tc to read. A frame redirected to ingress by another tc program with `BPF_F_INGRESS` bypasses `vinbero_main`, so its metadata remains intact; only a privileged BPF program can send such frames, and such a program can already call `bpf_redirect_neigh` directly.

The FIB mode of the service proxy (End.AS and End.AD) forwards payloads only toward the service. If the neighbour is unresolved, it hands the packet to the kernel to resolve it; on every other result it drops the packet so it cannot reach a local socket or leave via an unintended route.

Packets are dropped in two additional cases:

- A packet looked up on the VRF device whose result is not forwarded, IP forwarding disabled, or an LWT route. The kernel would deliver or forward such a packet inside the VRF, so handing it to the kernel would require redirecting the packet into the VRF device's ingress and maintaining a per-VRF MAC map to rewrite the destination MAC to the VRF device's MAC.
- A packet looked up on the VRF device with an unresolved neighbour on a driver whose native XDP provides no metadata area. Writing metadata has been confirmed with native XDP on veth, and has not been confirmed on mlx5.

Because the lookup after decap does not pass the packet length, neither XDP redirect nor `bpf_redirect_neigh` from tc checks the egress MTU. For an inner packet larger than the egress MTU, Vinbero neither fragments it nor sends ICMP Fragmentation Needed or Packet Too Big messages as kernel forwarding does. Packets handed to the kernel go through normal kernel MTU checks.

Because this node forwards the inner packet, it consumes one hop of the packet's lifetime just like kernel forwarding. Packets leaving via XDP redirect or tc have their TTL (Hop Limit for IPv6) decremented by 1 in XDP, while packets handed to the kernel are decremented by the kernel. Service proxy FIB mode does not decrement on the way to the service.

A packet whose TTL or Hop Limit is 1 or less is not forwarded. If the lookup ran on the ingress interface, XDP hands the packet unchanged to the kernel, which returns ICMP Time Exceeded (ICMPv6 Time Exceeded for IPv6) so traceroute shows this PE as a hop just like a Linux PE. If the lookup ran on another device such as the VRF device bound to the SID, the kernel cannot repeat the lookup, so XDP drops the packet and increments `HOP_LIMIT_DROP`; traceroute then shows an unanswered hop (`* * *`).

With `enable_stats: true`, `vinbero stats show` reports the following counters:

| Counter | Meaning |
|---|---|
| `DECAP_REDIRECT` | Redirected to the egress after decap in XDP, or through tc for a device that takes no XDP redirect |
| `DECAP_FIB_DROP` | Dropped because the route was blackhole, unreachable, or prohibit |
| `DECAP_KERNEL` | Handed to the kernel, including packets looked up on the VRF device and handed to tc |
| `DECAP_NOT_HANDED` | Dropped on a result that can be handed to neither the kernel nor tc |
| `DECAP_META_FAIL` | Dropped because the driver did not allow writing metadata |
| `DECAP_TC_NEIGH` | tc read the lookup answer and handed the packet to `bpf_redirect_neigh`; an skb merged by GRO counts as one |

## Forwarding to an adjacency

The following behaviors forward packets to the nexthop (adjacency) configured in the SID's aux:

- `uA` and `End.X(REP)`
- End.X-family USD (`End.X`, `uA`, and `End.X(REP)` with the USD flavor)
- `End.DX4` and `End.DX6` with a nexthop configured

Vinbero looks up the nexthop address on the ingress interface with `bpf_fib_lookup`, passing the inner IPv4 source for End.DX4's IPv4 nexthop and the inner IPv6 source when present for the others. The result is handled as follows:

| Lookup result | Handling |
|---|---|
| Success | Redirect to the egress in XDP, or [through tc](#redirects-to-devices-that-take-no-xdp-redirect) for a device that takes no XDP redirect |
| Neighbour unresolved | Hand to tc with the lookup answer attached |
| Anything else (no route, local address, blackhole, unreachable, prohibit, IP forwarding disabled, or LWT route) | Drop |

Handing a packet with an unresolved neighbour to the kernel with `XDP_PASS` would not reach the adjacency because the kernel routes by the packet's destination address: it would route uA and End.X(REP) packets along the rewritten DA and USD packets along the decapsulated inner destination. Vinbero therefore reuses the decap hand-over mechanism. XDP writes the egress device and next hop (the adjacency or the gateway of the route to it) into XDP metadata and returns `XDP_PASS`, and `vinbero_tc_ingress` sends the packet with `bpf_redirect_neigh`. The packet waits in the neighbour queue until resolved, after which packets use XDP redirect. Metadata handling, GRO, and egress MTU behavior match [Forwarding after decap](#forwarding-after-decap).

A packet handed to tc has already undergone the same packet edits as a redirected one. uA and End.X(REP) advance the DA and decrement the hop limit by 1, while USD decapsulates and decrements the inner packet's hop limit (TTL for IPv4) by 1. Because `bpf_redirect_neigh` bypasses kernel forwarding, the hop limit is not decremented a second time.

A link-local nexthop (`fe80::/10`) cannot be looked up with `bpf_fib_lookup` because the kernel always returns `BPF_FIB_LKUP_RET_NOT_FWDED` for link-local destinations. Link-local and unresolvable nexthops are handled as follows:

- A link-local nexthop must name its egress interface, either with a zone such as `nexthop: "fe80::1%eth0"` or via its ifindex in `oif`. When both are specified, they must refer to the same interface. The interface must exist at creation time, and its ifindex is stored in the aux alongside the nexthop.
- Packets to that adjacency from End.X, uA, End.X(REP), their USD flavors, or End.DX6 skip the FIB lookup and are handed to tc on every packet with that interface and nexthop. `bpf_redirect_neigh` resolves the neighbour and transmits the packet, reaching the same adjacency as Linux seg6local End.X with `nh6 fe80::1 oif eth0`.
- Every packet builds a kernel skb and passes through tc, which is heavier than XDP redirect. If the interface is deleted later, tc cannot transmit and drops the packet. On a driver that provides no XDP metadata room, every packet to that adjacency is dropped and counted under `ADJ_META_FAIL`, not just the initial packets.
- Unresolvable nexthops such as a link-local address without an interface, a multicast address, or a loopback address are still accepted with a warning in the log. End.X, and a uA that is the last uSID in its container and thus runs End.X, send their packets along the DA's route via the classic End.X behavior below. A shifting uA, End.X(REP), and USD flavors drop them. End.DX4 and End.DX6 do not store such a nexthop and instead look up the inner packet on the ingress interface. An `oif` supplied with a global nexthop is ignored.

Classic End.X, which advances the SRH segment and forwards to an adjacency, behaves differently. When the nexthop lookup fails, including when the neighbour is unresolved, XDP restores the hop limit and hands the packet to the kernel; only blackhole, unreachable, and prohibit routes are dropped. The kernel routes by the DA (the next segment), so if the DA has a route the packet follows the DA's route instead of the adjacency, and otherwise the kernel returns ICMPv6 unreachable without resolving the adjacency's neighbour. Linux seg6local End.X either forwards to the adjacency or drops, so this is a known difference kept to avoid breaking existing traffic that relies on DA routing.

With `enable_stats: true`, `vinbero stats show` reports the following counters. For classic End.X, only packets sent to a link-local adjacency are counted.

| Counter | Meaning |
|---|---|
| `ADJ_HANDED` | The adjacency's neighbour was unresolved and the packet was handed to tc with the lookup answer attached; a link-local adjacency hands over every packet with its egress interface and nexthop |
| `ADJ_DROP` | The adjacency lookup failed for a reason other than an unresolved neighbour, so the packet was dropped |
| `ADJ_META_FAIL` | The adjacency's neighbour was unresolved, but the driver did not allow writing metadata, so the packet was dropped |
| `ADJ_TC_NEIGH` | tc read the adjacency answer and handed the packet to `bpf_redirect_neigh`; an skb merged by GRO counts as one |

## Sending the GTP-U packets of End.M.GTP4.E and End.M.GTP6.E

End.M.GTP4.E and End.M.GTP6.E strip the received outer IPv6 header and SRH and prepend an IPv4 or IPv6 header, UDP, and GTP-U header toward the gNB. The leading Ethernet header keeps the received frame's MAC addresses until the lookup of the new outer header supplies the next hop's addresses. The lookup runs on the ingress interface and is handled as follows:

| Lookup result | Handling |
|---|---|
| Success | Redirect to the egress in XDP, or [through tc](#redirects-to-devices-that-take-no-xdp-redirect) for a device that takes no XDP redirect |
| Neighbour unresolved | Hand to tc with the lookup answer attached, as in [Forwarding to an adjacency](#forwarding-to-an-adjacency) |
| Blackhole, unreachable, or prohibit | Drop |
| Anything else (no route, local address, or IP forwarding disabled) | Hand to the kernel with `XDP_PASS`, keeping the received frame's MAC addresses (addressed to this node) and stripping VLAN tags |

The kernel cannot forward a packet with an unresolved neighbour here either: its source is typically a local address of this node, and IPv4 forwarding drops such packets as martians. `vinbero_tc_ingress` therefore transmits it with `bpf_redirect_neigh`, which resolves the neighbour via ARP or NDP. The counters are `ENCAP_NO_NEIGH_PASS` when handed to tc, `GTP_DROP` when the driver refuses metadata writes, and `DECAP_TC_NEIGH` when tc sends the packet.

## Redirects to devices that take no XDP redirect

Native XDP transmits a redirected frame using the egress device's `ndo_xdp_xmit`. Virtual devices such as bridges, VLAN devices, and macvlans lack `ndo_xdp_xmit`, as does a veth whose peer has neither an XDP program nor GRO. Because their `xdp_features` omit `NETDEV_XDP_ACT_NDO_XMIT`, the kernel drops frames redirected to them in native XDP. This affects three common cases:

- End.DT2M or End.DT2 sending a frame with an unknown destination MAC to its BD's bridge
- End.DX2 sending to a bridge or a VLAN device
- A post-decap lookup resolving to a VLAN device that is a member of a VRF

vinberod tracks the set of such devices in `redirect_tc_dev_map`, using one bit per ifindex populated from the netdev generic netlink family. It dumps every device at startup and once per minute regardless of notification volume, and tracks netlink notifications in between so a veth leaves the set as soon as its peer attaches an XDP program. Failed dumps, kernel-interrupted dumps, map write errors, and failed family lookups are retried.

Ports that vinberod attached in native XDP (`driver`) are recorded in `redirect_native_in_map`. When a redirect from one of these ports targets a device in `redirect_tc_dev_map`, XDP writes the egress device into XDP metadata and returns `XDP_PASS`. `vinbero_tc_ingress` then transmits the frame with `bpf_redirect` through the egress device's own transmit path. The frame matches what XDP would have redirected, with MACs rewritten and ingress tags removed.

This mechanism has the following constraints and properties:

- A port in generic XDP redirects to these devices directly. Because the kernel skips a veth peer's generic XDP program on a tc-redirected skb, keeping generic XDP redirects in XDP preserves chains of generic XDP nodes connected over veth. Under generic XDP, any tag stripped by the NIC on ingress stays in `skb->vlan_tci` after redirect.
- A device with ifindex `2^20` or greater is excluded from the set, and vinberod logs one warning. A native XDP port with ifindex `2^20` or greater is likewise excluded from `redirect_native_in_map` with a warning at attach time, so its redirects stay in XDP. On kernels older than 6.3 without the netdev family, the set stays empty with a warning.
- When there is no room for XDP metadata, either because the driver provides none or because a long encapsulation exhausted headroom, the frame falls back to XDP redirect, which native XDP drops and counts under `REDIRECT_TC_META_FAIL`.
- Like other tc hand-overs, `vinbero_tc_ingress` must run on the ingress port. If an earlier TCX program ends the chain, or if a driver provides XDP metadata room without carrying it into the skb (for example ixgbe with `legacy-rx`), the frame enters the ingress port's network stack instead.
- Frames handed to tc count as `PASS` in the per-action counters.
- tc clears the hand-over marker before sending the frame. Otherwise the metadata could survive to the far end of a veth where generic XDP does not run on a tc-redirected frame, causing that end's tc program to process the hand-over a second time. The same applies to packets sent by tc with `bpf_redirect_neigh`.
- A VLAN tag removed by the NIC under RX VLAN offload sits in `skb->vlan_tci` and is invisible to XDP. tc removes that tag so it does not leak onto the egress while keeping the frame's own tags, distinguishing up to four tags. Known local unicast in an xdp-mode BD sends the frame as received and keeps `skb->vlan_tci`, matching generic XDP redirects. Packets sent with `bpf_redirect_neigh` rebuild the Ethernet header, so tc strips `skb->vlan_tci` tags from them as well.
- With xdp-mode BUM in native XDP, XDP checks the device bit before `bum_tx_map`, so unicast to a non-XDP-redirect device in an xdp-mode BD also uses tc. Copies from the BD devmap to such a device are still dropped; see [bum_mode.md](bum_mode.md).
- Every XDP redirect reads one array map entry and tests one bit; a hit on a device in the set performs a second lookup for the ingress port. Redirects to devices in the set pay the XDP-to-tc hand-over cost (skb allocation, GRO, and the tc program inspecting up to four EtherTypes for tags) in exchange for delivering frames that native XDP previously dropped.

| Counter | Meaning |
|---|---|
| `REDIRECT_TC_HANDED` | A redirect to a device that takes no XDP redirect was handed to tc |
| `REDIRECT_TC_META_FAIL` | The driver did not allow writing metadata, so the redirect could not be handed to tc and fell back to XDP redirect |
| `REDIRECT_TC_TX` | tc sent a handed-over redirect with `bpf_redirect`; an skb merged by GRO counts as one |

## VLAN-tagged ingress

When an ingress link receives frames with 802.1Q or QinQ VLAN tags, Vinbero still processes the IPv6 or IPv4 header inside the tags. Because the tags belong to the ingress link, XDP strips them before redirecting frames to the egress. Vinbero does not add a tag for the egress link, except for the L2 circuit tag described in the last item.

- Decapsulating behaviors (End.DT4/DT6/DT46, End.DX4/DX6, and the USD flavor) remove the tag along with the outer header and set the Ethernet header's EtherType to the inner packet's type, `0x0800` for IPv4 or `0x86DD` for IPv6. Frames handed to tc follow the same rule.
- Rewrite-and-forward behaviors (End, End.T, End.AN, End.X, `uN` and `uA` shifts, and REPLACE-CSID) strip the tag before redirecting to the egress. The same holds for frames that uA and End.X(REP) hand to tc when the adjacency's neighbour is unresolved, for SRH insertion by H.Insert and End.B6, and for End.AM forwarding to and returning from the service.
- Frames that a rewrite-and-forward behavior hands to the kernel after a FIB lookup, for example when no route exists, keep their tags so the kernel receives them on the ingress VLAN device. Decapsulated frames and frames handed to tc carry no tag.
- L3 service return circuits process frames with at most one tag. A QinQ frame is passed to the kernel as a non-matching payload type.
- GTP-U decapsulating headends (H.M.GTP4.D and H.M.GTP6.D) strip the tags along with the outer IP, UDP, and GTP-U headers just like H.Encaps, and transformed frames handed to the kernel carry no tag either. For GTP-U behind an SRH, End.M.GTP6.D strips tags before redirect and keeps tags when handing to the kernel, matching other rewrite-and-forward behaviors; for GTP-U without an SRH, it behaves like H.M.GTP6.D and strips tags with the outer headers. End.M.GTP4.E and End.M.GTP6.E strip tags with the outer IPv6 header, so the GTP-U frame they construct has no tag even when handed to tc or the kernel, which receives it on the parent device rather than the ingress VLAN device.
- L2 headends, which carry whole frames, and Ethernet-type service return circuits are outside this rule because they carry the tag as part of the frame.
- End.DT2U, and End.DT2M on an FDB hit, push the 802.1Q tag of the `{port, VLAN}` circuit behind which the destination MAC sits onto an untagged frame, while forwarding an already-tagged frame unchanged; see [bridge_domain.md](bridge_domain.md#a-frame-from-the-core-gets-the-tag-of-its-circuit). A frame routed by asymmetric IRB leaves the ingress PE untagged, and the delivering PE pushes the circuit's tag.

## The common default / explicit pattern

Every scope axis offers a zero-configuration default fallback and an explicit form that isolates tenants. The default matches the behavior when nothing is configured, before instances or VRFs are introduced.

- kernel routing: the main table is the default; a named VRF is explicit.
- VRF classification: the global VRF (`vrf_id` 0) is the default; a named VRF whose access circuits are declared with `vinbero vrf ac-add` is explicit. Without default-deny, an unclassified AC enters `vrf_id` 0, except for a VLAN tag with no AC on a port whose untagged AC belongs to a tenant VRF, which only a configured circuit may take and is otherwise dropped. Under default-deny, an unclassified AC follows `vrfs.deny_action`, dropping by default or passing to the kernel when set to `pass`. To let underlay or control interfaces through under default-deny, add ACs to the reserved `global` VRF so they classify explicitly into `vrf_id` 0. Because `global` is reserved, it cannot be used for a tenant VRF and its id is always 0.
- SR Policy steering: color 0 is the default and goes straight to the service SID; a non-zero color steers traffic into an SR Policy.
- RT import: a family with no binding takes the default behavior (default-allow for L3VPN and MUP; drop for EVPN because EVPN requires a BD), and declaring a binding narrows import explicitly. For L3VPN and MUP, when a binding change alters what is imported, previously received routes are re-evaluated so routes that entered the global VRF under default-allow move to the importing VRF once the first binding is added.

Keeping this pattern in mind reduces adding a new service to two design choices: what its default behavior should be, and what key classifies its explicit tenants.

## Table quick reference

The main tables that decide forwarding are listed below. `owner` indicates whether the kernel or eBPF owns the table, and `writer` lists the control plane components that populate it.

| Table | Key | Value | Scope | owner | writer |
|------|------|------|------|------|------|
| `sid_function_map` | IPv6 SID prefix (LPM) | behavior + aux_index | global | eBPF | SidFunctionService / BGP exporter (service SIDs) / control-plane plugins |
| `sid_aux_map` | aux_index | behavior parameters (vrf_ifindex / bd / GTP args and others) | global | eBPF | SidFunctionService / PluginAuxService / BGP exporter / control-plane plugins |
| `headend_v4/v6_map` | `{vrf_id, IP prefix}` (LPM, exact match on `vrf_id`) | H.Encaps entry / gate / policy_id / group_id | VRF | eBPF | Headend*Service / BGP applier / control-plane plugins |
| `ecmp_group_map` / `ecmp_path_map` | `group_id` / `{group_id, path_index}` | weighted path set (`headend_entry`) | global | eBPF | BGP applier (ECMP groups) |
| `ecmp_live_map` | `group_id` | liveness bitmap | global | eBPF | prober |
| `sr_policy_map` | `policy_id` | transport SID list | global | eBPF | SrPolicyService / BGP applier |
| `ingress_vrf_map` | `{ifindex, vlan}` | `vrf_id` | VRF (`vrf_id`) | eBPF | VrfService / config (`vrf.Manager`) |
| `mup_uplink_v4/v6_map` | `{vrf_id, endpoint, TEID prefix}` (LPM) | direct SID | VRF (`vrf_id`) | eBPF | BGP applier (MUP T2ST; v4 and v6) / control-plane plugins (v4 only) |
| `headend_l2_map` | `{ifindex, vlan}` | H.Encaps.L2 entry (bd, segments for direct encap) | port | eBPF | HeadendL2Service (saved in the state file and restored on restart) |
| `fdb_map` | `{bd, MAC}` | `fdb_entry` (`is_remote` 0: local oif and its circuit's VLAN; 1: `peer_index`) | bridge domain | eBPF | FdbService / BGP applier (EVPN RT2) / FDBWatcher (bridge FDB) / XDP learning / control-plane plugins |
| `bd_peer_map` and others | bd / peer | End.DT2U/DT2M peer, flood, DF | bridge domain | eBPF | BdPeerService / BGP applier (EVPN) / control-plane plugins |
| kernel VRF FIB | inner dst | next hop | kernel VRF | kernel | kernel (after decap) + `pkg/fib` (BGP IPv6 unicast) |

In-memory control plane tables populate the data plane tables above. The main control plane components are:

- `vrf.Manager`: owns VRF identity (name, `vrf_id`, ingress membership, and global default-deny policy) and is the sole writer of `ingress_vrf_map`.
- `vrfbgp.Manager`: manages VRF-to-RT bindings as a facet holding per-family RT policy, RD, and MUP source prefix, and ensures the VRF object exists. The EVPN bridge domain is derived from the VRF's bridge facet.
- SR Policy table: stores SR Policies keyed by `{color, endpoint}`.
- `locator.Manager`: manages locator pools.
- Applier internal tables: track MUP segment discovery and sessions.

## Auxiliary tables that do not decide forwarding

The following maps do not decide where packets go and are listed separately from the forwarding tables:

- `owner_map` family (`sid_function_owner_map`, `headend_v4/v6_owner_map`, `aux_owner_map`, and others): records the owner of each entry so withdrawals remove only entries belonging to that owner.
- `*_progs` (`PROG_ARRAY`): handles tail-call dispatch.
- `scratch_map` and `tailcall_ctx_map`: provide per-CPU scratch space and state hand-off between tail calls.
- `stats_map` and `slot_stats_*`: record counters.
