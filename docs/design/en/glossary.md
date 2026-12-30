# Glossary

Filter terms and definitions, then open a term to see its lab or design notes.

<div class="glossary">

## Packet processing

- **[eBPF](overview.md)** Linux verifies and runs these programs in the kernel. Vinbero uses them to classify packets and rewrite headers.
- **[XDP](forwarding_model.md)** A hook early in the receive path where eBPF can forward, drop, or pass a packet to Linux.
- **[TC](bum_mode.md)** Traffic Control. Vinbero can use this hook to replicate a frame to multiple remote PEs.
- **[TCX](device_attach.md)** Linux's link-based eBPF hook on the TC layer. Vinbero attaches `vinbero_tc_ingress` at TCX ingress alongside XDP for BUM replication and neighbour resolution.
- **[map](forwarding_model.md)** A data structure shared by eBPF programs and user space. One example maps destinations to SIDs.
- **[tail call](plugin-sdk.md)** Transfers execution from one eBPF program to another. A successful tail call never returns to its caller.
- **[XDP_PASS](lab_vrf.md)** A verdict that lets Linux continue processing a packet. Subsequent routing still determines delivery.
- **[bpf_redirect_neigh](forwarding_model.md)** A TC eBPF helper that redirects a packet to an egress interface while letting the kernel resolve its ARP or NDP neighbour. Vinbero uses it when XDP hands over packets with unresolved neighbours or non-XDP egress devices.
- **[GRO](bum_mode.md)** Generic Receive Offload. Merges consecutive incoming packets in the kernel before upper-layer processing. Native XDP separates BUM metadata so GRO does not coalesce frames before TC encapsulation.
- **[Connect RPC](rpc_reference.md)** The HTTP-based RPC protocol exposed by `vinberod`, supporting Connect, gRPC, and gRPC-Web on one server. Both the `vinbero` CLI and `vinbero-cni` configure the daemon over Connect RPC.

## SRv6 headers and actions

- **[SID](packet_walk.md)** Segment identifier. An IPv6 address that identifies an action at a waypoint.
- **[SRH](packet_walk.md)** Segment Routing Header. An IPv6 extension header carrying the segment list and fields such as Segments Left.
- **[Segments Left](packet_walk.md)** SRH count of remaining segment advances. End decrements it and indexes the segment list with the result.
- **[headend](lab_vrf.md)** The ingress that steers packets onto an SRv6 path. A destination prefix can determine which SIDs to use.
- **[H.Encaps](lab_mtu.md)** An ingress action that wraps the original packet in an IPv6 header and an SRH.
- **[H.Encaps.Red](lab_mtu.md)** Reduced encapsulation. Only the IPv6 destination holds the first SID. One SID needs no SRH.
- **[End](packet_walk.md)** Advances the destination to the next SID at a waypoint and looks up the new destination.
- **[End.DX4](packet_walk.md)** In this example, the exit decapsulates an IPv4 packet and sends it to a configured next hop.
- **[End.DT4](route_walk.md)** Decapsulates an IPv4 packet and looks up its destination in the VRF selected by the SID.
- **[End.DT2](lab_mac.md)** Recovers the original Ethernet frame and delivers it to the selected bridge domain.
- **[PSP / USP / USD](usid.md)** RFC 8986 endpoint flavors. PSP removes the SRH at the penultimate segment, USP removes it at the ultimate segment before local delivery, and USD strips the outer IPv6 header and SRH to forward the inner packet.
- **[uSID](lab_usid.md)** Packs short identifiers into one IPv6 address. The uN behavior shifts the next identifier into place.
- **[C-SID](usid.md)** Compressed SID (RFC 9800). A 16-bit or 32-bit short segment identifier packed into a 128-bit IPv6 container to shorten or omit the SRH.
- **[NEXT-C-SID](usid.md)** An RFC 9800 C-SID flavor that shifts the next compressed identifier left after the locator block. Vinbero implements it for uN, uA, uT, and uB6 in F3216, F4816, and F3232 layouts.
- **[REPLACE-C-SID](usid.md)** An RFC 9800 C-SID flavor that copies the next C-SID from an SRH container into the IPv6 destination address using an index in the address's low bits.
- **[End.LBS](usid.md)** Locator-Block Swap (RFC 9800). Copies the remaining C-SID sequence onto a configured target locator block when crossing a routing-domain boundary.
- **[End.AS / End.AD / End.AM](service_programming.md)** SRv6 service proxies that insert SR-unaware appliances into a segment chain. End.AS re-encapsulates return traffic from a static cache, End.AD caches outer headers dynamically, and End.AM masquerades the destination address while keeping the SRH.
- **[End.AN](service_programming.md)** An endpoint behavior for SR-aware native services that understand SRv6 headers directly. It advances the segment list like End and needs no return proxy.
- **[GTP-U](mobile_user_plane.md)** GPRS Tunneling Protocol User Plane (UDP port 2152), used to carry 4G and 5G user traffic between a gNB and UPF. Vinbero translates between GTP-U and SRv6 per RFC 9433.
- **[TEID](mobile_user_plane.md)** Tunnel Endpoint Identifier. A 32-bit field in the GTP-U header identifying a mobile tunnel session; Vinbero keys MUP uplink tables by TEID and encodes it in SRv6 mobile SIDs.
- **[QFI](mobile_user_plane.md)** QoS Flow Identifier. A 6-bit field in the 5G GTP-U PDU Session Container extension header that marks a packet's QoS flow and is carried across SRv6 in `Args.Mob.Session`.
- **[Args.Mob.Session](lab_gtp.md)** An RFC 9433 SID argument layout that packs QFI, RQI, TEID, and (for GTP4) the IPv4 destination into an SRv6 SID at `args_offset` so egress can rebuild the GTP-U header.
- **[MTU](lab_mtu.md)** Maximum transmission unit. Here it limits the size of the IP packet on a link, including outer headers.

## Routes and VPNs

- **[PE](route_walk.md)** Provider edge router. Connects a customer site to the provider network.
- **[Locator](srv6_bgp.md)** A routable IPv6 prefix assigned to a node that forms the leading bits of its SIDs. Vinbero allocates service SIDs from named locators (`classic`, `usid`, `replace_csid`) and derives the encapsulation source from `source_locator`.
- **[VRF](lab_vrf.md)** Virtual routing and forwarding. Separate routing contexts can choose different paths to the same IP address.
- **[AC](vrf.md)** Attachment Circuit. A logical customer-facing access binding (`{interface, VLAN}`) that maps incoming traffic to a VRF or bridge domain at XDP ingress.
- **[FIB](forwarding_model.md)** Forwarding information base. Maps a destination to a next hop. Linux can keep a separate table per VRF.
- **[LPM](lab_vrf.md)** Longest prefix match. Selects the matching prefix with the most leading bits in common.
- **[ECMP](lab_ecmp.md)** Equal-cost multipath. Vinbero uses a flow hash and path weights to select one member of a group.
- **[BGP](route_walk.md)** Border Gateway Protocol. Embedded GoBGP can exchange SID information along with VPN routes.
- **[RD](srv6_bgp.md)** Route Distinguisher. An 8-byte value prepended to a VPN, EVPN, or MUP prefix so overlapping customer addresses remain unique in BGP; it does not select the importing VRF.
- **[RT](srv6_bgp.md)** Route target. An attribute used to determine which VRFs import a VPN route.
- **[SR Policy](srv6_bgp.md)** A traffic-engineering path identified by `{color, endpoint}` (RFC 9256) that selects an active candidate path and its SRv6 segment list. Vinbero accepts candidates configured locally, over BGP (SAFI 73), or from control-plane plugins.
- **[Color](srv6_bgp.md)** A 32-bit BGP Extended Community expressing a route's steering intent. Vinbero matches the route's highest color and next hop to an SR Policy's `{color, endpoint}` to prepend transport SIDs.
- **[EVPN](srv6_bgp.md)** Ethernet VPN. Distributes MAC reachability and Ethernet segment information over BGP.
- **[BD](bridge_domain.md)** Bridge domain. A LAN forwarding scope. The same MAC address may exist in another BD.
- **[FDB](lab_mac.md)** Forwarding database. Looks up a port or remote PE by bridge domain and destination MAC.
- **[BUM](lab_mac.md)** Broadcast, unknown unicast, and multicast traffic. A PE may replicate these frames to multiple destinations.
- **[ESI](srv6_bgp.md)** Ethernet Segment Identifier. A 10-byte value naming a multi-homed customer access segment in EVPN, carried in RT1 and RT4 routes for aliasing, DF election, and split horizon.
- **[DF](srv6_bgp.md)** Designated Forwarder. The single PE elected via EVPN RT4 on a multi-homed Ethernet segment to send BUM frames to the customer, preventing duplicate copies.
- **[Split horizon](srv6_bgp.md)** An EVPN multi-homing loop-prevention rule. A PE drops BUM frames arriving from another PE sharing the same Ethernet segment (matching ESI) instead of forwarding them back to that site.
- **[IRB](vrf.md)** Integrated Routing and Bridging. Attaches a bridge domain to an L3 VRF as a gateway so hosts switch locally at L2 while routing between subnets over L3VPN or EVPN RT5.
- **[RT5](srv6_bgp.md)** EVPN Route Type 5 (IP Prefix route, RFC 9136). Advertises an IPv4 or IPv6 subnet prefix over EVPN with an L3 service SID or gateway IP for inter-subnet routing.
- **[MUP](mobile_user_plane.md)** Mobile User Plane (BGP SAFI 85). Distributes mobile GTP-U session routes (T1ST, T2ST) and segment discovery routes (ISD, DSD) over BGP to program SRv6 user-plane forwarding.
- **[BFD](bgp_operations.md)** Bidirectional Forwarding Detection (RFC 5880). A fast liveness protocol enabled per BGP neighbor or peer group to detect link or peer failure ahead of BGP hold timers.
- **[TCP-AO](bgp_operations.md)** TCP Authentication Option (RFC 5925). Cryptographic authentication for BGP TCP sessions that supersedes TCP-MD5, configured in Vinbero with named keychains and send key IDs.
- **[Graceful restart](persistence.md)** Keeps data-plane forwarding alive and retains BGP routes across a `vinberod` restart by pinning eBPF maps and links and negotiating BGP Graceful Restart (RFC 4724).
- **[LLGR](bgp_operations.md)** Long-Lived Graceful Restart (RFC 9494). Retains a failed BGP neighbor's routes beyond the normal Restart Time marked `LLGR_STALE`, preferring fresh paths over stale ones and dropping `NO_LLGR` routes.
- **[CNI](cni.md)** Container Network Interface. The Kubernetes interface for pod networking; `vinbero-cni` runs as a Multus secondary network plugin to attach pods to a Vinbero VRF (L3 mode) or EVPN bridge domain (L2 mode).

## Plugin development

- **[slot](plugin_start.md)** A numbered position for an XDP program, identified by type and index. Endpoint plugins use 32–63.
- **[aux](plugin_pair.md)** Auxiliary data attached to a SID or other entry. Each SID can pass its own settings to the same XDP program.
- **[PluginAux](../../../sdk/go/plugin/README.md)** Standalone auxiliary entries managed by index (alloc, update, get, free, purge) and wrapped by `sdk/go/plugin.PluginAux[T]` so Go clients can share and update typed XDP plugin data at runtime.
- **[ELF](plugin_xdp_lab.md)** The object format for compiled XDP programs and map definitions. The example passes `plugin.o` to the CLI.
- **[BTF](plugin-sdk.md)** BPF Type Format. Describes C types and struct layouts. Vinbero uses it to encode JSON aux data as bytes.
- **[WASM](plugin_wasm_lab.md)** WebAssembly. A control-plane plugin compiled to a module can be loaded into a running `vinberod`.
- **[native](cplane-plugin.md)** A registration option that selects a control-plane implementation linked into the daemon by name.
- **[grant](plugin_pair.md)** An authorization given to a plugin at registration, such as the VRF or prefix for its headend entries.
- **[desired set](cplane-plugin.md)** The complete target state a control-plane plugin declares per resource kind (headends, SIDs, BGP routes, or SR Policies). The host diffs and reconciles each declaration atomically so restarted plugins converge without an edit log.
- **[cplaneharness](../../../sdk/go/cplaneharness/README.md)** A Go test harness (`sdk/go/cplaneharness`) that runs WASM and native control-plane plugins without a daemon, reproducing route replays, restarts, queries, and commit refusals.

</div>
