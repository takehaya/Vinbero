# Glossary

Filter terms and definitions, then open a term to see its lab or design notes.

<div class="glossary">

## Packet processing

- **[eBPF](overview.md)** Linux verifies and runs these programs in the kernel. Vinbero uses them to classify packets and rewrite headers.
- **[XDP](forwarding_model.md)** A hook early in the receive path where eBPF can forward, drop, or pass a packet to Linux.
- **[TC](bum_mode.md)** Traffic Control. Vinbero can use this hook to replicate a frame to multiple remote PEs.
- **[map](forwarding_model.md)** A data structure shared by eBPF programs and user space. One example maps destinations to SIDs.
- **[tail call](plugin-sdk.md)** Transfers execution from one eBPF program to another. A successful tail call never returns to its caller.
- **[XDP_PASS](lab_vrf.md)** A verdict that lets Linux continue processing a packet. Subsequent routing still determines delivery.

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
- **[uSID](lab_usid.md)** Packs short identifiers into one IPv6 address. The uN behavior shifts the next identifier into place.
- **[MTU](lab_mtu.md)** Maximum transmission unit. Here it limits the size of the IP packet on a link, including outer headers.

## Routes and VPNs

- **[PE](route_walk.md)** Provider edge router. Connects a customer site to the provider network.
- **[VRF](lab_vrf.md)** Virtual routing and forwarding. Separate routing contexts can choose different paths to the same IP address.
- **[FIB](forwarding_model.md)** Forwarding information base. Maps a destination to a next hop. Linux can keep a separate table per VRF.
- **[LPM](lab_vrf.md)** Longest prefix match. Selects the matching prefix with the most leading bits in common.
- **[ECMP](lab_ecmp.md)** Equal-cost multipath. Vinbero uses a flow hash and path weights to select one member of a group.
- **[BGP](route_walk.md)** Border Gateway Protocol. Embedded GoBGP can exchange SID information along with VPN routes.
- **[RT](srv6_bgp.md)** Route target. An attribute used to determine which VRFs import a VPN route.
- **[EVPN](srv6_bgp.md)** Ethernet VPN. Distributes MAC reachability and Ethernet segment information over BGP.
- **[BD](bridge_domain.md)** Bridge domain. A LAN forwarding scope. The same MAC address may exist in another BD.
- **[FDB](lab_mac.md)** Forwarding database. Looks up a port or remote PE by bridge domain and destination MAC.
- **[BUM](lab_mac.md)** Broadcast, unknown unicast, and multicast traffic. A PE may replicate these frames to multiple destinations.

## Plugin development

- **[slot](plugin_start.md)** A numbered position for an XDP program, identified by type and index. Endpoint plugins use 32–63.
- **[aux](plugin_pair.md)** Auxiliary data attached to a SID or other entry. Each SID can pass its own settings to the same XDP program.
- **[ELF](plugin_xdp_lab.md)** The object format for compiled XDP programs and map definitions. The example passes `plugin.o` to the CLI.
- **[BTF](plugin-sdk.md)** BPF Type Format. Describes C types and struct layouts. Vinbero uses it to encode JSON aux data as bytes.
- **[WASM](plugin_wasm_lab.md)** WebAssembly. A control-plane plugin compiled to a module can be loaded into a running `vinberod`.
- **[native](cplane-plugin.md)** A registration option that selects a control-plane implementation linked into the daemon by name.
- **[grant](plugin_pair.md)** An authorization given to a plugin at registration, such as the VRF or prefix for its headend entries.

</div>
