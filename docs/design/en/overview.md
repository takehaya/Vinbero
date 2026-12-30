# How Vinbero works

Vinbero is a high-speed Segment Routing over IPv6 (SRv6) router and VPN stack for Linux. It integrates an eBPF data plane built on XDP and TC with `vinberod`, a control-plane daemon that embeds GoBGP v4 in process.

Compared with pairing standard Linux `seg6` and `seg6local` routes with an external BGP daemon, Vinbero provides the following:

- Its XDP and TC fast paths handle EVPN-based SRv6 L2VPN, including BUM replication and multihoming, alongside L3VPN.
- It runs GoBGP v4 inside `vinberod` with no sidecar, unifying route control and auto-advertisement for VPNv4, VPNv6, EVPN, SR Policy, and MUP.
- Every control operation is available through Connect RPC and gRPC APIs and the `vinbero` CLI, and Prometheus metrics are exposed at `/metrics`.
- Operators can load XDP plugins written in C and WebAssembly (WASM) control-plane plugins written in Go or other languages without restarting `vinberod`.
- For Kubernetes, `vinbero-cni` acts as a secondary network CNI plugin for Multus.

In SRv6, an IPv6 address identifies an action to execute at a router along the path. This address is a Segment ID (SID). For example, an Osaka router can register a SID that decapsulates an IPv4 packet and looks up its destination in customer A's routing table. A Tokyo router then forwards traffic by setting that SID as the outer IPv6 destination.

## Control plane and data plane roles

Vinbero splits work across two layers: a control plane that computes routes and a data plane that forwards packets as they arrive.

<div class="planes">
<div><b>Control plane</b><span>CLI / BGP</span><span>vinberod</span></div>
<div><b>Forwarding state</b><span>eBPF maps</span><span>Linux routes</span></div>
<div><b>Data plane</b><span>XDP / TC</span><span>Linux kernel</span></div>
</div>

Configuration enters `vinberod` either directly through the `vinbero` CLI and Connect RPC API or through route exchanges with peers via embedded GoBGP. In both cases, `vinberod` writes mappings from destination prefixes to SIDs into eBPF maps. IPv6 unicast routes learned over BGP are also installed into the Linux kernel FIB.

When a packet arrives, an XDP eBPF program runs early in the NIC receive path. It reads the eBPF maps to encapsulate packets, update the SRH, or decapsulate them. To resolve the next hop, XDP queries the Linux routing table with `bpf_fib_lookup` and transmits directly to the egress interface with `XDP_REDIRECT`. Individual packets do not consult `vinberod`.

Work that XDP cannot finish on its own moves to TC or the standard Linux kernel stack. The TC eBPF program attached at TCX ingress handles L2VPN BUM frame replication and uses `bpf_redirect_neigh` when neighbour resolution is still pending after VRF decapsulation or adjacency forwarding. TC also transmits to virtual devices that do not support native XDP redirect, such as bridges and VLAN interfaces. Control traffic addressed to the local node and packets that match no forwarding entry pass to the standard Linux network stack through `XDP_PASS`.

## Lookups at ingress and egress

As a packet moves from ingress (headend) through transit routers to egress (endpoint), each router consults a different table for its role.

| Location | Lookup key | Result |
|---|---|---|
| Ingress (headend) | VRF mapped from ingress port and VLAN, plus destination address | Outer source address, SID list, and SR Policy |
| Transit IPv6 router | Outer IPv6 destination address and any local SID such as `End` | Next SID update and next hop |
| Egress (endpoint) | Locally registered SID in `sid_function_map` | Decapsulation and target VRF or bridge domain |

Vinbero manages customer and tenant isolation centrally through the VRF object. A single VRF object can link access circuits (ACs) that classify ingress ports and VLANs, a Linux VRF device, a bridge domain for L2VPN, and BGP Route Target bindings. Even if customer A and customer B use overlapping IPv4 ranges, traffic stays isolated when ingress VRFs separate their lookup tables and egress assigns a distinct `End.DT4` SID to each tenant.

## Supported functions and extensions

Beyond L3VPN and L2VPN, a single Vinbero data plane handles compressed SIDs (uSID and REPLACE-C-SID), Service Programming, and GTP-U / MUP mobile user-plane forwarding. The table below summarizes supported capabilities. For the full implementation status and RFC coverage, see [Supported features and RFC matrix](feature_matrix.md).

| Area | Key capabilities | Related docs |
|---|---|---|
| Headend | `H.Encaps`, `H.Encaps.Red`, `H.Insert`, `H.Insert.Red`, `H.Encaps.L2`, `H.Encaps.L2.Red`, `H.M.GTP4.D`, `H.M.GTP6.D` | [forwarding_model.md](forwarding_model.md), [api_sequence.md](api_sequence.md) |
| Endpoint | `End`, `End.X`, `End.T`, `End.DX4`, `End.DX6`, `End.DT4`, `End.DT6`, `End.DT46`, `End.DX2`, `End.DX2V`, `End.DT2U`, `End.DT2M`, `End.B6.*` | [forwarding_model.md](forwarding_model.md), [fdb_vrf.md](fdb_vrf.md) |
| Compressed SIDs and flavors | NEXT-C-SID (`uN`, `uA`, `uT`, `uB6`, terminating `uDT*`), REPLACE-C-SID (`End`, `End.X`, `End.T`, `uB6`), `End.LBS`, `End.XLBS`, flavors (`PSP`, `USP`, `USD`) | [usid.md](usid.md) |
| Service Programming | `End.AS`, `End.AD`, `End.AM`, `End.AN` | [service_programming.md](service_programming.md) |
| Mobile (GTP-U / MUP) | `Args.Mob.Session`, `End.M.GTP6.D`, `End.M.GTP6.E`, `End.M.GTP4.E`, `End.M.GTP6.D.Di`, BGP MUP (SAFI 85) | [mobile_user_plane.md](mobile_user_plane.md), [srv6_bgp.md](srv6_bgp.md), [api_sequence.md](api_sequence.md) |
| BGP and traffic engineering | VPNv4, VPNv6, EVPN (RT1-5, symmetric and asymmetric IRB, multihoming DF election), SR Policy (SAFI 73), ECMP path groups with fast failover prober, Graceful Restart | [srv6_bgp.md](srv6_bgp.md), [bgp_operations.md](bgp_operations.md), [ecmp.md](ecmp.md), [persistence.md](persistence.md) |
| Operations and APIs | YAML configuration, `vinbero` CLI, Connect RPC and gRPC API, Prometheus `/metrics`, statistics counters, map pinning, Graceful Restart | [configuration.md](configuration.md), [cli.md](cli.md), [rpc_reference.md](rpc_reference.md), [observability.md](observability.md) |
| Extensions and Kubernetes | C XDP plugins, WASM and native control-plane plugins, Multus CNI plugin (L3 and L2 modes) | [plugin-sdk.md](plugin-sdk.md), [cplane-plugin.md](cplane-plugin.md), [cni.md](cni.md) |

To join sites into a single LAN, L2VPN encapsulates entire Ethernet frames in SRv6. When multiple sites share a LAN, Vinbero learns MAC addresses per bridge domain and delivers broadcast, unknown unicast, and multicast (BUM) traffic to remote PEs using TC replication or XDP devmap broadcast.

[Follow a packet](packet_walk.md) walks through IPv6 header and SRH changes across a topology with one transit router. For BGP route exchange between sites, see [Connect sites with BGP](route_walk.md). For internal data-plane lookup order, see [Forwarding tables](forwarding_model.md). For choosing a BUM replication mode, see [BUM replication modes](bum_mode.md).
