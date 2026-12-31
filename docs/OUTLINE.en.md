# Vinbero documentation outline

<!--
This file is the table of contents of the English book of the documentation
site (docs/website/build.py reads it). It has the same parts, chapters and
entries, in the same order, as docs/OUTLINE.md: the n-th entry here is the
English page of the n-th entry there. An entry may name a file that does not
exist yet; the site then shows a page that links to the Japanese page.
-->

[Introduction](docs/en/README.md)

## Part 1: Getting started

- [How Vinbero works](docs/design/en/overview.md) | How vinberod selects routes and eBPF forwards packets
- [Supported features and RFC matrix](docs/design/en/feature_matrix.md) | Implementation status and RFC references across SRv6, C-SID, MUP, BGP, plugins and CNI
- [Follow a packet](docs/design/en/packet_walk.md) | Compare the IPv6 header and SRH at ingress, transit and egress
- [Connect sites with BGP](docs/design/en/route_walk.md) | Trace a VPN route from Osaka to Tokyo and a packet in the other direction
- [Build and run Vinbero](docs/design/en/getting_started.md) | Build and start Vinbero, register SIDs and headends, and read the statistics
- [Configuration (vinbero.yml)](docs/design/en/configuration.md) | Sections and fields of the vinberod YAML file
- [CLI reference (vinbero and vinberod)](docs/design/en/cli.md) | All 20 command groups, subcommands, flags, JSON output and exit status
- [Trace a missing ping reply](docs/design/en/diagnose_walk.md) | Check both directions of a two-site L3VPN
- [Troubleshooting and statistics counters](docs/design/en/troubleshooting.md) | Find from the counters why packets were dropped or passed to the kernel
- [Prometheus metrics and observability](docs/design/en/observability.md) | All 39 /metrics series, PromQL alerts, structured logging and bpf-ninja tracing
- [Glossary](docs/design/en/glossary.md) | Find definitions, examples and design references

### Interactive forwarding labs

- [VRFs and longest match](docs/design/en/lab_vrf.md) | Change the ingress VRF and compare SIDs for one destination
- [MAC learning in L2VPN](docs/design/en/lab_mac.md) | Send frames between three sites and inspect the FDB at each site
- [ECMP path selection](docs/design/en/lab_ecmp.md) | Choose a path by weight, availability and source port
- [SRH and path MTU](docs/design/en/lab_mtu.md) | Compare full and reduced encapsulation for different packet sizes
- [Shifting uSIDs](docs/design/en/lab_usid.md) | Advance the IPv6 destination by 16 bits and match the final /128
- [GTP-U and Args.Mob.Session](docs/design/en/lab_gtp.md) | Encode GTP-U/IPv4 and GTP-U/IPv6 TEID and QFI into an SRv6 SID and inspect byte offsets

## Part 2: Design

### Forwarding tables and VRFs

- [Forwarding tables](docs/design/en/forwarding_model.md) | Which tables a packet meets, in which order, and what divides each table
- [The VRF object](docs/design/en/vrf.md) | The VRF and its facets: ingress classification, kernel device, BGP policy and more

### L2VPN and L3VPN

- [L2VPN and L3VPN data plane](docs/design/en/fdb_vrf.md) | FDB and VRF processing on the XDP hot path, with the kernel bridge as slow path
- [Bridge domains](docs/design/en/bridge_domain.md) | A separate MAC address table for each bridge domain
- [BUM replication modes](docs/design/en/bum_mode.md) | Choose the hook that replicates BUM frames

### Routing and SRv6

- [ECMP path groups and fast reroute](docs/design/en/ecmp.md) | Spread headend traffic over several paths and switch paths with the prober
- [uSID and REPLACE-C-SID](docs/design/en/usid.md) | Data plane and control plane of uN, uA, uT and REPLACE-C-SID
- [SRv6 over BGP](docs/design/en/srv6_bgp.md) | How L3VPN, EVPN, SR Policy and MUP work over BGP
- [BGP peering, authentication, BFD and route policies](docs/design/en/bgp_operations.md) | Peer groups, unnumbered and dynamic neighbors, TCP-MD5/TCP-AO, BFD and declarative route policies
- [SRv6 service programming](docs/design/en/service_programming.md) | End.AS, End.AD, End.AM and End.AN put services into an SRv6 chain
- [Mobile user plane (GTP-U and BGP MUP)](docs/design/en/mobile_user_plane.md) | RFC 9433 GTP-U translation, Args.Mob.Session, BGP MUP (SAFI 85) and per-VRF F-TEID scoping

### Operations and APIs

- [Persistence and restart behavior](docs/design/en/persistence.md) | What survives a restart, what is lost and what comes back by itself
- [Runtime device attach](docs/design/en/device_attach.md) | Attach and detach interfaces without stopping the daemon
- [API call sequences](docs/design/en/api_sequence.md) | The order of API calls that sets up L2VPN, L3VPN, SR Policy and more
- [Connect RPC and Protobuf reference](docs/design/en/rpc_reference.md) | All 21 services, RPC methods, wire conventions and enum tables

## Part 3: Extensibility

- [Choose a plugin](docs/design/en/plugin_walk.md) | Choose where to advertise routes and where to inspect packets
- [Try registration and replacement](docs/design/en/plugin_start.md) | Connect a SID to a slot and compare two counters in the browser
- [Write an XDP plugin in C](docs/design/en/plugin_xdp_lab.md) | Change the increment and measure it in a dedicated VM
- [Log routes with Go and WASM](docs/design/en/plugin_wasm_lab.md) | Replace a plugin on a running router and compare the EVPN log with the forwarding database
- [Combine XDP and control-plane plugins](docs/design/en/plugin_pair.md) | Keep advertising a route while changing the IPv6 source filter
- [Troubleshoot registration](docs/design/en/plugin_debug.md) | Check the ELF, SID, WASM module and restart state
- [Check plugin status](docs/design/en/plugin_status.md) | Distinguish a stopped plugin from a restore failure and inspect stats JSON
- [Examples by task](docs/design/en/plugin_examples.md) | Build and check 22 examples in C and Go
- [XDP plugins](docs/design/en/plugin-sdk.md) | Register custom XDP programs in tail-call slots
- [Control-plane plugins](docs/design/en/cplane-plugin.md) | Extend the running control plane with WASM modules
- [Plugin SDK](sdk/README.md) | Slot ranges, the return contract, plugin aux, installation and build
- [Context route API](sdk/cplane-route-api.md) | The API that lets a WASM plugin retain routes and declare forwarding and advertisements
- [Go control-plane plugin SDK](sdk/go/cplane/README.md) | Typed events and desired sets, and the packages for guests
- [Testing control-plane plugins (cplaneharness)](sdk/go/cplaneharness/README.md) | Unit-test WASM and native control-plane plugins in Go without root or a running daemon
- [Go plugin aux client](sdk/go/plugin/README.md) | Typed Connect RPC client for BTF-backed XDP plugin aux entries

### XDP plugin examples

- [Packet counter](sdk/examples/plugin-counter/README.md) | Build a plugin and register it in a tail-call slot from the CLI
- [L2 headend counter](sdk/examples/plugin-counter-l2/README.md) | A minimal plugin for the headend_l2 slots
- [Source-prefix ACL](sdk/examples/plugin-acl-prefix/README.md) | Match the outer IPv6 source against a prefix passed in plugin aux
- [IPv6 source ACL](sdk/examples/simple-acl/README.md) | Drop outer IPv6 sources on a deny-list filled from userspace
- [End as a plugin](sdk/examples/plugin-end/README.md) | An endpoint plugin that takes the steps of the built-in End
- [H.Encaps as a plugin](sdk/examples/plugin-h-encaps/README.md) | A headend_v4 plugin that takes the steps of the built-in H.Encaps
- [L4 load balancing in XDP](sdk/examples/plugin-l4lb/README.md) | Pick a destination MAC address for direct server return
- [Split-horizon filter](sdk/examples/plugin-custom-sh/README.md) | A headend L2 plugin that compares ESIs on the sending side of EVPN multi-homing
- [Custom endpoint behavior](sdk/examples/plugin-custom-behavior/README.md) | The data-plane half of the custom-behavior example
- [Endpoint that accepts a source prefix](sdk/examples/plugin-custom-cdplane-behavior/README.md) | Hand only permitted outer IPv6 sources to End.DT4
- [SID argument session validation](sdk/examples/plugin-opaque-session/README.md) | Validate a 32-bit SID argument against negotiated session aux before handing off to End.DT4
- [Negative example: write to a read-only map](sdk/examples/plugin-counter-evil/README.md) | A plugin the SDK rejects for breaking its contract
- [Negative example: contents for a shared map](sdk/examples/plugin-slot-evil/README.md) | An ELF the validator rejects

### Control-plane plugin examples

- [BGP observer](sdk/examples/cplane-bgp-observer/README.md) | A read-only plugin that decodes received routes with GoBGP types and logs them
- [BGP-LS shortest paths](sdk/examples/cplane-srpce/README.md) | Log the topology and shortest paths from a chosen root
- [Custom endpoint behavior (control plane)](sdk/examples/cplane-custom-behavior/README.md) | Drive an operator's own SRv6 endpoint behavior from the control plane
- [Color steering](sdk/examples/cplane-color-steer/README.md) | Declare SR Policy candidates from locator routes
- [Cplane and Dplane behavior configured in JSON](sdk/examples/cplane-custom-cdplane-behavior/README.md) | Advertise a service SID and filter outer IPv6 sources
- [EVPN static MAC gated by IMET](sdk/examples/cplane-evpn-imet/README.md) | Permit an RT2 static MAC only while an RT3 IMET route is present
- [MUP route composition](sdk/examples/cplane-route-composition/README.md) | The mupcontroller shared by the native and WASM backends
- [Service chain failover](sdk/examples/cplane-service-chain/README.md) | Probe two paths for one IPv4 prefix
- [Anycast](sdk/examples/cplane-anycast/README.md) | Announce a service address while a link is up or a kernel route exists
- [L4 load balancing controller](sdk/examples/cplane-l4lb/README.md) | Build a backend table from BGP routes
- [Custom BGP opaque session controller](sdk/examples/cplane-opaque-session/README.md) | Negotiate session versions over a custom MP-BGP opaque family and declare a parameterized SID

## Part 4: Kubernetes

- [Connect Kubernetes pods](docs/design/en/cni_walk.md) | Choose between L3 and L2 for secondary networks
- [CNI plugin](docs/design/en/cni.md) | Attach pods to Vinbero tenants as a Multus secondary network
- [CNI plugin, L2 mode](examples/cni-l2/README.md) | Attach pods on two PEs to an EVPN bridge domain
- [CNI plugin, L3 mode](examples/cni-l3/README.md) | Attach pods on two PEs to a VRF and advertise their /32 routes over VPNv4

## Part 5: Examples

- [Using the examples](examples/README.md) | Prerequisites, running and adding network namespace examples

### SRv6 endpoints

- [End](examples/end/README.md) | Basic SRH endpoint processing
- [End.X](examples/end-x/README.md) | Cross-connect to a specified next hop
- [End.T](examples/end-t/README.md) | FIB lookup in a specified VRF table
- [End.DX4](examples/end-dx4/README.md) | IPv4 decapsulation
- [End.DX6](examples/end-dx6/README.md) | IPv6 decapsulation
- [End.DT4](examples/end-dt4/README.md) | IPv4 table lookup in a VRF
- [End.DT6](examples/end-dt6/README.md) | IPv6 table lookup in a VRF

### L2VPN and BUM

- [End.DT2](examples/end-dt2/README.md) | L2VPN with FDB learning and bridge forwarding
- [End.DT2 P2MP](examples/end-dt2-p2mp/README.md) | Multisite L2VPN with BUM flooding
- [End.DT2M multi-homing](examples/end-dt2m-multihomed/README.md) | DF election and split horizon
- [End.DX2V](examples/end-dx2v/README.md) | Per-VLAN L2 cross-connect
- [BUM over an ECMP underlay](examples/bum-ecmp-underlay/README.md) | BUM replication over an ECMP underlay
- [EVPN BUM with nine PEs](examples/evpn-bum-scale/README.md) | Nine PEs in one EVPN bridge domain
- [EVPN BUM with 33 PEs](examples/evpn-bum-scale-33/README.md) | 33 PEs in one EVPN bridge domain

### uSID and C-SID

- [uN](examples/end-un/README.md) | NEXT-C-SID shift forwarding
- [uA](examples/end-ua/README.md) | NEXT-C-SID shift and adjacency forwarding
- [uT](examples/end-ut/README.md) | NEXT-C-SID shift and VRF table forwarding
- [uDT4](examples/end-udt4/README.md) | End.DT4 as the last uSID of a container
- [uN with USD](examples/end-un-usd/README.md) | Decapsulation at the end of a container without an SRH
- [End with REPLACE-C-SID](examples/end-replace/README.md) | Walk a REPLACE-C-SID container
- [End.T with REPLACE-C-SID](examples/end-t-replace/README.md) | REPLACE-C-SID End.T with a VRF table
- [End.LBS](examples/end-lbs/README.md) | Move a C-SID sequence to another locator block

### Service programming

- [End.AS](examples/end-as/README.md) | Static proxy
- [End.AD](examples/end-ad/README.md) | Dynamic proxy
- [End.AM](examples/end-am/README.md) | Masquerading proxy
- [End.AN](examples/end-an/README.md) | SR-aware native service

### Headend

- [H.Encaps (IPv4)](examples/headend-v4/README.md) | SRv6 encapsulation of IPv4 packets
- [H.Encaps (IPv6)](examples/headend-v6/README.md) | SRv6 encapsulation of IPv6 packets
- [H.Encaps.L2](examples/headend-l2/README.md) | SRv6 encapsulation of L2 frames
- [Headend ECMP](examples/headend-ecmp/README.md) | ECMP path groups and liveness-based fast reroute

### Mobile (GTP-U)

- [GTP-U/IPv4 and SRv6](examples/gtp4-encap/README.md) | H.M.GTP4.D and End.M.GTP4.E
- [GTP-U/IPv6 and SRv6](examples/gtp6-encap/README.md) | H.M.GTP6.D and End.M.GTP6.E
- [GTP-U drop-in mode](examples/gtp6-drop-in/README.md) | End.M.GTP6.D.Di

### Daemon operations

- [Runtime device attach](examples/device-attach/README.md) | Attach and detach, re-attach after a restart and add bridge members
- [Graceful restart](examples/graceful-restart/README.md) | Restart vinberod while traffic flows and count what is lost

### Plugin extensions

- [Custom Cplane and Dplane behavior](examples/custom-cdplane-behavior/README.md) | An endpoint for a service advertised over BGP that checks the outer IPv6 source
- [Custom BGP opaque family and parameterized SID](examples/custom-bgp-opaque/README.md) | Two PEs exchange a custom MP-BGP family

### Interoperability labs (containerlab)

- [Using the interop labs](examples/interop-clab/README.md) | Layout and running of the labs that peer Vinbero with other implementations
- [l3vpn-2site](examples/interop-clab/scenarios/l3vpn-2site/README.md) | Two-site SRv6 L3VPN (Vinbero ⇄ FRR)
- [l3vpn-2site-auto](examples/interop-clab/scenarios/l3vpn-2site-auto/README.md) | SRv6 L3VPN with auto-advertise (Vinbero ⇄ FRR)
- [l3vpn-2site-gr](examples/interop-clab/scenarios/l3vpn-2site-gr/README.md) | Graceful restart (Vinbero ⇄ FRR)
- [usid-l3vpn-2site](examples/interop-clab/scenarios/usid-l3vpn-2site/README.md) | Two-site SRv6 L3VPN over uSID (Vinbero ⇄ FRR)
- [usid-te-3node](examples/interop-clab/scenarios/usid-te-3node/README.md) | SR Policy through a Linux uN (Vinbero → FRR → FRR)
- [ecmp-2site](examples/interop-clab/scenarios/ecmp-2site/README.md) | ECMP path groups and prober fast reroute (Vinbero ⇄ FRR ×2)
- [sr-policy-2site](examples/interop-clab/scenarios/sr-policy-2site/README.md) | Color-based SR Policy steering (Vinbero ⇄ FRR)
- [sr-policy-bgp-2site](examples/interop-clab/scenarios/sr-policy-bgp-2site/README.md) | Edge-to-edge SR Policy exchange and TE (Vinbero ⇄ Vinbero)
- [evpn-2site](examples/interop-clab/scenarios/evpn-2site/README.md) | SRv6 EVPN L2VPN over BGP (Vinbero ⇄ Vinbero)
- [evpn-rt5-irb-2site](examples/interop-clab/scenarios/evpn-rt5-irb-2site/README.md) | Routing between subnets with EVPN RT5 and IRB (Vinbero ⇄ Vinbero)
- [evpn-irb-usid-ha](examples/interop-clab/scenarios/evpn-irb-usid-ha/README.md) | EVPN IRB and uSID high availability through an FRR route reflector (Vinbero ⇄ FRR)
- [evpn-multihoming](examples/interop-clab/scenarios/evpn-multihoming/README.md) | SRv6 EVPN multi-homing
- [mup-2site](examples/interop-clab/scenarios/mup-2site/README.md) | BGP MUP controller, GW/PE and gNB/DN data path
- [mup-2site-multivrf](examples/interop-clab/scenarios/mup-2site-multivrf/README.md) | Two VRFs on one GW with overlapping F-TEIDs
- [cplane-plugin-2site](examples/interop-clab/scenarios/cplane-plugin-2site/README.md) | An operator's own endpoint behavior carried over BGP and turned into forwarding by a control-plane plugin
