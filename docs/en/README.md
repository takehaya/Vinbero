<div class="docs-home">
<div class="docs-hero">

<img src="../../design/prime.png" width="240" height="240" alt="">

# Vinbero <span>documentation</span>

Vinbero is an SRv6 router for Linux.
It connects sites over IPv6 and exchanges routes over BGP.
You can add routing logic in Go or packet processing in C while the router is running.

[Quick start](../design/en/getting_started.md)
[Examples](../../examples/README.md)
[Glossary](../design/en/glossary.md)

</div>
<div class="guide-index entry-guides">

- [Connect Tokyo and Osaka over a VPN](../design/en/route_walk.md) <span>Exchange L3VPN routes between Vinbero and FRR</span>
- [Extend a LAN across sites](../../examples/interop-clab/scenarios/evpn-2site/README.md) <span>Exchange host MAC addresses over EVPN</span>
- [Connect pods on different nodes](../design/en/cni_walk.md) <span>Add a per-tenant network to Kubernetes</span>
- [Log routes in Go](../design/en/plugin_wasm_lab.md) <span>Replace a WASM plugin on a running router</span>

</div>
<figure class="route-plate">
<div class="route-figure">
<img src="../../design/packet-path.svg" alt="Path from host1 to host2. Routers 1 to 3 carry the packet over IPv6 with an SRH." width="900" height="190">

- [host1<small>IPv4</small>](../design/en/packet_walk.md#host1)
- [router1<small>H.Encaps</small>](../design/en/packet_walk.md#router1)
- [router2<small>End</small>](../design/en/packet_walk.md#router2)
- [router3<small>End.DX4</small>](../design/en/packet_walk.md#router3)
- [host2<small>IPv4</small>](../design/en/packet_walk.md#host2)

</div>
<figcaption>A ping from host1 to host2. Select a host or router to inspect the headers at that hop.</figcaption>
</figure>

## Using Vinbero

<div class="guide-index">

- [How Vinbero works](../design/en/overview.md) <span>How GoBGP v4 selects routes and eBPF (XDP / TC) forwards packets</span>
- [Follow a packet](../design/en/packet_walk.md) <span>Inspect the headers at each of the three routers</span>
- [Writing plugins](../design/en/plugin_walk.md) <span>Choose XDP for packets or WASM for route updates</span>
- [Troubleshooting](../design/en/diagnose_walk.md) <span>Find where a ping request or reply gets lost</span>

</div>

## Interactive labs

<div class="lab-directory">

- [VRFs and longest match](../design/en/lab_vrf.md)
- [MAC learning in L2VPN](../design/en/lab_mac.md)
- [ECMP path selection](../design/en/lab_ecmp.md)
- [SRH and path MTU](../design/en/lab_mtu.md)
- [Shifting uSIDs](../design/en/lab_usid.md)
- [GTP-U and Args.Mob.Session](../design/en/lab_gtp.md)
- [Register and replace an XDP plugin](../design/en/plugin_start.md)
- [Log EVPN routes with a WASM plugin](../design/en/plugin_wasm_lab.md)
- [Combine XDP and control-plane plugins](../design/en/plugin_pair.md)
- [Read control-plane plugin stats](../design/en/plugin_status.md)

</div>

## Reference

### Operations

- [Configuration (vinbero.yml)](../design/en/configuration.md)
- [CLI reference (vinbero)](../design/en/cli.md)
- [Connect RPC API reference](../design/en/rpc_reference.md)
- [Observability and metrics](../design/en/observability.md)
- [Troubleshooting and statistics counters](../design/en/troubleshooting.md)
- [Persistence and restart behavior](../design/en/persistence.md)
- [Runtime device attach](../design/en/device_attach.md)
- [API call sequences](../design/en/api_sequence.md)
- [Supported features and RFC matrix](../design/en/feature_matrix.md)
- [Example: graceful restart](../../examples/graceful-restart/README.md)
- [Example: runtime device attach](../../examples/device-attach/README.md)

### BGP, VPNs and SRv6

- [Forwarding tables](../design/en/forwarding_model.md)
- [SRv6 over BGP](../design/en/srv6_bgp.md)
- [BGP operations and policies](../design/en/bgp_operations.md)
- [The VRF object](../design/en/vrf.md)
- [L2VPN and L3VPN data plane](../design/en/fdb_vrf.md)
- [Bridge domains](../design/en/bridge_domain.md)
- [BUM replication modes](../design/en/bum_mode.md)
- [ECMP path groups and fast reroute](../design/en/ecmp.md)
- [uSID and REPLACE-C-SID](../design/en/usid.md)
- [SRv6 service programming](../design/en/service_programming.md)
- [Mobile user plane (GTP-U / MUP)](../design/en/mobile_user_plane.md)

### Extensibility

- [Write an XDP plugin in C](../design/en/plugin_xdp_lab.md)
- [Write a WASM plugin in Go](../design/en/plugin_wasm_lab.md)
- [Troubleshoot registration](../design/en/plugin_debug.md)
- [Examples by task](../design/en/plugin_examples.md)
- [XDP plugins](../design/en/plugin-sdk.md)
- [Plugin SDK](../../sdk/README.md)
- [Control-plane plugins](../design/en/cplane-plugin.md)
- [Go control-plane plugin SDK](../../sdk/go/cplane/README.md)
- [Context route API](../../sdk/cplane-route-api.md)
- [Control-plane plugin test harness (cplaneharness)](../../sdk/go/cplaneharness/README.md)
- [Go plugin aux client (sdk/go/plugin)](../../sdk/go/plugin/README.md)

### Kubernetes and interoperability

- [Connect Kubernetes pods](../design/en/cni_walk.md)
- [CNI plugin](../design/en/cni.md)
- [CNI plugin, L3 mode](../../examples/cni-l3/README.md)
- [CNI plugin, L2 mode](../../examples/cni-l2/README.md)
- [Using the interop labs](../../examples/interop-clab/README.md)
- [Two-site SRv6 L3VPN (Vinbero ⇄ FRR)](../../examples/interop-clab/scenarios/l3vpn-2site/README.md)
- [EVPN IRB, uSID and HA over RR (Vinbero ⇄ FRR)](../../examples/interop-clab/scenarios/evpn-irb-usid-ha/README.md)

</div>
