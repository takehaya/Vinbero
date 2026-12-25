<div class="docs-home">
<div class="docs-hero">

<img src="../../design/prime.png" width="240" alt="">

# Vinbero <span>documentation</span>

Vinbero is an SRv6 implementation. It forwards packets in the kernel with eBPF (XDP and TC), and `vinberod` runs GoBGP v4 in process to handle VPNv4/VPNv6, EVPN, MUP and SR Policy routes over BGP.
XDP plugins and WASM control-plane plugins add processing without rebuilding `vinberod`.

[Getting Started](../design/en/getting_started.md)
[Configuration](../design/en/configuration.md)

</div>

## Where to start

<div class="guide-grid">

- <i class="fa fa-rocket" aria-hidden="true"></i> [Run Vinbero](../design/en/getting_started.md)\
  Build and start `vinberod`, then register SIDs and headends.
- <i class="fa fa-sitemap" aria-hidden="true"></i> [Learn how forwarding works](../design/en/forwarding_model.md)\
  See which tables a packet meets, and in which order.
- <i class="fa fa-puzzle-piece" aria-hidden="true"></i> [Add features](../design/en/plugin-sdk.md)\
  Add processing with XDP plugins and control-plane plugins.
- <i class="fa fa-flask" aria-hidden="true"></i> [Run the examples](../../examples/README.md)\
  Try each feature in network namespaces and containerlab.

</div>

## Examples and reference

### Operations

- [Troubleshooting and statistics counters](../design/en/troubleshooting.md)
- [Persistence and restart behavior](../design/en/persistence.md)
- [Runtime device attach](../design/en/device_attach.md)
- [API call sequences](../design/en/api_sequence.md)
- [Example: graceful restart](../../examples/graceful-restart/README.md)
- [Example: runtime device attach](../../examples/device-attach/README.md)

### BGP and VPNs

- [SRv6 over BGP](../design/en/srv6_bgp.md)
- [The VRF object](../design/en/vrf.md)
- [L2VPN and L3VPN data plane](../design/en/fdb_vrf.md)
- [ECMP path groups and fast reroute](../design/en/ecmp.md)

### Extensibility

- [Plugin SDK](../../sdk/README.md)
- [Control-plane plugins](../design/en/cplane-plugin.md)
- [Go control-plane plugin SDK](../../sdk/go/cplane/README.md)
- [Context route API](../../sdk/cplane-route-api.md)

### Kubernetes and interoperability

- [CNI plugin](../design/en/cni.md)
- [CNI plugin, L3 mode](../../examples/cni-l3/README.md)
- [CNI plugin, L2 mode](../../examples/cni-l2/README.md)
- [Using the interop labs](../../examples/interop-clab/README.md)
- [Two-site SRv6 L3VPN (Vinbero ⇄ FRR)](../../examples/interop-clab/scenarios/l3vpn-2site/README.md)

</div>
