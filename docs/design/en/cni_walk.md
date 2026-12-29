# Connect Kubernetes pods with Vinbero

Suppose `pod1` and `pod2` run on different nodes and need a network dedicated to their tenant.
In Kubernetes, Multus gives each pod a second interface, `net1`, alongside the usual cluster interface.
The Vinbero CNI plugin configures this additional connection.

## Route by IP or share a LAN

Choose L3 if you only need to reach pods on other nodes by IP address.
Choose L2 to put the pods on the same LAN when ARP broadcasts also need to cross nodes.

| Decision | L3 (default) | L2 |
|---|---|---|
| CNI `mode` | `l3` | `l2` |
| Host attachment | Tenant routing table (VRF) | Preconfigured bridge domain (BD) |
| IPv4 address on the pod | A single host, `/32` | Keeps the subnet prefix length |
| Advertisement to other nodes | Pod `/32` over VPNv4 | Pod MAC address over EVPN |
| Default veth MTU | 1436 bytes | 1422 bytes |

The defaults assume a 1500-byte MTU between nodes and one SID in a full SRH.
L2 reserves another 14 bytes for the inner Ethernet header.
To check the default L3 calculation, set the SID count to 1 in [SRH and path MTU](lab_mtu.md).

## Who does what at pod creation

The operator specifies the attachment and mode in a NetworkAttachmentDefinition.
For example, the pod annotation `k8s.v1.cni.cncf.io/networks: tenant-a` tells Multus to call the Vinbero CNI plugin using that definition.

```mermaid
flowchart TD
    M["Multus"] -->|"ADD"| C["Vinbero CNI plugin"]
    C -->|"Request an IPv4 address"| I["IPAM plugin"]
    C -->|"Create a virtual cable"| V["veth connecting pod net1 to the host"]
    C -->|"Request attachment over RPC"| D["vinberod on the same node"]
    D -->|"Advertise routes over BGP"| P["Remote node"]
```

The diagram assumes IPv6 routing and BGP between nodes are already configured.
In both modes, IPAM must return one IPv4 address.
L2 can carry IPv6 frames, but an IPv6 address from IPAM causes attachment to fail.

## How L3 distinguishes two tenants using the same destination

The [L3 lab](../../../examples/cni-l3/README.md) uses Linux network namespaces to represent two routers (PE1 and PE2) and their pods.
On PE2, `pod2` and `pod2x` share an IPv4 address but belong to `tenant-a` and `tenant-b`, respectively.

The [attachment code](../../../pkg/cni/wiring.go) joins the host veth to the VRF and enables forwarding on it before adding a static `/32` route to the pod.
With the [PE2 configuration](../../../examples/cni-l3/vinbero_pe2.yaml), the daemon advertises this route with a different SID for each VRF.

When `pod1` on PE1 sends a packet over `net1`, XDP selects `tenant-a` from the ingress veth and uses the SID for the `/32` in that VRF as the outer IPv6 destination.
On PE2, End.DT4 extracts the IPv4 packet and looks up the destination in the `tenant-a` routing table to reach `pod2`.
The [lab test](../../../examples/cni-l3/test.sh) checks that a reply comes back and that `pod2x` receives no request.

## How L2 reaches a pod before it sends a frame

In the [L2 lab](../../../examples/cni-l2/README.md), both nodes share `10.200.0.0/16`, with separate address allocation ranges per node.
The [PE1 configuration](../../../examples/cni-l2/vinbero_pe1.yaml) declares `br-l2` and BD 100.

Before bringing up the pod interface, the [L2 attachment code](../../../pkg/cni/wiring_l2.go) installs the pod MAC address as a static entry in the bridge forwarding database (FDB).
With this configuration, `vinberod` advertises the entry as an EVPN type 2 route.
PE2 can therefore learn where to send frames for that MAC address before the pod on PE1 sends its first frame.
Compare the timing with the [MAC learning lab](lab_mac.md).

Pods in the same BD share a LAN. NetworkPolicy for the primary cluster network does not apply to `net1`.
See [CNI plugin design and deployment](cni.md) for node preparation and tenant configuration.
