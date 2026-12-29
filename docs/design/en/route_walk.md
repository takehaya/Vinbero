# Connect sites with BGP

A host in Tokyo, `10.1.0.10`, sends a packet to a host in Osaka, `10.2.0.10`. How does Vinbero in Tokyo know which SID to use for Osaka?

In the [two-site L3VPN lab](../../../examples/interop-clab/scenarios/l3vpn-2site/README.md), Osaka runs FRRouting (FRR). Route information travels from Osaka to Tokyo. Packets using that route travel from Tokyo to Osaka.

```mermaid
flowchart LR
    T["Tokyo<br/>Vinbero"]
    O["Osaka<br/>FRR"]
    O -->|"Advertise 10.2.0.0/24 and SID via BGP"| T
    T -->|"Carry packets for 10.2.0.10 over IPv6"| O
```

## Receive the route from Osaka

FRR in Osaka advertises customer network `10.2.0.0/24` as a VPNv4 route over BGP. It includes SID information for the action that extracts the IPv4 packet and consults the customer routing table at egress.

In Tokyo, `vinberod` reconstructs the SID `fd00:200:0:1::`. In this lab, FRR moves part of the SID into the VPN label, so the advertised address `fd00:200::` alone cannot identify the action. The [decoder](../../../pkg/bgp/gobgp/decode.go) takes the bits from the label and puts them back into the SID.

## Check the Tokyo forwarding table

The Tokyo router in this lab has no per-tenant import configuration, so the route goes into the global VRF. Run the following command inside the Tokyo router container. The lab image provides `vbctl` as an alias for `vinbero`.

```bash
vbctl headend-v4 list --vrf global
```

| Column | Expected value | Meaning |
|---|---|---|
| TRIGGER PREFIX | `10.2.0.0/24` | Destinations that use this route |
| SEGMENTS | `fd00:200:0:1::` | SID for the egress action in Osaka |

## Deliver the packet to Osaka

The inner destination `10.2.0.10` matches the prefix, so the XDP program in Tokyo sets the outer IPv6 destination to the Osaka SID. The intermediate router forwards on the outer destination. In Osaka, `End.DT4` extracts the IPv4 packet and uses the routing table of `vrf-cust` to deliver it to the host.

The reply to a `ping` also needs a route back to `10.1.0.0/24` in Tokyo. The [lab test](../../../examples/interop-clab/scenarios/l3vpn-2site/test.sh) checks the forwarding table in Tokyo, the routing table in Osaka and connectivity in both directions. If the BGP session is up but the ping fails, follow this order to check for a missing route in either direction.

To separate customers, match the VRF that imports the route to the VRF that receives traffic from the customer host. See [SRv6 over BGP](srv6_bgp.md) for route selection and [VRF objects](vrf.md) for ingress classification.

See [Trace a missing ping reply](diagnose_walk.md) for commands to check both directions.
