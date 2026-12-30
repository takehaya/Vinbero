# Connect sites with BGP

When a host in Tokyo (`10.1.0.10`) sends packets to a host in Osaka (`10.2.0.10`), Vinbero in Tokyo does not need a manual SID entry for every destination. It learns the needed SID from Osaka over BGP. In the [two-site L3VPN lab](../../../examples/interop-clab/scenarios/l3vpn-2site/README.md), Tokyo runs Vinbero, Osaka runs FRRouting (FRR), and the two routers exchange VPNv4 routes over iBGP.

Route information for the customer network and its SID flows from Osaka to Tokyo. Encapsulated packets using that route flow from Tokyo to Osaka.

```mermaid
flowchart LR
    T["Tokyo<br/>Vinbero"]
    O["Osaka<br/>FRR"]
    O -->|"Advertise 10.2.0.0/24 and SID via BGP"| T
    T -->|"Carry packets for 10.2.0.10 over IPv6"| O
```

## Receive the route from Osaka

To receive BGP routes in Tokyo, start `vinberod` with `--bgp-enabled`. Under `bgp.global` in `vinbero.yml`, set the local AS number, `router_id` as the BGP Identifier, `source_locator` as the encapsulation source address, and `next_hop`. Also configure the local SRv6 locator under `bgp.locators` and the remote peer with `vpnv4` enabled under `bgp.peers`. To isolate multiple customers, bind each VRF to its Route Targets (RTs) using `vinbero vrf-bgp bind` or `bgp.vrf_bindings`.

FRR in Osaka advertises customer network `10.2.0.0/24` as a VPNv4 route with `End.DT4` SID information so the egress router decapsulates the IPv4 packet and looks up the customer routing table. FRR may use RFC 9252 transposition to place the function bits of the SID into the MPLS label field. Even then, the [decoder](../../../pkg/bgp/gobgp/decode.go) in Tokyo's `vinberod` reconstructs the full 128-bit SID `fd00:200:0:1::` before importing the route.

## Check the Tokyo forwarding table

Because Tokyo has no tenant-specific RT binding in this lab, the received VPNv4 route goes into the default `global` VRF. Inside the Tokyo router container, run the following command to inspect the entry installed in the XDP forwarding table. The lab container image provides `vbctl` as an alias for the `vinbero` CLI.

```bash
vbctl headend-v4 list --vrf global
```

| Column | Expected value | Meaning |
|---|---|---|
| TRIGGER PREFIX | `10.2.0.0/24` | Destination range encapsulated by this entry |
| SEGMENTS | `fd00:200:0:1::` | `End.DT4` SID executed at egress in Osaka |

To advertise local routes to peers automatically, set `bgp.global.auto_advertise: true` and configure `redistribute` and export RTs on the VRF binding. With those settings in place, `vinberod` allocates and registers an `End.DT4` SID from the locator automatically and advertises routes in the VRF as VPNv4.

## Deliver the packet to Osaka

Because the inner destination `10.2.0.10` matches `10.2.0.0/24`, the XDP program in Tokyo encapsulates the packet with Osaka's SID `fd00:200:0:1::` as the outer IPv6 destination. Intermediate core routers act as standard IPv6 routers and forward on that outer address toward Osaka. FRR in Osaka runs `End.DT4` to decapsulate the original IPv4 packet, looks up `10.2.0.10` in the `vrf-cust` routing table, and delivers it to the host.

A `ping` reply also requires a reverse route to `10.1.0.0/24` in Tokyo and Tokyo's `End.DT4` SID. The [lab test](../../../examples/interop-clab/scenarios/l3vpn-2site/test.sh) checks the forwarding table in Tokyo, the routing table in Osaka, and bidirectional reachability in that order. If the BGP session is established but traffic fails, checking in the same order isolates whether the forward or return path is missing a route.

To isolate multiple customers by VRF, align the VRF that imports BGP routes with the ingress VRF that classifies packets from customer hosts. See [SRv6 over BGP](srv6_bgp.md) for route import details and [VRF objects](vrf.md) for mapping ingress interfaces to VRFs. For step-by-step forward and return path checks, see [Trace a missing ping reply](diagnose_walk.md).
