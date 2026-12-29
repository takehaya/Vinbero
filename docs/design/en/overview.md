# How Vinbero works

Suppose two offices, in Tokyo and Osaka, use IPv4 locally and an IPv6 network connects them. The Tokyo router can wrap an IPv4 packet in an IPv6 packet and the Osaka router can unwrap it. Both hosts keep using IPv4.

**Segment Routing over IPv6 (SRv6)** uses an IPv6 address to identify an action at a waypoint. This address is a **segment identifier (SID)**. For example, the Osaka router can assign a SID to the action “unwrap the packet and look up its destination in customer A’s routing table.” The Tokyo router puts that SID in the outer IPv6 destination field.

## Choosing routes and forwarding packets

Vinbero implements SRv6 on Linux. The **control plane** responds to route changes. The **data plane** processes each packet as it arrives.

<div class="planes">
<div><b>Control plane</b><span>CLI / BGP</span><span>vinberod</span></div>
<div><b>Forwarding state</b><span>eBPF maps</span><span>Linux routes</span></div>
<div><b>Data plane</b><span>XDP / TC</span><span>Linux kernel</span></div>
</div>

The `vinbero` CLI sends configuration to the `vinberod` daemon. The daemon can also exchange routes with peers through its embedded GoBGP instance. In either case, `vinberod` can write a mapping from destination networks to SIDs into a table shared with the kernel, an **eBPF map**.

When a packet arrives, **XDP** runs an eBPF program early in the Linux receive path. The program reads the map to select the outer SID. It uses the Linux routing table to find the next hop toward that SID. Each packet can take this path without consulting `vinberod`.

## Lookups at ingress and egress

| Location | Lookup key | Result |
|---|---|---|
| Tokyo ingress (headend) | Incoming routing context and IPv4 destination | Which Osaka SID to use |
| IPv6 router between sites | Outer IPv6 destination | Next hop |
| Osaka egress (endpoint) | Locally assigned SID | Action to execute |

A **VRF** gives each customer a separate routing table. At egress, `End.DT4` looks up the inner IPv4 destination in the VRF associated with the SID. Two customers can use the same IPv4 addresses if their SIDs select different VRFs.

## IP packets and Ethernet frames

The example above carries IP packets over an **L3VPN**. An **L2VPN** joins sites into a single LAN by carrying entire Ethernet frames. For a shared LAN, Vinbero looks up destination MAC addresses within a bridge domain. When it must replicate a frame to multiple destinations, as with a broadcast, Vinbero can run an eBPF program at the Linux **Traffic Control (TC)** hook.

[Follow a packet](packet_walk.md) adds one waypoint and shows where the IPv6 destination changes.
For the Tokyo and Osaka route exchange, see [Connect sites with BGP](route_walk.md). For lookup order, see [Forwarding tables](forwarding_model.md). For frame replication, see [BUM replication modes](bum_mode.md).
