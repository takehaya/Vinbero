# Follow a packet

In the [IPv4 forwarding lab](../../../examples/headend-v4/README.md), a `ping` from host1 to host2 crosses three routers. Vinbero handles ingress on router1. The native Linux SRv6 implementation handles router2 and router3.

Select a hop to see the packet after processing at that hop. The IPv6 and IPv4 fields show the respective destination addresses.

<div class="walk" role="group" aria-label="Packet at each hop">
<img src="../../../design/packet-path.svg" alt="Path from host1 to host2. Routers 1 to 3 carry the packet over IPv6 with an SRH." width="900" height="190">
<label id="host1"><input type="radio" name="hop"><b>host1</b>Send</label>
<div class="snapshot">
<strong>host1 · Send over IPv4</strong>
<div class="packet">
<span class="inner">IPv4<small>172.0.2.1</small></span>
<span>ICMP<small>Echo Request</small></span>
</div>
<p>host1 sends a ping to host2. The only destination address is the IPv4 address of host2.</p>
</div>
<label id="router1"><input type="radio" name="hop" checked><b>router1</b>Ingress</label>
<div class="snapshot">
<strong>router1 · H.Encaps</strong>
<div class="packet">
<span class="outer">IPv6<small>fc00:2::1</small></span>
<span class="srh">SRH<small>Segments Left = 1</small></span>
<span class="inner">IPv4<small>172.0.2.1</small></span>
<span>ICMP<small>Echo Request</small></span>
</div>
<p>Vinbero matches the destination and adds an IPv6 header and an SRH. The first destination is the SID on router2.</p>
</div>
<label id="router2"><input type="radio" name="hop"><b>router2</b>Transit</label>
<div class="snapshot">
<strong>router2 · End</strong>
<div class="packet">
<span class="outer">IPv6<small>fc00:3::3</small></span>
<span class="srh">SRH<small>Segments Left = 0</small></span>
<span class="inner">IPv4<small>172.0.2.1</small></span>
<span>ICMP<small>Echo Request</small></span>
</div>
<p>router2 decrements Segments Left and writes the SID of router3 into the outer destination. The inner destination stays the same.</p>
</div>
<label id="router3"><input type="radio" name="hop"><b>router3</b>Egress</label>
<div class="snapshot">
<strong>router3 · End.DX4</strong>
<div class="packet">
<span class="inner">IPv4<small>172.0.2.1</small></span>
<span>ICMP<small>Echo Request</small></span>
</div>
<p>router3 removes the outer IPv6 header and SRH. It sends the IPv4 packet to the configured next hop, host2.</p>
</div>
<label id="host2"><input type="radio" name="hop"><b>host2</b>Receive</label>
<div class="snapshot">
<strong>host2 · Receive over IPv4</strong>
<div class="packet">
<span class="inner">IPv4<small>172.0.2.1</small></span>
<span>ICMP<small>Echo Request</small></span>
</div>
<p>host2 receives an ICMP Echo Request addressed to itself. The waypoint SIDs are no longer visible.</p>
</div>
</div>

## Two SIDs at ingress

router1 applies `H.Encaps` when the destination matches `172.0.2.0/24`. This is the CLI equivalent of the entry installed by [test.sh](../../../examples/headend-v4/test.sh). To try it manually, run the command from `examples/headend-v4` with `vinberod` running in the lab network namespace. If you use `test.sh`, the script installs the entry for you.

```bash
sudo ip netns exec hv4-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  hv4 create --trigger-prefix 172.0.2.0/24 --src-addr fc00:1::1 \
  --segments fc00:2::1,fc00:3::3
```

List the SIDs in traversal order in `--segments`. The first SID, `fc00:2::1`, selects `End` to advance to the next SID. The last SID, `fc00:3::3`, selects `End.DX4` to recover the IPv4 packet at egress.

## How transit changes the destination

The **Segment Routing Header (SRH)** is an IPv6 extension header. It carries a list of SIDs and a **Segments Left** field that helps select the next SID. In this example, the SRH stores the SIDs in reverse traversal order.

| Position in SRH | SID | Role |
|---|---|---|
| Segment List[1] | `fc00:2::1` | First destination (router2) |
| Segment List[0] | `fc00:3::3` | Last destination (router3) |

Segments Left is 1 when router1 sends the packet. router2 decrements it to 0, then copies the SID at index 0 into the outer IPv6 destination. No further SID remains when router3 receives the packet.

## Forwarding beyond the exit

The next hop for `End.DX4` is `172.0.2.1`, configured by [setup.sh](../../../examples/headend-v4/setup.sh). That is host2, directly connected to the exit router. The lab configures a separate return path from router3 to router1 for the reply.

When multiple hosts sit beyond the exit, `End.DT4` can look up the inner destination in a VRF to choose a next hop. [Connect sites with BGP](route_walk.md) shows how to learn the destination network and SID from a peer.

Calculate the overhead for this path in [SRH and path MTU](lab_mtu.md).
