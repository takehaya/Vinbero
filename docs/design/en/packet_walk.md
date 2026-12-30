# Follow a packet

In the [IPv4 forwarding lab](../../../examples/headend-v4/README.md), a `ping` from host1 to host2 crosses three routers. Because this lab script also verifies interoperability with another implementation, router1 runs Vinbero at ingress while router2 at transit and router3 at egress use the Linux kernel's `seg6local` implementation. Vinbero itself implements `H.Encaps`, `End`, `End.DX4`, and `End.DT4` in XDP, so all three routers can also run Vinbero.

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

On router1, Vinbero's ingress XDP program inspects the packet's VRF and IPv4 destination and runs a longest-prefix match in `headend_v4_map`. When the destination matches `172.0.2.0/24`, XDP decrements the inner IPv4 TTL by one, pushes the outer IPv6 header and SRH, resolves the next hop with `bpf_fib_lookup`, and forwards the packet with `XDP_REDIRECT`.

The CLI equivalent of the entry installed on router1 by [test.sh](../../../examples/headend-v4/test.sh) looks like this. To try it manually, start `vinberod` in the lab network namespace and run the command from `examples/headend-v4`. If you run `test.sh` directly, the script installs the entry for you and no manual command is needed.

```bash
sudo ip netns exec hv4-router1 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  hv4 create --trigger-prefix 172.0.2.0/24 --src-addr fc00:1::1 \
  --segments fc00:2::1,fc00:3::3
```

List the SIDs in traversal order in `--segments`. The first SID, `fc00:2::1`, selects `End` at transit to advance to the next SID. The last SID, `fc00:3::3`, selects `End.DX4` at egress to recover the original IPv4 packet.

## How transit changes the destination

The Segment Routing Header (SRH) is an IPv6 extension header that carries a list of SIDs and a Segments Left counter tracking how many hops remain. Inside the SRH, SIDs are stored in reverse traversal order.

| Position in SRH | SID | Role |
|---|---|---|
| Segment List[1] | `fc00:2::1` | First destination (router2) |
| Segment List[0] | `fc00:3::3` | Last destination (router3) |

When router1 transmits the packet, the outer IPv6 destination is `fc00:2::1` and Segments Left is 1. When router2 receives it, router2 decrements Segments Left to 0, overwrites the outer IPv6 destination with `fc00:3::3` from Segment List[0], and forwards the packet to the next hop. If router2 also runs Vinbero, XDP looks up `End` in `sid_function_map`, rewrites the outer destination the same way, and sends the packet out with `XDP_REDIRECT`. By the time the packet reaches router3, Segments Left is 0 and no further SID remains.

## Forwarding beyond the exit

router3 processes `fc00:3::3` as `End.DX4` and strips the outer IPv6 header and SRH. Because [setup.sh](../../../examples/headend-v4/setup.sh) configures `172.0.2.1` as the `End.DX4` next hop in this lab, the decapsulated IPv4 packet goes straight to the directly attached host2. A separate return path from router3 back to router1 carries the ICMP Echo Reply.

When multiple networks or customers sit behind the exit router, use `End.DT4` instead of `End.DX4`. With `End.DT4` configured in Vinbero, XDP decapsulates the packet and runs `bpf_fib_lookup` in the Linux VRF device bound to the SID so each customer follows its own routing table. [Connect sites with BGP](route_walk.md) shows how to learn the destination network and `End.DT4` SID from a peer over BGP.

Calculate the outer header overhead for this path in [SRH and path MTU](lab_mtu.md).
