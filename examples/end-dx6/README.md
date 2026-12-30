# SRv6 End.DX6 Playground

*(日本語: [README.ja.md](./README.ja.md))*

Demo environment for SRv6 End.DX6 (decapsulation with IPv6 cross-connect) on
Vinbero XDP.

## Topology

```mermaid
graph LR
    host1[host1<br/>2001:1::1] -->|IPv6| router1[router1<br/>2001:1::2<br/>fc00:1::1<br/>H.Encaps]
    router1 -->|SRv6| router2[router2<br/>fc00:12::2<br/>End]
    router2 -->|SRv6| router3[router3 / Vinbero XDP<br/>2001:2::2<br/>SID: fc00:3::3<br/>End.DX6]
    router3 -->|IPv6| host2[host2<br/>2001:2::1]
```

Packet walk from host1 to host2:

1. host1 pings `2001:2::1` over IPv6.
2. router1 runs Linux native H.Encaps:
   - The IPv6 packet is encapsulated in an outer IPv6 + SRH header as IPv6-in-IPv6.
   - Outer DA is `fc00:2::1` (the first segment), and the segment list is `[fc00:2::1, fc00:3::3]`.
3. router2 runs End on `fc00:2::1`, decrementing SL and forwarding to the next segment.
4. router3 (Vinbero XDP) runs End.DX6 on `fc00:3::3`:
   - Strips the outer IPv6 + SRH headers.
   - Forwards the inner IPv6 packet via a FIB lookup. Because the SID has no `--nexthop`, it uses the FIB; when `--nexthop` is set, it sends the packet to that adjacency.
5. host2 receives the ping.

## Quick start

```bash
sudo ./setup.sh    # build the environment
sudo ./test.sh     # run the tests
sudo ./teardown.sh # clean up
```

## Running it by hand

### 1. Build the environment and start Vinbero

```bash
sudo ./setup.sh

# Remove the Linux native End.DX6 route on router3
sudo ip netns exec dx6-router3 ip -6 route del local fc00:3::3/128 2>/dev/null

# Start Vinbero
sudo ip netns exec dx6-router3 ../../out/bin/vinberod -c vinbero_router3.yaml
```

### 2. Register the SidFunction (End.DX6) entry

```bash
sudo ip netns exec dx6-router3 ../../out/bin/vinbero -s http://127.0.0.1:8082 sid create --trigger-prefix fc00:3::3/128 --action END_DX6
```

### 3. Test

```bash
sudo ip netns exec dx6-host1 ping6 -c 3 2001:2::1
```

#### Packet capture

```bash
# SRv6 packets between router2 and router3
sudo ip netns exec dx6-router3 tcpdump -i dx6-rt3rt2 -n ip6

# Decapsulated IPv6 packets between router3 and host2
sudo ip netns exec dx6-router3 tcpdump -i dx6-rt3h2 -n ip6
```

### 4. Clean up

```bash
sudo ./teardown.sh
```
