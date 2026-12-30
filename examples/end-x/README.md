# SRv6 End.X Playground

*(日本語: [README.ja.md](./README.ja.md))*

Demo environment for SRv6 End.X (endpoint with L3 cross-connect) on Vinbero
XDP.

End.X performs the usual SRH processing (updating DA and decrementing SL), then
looks up a configured next hop with `bpf_fib_lookup` instead of looking up the
updated DA. A link-local next hop with an egress interface skips the lookup and
sends via `tc` `bpf_redirect_neigh`. While a global next hop's neighbour is
unresolved, classic End.X hands the packet to the kernel, which routes by the
updated DA without resolving the next hop; see
[forwarding_model.md](../../docs/design/en/forwarding_model.md#forwarding-to-an-adjacency).

## Topology

```mermaid
graph LR
    host1[host1<br/>172.0.1.1] -->|IPv4| router1[router1<br/>fc00:1::1<br/>End.DX4 / H.Encaps]
    router1 -->|SRv6| router2[router2 / Vinbero XDP<br/>fc00:2::1, fc00:2::2<br/>End.X]
    router2 -->|SRv6| router3[router3<br/>fc00:3::3<br/>End.DX4]
    router3 -->|IPv4| host2[host2<br/>172.0.2.1]
```

Packet walk from host1 to host2:

1. host1 pings `172.0.2.1` over IPv4.
2. router1 runs Linux native H.Encaps with the segment list `[fc00:2::1, fc00:3::3]`.
3. router2 (Vinbero XDP) runs End.X on `fc00:2::1`:
   - SRH processing updates the DA to `fc00:3::3` and decrements SL.
   - `bpf_fib_lookup` looks up the configured next hop `fc00:23::1` (router3
     on the rt2-rt3 link) instead of the updated DA, and redirects there.
4. router3 runs End.DX4 on `fc00:3::3` and forwards the inner IPv4 packet to host2.
5. The return direction is symmetric: End.X on `fc00:2::2` forwards to next hop
   `fc00:12::1` (router1).

## Quick start

```bash
sudo ./setup.sh    # build the environment
sudo ./test.sh     # run the tests (Linux native, then Vinbero XDP)
sudo ./teardown.sh # clean up
```

`test.sh` first checks connectivity through Linux native End.X, then removes
the native routes and repeats the check against Vinbero XDP.

## Running it by hand

### 1. Build the environment and start Vinbero

```bash
sudo ./setup.sh

# Remove the Linux native End.X routes on router2
sudo ip netns exec end-x-router2 ip -6 route del local fc00:2::1/128 2>/dev/null
sudo ip netns exec end-x-router2 ip -6 route del local fc00:2::2/128 2>/dev/null

# vinberod stays in the foreground, so background it or use another terminal
sudo ip netns exec end-x-router2 ../../out/bin/vinberod -c vinbero_router2.yaml &
```

### 2. Register the SidFunction (End.X) entries

`--nexthop` names the forwarding target.

```bash
# Forward: fc00:2::1 -> nexthop fc00:23::1 (router3)
sudo ip netns exec end-x-router2 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  sid create --trigger-prefix fc00:2::1/128 --action END_X --nexthop fc00:23::1
# Return: fc00:2::2 -> nexthop fc00:12::1 (router1)
sudo ip netns exec end-x-router2 ../../out/bin/vinbero -s http://127.0.0.1:8082 \
  sid create --trigger-prefix fc00:2::2/128 --action END_X --nexthop fc00:12::1
```

### 3. Test

`setup.sh` does not resolve NDP on router2. In `test.sh`, phase 1's Linux
native End.X pings populate the neighbour table first. When running by hand,
resolve both next hops after starting `vinberod` so XDP redirects directly
instead of falling back to kernel DA routing:

```bash
sudo ip netns exec end-x-router2 ping6 -c 1 fc00:23::1
sudo ip netns exec end-x-router2 ping6 -c 1 fc00:12::1
sudo ip netns exec end-x-host1 ping -c 3 172.0.2.1
```

### 4. Clean up

```bash
sudo ./teardown.sh
```
