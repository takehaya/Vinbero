# end-ua (uA / NEXT-C-SID)

*(日本語: [README.ja.md](./README.ja.md))*

Exercises uA, the NEXT-C-SID flavor of End.X (RFC 9800), with the F3216 SID structure: a 32-bit locator block (`fd00:aaaa`) and 16-bit uSIDs. uA consumes node and function together, 32 bits per execution, and forwards over a configured adjacency instead of running a FIB lookup on the shifted DA. router2's uA is served first by the Linux kernel's seg6local next-csid flavor and then by Vinbero XDP, comparing reachability on the same topology.

See [`docs/design/en/usid.md`](../../docs/design/en/usid.md) for the design.

## Topology

```mermaid
graph LR
    host1 --- router1
    router1 --- router2
    router2 --- router3
    router3 --- host2
```

- router1 pushes the forward container with Linux seg6 encap and terminates the return direction on `fd00:aaaa:b001:d001::/128` via End.DX4.
- router2 is the uA. It holds one `/64` per adjacency: `fd00:aaaa:b002:a003::/64` forwards to router3 and `fd00:aaaa:b002:a001::/64` forwards to router1. Phase 1 serves them from Linux native next-csid, and Phase 2 serves them from Vinbero `END_UA`.
- router3 pushes the return container with Linux seg6 encap and terminates the forward direction on `fd00:aaaa:b003:d004::/128` via End.DX4.

The forward container is `fd00:aaaa:b002:a003:b003:d004::`, and the return container is `fd00:aaaa:b002:a001:b001:d001::`.

## The Linux side

Linux seg6local consumes `nflen` bits per execution, `lblen` is the locator block it keeps without shifting, and the SID prefix is `lblen + nflen` bits wide. Because uA consumes node and function together, its F3216 shape is `lblen 32 nflen 32`, giving a `/64` prefix. Using `nflen 16` matches the uN shape and leaves the function C-SID in the DA.

## Requirements

- Linux kernel 6.6 or later with seg6local End.X next-csid flavor support
- iproute2 6.0 or later

## Usage

```bash
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

## What is verified

1. Both directions ping through the Linux native next-csid flavor.
2. The native local routes are removed, Vinbero registers `END_UA` on the same two `/64` prefixes, and both directions ping again.

router2 has no route to either terminal SID, so a uA that ignored its configured nexthop and looked up the shifted DA in the FIB could not forward at all. Phase 2 passing therefore proves that uA uses its adjacency.

When the FIB returns `NO_NEIGH` for the adjacency, uA hands the packet to the TC program, which transmits it out of the adjacency with `bpf_redirect_neigh` so the kernel resolves the neighbour. The packet is never routed by the DA. Phase 2 flushes router2's neighbour table before sending traffic, so the first packets exercise that path.

## Constraints

- The uA nexthop must be an IPv6 address. The FIB lookup context is the ingress ifindex, matching classic End.X.
- The trigger prefix is a `/64` and the function C-SID cannot be 0. Every address inside the prefix except the uA SID itself is treated as a container.
