# GTP-U Drop-In mode

*(日本語: [README.ja.md](./README.ja.md))*

Demo environment for the RFC 9433 Drop-In mode, which introduces SRv6 into an
existing GTP-U deployment with minimal change.

## Overview

Vinbero's End.M.GTP6.D.Di is a SID-triggered endpoint for GTP-U carried
inside an SRv6 packet. In Drop-In mode it:

- does not decrement SL or update the DA
- passes the packet to the kernel's SRv6 stack with `XDP_PASS`, without
  rewriting a single byte

Rewriting only the nexthdr while the GTP-U bytes stay in place would produce
an inconsistent packet, so Vinbero deliberately hands it over untouched. That
keeps the existing GTP-U forwarding infrastructure essentially as-is while
integrating it with an SRv6 domain.

## Topology

```mermaid
graph LR
    gNB[gNB<br/>GTP-U/IPv6] -->|SRv6+GTP-U| router1[router1 / Vinbero XDP<br/>fc00:1::1<br/>End.M.GTP6.D.Di]
    router1 -->|SRv6 via kernel| router2[router2<br/>fc00:2::1<br/>End]
```

## Quick start

```bash
sudo ./setup.sh
sudo ./test.sh
sudo ./teardown.sh
```

## How it behaves

1. The packet arrives as `[IPv6][SRH(nexthdr=UDP)][UDP:2152][GTP-U][Inner IP]`.
2. Vinbero XDP verifies that the SRH fits the packet and that SL is 1 or more.
3. The packet is handed to the kernel with `XDP_PASS`, leaving SL, DA, and
   `nexthdr` unchanged.
4. The kernel SRv6 stack handles the rest of the processing. It does so only
   because `fc00:1::1` is an address of router1 and `seg6_enabled` is set.
   If the kernel would instead forward the packet towards another node,
   Vinbero drops it as `SEGMENTS_LEFT_DROP`, because the packet would come
   back with the same destination.

Because nothing is converted, `test.sh` checks the per-slot invocation counter
(`vinbero stats slot show`) to confirm that the Di program actually ran for
those packets. The client binary in the netns examples is `vinbero`. There is
no `out/bin/vbctl`; `vbctl` is a symlink inside the interop-clab Docker image.
