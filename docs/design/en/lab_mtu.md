# SRH and path MTU

<nav class="lab-nav" aria-label="Forwarding labs">

[VRF](lab_vrf.md) [MAC](lab_mac.md) [ECMP](lab_ecmp.md) **MTU** [uSID](lab_usid.md) [Quiz](lab_review.md)

</nav>

Compare two SIDs on a path with an MTU of 1500 bytes and an inner IPv4 packet of 1430 bytes. The right edge of each bar marks the MTU. Include the IP header in the inner packet size.

<div data-lab="mtu">Enable JavaScript to use the simulation. A worked example follows.</div>

## A two-SID path

The **path MTU** limits an IP packet to the smallest link MTU along the path. Full `H.Encaps` adds 40 bytes for IPv6, 8 for the fixed part of the SRH and 16 per SID. Two SIDs add 80 bytes, taking a 1430-byte packet to 1510 bytes, 10 over the limit.

With `H.Encaps.Red`, the first SID already appears in the outer IPv6 destination, so the SRH omits it. This saves 16 bytes on the same path and brings the total to 1494 bytes.

| SID count | H.Encaps overhead | H.Encaps.Red overhead |
|---|---|---|
| 1 | 64 B | 40 B |
| 2 | 80 B | 64 B |
| 3 | 96 B | 80 B |

## A single SID

Set the SID count to 1. The reduced list is now empty and the SRH disappears entirely, saving 24 bytes compared with full encapsulation. An inner packet of 1460 bytes now fits a 1500-byte path exactly.

This calculation covers L3 encapsulation in Vinbero. It excludes Ethernet headers, additional TLVs and other tunnels. An overrun compares sizes only. It does not predict packet drops or ICMP handling on a live system. See the [header construction code](../../../src/headend/srv6_encaps.h) and [packet walkthrough](packet_walk.md).
