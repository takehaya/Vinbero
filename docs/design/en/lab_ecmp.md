# ECMP path selection

<nav class="lab-nav" aria-label="Forwarding labs">

[VRF](lab_vrf.md) [MAC](lab_mac.md) **ECMP** [MTU](lab_mtu.md) [uSID](lab_usid.md) [GTP-U](lab_gtp.md)

</nav>

Distribute flows across three paths from Tokyo to Osaka. Change the source port from 49152 to 49153, then mark path B down. The outlined cell shows the flow hash modulo the sum of eligible weights.

<div data-lab="ecmp">Enable JavaScript to use the simulation. A worked example follows.</div>

## Selecting a path per flow

The packet travels from `10.1.0.10` to UDP port 443 at `10.2.0.10`. The source and destination IP addresses, both ports, and the protocol determine the flow hash. With weights of 2 for A and 1 each for B and C, remainders 0 and 1 pick A, 2 picks B, and 3 picks C.

Source port 49153 gives a hash of `3259526458`. The remainder modulo 4 is 2, selecting B. Removing B reduces the total weight to 3. The same hash modulo 3 is 1, selecting A. Even flows on healthy paths can move when the candidate set changes.

## Standby paths and loss of all paths

Select `C as backup`. C remains unused while A or B is up. Mark both down to select C. Mark C down as well and the default policy puts all paths back into the candidate set. Sending traffic to a path marked down does not guarantee delivery.

A control-plane plugin can also create a group that drops packets when every path is down. Here the parent entry has no fallback SID. The lab limits weights to 1–8 and models unfragmented IPv4 on a little-endian host.
See [path selection code](../../../src/core/srv6_ecmp.h), [monitoring and failover](ecmp.md), and the [ECMP lab](../../../examples/headend-ecmp/README.md).
