# MAC learning in L2VPN

<nav class="lab-nav" aria-label="Forwarding labs">

[VRF](lab_vrf.md) **MAC** [ECMP](lab_ecmp.md) [MTU](lab_mtu.md) [uSID](lab_usid.md) [Quiz](lab_review.md)

</nav>

Send a frame from A in Tokyo to B in Osaka, reply from B to A, then send from A to B again. Watch Fukuoka on the first and third transmissions.

<div data-lab="mac">Enable JavaScript to use the simulation. A worked example follows.</div>

## How the reply changes forwarding

Each provider edge router (PE) has one directly connected host. Its **forwarding database (FDB)** maps MAC addresses to local ports or remote PEs. A PE learns from the **source** of a frame and looks up the **destination** to forward it.

1. **A to B**. Tokyo has no entry for B and sends a copy to both Osaka and Fukuoka. Both learn that A is in Tokyo.
2. **B to A**. Osaka knows where A is and sends only to Tokyo. Tokyo learns that B is in Osaka from the reply.
3. **A to B**. Tokyo sends only to Osaka. Fukuoka has received no frame from B, so its FDB still lacks an entry for B.

## Reusing MAC addresses in another LAN

Switch to BD 200. The same MAC addresses start with empty tables because each FDB lookup also uses a bridge domain (BD) ID. Switch back to BD 100 to see the earlier entries. Broadcasts reach both peers in the selected BD regardless of learned destinations.

The model includes both remote PEs in each flood set and assumes that each outer source identifies the correct peer. It omits aging, EVPN prepopulation and flood exclusions.
See the [End.DT2 lab](../../../examples/end-dt2/README.md), [replication modes](bum_mode.md) and [source learning and destination lookup](../../../src/dispatch/l2_headend.c).
