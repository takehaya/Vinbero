# VRFs and longest match

<nav class="lab-nav" aria-label="Forwarding labs">

**VRF** [MAC](lab_mac.md) [ECMP](lab_ecmp.md) [MTU](lab_mtu.md) [uSID](lab_usid.md) [GTP-U](lab_gtp.md)

</nav>

Even with the same destination `10.2.0.10`, the ingress VRF changes which SID the packet uses. Keep the destination at `10.2.0.10` and switch the VRF from blue to green. The highlighted row shows the selected route.

<div data-lab="vrf">Enable JavaScript to use the simulation. A worked example follows.</div>

## Why the VRF comes first

Two customers both use `10.2.0.0/16`. Suppose the ingress port and VLAN identify their traffic as blue or green. Within that VRF, XDP picks the route with the most matching leading bits. This is longest prefix match (LPM).

| Action | Matching prefixes | Selected SID |
|---|---|---|
| Send to `10.2.0.10` in blue | /16 and /24 | `fd00:100::2` |
| Disable the /24 in blue | /16 | `fd00:100::1` |
| Switch to green | /16 in green | `fd00:200::1` |

## When no route matches

Select `10.9.0.10` in blue. The result is `XDP_PASS`. The global /8 covers this address but belongs to another VRF. Change the ingress VRF to global and the /8 matches the same packet.

After `XDP_PASS`, Linux continues processing. Its configuration determines which routing table applies and whether delivery succeeds. The example covers remote IPv4 unicast and omits local prefix precedence and SR Policy.

On a running system, use `vinbero hv4 list --all-vrfs` to compare routes. See [VRF configuration](vrf.md) and the [IPv4 lookup implementation](../../../src/dispatch/srv6_dispatch.c).
