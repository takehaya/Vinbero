# Shifting uSIDs

<nav class="lab-nav" aria-label="Forwarding labs">

[VRF](lab_vrf.md) [MAC](lab_mac.md) [ECMP](lab_ecmp.md) [MTU](lab_mtu.md) **uSID** [GTP-U](lab_gtp.md)

</nav>

The eight cells below show the IPv6 destination in 16-bit words. Click `Apply uN` to keep the first 32 bits and shift the remaining words one position to the left. Changing the number of waypoints starts over.

<div data-lab="usid">Enable JavaScript to use the simulation. A worked example follows.</div>

## Advancing 16 bits at a time

This F3216 format uses 32 bits for a shared block and 16 bits for each short identifier. With one waypoint, the outer IPv6 destination starts at `fd00:aaaa:b002:b003:d004::`.

| Field | Value | Action |
|---|---|---|
| Shared block | `fd00:aaaa` | Keep unchanged in transit |
| Waypoint | `b002` | Consume 16 bits with uN |
| Exit and function | `b003:d004` | Select End.DT4 at egress |

The waypoint matches `fd00:aaaa:b002::/48` and runs uN. It shifts the remaining words left and fills the last word with zeros. The new destination is `fd00:aaaa:b003:d004::`.

## Why the exit uses a /128

Suppose the exit has uN on `fd00:aaaa:b003::/48` and End.DT4 on `fd00:aaaa:b003:d004::/128`. Both match the last destination. The /128 wins by longest prefix match, so the exit extracts the IPv4 packet and stops shifting.

This teaching example combines the shift from the [uN lab](../../../examples/end-un/README.md) with the exit from the [uDT4 lab](../../../examples/end-udt4/README.md). The [implementation](../../../src/endpoint/srv6_endpoint_usid.h) and [uSID design](usid.md) cover other widths and the case where no identifier follows.
