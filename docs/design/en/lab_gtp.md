# GTP-U and Args.Mob.Session

<nav class="lab-nav" aria-label="Forwarding labs">

[VRF](lab_vrf.md) [MAC](lab_mac.md) [ECMP](lab_ecmp.md) [MTU](lab_mtu.md) [uSID](lab_usid.md) **GTP-U**

</nav>

The eight cells below show a 128-bit SRv6 SID in 16-bit words and highlight where GTP-U arguments land. `H.M.GTP4.D` writes 9 bytes (IPv4 destination, QFI and RQI, TEID) starting at `args_offset`, while `H.M.GTP6.D` writes 5 bytes (QFI and RQI, TEID). Change the mode, QFI, RQI, and `args_offset` to compare the SID layout and bit positions.

<div data-lab="gtp">Enable JavaScript to use the simulation. A worked example follows.</div>

## Comparing 3GPP PSC and RFC 9433 bit layouts

This example uses `fc00:200:1::/48` (the first 6 bytes) as the base SID. In a GTP-U packet, the PDU Session Container (3GPP TS 38.415) places QFI in the low 6 bits (bits 5..0) and RQI in bit 6. Inside an SRv6 SID, `Args.Mob.Session` (RFC 9433 Section 6.1) shifts QFI into the high 6 bits (bits 7..2), places RQI in bit 1 and U=0 in bit 0, and appends the 4-byte TEID. `H.M.GTP4.D` places the 4-byte IPv4 destination ahead of those 5 bytes, for 9 bytes in total.

The table below uses base SID `fc00:200:1::/48`, TEID `0x12345678`, and IPv4 destination `192.0.2.10` for `H.M.GTP4.D`.

| Mode | QFI / RQI | `args_offset` | PSC / Args | Resulting SID | Downlink GTP-U |
|---|---|---|---|---|---|
| `H.M.GTP4.D` | 9 / 0 | 6 | `0x09` / `0x24` | `fc00:200:1:c000:20a:2412:3456:7800` | 16 B (PSC) |
| `H.M.GTP4.D` | 9 / 1 | 7 | `0x49` / `0x26` | `fc00:200:1:c0:2:a26:1234:5678` | 16 B (PSC) |
| `H.M.GTP6.D` | 9 / 0 | 6 | `0x09` / `0x24` | `fc00:200:1:2412:3456:7800::` | 16 B (PSC) |
| `H.M.GTP6.D` | 0 / 0 | 8 | `0x00` / `0x00` | `fc00:200:1:0:12:3456:7800:0` | 8 B (no PSC) |
| `H.M.GTP4.D` | 9 / 0 | 8 | - | `GTP_DROP` (`STATS_GTP_DROP`) | Drop |

## The args_offset limit and downlink GTP-U size

Because the arguments must fit within the 16-byte IPv6 address, `args_offset` is capped at 7 for `H.M.GTP4.D` (7 + 9 = 16) and at 11 for `H.M.GTP6.D` (11 + 5 = 16). Any larger offset drops the packet and increments `STATS_GTP_DROP` instead of folding the arguments over the locator. At egress, `End.M.GTP4.E` and `End.M.GTP6.E` decode QFI and RQI from the SID and re-encode them into the 3GPP PSC layout. When both QFI and RQI are 0, egress omits the optional header and PDU Session Container, emitting an 8-byte GTP-U header instead of 16 bytes.

See [Mobile user plane](mobile_user_plane.md) for the overall design, and the [GTP-U/IPv4 lab](../../../examples/gtp4-encap/README.md) and [GTP-U/IPv6 lab](../../../examples/gtp6-encap/README.md) for live topologies. The bit encodings and header builder live in the [GTP-U helpers](../../../src/core/srv6_gtp.h), and headend bounds checks and writes live in the [GTP4 headend](../../../src/headend/srv6_gtp_headend.h) and [GTP6 headend](../../../src/headend/srv6_gtp6_headend.h).
