# Mobile User Plane (RFC 9433 GTP-U and BGP MUP SAFI 85)

## Overview and end-to-end data flow

This document is the design and operations guide for Vinbero's SRv6 Mobile User Plane (RFC 9433) data plane and its BGP MUP SAFI 85 (`draft-mpmz-bess-mup-safi` / `draft-ietf-bess-mup-safi-01`, Architecture Type 1: 3GPP-5G) control plane.

On the 5G access interface (N3), traffic between a gNB and a UPF rides over GTP-U over UDP/IP. Vinbero translates between GTP-U tunnels and SRv6 at the access edge so the core stays a pure IPv6/SRv6 fabric with no per-UE tunnel state on intermediate routers. The data plane runs in eBPF XDP (handing off only unresolved egress neighbours to TC), while session route distribution and SID resolution run in the in-process GoBGP v4 speaker or in the control-plane plugin (`mupcontroller`).

### Architecture roles

An SRv6 MUP deployment divides responsibilities across three node roles.

| Node role | Responsibility | Advertised BGP MUP routes | Consumed BGP MUP routes |
|---|---|---|---|
| MUP Controller (MUP-C) | Distributes UE session state learned from the mobile control plane over BGP SAFI 85 (forwards no data) | `T1ST`, `T2ST` (normally without a SID) | None |
| MUP Gateway (MUP-GW) | Faces gNBs over N3 GTP-U; runs downlink `End.M.GTP4.E` / `End.M.GTP6.E` and uplink `H.M.GTP4.D_TEID` / `H.M.GTP6.D_TEID` | `ISD` (with interwork SID) | `T2ST`, `DSD` |
| MUP Provider Edge (MUP-PE) | Faces the data network (N6); runs uplink `End.DT4` / `End.DT6` / `End.DT46` and downlink `H.Encaps` | `DSD` (with direct SID) | `T1ST`, `ISD` (and `T2ST` when embedding GTP4 downlink sources) |

Because MUP-C advertises session state only and MUP-GW and MUP-PE resolve SRv6 SIDs from each other's discovery routes (`ISD` and `DSD`), MUP-C does not need to know any edge node's SRv6 locators.

### Uplink and downlink packet flow

The following diagram shows the GTP-U/IPv4 uplink and downlink data paths alongside BGP MUP SAFI 85 signaling.

```mermaid
flowchart LR
    GNB["gNB<br/>N3 GTP-U/IPv4"]
    GW["MUP-GW<br/>Uplink: H.M.GTP4.D / H.M.GTP4.D_TEID<br/>Downlink: End.M.GTP4.E"]
    PE["MUP-PE<br/>Uplink: End.DT4<br/>Downlink: H.Encaps"]
    DN["DN<br/>N6 IPv4/IPv6"]
    MC["MUP-C<br/>iBGP SAFI 85"]

    GNB -->|"Uplink: GTP-U/IPv4 (TEID, QFI)"| GW
    GW -->|"Uplink: SRv6 (direct SID or Args.Mob.Session)"| PE
    PE -->|"Uplink: inner IP"| DN

    DN -->|"Downlink: UE-bound IP"| PE
    PE -->|"Downlink: SRv6 (interwork SID + Args.Mob.Session)"| GW
    GW -->|"Downlink: GTP-U/IPv4 (gNB, TEID, QFI)"| GNB

    MC -.->|"T2ST"| GW
    MC -.->|"T1ST / T2ST"| PE
    GW -.->|"ISD"| PE
    PE -.->|"DSD"| GW
```

Packets are transformed in each direction as follows.

1. Uplink (`gNB -> MUP-GW -> MUP-PE -> DN`): the gNB sends GTP-U/IPv4 (UDP port 2152) toward the N3 endpoint. In static prefix mode, MUP-GW runs `H.M.GTP4.D` and embeds `Args.Mob.Session` into the last SID; in BGP MUP mode, MUP-GW enters the `H.M.GTP4.D_TEID` gate and looks up the per-session direct SID (`End.DT4`) in `mup_uplink_v4_map`. MUP-GW strips outer IPv4, UDP, and GTP-U, encapsulates in SRv6, and sends the packet to MUP-PE, where `End.DT4` decapsulates it into the DN VRF.
2. Downlink (`DN -> MUP-PE -> MUP-GW -> gNB`): when the DN sends a packet to a UE prefix, MUP-PE applies `H.Encaps` toward the interwork SID composed from `T1ST` and `ISD` with `Args.Mob.Session` embedded. On MUP-GW, `End.M.GTP4.E` decodes the gNB IPv4 destination, QFI, RQI, and TEID from the outer IPv6 destination address (DA), strips SRv6, builds outer IPv4, UDP, and GTP-U headers, and forwards the packet to the gNB.

## Args.Mob.Session wire layout and GTP-U header mechanics

Translation between RFC 9433 Section 6 `Args.Mob.Session` and 3GPP GTP-U headers shares an identical byte and bit layout between the C data plane (`src/core/srv6_gtp.h`) and the Go control plane (`pkg/bpf/gtp_args.go`).

### GTP4 9-byte and GTP6 5-byte argument layouts

An SRv6 SID takes the form `LOC:FUNCT:[IPv4 DA]:Args.Mob.Session`, with the argument block starting at `args_offset` bytes from byte 0 of the 128-bit SID.

| Profile | Argument size | Wire layout (relative to `args_offset`) | BPF bounds | Create-time API validation |
|---|---|---|---|---|
| GTP4 (`H.M.GTP4.D` / `End.M.GTP4.E`) | 9 bytes (72 bits) | `[0..3]` IPv4 DA (4 B), `[4]` `QFI(6)\|R(1)\|U(1)` (1 B), `[5..8]` TEID (4 B, big-endian) | `0..7` (`> 7` drops as `STATS_GTP_DROP`) | Writer `H.M.GTP4.D` requires `1..7`. Reader `End.M.GTP4.E` takes `0..7` and requires `trigger_prefix` length `<= args_offset * 8` |
| GTP6 (`H.M.GTP6.D` / `End.M.GTP6.D` / `End.M.GTP6.E`) | 5 bytes (40 bits) | `[0]` `QFI(6)\|R(1)\|U(1)` (1 B), `[1..4]` TEID (4 B, big-endian). Does not carry the gNB IPv6 address | `0..11` (`> 11` drops as `STATS_GTP_DROP`) | Writers `H.M.GTP6.D` and `End.M.GTP6.D` require `1..11`. Reader `End.M.GTP6.E` takes `0..11` and requires `trigger_prefix` length `<= args_offset * 8`. `End.M.GTP6.D.Di` takes `0..11` (`0` allowed because it is unread) |

The BPF data plane never masks an out-of-range `args_offset` (`> 7` for GTP4 or `> 11` for GTP6); it drops the packet and increments `STATS_GTP_DROP`. On the control-plane side, `requireGtpArgsOffset` (`pkg/server/sid_function.go`) rejects `args_offset == 0` for writing behaviors (`H.M.GTP4.D`, `H.M.GTP6.D`, `End.M.GTP6.D`) because writing at byte 0 would overwrite the destination SID's locator. For reading behaviors (`End.M.GTP4.E`, `End.M.GTP6.E`), `gtpArgsOffset` requires the `trigger_prefix` length to be at most `args_offset * 8` bits so the LPM prefix never overlaps the argument bytes (for example, `/56` or shorter for GTP4 with `args_offset = 7`, and `/64` or shorter for GTP6 with `args_offset = 8`).

The byte offsets for typical GTP4 (48-bit locator + 8-bit function, `args_offset = 7`, `/56`) and GTP6 (64-bit locator:function, `args_offset = 8`, `/64`) layouts are shown below.

| SID byte position | GTP4 (`args_offset = 7`) | GTP6 (`args_offset = 8`) |
|---|---|---|
| byte `0..6` | `LOC:FUNCT` (56 bits) | First 56 bits of `LOC:FUNCT` |
| byte `7` | gNB IPv4 DA byte 0 | Final 8 bits of `LOC:FUNCT` |
| byte `8` | gNB IPv4 DA byte 1 | `QFI(6)\|R(1)\|U(1)` (1 B) |
| byte `9..10` | gNB IPv4 DA bytes 2..3 | Upper 2 bytes of TEID |
| byte `11` | `QFI(6)\|R(1)\|U(1)` (1 B) | TEID byte 2 |
| byte `12` | TEID byte 0 | Lowest TEID byte 3 |
| byte `13..15` | TEID bytes 1..3 | Unused (zero-filled) |

With a multi-segment SRH, `H.M.GTP4.D`, `H.M.GTP6.D`, and `End.M.GTP6.D` always write `Args.Mob.Session` into the last SID (`SRH[0]`). They also write it into the outer IPv6 DA only when the outer DA is that last SID (`num_segments == 1` on headends, `new_sl == 0` on `End.M.GTP6.D`), leaving transit SIDs unchanged. On the F-TEID uplink behaviors (`H.M.GTP4.D_TEID`, `H.M.GTP6.D_TEID`), an entry in `mup_uplink_v4_map` or `mup_uplink_v6_map` with `args_offset == MUP_ARGS_OFFSET_NONE` (`0xFF`) skips argument patching so plain direct SIDs (`End.DT4` / `End.DT6`) stay intact.

### 3GPP TS 38.415 PSC QFI byte vs RFC 9433 Args.Mob.Session QFI byte

The QFI octet inside the 3GPP GTP-U PDU Session Container (PSC) extension header uses a different bit layout from the QFI octet inside the SRv6 `Args.Mob.Session`. Sharing one bit encoding between them breaks cross-vendor interoperability, so `src/core/srv6_gtp.h` defines separate macros for each.

| Specification and field | bit 7 (MSB) | bit 6 | bits 5..2 | bit 1 | bit 0 (LSB) | C macro / expression |
|---|---|---|---|---|---|---|
| 3GPP TS 38.415 PSC (`struct pdu_session_container.qfi_flags`) | `PPP` (0) | `RQI` (1 bit) | `QFI` upper 4 bits | `QFI` bit 1 | `QFI` bit 0 | `ENCODE_PSC_QFI_RQI(qfi, rqi)` = `((qfi) & 0x3F) \| (((rqi) & 0x01) << 6)` |
| RFC 9433 Section 6.1 `Args.Mob.Session` (1 B in SID) | `QFI` bit 5 | `QFI` bit 4 | `QFI` bits 3..0 | `R` / `RQI` (1 bit) | `U` (always 0) | `ENCODE_QFI_RQI(qfi, rqi)` = `(((qfi) & 0x3F) << 2) \| (((rqi) & 0x01) << 1)` |

On ingress, `gtpu_parse` extracts `qfi = psc->qfi_flags & 0x3F` and `rqi = (psc->qfi_flags >> 6) & 0x01` from the 3GPP PSC byte, then shifts them into the high 6 bits via `ENCODE_QFI_RQI(qfi, rqi)` when writing `Args.Mob.Session`. On egress, `End.M.GTP4.E` and `End.M.GTP6.E` decode `DECODE_QFI(flags) = ((flags) >> 2) & 0x3F` and `DECODE_RQI(flags) = ((flags) >> 1) & 0x01` from the SID DA and rebuild the wire PSC byte with `ENCODE_PSC_QFI_RQI(qfi, rqi)`. In Go, `ComposeGTP4ArgsSID` and `ComposeGTP6ArgsSID` (`pkg/bpf/gtp_args.go`) use the identical `((qfi & 0x3F) << 2) | ((rqi & 0x01) << 1)` formula.

### GTP-U parsing and header reconstruction

`gtpu_parse` (`src/core/srv6_gtp.h`) validates and parses an incoming GTP-U packet in these steps.

1. Verify UDP destination port `2152` (`GTPU_PORT`).
2. Verify the mandatory 8-byte GTP-U header (`struct gtpu_hdr`): `flags & 0xF0 == 0x30` (Version=1, PT=1) and `type == 0xFF` (G-PDU).
3. If any of `E` (`0x04`), `S` (`0x02`), or `PN` (`0x01`) is set in `flags`, read the 4-byte optional header (`struct gtpu_opt_hdr`) and add 4 to `hdr_total_len`.
4. If `E` is set, handle the first extension header only. When `opt->next_ext == 0x85` (`GTPU_EXT_PDU_SESSION`), parse `struct pdu_session_container` (minimum 4 bytes, actual length `psc->length * 4` bytes; `length == 0` fails) and extract QFI and RQI. Any other nonzero extension type is skipped by `ext_len * 4` bytes with QFI and RQI left at 0.
5. Inspect the first nibble after the GTP-U headers via `detect_inner_proto`: nibble `4` selects `IPPROTO_IPIP`, nibble `6` selects `IPPROTO_IPV6`, and any other value drops as `STATS_GTP_DROP`.

When `End.M.GTP4.E` and `End.M.GTP6.E` rebuild the GTP-U tunnel, `gtpu_build_headers` chooses between two header lengths based on QFI and RQI.

| Condition | GTP-U header size | `gtph->flags` | `gtph->length` | Extension header contents | IPv4 outer overhead | IPv6 outer overhead |
|---|---|---|---|---|---|---|
| `QFI == 0 && RQI == 0` (4G/LTE or no QoS flow) | 8 bytes (`GTPU_ENCAP_HDR_NO_PSC`) | `0x30` (`E=0`) | `payload_len` | None | 36 bytes (IPv4 20 + UDP 8 + GTP-U 8) | 56 bytes (IPv6 40 + UDP 8 + GTP-U 8) |
| `QFI > 0 \|\| RQI > 0` (5G PDU Session) | 16 bytes (`GTPU_ENCAP_HDR_WITH_PSC`) | `0x34` (`E=1`) | `8 + payload_len` | Optional header 4 B (`seq_num=0`, `npdu_num=0`, `next_ext=0x85`) + PSC 4 B (`length=1`, `pdu_type_flags=0x00`, `qfi_flags=ENCODE_PSC_QFI_RQI(qfi, rqi)`, `next_ext_type=0x00`) | 44 bytes (`GTP4E_OVERHEAD_WITH_PSC`) | 64 bytes (`GTP6E_OVERHEAD_MAX`) |

The rebuilt UDP header uses port `2152` for both source and destination and sets checksum `0`. `End.M.GTP4.E` builds a 20-byte IPv4 header with `DF` (`0x4000`), `ttl = 64`, `protocol = IPPROTO_UDP`, and an inline-computed header checksum. `End.M.GTP6.E` builds an IPv6 header with `hop_limit = 64` and `nexthdr = IPPROTO_UDP` and emits UDP checksum `0` to avoid summing the entire inner payload. RFC 6935 and RFC 6936 allow zero UDP checksums for IPv6 tunnels, so the receiving gNB or UPF must accept them; a plain Linux UDP socket drops them unless `UDP_NO_CHECK6_RX` is enabled.

### Mixing TEID into outer IPv6 flow label for ECMP entropy

Because N3 GTP-U commonly fixes both source and destination UDP ports to `2152`, every UE session between one gNB and one UPF shares the exact same outer 5-tuple. Without additional entropy, every session hashes onto a single underlay ECMP path.

Vinbero's GTP headends (`gtp4_d_build_srv6`, `gtp6_d_build_srv6_policy`) and the no-SRH `End.M.GTP6.D` path (`process_end_m_gtp6_d_nosrh`) mix the TEID into the outer IPv6 flow label (`src/core/srv6_ecmp.h`):

1. The headend dispatcher hashes the outer incoming header via `ecmp_flow_hash_v4` or `ecmp_flow_hash_v6` (Jenkins hash with fixed seed `ECMP_JHASH_SEED = 0x76696e62`) and stores the result in `tailcall_ctx.flow_hash`. Because endpoint dispatch does not pre-hash, `process_end_m_gtp6_d_nosrh` calls `ecmp_flow_hash_v6` directly.
2. `headend_ctx_flow_label(teid)` mixes the 32-bit `teid` into `hash` via `ecmp_jhash_3words(hash, teid, 0, ECMP_JHASH_SEED)` whenever both `hash` and `teid` are nonzero.
3. `ecmp_flow_label(hash)` folds the 32-bit value into a 20-bit RFC 6437 flow label via `(hash ^ (hash >> 20)) & 0xFFFFF` (rounding a zero fold to 1 when `hash != 0`).

This gives distinct UE sessions between the same gNB and UPF distinct outer flow labels so core routers can spread them across ECMP links.

## Data-plane behaviors and BPF maps

### Complete behavior matrix

Vinbero implements eight GTP-U / SRv6 behaviors. Slot numbers match the enum definitions in `src/core/srv6.h`.

| Behavior | Tail-call array / slot | Lookup maps | Input format | Output format | `Args.Mob.Session` handling | No-SRH (reduced / raw GTP) |
|---|---|---|---|---|---|---|
| `H.M.GTP4.D` | `headend_v4_progs` / 4 | `headend_v4_map` | Unfragmented GTP-U/IPv4 | SRv6 (IPv6 + SRH + inner IP) | Writes 9 B into `SRH[0]` (and DA if 1 SID) | Converts raw GTP-U/IPv4 |
| `H.M.GTP4.D_TEID` | `headend_v4_progs` / 8 | `headend_v4_map` (gate) + `mup_uplink_v4_map` | Unfragmented GTP-U/IPv4 | SRv6 (IPv6 + SRH + inner IP) | Writes 9 B only if `args_offset != 0xFF`; T2ST direct SID sets `0xFF` to skip | Converts raw GTP-U/IPv4 |
| `H.M.GTP6.D` | `headend_v6_progs` / 9 | `headend_v6_map` | Raw GTP-U/IPv6 (`nexthdr=UDP`) | SRv6 (IPv6 + SRH + inner IP) | Writes 5 B into `SRH[0]` (and DA if 1 SID) | Converts raw GTP-U/IPv6 |
| `H.M.GTP6.D_TEID` | `headend_v6_progs` / 10 | `headend_v6_map` (gate) + `mup_uplink_v6_map` | Raw GTP-U/IPv6 (`nexthdr=UDP`) | SRv6 (IPv6 + SRH + inner IP) | Writes 5 B only if `args_offset != 0xFF`; T2ST direct SID sets `0xFF` to skip | Converts raw GTP-U/IPv6 |
| `End.M.GTP6.D` | `sid_endpoint_progs` / 18 | `sid_function_map` + `sid_aux_map.gtp6d` + `scratch_map` | GTP-U/IPv6 inside SRv6 (`SL > 0`), or raw GTP-U/IPv6 to SID | SRv6 (advance SRH + strip GTP, or encap into SR Policy B) | Writes 5 B into `SRH[0]` (and DA if last SID) | Converts into bound SR Policy B when `--segments` and `--src-addr` are set (RFC 9433 §6.3) |
| `End.M.GTP6.D.Di` | `sid_endpoint_progs` / 19 | `sid_function_map` | GTP-U/IPv6 inside SRv6 (`SL > 0`) | Unmodified `XDP_PASS` to kernel SRv6 stack | Not read or written | Unsupported (`endpoint_not_decapsulated`) |
| `End.M.GTP4.E` | `sid_endpoint_progs` / 21 | `sid_function_map` + `sid_aux_map.gtp4e` | SRv6 (`SL == 0` or no SRH) | GTP-U/IPv4 | Decodes 9 B from DA; IPv4 SA static or extracted from outer IPv6 SA | Supported (RFC 8986 §4.1.1 reduced encap) |
| `End.M.GTP6.E` | `sid_endpoint_progs` / 20 | `sid_function_map` + `sid_aux_map.gtp6e` | SRv6 (`SL == 1`, `SL == 0`, or no SRH) | GTP-U/IPv6 (UDP checksum 0) | Decodes 5 B from DA; gNB dst is `SRH[0]` for `SL == 1`, `aux.dst_addr` for `SL == 0` / no SRH | Supported (RFC 8986 §4.1.1 reduced encap) |

### Headend behaviors (H.M.GTP4.D, H.M.GTP4.D_TEID, H.M.GTP6.D, H.M.GTP6.D_TEID)

The four GTP headend behaviors (`src/headend/srv6_gtp_headend.h`, `src/headend/srv6_gtp6_headend.h`, `src/headend/tailcall_headend.c`) share these mechanisms.

- Single `bpf_xdp_adjust_head` header swap: the adjustment delta is `strip_len + (l3_offset - ETH_HLEN) - add_len`, reclaiming any ingress VLAN tags while replacing outer IP + UDP + GTP-U with outer IPv6 + SRH in one step.
- Preserved inner TTL and Hop Limit: unlike `H.Encaps` and `H.Insert` (which run through `DEFINE_HEADEND_SPENDING` in `tailcall_headend.c`), the GTP headends leave the inner packet's TTL and Hop Limit untouched.
- Safe fragment bypass: `gtp4_d_parse` returns `XDP_PASS` immediately whenever `iph->frag_off & bpf_htons(0x3FFF)` is nonzero (More Fragments or nonzero Fragment Offset). The first fragment lacks the full inner packet, and subsequent fragments begin with UE-controlled inner payload bytes that could forge a UDP/GTP-U TEID. Over IPv6, fragmented packets carry a Fragment header (44), so `ip6h->nexthdr != IPPROTO_UDP` leaves them untouched as well.
- Precedence over `local_prefix_v{4,6}_map`: BGP-imported L3VPN and T1ST downlink entries set `HEADEND_FLAG_YIELDS_LOCAL` so exact-length local prefixes in `local_prefix_v{4,6}_map` win, whereas `H.M.GTP4.D_TEID` and `H.M.GTP6.D_TEID` gates leave that flag clear. A `/32` or `/128` gate on MUP-GW's own N3 interface address (such as `172.16.0.254/32`) therefore takes precedence over local delivery and intercepts GTP-U. Non-GTP-U packets (ICMP, BGP, SSH) return `XDP_PASS` from `gtp4_d_parse` / `gtp6_d_parse` and reach the kernel normally.
- Two-stage F-TEID lookup: after matching the `headend_v4_map` gate, `do_h_m_gtp4_d_teid` builds the 96-bit key `{prefixlen=96, instance=htonl(vrf_id), endpoint=iph->daddr, teid=htonl(gtp_info.teid)}` and looks up `mup_uplink_v4_map` (`do_h_m_gtp6_d_teid` uses a 192-bit key in `mup_uplink_v6_map`). A miss returns `XDP_PASS`; a hit calls the SRv6 builder with `patch_args = (session->args_offset != MUP_ARGS_OFFSET_NONE)`.

### Endpoint behaviors (End.M.GTP6.D, End.M.GTP6.D.Di, End.M.GTP4.E, End.M.GTP6.E)

The four endpoint behaviors (`src/endpoint/srv6_gtp_encap.h`, `src/endpoint/srv6_gtp_endpoint.h`, `src/endpoint/tailcall_endpoint.c`) operate as follows.

- `End.M.GTP6.D` (SRH-present path): strips UDP + GTP-U from the middle of an SRv6 packet (`srh->nexthdr == IPPROTO_UDP`, `SL > 0`). A packet with `SL > 0` that it does not convert (another payload, GTP-U other than a G-PDU, or an SRH that is too long) is dropped as `STATS_SEGMENTS_LEFT_DROP` only when it looks like a bounce (`srv6_fib_bounce_verdict`): the frame is untagged, and `bpf_fib_lookup` on the port returns the same port and the frame's two MAC addresses swapped. Everything else returns `XDP_PASS`, because a lookup on the port cannot tell where the packet ends. The kernel may own the SID in the VRF of a VLAN device or of a bridge above the port, or the next hop may be the node that owns it. A loop of tagged packets, or one through another interface, therefore lasts until the Hop Limit runs out. With `SL == 0`, `endpoint_not_decapsulated` drops an IPv4, IPv6 or Ethernet payload on the same condition (`STATS_DECAP_PROTO_DROP`) and returns `XDP_PASS` for the rest. To stay within the 512-byte BPF stack limit, it copies Ethernet plus up to two VLAN tags (`GTP6D_HEAD_LEN = 22` bytes) and IPv6 + SRH in 8-byte chunks (up to 25 chunks = 200 bytes) into the per-CPU `scratch_map` (`SCRATCH_BUF_SIZE = 224` bytes). Excluding the 40-byte IPv6 header, the maximum convertible SRH is 160 bytes (9 segments plus up to 8 bytes of TLVs); longer SRHs, including a full 10-segment list, are not converted. In the scratch buffer it decrements `SL` and `hop_limit`, sets `srh->nexthdr` to the inner protocol, updates DA to `SRH[new_sl]`, shrinks the packet head by `gtp_strip`, restores the outer headers, and writes the 5-byte `Args.Mob.Session` into `SRH[0]` (and into DA if `new_sl == 0`). If the next segment is a local SID on this node (such as `[End.M.GTP6.D, End.DT4]`), `endpoint_local_redispatch` executes it in the same pass; if FIB forwarding falls back to `XDP_PASS`, it restores `hop_limit++` because the kernel will decrement it.
- `End.M.GTP6.D` (no-SRH legacy gNB path, RFC 9433 §6.3): passing `--segments` and `--src-addr` to `vinbero sid create --action END_M_GTP6_D` binds SR Policy B in `sid_aux_map.gtp6d`. In `process_srv6_decap_nosrh`, `nosrh_gtp6_d_bound` dispatches packets with `nexthdr == IPPROTO_UDP`, UDP destination port `2152`, and `aux->gtp6d.num_segments != 0` to `process_end_m_gtp6_d_nosrh`, which calls `gtp6_d_build_srv6_policy` to encapsulate into policy B with the 5-byte `Args.Mob.Session` in `SRH[0]`.
- `End.M.GTP6.D.Di` (Drop-In mode): verifies `gtp6d_srh_fits_packet` (dropping malformed SRHs as `STATS_SRH_INVALID_DROP`), then hands a packet with `SL > 0` to the kernel SRv6 stack with `XDP_PASS`, without parsing the GTP-U header or modifying a single byte. Changing `srh->nexthdr` while leaving the GTP-U bytes in place would produce an inconsistent packet. The kernel processes the SRH only when the SID is an address of this node with `seg6_enabled`, or has a `seg6local` route. Otherwise it forwards the packet as plain IPv6. A payload other than UDP is dropped as `STATS_SEGMENTS_LEFT_DROP` when it would bounce, as at `End.M.GTP6.D`; UDP passes without a lookup. With `SL == 0`, `endpoint_not_decapsulated` applies. With `seg6_enabled` set globally and on the receiving interface, Linux can also decapsulate IPv4 or IPv6 sent to this local SID behind an SRH with `SL == 0` and route the inner packet using the receiving interface's table. Confirm execution via `vinbero stats slot show --type endpoint`.
- `End.M.GTP4.E`: accepts both SRH-present packets (`SL == 0` required; nonzero drops as `STATS_SRH_INVALID_DROP`) and no-SRH reduced encap (RFC 8986 §4.1.1). `gtp4e_parse_args` copies the 9 argument bytes at `aux->gtp4e.args_offset` (`0..7`) from the outer IPv6 DA onto the stack and decodes `gtp4_dst`, `qfi`, `rqi`, and `teid`. The outer IPv4 source is configured in one of two mutually exclusive ways: statically via `--gtp-v4-src-addr` (`aux->gtp4e.gtp_v4_src_addr`), or dynamically via `--gtp-v4-src-position` (`0..96` bits, `aux->gtp4e.v4src_from_outer == 1`, RFC 9433 §6.6), which copies the outer IPv6 SA into a 17-byte stack buffer (including a 1-byte verifier guard) and extracts 32 bits starting at `v4src_position`. After stripping outer IPv6 (+ SRH), it prepends IPv4 + UDP + GTP-U, queries `srv6_fib_lookup_v4_params`, and dispatches through `gtp_e_fib_action`.
- `End.M.GTP6.E`: accepts both SRH-present and no-SRH reduced encap and decodes the 5 argument bytes at `aux->gtp6e.args_offset` (`0..11`) from the DA. Acting as the RFC 9433 §6.5 penultimate SID (`SL == 1`), `gtp6e_dst_from_srh` reads the gNB IPv6 destination from `SRH[0]` (for both full and reduced SRHs), allowing one SID to serve any number of gNBs. As a Vinbero extension, `SL == 0` and no-SRH reduced encap are also accepted and send to `aux->gtp6e.dst_addr` (`--dst-addr`), which is the format Vinbero's single-SID T1ST downlink emits. Packets with `SL >= 2` drop as `STATS_SRH_INVALID_DROP`. The outer IPv6 source comes from `aux->gtp6e.src_addr` (`--src-addr`), and UDP checksum is `0`.

### Unresolved gNB neighbours and TC bpf_redirect_neigh handoff

`gtp_e_fib_action` (`src/endpoint/srv6_gtp_encap.h`) handles transmission after `End.M.GTP4.E` and `End.M.GTP6.E` build the outer GTP-U packet.

- `BPF_FIB_LKUP_RET_SUCCESS`: writes the resolved destination and source MAC addresses and forwards via `xdp_redirect_dev`.
- `BPF_FIB_LKUP_RET_BLACKHOLE` / `UNREACHABLE` / `PROHIBIT`: drops via `XDP_DROP`.
- `BPF_FIB_LKUP_RET_NO_NEIGH`: XDP cannot trigger ARP or NDP solicitation, and passing a newly encapsulated GTP-U/IPv4 packet directly to kernel forwarding on the ingress interface causes Linux to drop it as a martian packet because its source IPv4 is an address of this node. Instead, XDP writes a 32-byte `struct decap_meta` (`marker = 0x564E4448` `"VNDH"`, egress `ifindex`, next hop `nh`, `kind = DECAP_META_KIND_DECAP`) via `xdp_write_decap_meta(ctx, p, DECAP_META_KIND_DECAP, 0)`, increments `STATS_ENCAP_NO_NEIGH_PASS`, and returns `XDP_PASS` to the same port's TC ingress program (`vinbero_tc_ingress`, `src/l2vpn/tc_prog.c`), dropping as `STATS_GTP_DROP` if the NIC driver provides no metadata headroom. On TC ingress, `tc_read_decap_meta` reads the handoff, `tc_clear_decap_meta` zeros the marker so a redirected veth peer never re-triggers it, `tc_pop_neigh_vlan_tags` strips up to two offloaded or inline VLAN tags, `STATS_DECAP_TC_NEIGH` is incremented, and `bpf_redirect_neigh(dm.ifindex, &dm.nh, sizeof(dm.nh), 0)` resolves the gNB or gateway neighbour, queues the packet, and sends it once resolved.
- Any other return code (no route, local destination, forwarding disabled): keeps the received frame's MAC addresses saved by `gtp_e_save_macs` and passes the frame to the kernel with `XDP_PASS`.

```mermaid
sequenceDiagram
    participant XDP as XDP (End.M.GTP4.E / End.M.GTP6.E)
    participant FIB as bpf_fib_lookup
    participant TC as TC (vinbero_tc_ingress)
    participant GNB as gNB

    XDP->>FIB: Look up outer GTP-U IP route and neighbour
    FIB-->>XDP: BPF_FIB_LKUP_RET_NO_NEIGH (ifindex, nh)
    XDP->>TC: 32 B decap_meta (marker=VNDH) + XDP_PASS
    TC->>TC: Clear marker, pop VLAN tags, inc STATS_DECAP_TC_NEIGH
    TC->>GNB: bpf_redirect_neigh (resolve ARP/NDP and send)
```

### BPF maps and statistics counters

The GTP-U / MUP data plane relies on the following BPF maps (`src/core/xdp_map.h`, `pkg/bpf/bpf.go`).

| Map name | Type | Key | Value | Default capacity | Pinning and flags |
|---|---|---|---|---|---|
| `headend_v4_map` | `LPM_TRIE` | `struct headend_v4_key` (`prefixlen` 32..64, `vrf_id` 4 B, IPv4 4 B) | `struct headend_entry` (208 B) | 1024 | Pinned, `BPF_F_RDONLY_PROG` |
| `headend_v6_map` | `LPM_TRIE` | `struct headend_v6_key` (`prefixlen` 32..160, `vrf_id` 4 B, IPv6 16 B) | `struct headend_entry` (208 B) | 1024 | Pinned, `BPF_F_RDONLY_PROG` |
| `mup_uplink_v4_map` | `LPM_TRIE` | `struct mup_uplink_v4_key` (`prefixlen` 64..96, `instance` 4 B, `endpoint` 4 B, `teid` 4 B) | `struct headend_entry` (208 B) | 4096 | Pinned, `BPF_F_RDONLY_PROG` (paired with `mup_uplink_v4_owner_map`) |
| `mup_uplink_v6_map` | `LPM_TRIE` | `struct mup_uplink_v6_key` (`prefixlen` 160..192, `instance` 4 B, `endpoint` 16 B, `teid` 4 B) | `struct headend_entry` (208 B) | 4096 | Pinned, `BPF_F_RDONLY_PROG` (paired with `mup_uplink_v6_owner_map`) |
| `sid_function_map` | `LPM_TRIE` | `struct lpm_key_v6` (`prefixlen` 0..128, IPv6 16 B) | `struct sid_function_entry` (4 B) | 1024 | Pinned, `BPF_F_RDONLY_PROG` |
| `sid_aux_map` | `ARRAY` | `u32` (`aux_index`) | `struct sid_aux_entry` (256 B: `gtp4e`, `gtp6d`, `gtp6e`) | 512 | Pinned, `BPF_F_RDONLY_PROG` |
| `ingress_vrf_map` | `HASH` | `struct ingress_ac_key` (`ifindex`, `vlan_id`) | `u32` (`vrf_id`) | 4096 | Unpinned, `BPF_F_RDONLY_PROG` |
| `scratch_map` | `PERCPU_ARRAY` | `u32` (always 0) | `struct scratch_buf` (224 B) | 1 | Unpinned, used by `End.M.GTP6.D` |

Key statistics counters for troubleshooting (`src/core/xdp_stats.h`):

- `STATS_GTP_DROP` (index 40): drops from GTP-U / MUP validation failures (out-of-range `args_offset`, invalid inner IP nibble, a second extension header behind a PSC, or XDP metadata write failure).
- `STATS_SRH_INVALID_DROP` (index 32): drops when `SL != 0` on `End.M.GTP4.E`, `SL >= 2` on `End.M.GTP6.E`, or SRH bounds fail on `End.M.GTP6.D` / `End.M.GTP6.D.Di`.
- `STATS_SEGMENTS_LEFT_DROP` (index 50): drops of packets with `SL > 0` that `End.M.GTP6.D` / `End.M.GTP6.D.Di` do not convert and the kernel would send back where they came from.
- `STATS_HOP_LIMIT_DROP` (index 33): drops when outer IPv6 Hop Limit is 1 or less on the SRH-present `End.M.GTP6.D` path.
- `STATS_ENCAP_NO_NEIGH_PASS` (index 35) and `STATS_DECAP_TC_NEIGH` (index 24): packets handed from XDP (`End.M.GTP4.E` / `End.M.GTP6.E`) to TC `bpf_redirect_neigh` for unresolved gNB neighbours.
- Per-slot counters (`slot_stats_endpoint`, `slot_stats_headend_v4`, `slot_stats_headend_v6`): invocation counts per behavior, especially useful for verifying `End.M.GTP6.D.Di` (endpoint slot 19), which leaves packets untouched.

## BGP MUP (SAFI 85) control plane

For deeper BGP protocol details (multi-path selection, competing-RD standby ordering, and Graceful Restart / LLGR interaction), also see [srv6_bgp.md](srv6_bgp.md). This section focuses on MUP route types, CLI and RPC workflows, multi-VRF uplink scoping, and `mupcontroller` route composition.

### Route types and segment discovery resolution

Vinbero originates and consumes four MUP route types under AFI 1 / SAFI 85 (`mup_ipv4`) and AFI 2 / SAFI 85 (`mup_ipv6`), Architecture Type 1 (3GPP-5G) (`pkg/bgp/mup.go`, `pkg/bgp/gobgp/advertise_mup.go`, `pkg/bgp/gobgp/decode_mup.go`).

| Route type | Code | Direction and role | NLRI key | Prefix-SID endpoint behavior | MUP Extended Community (Direct Segment ID) | Consumer |
|---|---|---|---|---|---|---|
| `isd` (Interwork Segment Discovery) | 1 | Downlink interwork segment reachability | `{RD, prefix}` | `End.M.GTP4.E` (`0x0048`) or `End.M.GTP6.E` (`0x0047`) | None | MUP-PE |
| `dsd` (Direct Segment Discovery) | 2 | Uplink direct segment reachability | `{RD, address}` | `End.DT4` / `End.DT6` / `End.DT46` of the covering SID function (or its REPLACE-C-SID flavor on a REPLACE-C-SID locator) | Present (receives 2-octet AS `0x00`, IPv4 `0x01`, 4-octet AS `0x02`; advertises 2-octet AS) | MUP-GW |
| `t1st` (Type-1 Session Transformed) | 3 | Per-UE downlink session (UE prefix, exact TEID, QFI, gNB endpoint, optional Source) | `{RD, prefix}` (TEID not in key) | Usually omitted (if carrying a fallback SID, `End.M.GTP4.E` or `End.M.GTP6.E` by gNB family) | None | MUP-PE |
| `t2st` (Type-2 Session Transformed) | 4 | Aggregate uplink session (endpoint + variable-length TEID prefix, `teid_len` 0..32) | `{RD, endpoint, masked TEID, teid_len}` | Usually omitted (optional fallback SID) | Present (matched against DSD on sub-type + all 6 octets) | MUP-GW |

The built-in BGP MUP applier (`pkg/bgp/apply/mup.go`) resolves SIDs and installs data-plane state using these rules.

- Paired resolution and RT scoping: a `T1ST` resolves its interwork SID from the longest-matching `ISD` whose prefix contains its gNB endpoint, while a `T2ST` resolves its direct SID from the `DSD` carrying the matching Direct Segment Identifier (sub-type and 6 value octets). Resolution crosses per-advertiser RDs and is scoped strictly to routes whose RT lists intersect (same VPN). Arrival order does not matter: sessions arriving before discovery routes are deferred and installed once discovery arrives, and withdrawing discovery tears dependent sessions back down. When no discovery route matches, a session falls back to its own Prefix-SID if present.
- Malformed routes, tie-breaking, and table bounds: a `T1ST` with `TEID == 0` is treated as malformed and withdraws any prior `T1ST` from the same path for that `{RD, prefix}`. Up to 32 paths are tracked per MUP NLRI, preferring paths without `LLGR_STALE` and breaking ties deterministically by neighbor address and ADD-PATH path ID. Remote tables are capped at `1024` entries per discovery type (`maxMUPDiscoveryRoutes`) and `4096` entries per session type (`maxMUPSessions`).
- IPv4 and IPv6 share the limit for each route type. When a table that refused a new key frees a slot, Vinbero batches releases and replays the loc-rib for the families it refused. The wait starts at 10 seconds and doubles up to 5 minutes if the same table keeps refusing routes. It returns to 10 seconds when the routes fit. Reaching the 32-path limit on an existing key does not trigger this retry.
- Downlink `args_offset` derivation and automatic SID Structure tracking: when MUP-GW advertises an `ISD`, `isdSIDStructure` (`pkg/server/mup_isd_structure.go`) looks up the covering `End.M.GTP4.E` or `End.M.GTP6.E` SID function, computes Function length as `args_offset * 8 - (LBL + LNL)` and Argument length as 72 bits (GTP4) or 40 bits (GTP6), and attaches the resulting SID Structure Sub-Sub-TLV (for example, a `32/16/16/64` locator with `End.M.GTP4.E` at `args_offset = 7` advertises `32/16/8/72`). Whenever a SID function or locator changes, `FollowSidFunctions` re-advertises affected `ISD` and `DSD` routes. On MUP-PE, `mupDownlinkArgsLayout` (sharing `mup.ArgsOffset` from `sdk/go/cplane/mup/offset.go`) computes `(LBL + LNL + FL) / 8`, defaulting to `7` only when no SID Structure was signaled, and rejects structures with transposition, zero locator, zero function length, non-byte-aligned end, offset above 7 (GTP4) or 11 (GTP6), nonzero argument length shorter than required, or a mismatched endpoint behavior (other than `0` or Opaque `0xFFFF`).

### Local route management with vinbero mup and vrf-bgp

Local MUP routes are managed through `MupService` (`proto/vinbero/v1/mup.proto`) using `vinbero mup create`, `update`, `delete`, and `list`. The daemon must run with `--bgp-enabled`.

- Persistence and cross-service ownership: routes created with `vinbero mup` are persisted in the runtime state file and restored on restart. Omitting `--next-hop` defaults to `bgp.global.next_hop`, and `bgp.global.mup_max_routes` caps local route count (`0` = unlimited). The explicit `vinbero bgp advertise-mup` / `withdraw-mup` RPCs (`BgpRouteService`, where `--next-hop` is mandatory) use the same `BgpMupRoute` envelope, and both services reject cross-service mutations on keys owned by the other.
- Key semantics and deletion checks: a `T1ST` is keyed solely by `{RD, prefix}`, so advertising a new TEID for the same prefix replaces the route, and delete ignores `--teid`. `--rqi` is saved locally and returned by `mup list`, but is not advertised on the wire (the T1ST NLRI carries no RQI field, so receiving PEs compose arguments with RQI 0). A `T2ST` clears bits past `--teid-len` (`0..32`, default `32`); if `mup delete` finds no exact match, it checks whether the unmasked TEID matches a stored `T2ST` for the same RD and endpoint at another `teid_len` and returns an error naming that length.
- Automatic route-target tracking: omitting `--route-targets` on `vinbero mup create` binds the route to the export RTs of the unique VRF binding matching its `RD` for that family (`mup_ipv4` or `mup_ipv6`), automatically re-advertising whenever the binding changes (`mup list` sets `route_targets_derived`).
- RFC 9433 §6.6 GTP4 downlink source embedding (`--mup-gtp4-source-prefix`): configuring `--mup-gtp4-source-prefix` (an IPv6 prefix of `/96` or shorter) on the unique MUP-PE `vrf-bgp` binding whose `--rd` equals the session RD causes MUP-PE to embed the 32-bit UPF IPv4 anchor immediately after that prefix in the downlink outer IPv6 source. Anchor precedence is: (1) the `T1ST`'s own IPv4 global unicast `Source` address, (2) the IPv4 endpoint of the longest covering same-RD `T2ST` TEID prefix (looked up in the `mupRDIndex` binary prefix tree, preferring fresh over `LLGR_STALE` and lowest IPv4), or (3) fallback to the `bgp.global.source_locator` address. Zero or duplicate bindings for that RD silently disable embedding. On MUP-GW, pair this with `vinbero sid create --action END_M_GTP4_E --gtp-v4-src-position <prefix-len>` (`0..96`, mutually exclusive with static `--gtp-v4-src-addr`).

The following commands set up a bidirectional GTP4 deployment across MUP-GW, MUP-PE, and MUP-C using `vinbero`.

```bash
# MUP-GW: register locator, End.M.GTP4.E (RFC 9433 §6.6 bit position 64), and ISD
vinbero locator create --name LOC1 --prefix fd00:a::/48 \
  --block-len 32 --node-len 16 --function-len 16 --argument-len 64 --behavior classic
vinbero sid create --trigger-prefix fd00:a:0:100::/56 --action END_M_GTP4_E \
  --gtp-v4-src-position 64 --args-offset 7
vinbero mup create --route-type isd --rd 65100:11 --prefix 172.16.0.0/24 \
  --route-targets 100:2000 --sid fd00:a:0:100:: --next-hop 2001:db8:ff::a

# MUP-PE: register End.DT4, DN AC, VRF BGP binding (source embed), and DSD
vinbero locator create --name LOC1 --prefix fd00:d::/48 \
  --block-len 32 --node-len 16 --function-len 16 --argument-len 64 --behavior classic
vinbero sid create --trigger-prefix fd00:d:0:1::/128 --action END_DT4 --vrf-name vrf-cust
vinbero vrf ac-add --vrf vrf-cust --interface eth2
vinbero vrf-bgp bind --vrf vrf-cust --rd 65100:1 \
  --rt mup_ipv4:100:2000:import --rt mup_ipv4:100:6000:import \
  --mup-gtp4-source-prefix fd00:d::/64
vinbero mup create --route-type dsd --rd 65100:12 --address 10.0.0.2 \
  --segment-id2 1 --segment-id4 2 --route-targets 100:6000 \
  --sid fd00:d:0:1:: --next-hop 2001:db8:ff::d

# MUP-C: advertise SID-less T1ST (downlink) and T2ST (uplink)
vinbero mup create --route-type t1st --rd 65100:1 --prefix 10.1.0.1/32 \
  --teid 256 --qfi 9 --endpoint 172.16.0.1 \
  --route-targets 100:2000 --next-hop 2001:db8:ff::a
vinbero mup create --route-type t2st --rd 65100:1 --endpoint 172.16.0.254 \
  --teid 256 --teid-len 32 --segment-id2 1 --segment-id4 2 \
  --route-targets 100:6000 --next-hop 2001:db8:ff::d
```

### Multi-VRF uplink F-TEID scoping

When multiple mobile tenants or slices share one MUP-GW, their N3 endpoint addresses (such as `172.16.0.254`) and TEIDs (such as `256`) can overlap. Vinbero separates them cleanly by combining ingress access-circuit (AC) VRF classification with the `instance` key field in `mup_uplink_v4_map` and `mup_uplink_v6_map`, requiring no kernel VRF device on MUP-GW.

1. `vinbero vrf ac-add` maps each access `{interface, VLAN}` to a tenant VRF. Adding the first AC allocates a `vrf_id` (`1..N`; `0` is the global VRF) in `vrf.Manager` and enables the `ingress_vrf_map` front door.
2. At XDP entry, the front door resolves `{ifindex, vlan_id}` in `ingress_vrf_map` and stores `vrf_id` in `tailcall_ctx.vrf_id`.
3. Attaching a `mup_ipv4` or `mup_ipv6` import RT to the same VRF via `vinbero vrf-bgp bind` installs matching `T2ST` routes under `{vrf_id, endpoint, TEID-prefix}` in `mup_uplink_v4_map` (`prefixlen = 64 + teid_len`) or `mup_uplink_v6_map` (`prefixlen = 160 + teid_len`).
4. Each `H.M.GTP4.D_TEID` / `H.M.GTP6.D_TEID` gate is installed in `headend_v4_map` / `headend_v6_map` under `{vrf_id, endpoint/32 or /128}` and reference-counted per `{vrf_id, endpoint}`. If the ingress VRF lacks a gate or matching F-TEID, the packet passes with `XDP_PASS` without consulting any other VRF.
5. On MUP-PE, `T1ST` downlinks are likewise installed under `{vrf_id, UE prefix}` in the importing VRF.

As soon as any VRF binding declares `mup_ipv4` (or `mup_ipv6`) with either an import or export RT, the session import filter activates for that family and drops unmatched `T1ST` / `T2ST` paths unless `bgp.global.mup_default_allow: true` places them in global VRF 0. `ISD` and `DSD` routes bypass this filter so cross-VRF SID resolution continues to work.

The following commands isolate two tenants (`vpn-a`, `vpn-b`) with overlapping N3 endpoints and TEIDs on one MUP-GW via ingress interfaces `eth1` and `eth2`.

```bash
# MUP-GW: bind ingress ACs and mup_ipv4 import RTs for two tenant VRFs
vinbero vrf ac-add --vrf vpn-a --interface eth1
vinbero vrf ac-add --vrf vpn-b --interface eth2
vinbero vrf-bgp bind --vrf vpn-a --rd 65100:1 --rt mup_ipv4:100:6001:import
vinbero vrf-bgp bind --vrf vpn-b --rd 65100:2 --rt mup_ipv4:100:6002:import
```

### Route-composition mode with mupcontroller (native and WASM)

Instead of running only the built-in MUP applier, operators can delegate selected MUP contexts to the shared Go controller package `sdk/go/cplane/mupcontroller`. The same controller code builds both as a WASI WASM module (`plugin.wasm`, or `plugin-write.wasm` built with `-tags composition_write`) and as a statically linked native implementation inside `vinberod`, using identical event codecs and output transactions.

- Execution backends: native is enabled by default under implementation ID `mup-composition` (or `mup-composition-observer` for observation only), version `1`; setting `settings.cplane_plugins.native_enabled: false` restricts plugins to WASM. On restart, the daemon verifies the persisted native identity derived from controller, SDK, adapter source, dependencies, and Go toolchain.
- Selection and composition rules: after full BGP replay completes, `mupcontroller` joins routes in `routes.View` via `resolve.Engine` (`ST1 + ISD` by longest containing prefix + unique result; `ST2 + DSD` by Direct Segment equality + unique result) and submits a complete desired forwarding set (`cplane.Composition`). It does not run BGP best-path selection; instead, any ambiguous or colliding forwarding key (including a downlink UE prefix colliding with an uplink endpoint `/32` gate) omits all claimants and logs a warning.
- Pre-filtering and refusal pruning: because the host rejects an entire composition containing any out-of-grant entry, the writing build reads `guest.Grants()` and the configure envelope's MUP output scope (delegated route types, `endpoint_prefixes`, `teid_prefixes`) and omits out-of-scope sessions before submitting. It also sets `PruneMUPOnRefusal: true` so that if a full replacement is refused by the host, `pruneMUPOmissionsLocked` (`pkg/cplane/composition_mup.go`) still withdraws sessions omitted from the new set while keeping retries active on `--tick-ms`.
- Batched live updates: setting `max_batch_events` (2..16) in `--input-policy` lets the host deliver already-queued live events together without added wait delay so intermediate route versions reconcile in one pass.

The main differences between the built-in MUP applier and `mupcontroller` are summarized below.

| Aspect | Built-in MUP applier (`pkg/bgp/apply/mup.go`) | `mupcontroller` (native / WASM) |
|---|---|---|
| Supported profiles | GTP4 and GTP6 (`T1ST+ISD` and `T2ST+DSD`) | First profile supports GTP4 `ST1+ISD` and `ST2+DSD` (GTP6 and `ST2+ISD` unsupported) |
| Outer source and `args_offset` | `bgp.global.source_locator` or `--mup-gtp4-source-prefix` (RFC 9433 §6.6 embed); `args_offset` derived from ISD SID Structure (default 7 when omitted) | Explicit JSON `source` and `args_offset` (`0..7`), verified against ISD SID Structure via `mup.ArgsOffset` (no RFC 9433 §6.6 embed) |
| VRF placement | Importing VRF for both `T1ST` and `T2ST` | Input policy `mup_vrf` for uplinks; JSON `downlink_vrf` for downlinks (global VRF if omitted) |
| Ambiguous or colliding keys | Deterministic tie-breaking (`LLGR_STALE`, lowest SID, 8-byte RD order) picks one winner | Omits every conflicting claimant and logs a diagnostic warning |
| Observation-only mode | None (applies immediately) | Default `"observe_only": true` (`mup-composition-observer` or non-write WASM) |

The following commands register `mupcontroller` in write mode using the native backend or the equivalent WASM artifact.

```bash
# Register mup-composition in write mode using the native backend
vinbero plugin cplane register \
  --name mup-composition --native mup-composition --native-version 1 \
  --family mup_ipv4 --family mup_ipv6 \
  --input-policy policy-write.json --config config-write.json \
  --capability mup --capability headend \
  --headend-prefix 10.0.0.0/24 --headend-prefix 192.0.2.0/24 \
  --tick-ms 1000

# To run the WASM backend instead, replace --native / --native-version with --wasm
vinbero plugin cplane register \
  --name mup-composition --wasm plugin-write.wasm \
  --family mup_ipv4 --family mup_ipv6 \
  --input-policy policy-write.json --config config-write.json \
  --capability mup --capability headend \
  --headend-prefix 10.0.0.0/24 --headend-prefix 192.0.2.0/24 \
  --tick-ms 1000
```

## Operations, constraints, and verification

### Fragmentation, MTU, and data-plane constraints

Keep these five operational constraints in mind when deploying SRv6 MUP.

- N3 MTU sizing: `H.M.GTP4.D` and `H.M.GTP4.D_TEID` pass fragmented IPv4 packets unchanged to the kernel (`XDP_PASS`), and `H.M.GTP6.D` / `H.M.GTP6.D_TEID` do not parse IPv6 fragments. Size the N3 MTU to at least the inner MTU plus 36 bytes (without PSC) or 44 bytes (with PSC, plus any optional fields) so gNBs do not fragment GTP-U.
- Pairing `H.M.GTP4.D` with `gtp_v4_src_position`: `H.M.GTP4.D` does not embed the incoming gNB IPv4 source into the outer IPv6 source; it writes the headend's static `src_addr`. Configure a static `--gtp-v4-src-addr` on any `End.M.GTP4.E` receiving traffic from `H.M.GTP4.D` rather than `--gtp-v4-src-position`.
- Single GTP-U extension header limit: `gtpu_parse` parses only the first extension header. A packet carrying a second extension header behind a PDU Session Container (such as a PDCP PDU number during handover forwarding) fails inner IP detection and drops as `STATS_GTP_DROP`.
- Ethernet padding in T-PDU length: `End.M.GTP4.E` and `End.M.GTP6.E` derive `inner_len` from the decapsulated frame length, so Ethernet padding is included in outer IP length, UDP length, and GTP-U length.
- `End.M.GTP6.D` SRH size cap: on the SRH-present path, `scratch_map` (224 bytes) accommodates SRHs up to 160 bytes (9 segments plus up to 8 bytes of TLVs). A packet with a longer SRH, such as a 10-segment list, is not converted: it goes to the kernel unchanged (`XDP_PASS`), or is dropped as `STATS_SEGMENTS_LEFT_DROP` when it would bounce.

For Graceful Restart deployments that retain F-TEID, headend, and SID state across daemon restarts, enable map pinning and set MUP limits in `vinbero.yml`.

```yaml
settings:
  pin_maps:
    enabled: true
  graceful_restart:
    enabled: true
    families:
      - mup_ipv4
      - mup_ipv6
bgp:
  global:
    mup_max_routes: 4096
    mup_default_allow: false
```

### Inspection commands and counters

Use these `vinbero` commands on MUP-GW, MUP-PE, and MUP-C to verify control-plane state and data-plane counters.

```bash
# List locally originated MUP routes
vinbero mup list

# Inspect SID functions (End.M.GTP4.E, End.DT4, etc.) and headends across all VRFs (T1ST downlinks and T2ST gates)
vinbero sid list
vinbero hv4 list --all-vrfs
vinbero hv6 list --all-vrfs

# Inspect VRF AC mappings and BGP bindings (import RTs and mup_gtp4_source_prefix)
vinbero vrf show
vinbero vrf-bgp list

# Inspect global drop/handoff counters and per-behavior slot invocation counts
vinbero stats show
vinbero stats slot show --type endpoint
vinbero stats slot show --type headend_v4
vinbero stats slot show --type headend_v6
```

### Related guides, interactive lab, and examples

- Interactive browser lab for `Args.Mob.Session` encoding and GTP-U header conversion: [lab_gtp.md](lab_gtp.md)
- BGP MUP multi-path selection, competing-RD standby ordering, and Graceful Restart / LLGR details: [srv6_bgp.md](srv6_bgp.md)
- XDP pipeline order, VRF classification, local-prefix precedence, and lookup chain: [forwarding_model.md](forwarding_model.md)
- VRF object design, access circuits, and BGP bindings: [vrf.md](vrf.md)
- `vinbero` CLI reference: [cli.md](cli.md)
- Control-plane plugin architecture and context delegation: [cplane-plugin.md](cplane-plugin.md)
- GTP-U/IPv4 and SRv6 netns example (`H.M.GTP4.D` / `End.M.GTP4.E`): [examples/gtp4-encap/README.md](../../../examples/gtp4-encap/README.md)
- GTP-U/IPv6 and SRv6 netns example (`H.M.GTP6.D` / `End.M.GTP6.E`): [examples/gtp6-encap/README.md](../../../examples/gtp6-encap/README.md)
- GTP-U Drop-In mode netns example (`End.M.GTP6.D.Di`): [examples/gtp6-drop-in/README.md](../../../examples/gtp6-drop-in/README.md)
- Two-site BGP MUP bidirectional lab (containerlab, `mup-2site`): [examples/interop-clab/scenarios/mup-2site/README.md](../../../examples/interop-clab/scenarios/mup-2site/README.md)
- Multi-VRF overlapping F-TEID lab on one MUP-GW (containerlab, `mup-2site-multivrf`): [examples/interop-clab/scenarios/mup-2site-multivrf/README.md](../../../examples/interop-clab/scenarios/mup-2site-multivrf/README.md)
- Shared `mupcontroller` (native and WASM route composition) example: [sdk/examples/cplane-route-composition/README.md](../../../sdk/examples/cplane-route-composition/README.md)
