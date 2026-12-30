# mup-2site (BGP MUP controller + GW/PE + gNB/DN data path)

*(日本語: [README.ja.md](./README.ja.md))*

A [containerlab](https://containerlab.dev/) scenario for SRv6 MUP (Mobile User
Plane; SAFI 85, `draft-mpmz-bess-mup-safi`, RFC 9433). A MUP Controller
signals UE-session state over iBGP, two Vinbero MUP edge nodes (a MUP-GW on
the access side and a MUP-PE on the data side) program the SRv6 GTP data plane
from it, and emulated gNB / DN endpoints drive real GTP-U ⇄ SRv6 traffic in
both directions.

## Topology

```mermaid
graph LR
    GNB["gNB<br/>172.16.0.1"]
    PA["mup-gw<br/>End.M.GTP4.E + F-TEID"]
    CORE["core<br/>IPv6 backbone"]
    PD["mup-pe<br/>End.DT4 + H.Encaps"]
    DN["DN<br/>10.0.0.1"]
    MC["mup-c<br/>MUP Controller"]

    GNB ---|N3 GTP-U| PA
    PA --- CORE
    CORE --- PD
    PD ---|N6| DN
    MC -.iBGP SAFI 85.- CORE
    PA -.iBGP ISD/DSD.- PD
```

Roles (RFC 9433):

| Node | Role |
|------|------|
| `mup-c` | MUP Controller. Advertises only T1ST/T2ST and carries no SRv6 SID on them (the per-UE-session state, as a real controller learns it from the mobile control plane); forwards no data. |
| `mup-gw` | gNB-facing MUP-GW (MUP Gateway), which hosts the interwork segment `End.M.GTP4.E` (downlink SRv6→GTP) and advertises its ISD; resolves the T2ST against `mup-pe`'s DSD to get the direct SID, and installs the uplink `H.M.GTP4.D_TEID` gate and F-TEID for GTP→SRv6. |
| `mup-pe` | DN-facing MUP-PE (MUP Provider Edge), which hosts the direct segment `End.DT4`→DN VRF (uplink delivery) and advertises its DSD; resolves the T1ST against `mup-gw`'s ISD to get the interwork SID, and installs the downlink `H.Encaps` onto the UE prefix `10.1.0.1/32`. |
| `gnb` / `dn` | Traffic endpoints. gNB sends and receives GTP-U/IPv4 on N3 (`172.16.0.0/24`); DN is the data network (`10.0.0.0/24`). |
| `core` | Plain IPv6 backbone providing the SRv6 underlay and iBGP transport. |

iBGP (AS 65100) is a full mesh: `mup-c` ↔ each edge node carries the session
routes, and `mup-gw` ↔ `mup-pe` carries the segment-discovery routes.
Containers are `clab-mup-2site-<node>`.

## SID resolution (RFC 9433 §3)

The controller advertises session state but no SID. Each edge node resolves the
SID from the peer's discovery route, so the controller never needs to know the
SRv6 locators:

- T1ST → ISD (downlink): `mup-pe` resolves the T1ST's interwork SID from the
  ISD whose prefix (`172.16.0.0/24`) contains the T1ST's gNB endpoint
  (`172.16.0.1`) → `fd00:a:0:100::`.
- T2ST → DSD (uplink): `mup-gw` resolves the T2ST's direct SID from the DSD
  carrying the same MUP segment id (`1:2`) → `fd00:d:0:1::`.

VPN membership and SID resolution are RT-scoped across RDs (RFC 4364 §4.3),
while `mup_gtp4_source_prefix` is looked up by the received session's RD:

| Advertiser | Route | RD | RT |
|---|---|---|---|
| `mup-c` | T1ST (downlink session) | `65100:1` | `100:2000` |
| `mup-c` | T2ST (uplink session) | `65100:1` | `100:6000` |
| `mup-gw` | ISD (downlink discovery) | `65100:11` | `100:2000` |
| `mup-pe` | DSD (uplink discovery) | `65100:12` | `100:6000` |

- `mup-pe` binds `vrf-cust` at runtime (`vbctl vrf-bgp bind`) with both RTs as
  `mup_ipv4` imports, activating the session-route import filter (discovery
  routes are not subject to it), and makes the DN port (`eth2`) an access
  circuit of `vrf-cust` (`vbctl vrf ac-add`). Importing `100:6000` feeds the
  T2ST to `mup-pe` as the RFC 9433 §6.6 UPF anchor, and the T1ST downlink is
  installed as a headend entry of `vrf-cust`. The binding's `--rd` must match
  the controller's session RD (`65100:1`): `mup_gtp4_source_prefix` is chosen
  from the unique VRF binding whose `rd` equals the session's RD, not from the
  importing VRF, and a duplicated RD disables embedding.
- `mup-gw` has no MUP binding, so sessions are accepted by default-allow and
  its gate and F-TEID entries are installed in the global VRF.

Resolution is order-independent: a session that arrives before its discovery
route is deferred and installed once the route appears, and withdrawing the
discovery route tears the dependent session back down. A session may instead
carry its own Prefix-SID, which is used as a fallback when no discovery route
resolves. Each edge node applies every route it receives; the install for the
direction it does not face stays deferred or dormant.

## Data path

- Uplink (`gNB → DN`): gNB sends GTP-U/IPv4 (TEID 0x100) to the N3 endpoint
  `172.16.0.254`. `mup-gw`'s gate and F-TEID entry (`{172.16.0.254, TEID}` →
  direct SID `fd00:d:0:1::`) strip the GTP and encap SRv6 toward `mup-pe`, whose
  `End.DT4` decaps into the DN VRF. DN receives the inner packet `10.1.0.1 →
  10.0.0.1`.
- Downlink (`DN → gNB`): DN sends to the UE `10.1.0.1`. `mup-pe`'s H.Encaps
  (UE prefix → interwork SID `fd00:a:0:100::` with `Args.Mob.Session(gNB, QFI,
  TEID)` at offset 7) sends SRv6 toward mup-gw, whose `End.M.GTP4.E`
  (`fd00:a:0:100::/56`, args offset 7) reads the arguments and emits
  GTP-U/IPv4 (UDP/2152) toward the gNB with the session TEID and QFI, sourced
  from the UPF N3 anchor (`172.16.0.254`).
  - The interwork SID combines the 48-bit locator `fd00:a::/48`, one function
    byte (`01`) and a zero 72-bit argument. mup-gw's ISD advertises that layout
    as SID Structure `32/16/8/72` (derived from `End.M.GTP4.E` rather than the
    locator's `32/16/16/64`), and mup-pe derives argument offset byte 7
    (`32+16+8` bits) from it.
  - For the outer IPv6 source (RFC 9433 §6.6), mup-pe embeds the UPF IPv4
    anchor right after `mup_gtp4_source_prefix` (`fd00:d::/64` on the binding
    with session RD `65100:1`) → `fd00:d::ac10:fe:0:0`, and mup-gw's
    `End.M.GTP4.E` extracts it at `--gtp-v4-src-position 64`. The anchor is the
    T1ST's own IPv4 Source Address when it carries a global unicast one, and
    otherwise (as here) the IPv4 endpoint of a same-RD T2ST whose TEID prefix
    covers the session's TEID (`172.16.0.254`).

`test.sh` first checks that the alpine nodes have the tools the checks run
with: tcpdump on dn, and python3 and tcpdump on gnb. The nodes fetch them
with `apk add` at boot, retried up to five times, with the output kept in
`/tmp/apk.log`. The fetch runs before eth1 gets its address: Docker's
embedded DNS forwards lookups from inside the container, and on a runner
whose resolver is inside the DN subnet (an AWS VPC resolver at `10.0.0.2`)
the DN's eth1 would take them to mup-pe. A node that still lacks a tool
ends its start script with an error, but containerlab goes on with the
deploy, so the test fails at this check and prints the node's
`/tmp/apk.log`.

It then asserts that mup-gw advertised its ISD with the SID Structure of its
`End.M.GTP4.E` (32/16/8/72, from mup-gw's log), that mup-pe derived argument
offset 7 from that structure (its `MUP ISD downlink args offset` log line),
that each edge node received
its peer's discovery route and then
resolved and installed the session (apply log and `headend_v4` map), proving SID
resolution since the controller's routes carry no SID, that the downlink
headend source embeds the UPF anchor (RFC 9433 §6.6), and both data directions
(tcpdump on DN for the decapped uplink inner packet, on gNB for the downlink
GTP-U sourced from the UPF anchor). The downlink check also decodes every
GTP-U G-PDU the gNB captured and requires the session TEID (256) in the GTP-U
header and the session QFI (9) in the PDU Session Container, the values the
controller's T1ST carries (`mup-c/start.sh`). `End.M.GTP4.E` reads the gNB
address, TEID and QFI from the `Args.Mob.Session` mup-pe wrote into the SID, so
if mup-pe and mup-gw disagree on the argument offset or layout, either no
G-PDU reaches the gNB or it carries a wrong TEID or QFI, and the check fails.
The uplink GTP-U is generated by a stdlib-only `send_gtpu.py`, and the
downlink pcap is decoded by a stdlib-only `check_gtpu.py`, without scapy.

Each capture must have opened (tcpdump printed `listening on`) before its
burst and still be running after it. If not, the checks that read it fail
and say that the capture was not running, rather than reporting a lost
packet.

When a CI step fails, `diagnostics.sh` prints the full vinberod log and the
vbctl and ip state of mup-gw, mup-pe and mup-c, and the tool check,
`/tmp/apk.log` and `resolv.conf` of gnb and dn.

## Run

```bash
make all SCENARIO=mup-2site     # build image, deploy, test, destroy
```
