# evpn-irb-usid-ha — 3-PE + FRR RR EVPN Symmetric IRB, F4816 uSID, REPLACE-C-SID & SIGKILL HA

*(日本語: [README.ja.md](./README.ja.md))*

A multi-PE interoperability and HA chaos lab that peers two Vinbero PEs
(`pe-tokyo`, `pe-osaka`) and one FRR 10.2.1 PE (`pe-nagoya`) through an FRR
10.2.1 Route Reflector (`rr-core`, AS 65100). It exercises the full
BGP/EVPN/uSID/REPLACE-C-SID/HA stack end to end on one topology.

## Topology

```mermaid
flowchart TB
    CET["ce-tokyo<br/>10.10.0.10/24 (BD 100)"] --- PET["pe-tokyo (Vinbero)<br/>F4816 uSID + IRB + RT5<br/>TCP-MD5 + GR/LLGR + Policy"]
    PET ===|"2001:db8:1::/64<br/>TCP-MD5, GR+LLGR"| RR["rr-core (FRR 10.2.1 RR)<br/>AS 65100, BFD + GR Helper"]
    RR ===|"2001:db8:2::/64<br/>BFD single-hop"| PEO["pe-osaka (Vinbero)<br/>F4816 uSID + BD100/BD200 IRB<br/>BFD + End(REP) waypoint"]
    RR ===|"2001:db8:3::/64"| PEN["pe-nagoya (FRR 10.2.1 PE)<br/>L3VPN Color 100 + Sentinel"]
    PEO --- CEOA["ce-osaka-a<br/>10.10.0.20/24 (BD 100)"]
    PEO --- CEOB["ce-osaka-b<br/>10.20.0.10/24 (BD 200)"]
    PEN --- CEN["ce-nagoya<br/>10.30.0.10/24 (vrf-tenant)"]
```

## What it proves

`test.sh` runs five groups of assertions:

1. **BGP session security & liveness**: `pe-tokyo <-> rr-core` establishes
   over TCP-MD5 (`file:/etc/vinbero/bgp-secret`, mode `0600`) for `evpn`,
   `vpnv4` and `vpnv6`; `pe-osaka <-> rr-core` brings single-hop BFD to `up`
   on both peers.
2. **Secret non-leakage**: neither `vbctl bgp peer list` nor `pe-tokyo`'s
   `/metrics` endpoint exposes the raw TCP-MD5 password.
3. **Data plane across all forwarding planes**:
   - **EVPN L2VPN over F4816 uSID** (`48/16/16/0`): `ce-tokyo` (`10.10.0.10`)
     pings `ce-osaka-a` (`10.10.0.20`) across BD 100 (`evi-100`).
   - **EVPN Symmetric IRB** (Dual-TLV RT2 + `bd_irb_gw_map` + `svi_to_bd_map`
     + ARP/ND suppression): `ce-tokyo` (`10.10.0.10`, BD 100) pings
     `ce-osaka-b` (`10.20.0.10`, BD 200) across subnets through anycast
     gateways `10.10.0.1/24` and `10.20.0.1/24` in `vrf-tenant`.
   - **Color-100 REPLACE-C-SID steered L3VPN & inbound route policy**:
     `pe-nagoya` advertises `10.30.0.0/24` with `color 100` plus sentinel
     prefix `10.254.254.0/24`. `pe-tokyo` rejects the sentinel via its
     inbound route policy (`reject_sentinel_in`), steers `10.30.0.0/24` onto
     a Color-100 REPLACE-C-SID SR Policy (`--segment-meta 0x0065:48/0/16/0`)
     through `pe-osaka`'s `End(REP)` waypoint (`fd00:900:1:2::/64`), and
     proves on-wire steering by asserting `pe-osaka`'s
     `vinbero_xdp_slot_packets_total{name="End.Replace"} >= 1`.
4. **Prometheus `/metrics` observability**: verifies `pe-osaka` exports
   `vinbero_bgp_bfd_session_up == 1` and `pe-tokyo` exports
   `vinbero_bgp_peer_prefixes_policy_rejected{family="vpnv4"} >= 1`,
   `vinbero_bgp_evpn_irb_host_routes{family="ipv4"} >= 1`,
   `vinbero_bgp_evpn_rt5_routes{family="ipv4"} >= 1`,
   `vinbero_bgp_evpn_irb_svi_neighbors >= 1`,
   `vinbero_bgp_graceful_restart_phase_peers`, and
   `vinbero_bpf_map_entries{map="bd_irb_gw_map"} >= 1`.
5. **SIGKILL pinned-bpffs HA chaos**: while `ce-tokyo` sends two concurrent
   100 pps ping streams (`-i 0.01`) to `ce-osaka-b` (EVPN IRB) and
   `ce-nagoya` (REPLACE-C-SID steered L3VPN), `pe-tokyo`'s `vinberod` is
   killed with `SIGKILL` (`vinberod.sh stop KILL`). The test verifies that
   `rr-core` retains `pe-tokyo`'s route marked stale during the outage,
   restarts `vinberod` (`vinberod.sh start`), waits for the End-of-RIB sweep
   and fresh route restoration on `rr-core`, and asserts **0 lost pings** on
   both streams.

## Run

```bash
cd examples/interop-clab
make all SCENARIO=evpn-irb-usid-ha
```

## Arista cEOS-lab 4.32+ reference configuration

Because Arista cEOS container images require vendor credentials and cannot be
pulled in public CI, this scenario includes a ready-to-use reference
configuration in [`eos/arista-eos-pe.cfg`](./eos/arista-eos-pe.cfg) for
peering an Arista EOS 4.32+ PE against `rr-core` with F4816 uSID, EVPN
Symmetric IRB (Dual-TLV RT2), EVPN RT5, and RFC 9494 LLGR.

Wire-level interoperability with Arista EOS 4.32+ Dual-TLV EVPN RT2
(transposed and non-transposed F4816), EVPN RT5 (Interface-less and GW-IP
overlay with `RouterMacExtended`), RFC 9494 Capability 71 / `LLGR_STALE` /
`NO_LLGR`, RFC 8950 unnumbered IPv4-over-IPv6 next-hops, and RFC 9800
REPLACE-C-SID SAFI 73 `SegmentTypeB` is also verified deterministically in
`pkg/bgp/gobgp/nos_interop_test.go`.
