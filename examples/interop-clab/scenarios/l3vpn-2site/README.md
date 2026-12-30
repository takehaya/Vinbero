# l3vpn-2site (2-site SRv6 L3VPN interop, Vinbero ⇄ FRR)

*(日本語: [README.ja.md](./README.ja.md))*

A [containerlab](https://containerlab.dev/) scenario running a standard 2-site
SRv6 L3VPN with Vinbero (under test) and FRRouting as the two
PEs. On the control plane, it verifies VPNv4 and VPNv6 routes carrying
RFC 9252 SRv6 Service TLVs exchanged over iBGP, including §4 SID-structure
transposition. On the data plane, it verifies a real `ping` between two
customer hosts riding the L3VPN end to end. FRR is the peer for *this*
scenario; see the [interop-clab overview](../../README.md).

## Topology

```mermaid
graph LR
    CE_T["ce-tokyo<br/>10.1.0.10<br/>customer host"]
    PE_T["pe-tokyo<br/>Vinbero PE<br/>(under test)"]
    CORE["core<br/>IPv6 backbone<br/>(no BGP)"]
    PE_O["pe-osaka<br/>FRR 10.2.1 PE<br/>(interop peer)"]
    CE_O["ce-osaka<br/>10.2.0.10<br/>customer host"]

    CE_T ---|"10.1.0.0/24"| PE_T
    PE_T ===|"SRv6 underlay"| CORE
    CORE ===|"SRv6 underlay"| PE_O
    PE_O ---|"10.2.0.0/24"| CE_O
```

| Node                    | Role                                                  |
|-------------------------|-------------------------------------------------------|
| `ce-tokyo` / `ce-osaka` | Customer hosts (`10.1.0.10` / `10.2.0.10`)            |
| `pe-tokyo`              | Vinbero PE under test (`vinberod --bgp-enabled`, XDP) |
| `pe-osaka`              | FRR 10.2.1 PE (interop peer)                          |
| `core`                  | Provider backbone: plain IPv6 router, static routes   |

Containers are named `clab-l3vpn-2site-<node>`.

## Design

- iBGP, one provider AS (65100): Both PEs peer iBGP (VPNv4 and VPNv6)
  on their loopbacks (`2001:db8:ff::1` and `::2`), following the standard
  L3VPN model. Because iBGP is naturally multi-hop, `ebgp-multihop` is not
  needed. `core` is not in BGP; it routes the IPv6 underlay with static
  routes only, avoiding IGP convergence races.
- Addressing: Underlay `2001:db8:1::/64` and `2001:db8:2::/64`;
  SRv6 locators `fd00:100::/48` (Vinbero) and `fd00:200::/48` (FRR);
  customer subnets `10.1.0.0/24` and `10.2.0.0/24`, both in one VRF.
- Data plane: Each PE applies H.Encaps to customer traffic toward the far
  PE's service SID and runs an End.DT4 decap for the return direction; the
  core forwards purely by the outer IPv6 header. Vinbero attaches XDP on
  both ports, with `eth2` handling H.Encaps and `eth1` handling End.DT4 decap.

Container images are shared across the interop-clab library in
`../../images/`.

## The global VRF

This scenario has no VRF binding with import route targets, so every
received VPN route is accepted (default-allow) and installed in the global
VRF. The CE port (`eth2`) has no access circuit, so its packets are looked up
in the global VRF too. `test.sh` checks the routes there using
`headend-v4 list --vrf global`.

To run it as a tenant VRF instead, add an access circuit for the CE port
(`vbctl vrf ac-add`) and create a VRF binding that imports the routes' route
targets. The routes are then installed in that VRF only, and no packet of
the global VRF reaches them.

## Run

Needs Docker, `containerlab`, and `sudo`. From `examples/interop-clab/`:

```bash
make all                        # build + deploy + test + destroy
```

`make build`, `deploy`, `test`, and `destroy` run the steps individually;
`make status` and `logs` dump BGP and daemon state. `l3vpn-2site` is the
default scenario, or you can name it explicitly with
`make all SCENARIO=l3vpn-2site`.

## What `test.sh` checks

1. iBGP session ESTABLISHED: both sides reach Established.
2. FRR → Vinbero (decode): FRR's `10.2.0.0/24` VPN route lands in
   Vinbero's `headend_v4` map, with the full SID reconstructed via
   RFC 9252 §4 transposition.
3. Vinbero → FRR (encode): Vinbero's advertised `10.1.0.0/24`
   reaches FRR's VPN RIB with the SID intact and installs into `vrf-cust`.
4. Data plane: `ping` succeeds both ways between `ce-tokyo` and `ce-osaka`.

The data plane settles asynchronously (XDP attach, BGP convergence, FRR
`seg6` localsid, and NDP), so section 4 gates on every readiness
precondition before pinging. A slow settle cannot cause a spurious
`FAIL`. A pass prints `RESULT: 8 passed, 0 failed`.

## Notes

- FRR version pin: `quay.io/frrouting/frr:10.2.1` is pinned because its SRv6
  L3VPN syntax is version-sensitive; bump only with a `frr.conf` review.
- Transposition: FRR transposes the SID function bits into the VPN
  label, so the on-wire SID is the bare locator `fd00:200::`. Vinbero's
  decoder (`pkg/bgp/gobgp/decode.go`) folds them back to the full SID
  `fd00:200:0:1::`, which `test.sh` step 2 asserts.
- XDP mode: XDP attaches in generic mode because containerlab veth links
  do not support native XDP.
- Remaining setup: The `core/`, `frr/`, and `vinbero/` `start.sh` scripts
  and `frr/frr.conf` handle VRF creation order, source-locator registration,
  loopback-sourced iBGP, `net.vrf.strict_mode`, and the static
  `fd00:100::/48` route in `frr.conf` that FRR validates the SRv6 service
  SID against. See their inline comments for details.
