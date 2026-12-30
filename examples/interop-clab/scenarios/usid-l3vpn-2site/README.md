# usid-l3vpn-2site (2-site SRv6 L3VPN over uSID, Vinbero ⇄ FRR)

*(日本語: [README.ja.md](./README.ja.md))*

The uSID (NEXT-C-SID F3216, RFC 9800) variant of
[`l3vpn-2site`](../l3vpn-2site/): both PEs use uSID locators, with FRR using
`format usid-f3216` and Vinbero declaring `behavior: usid` under `bgp.locators`
in `vinbero.yml`.

On the control plane, it verifies micro-SID VPN routes carrying the RFC
9252 SID Structure 32/16/16/0. FRR still transposes the function uSID
into the VPN label, Vinbero folds it back, and Vinbero recognizes the
uSID shape to install the route with H.Encaps.Red. On the data plane,
it verifies a real bidirectional `ping` plus a `tcpdump` assertion that the
Vinbero → FRR direction carries no SRH on the wire, because a single uSID
under reduced encapsulation is plain IPv4-in-IPv6.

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

Containers are named `clab-usid-l3vpn-2site-<node>`.

## Design

- iBGP, one provider AS (65100): Both PEs peer iBGP (VPNv4 and VPNv6)
  on their loopbacks (`2001:db8:ff::1` and `::2`), following the standard
  L3VPN model. Because iBGP is naturally multi-hop, `ebgp-multihop` is not
  needed. `core` is not in BGP; it routes the IPv6 underlay with static
  routes only, avoiding IGP convergence races.
- Addressing: Underlay `2001:db8:1::/64` and `2001:db8:2::/64`;
  uSID locators `fd00:100:1::/48` (Vinbero, node uSID `0x0001`) and
  `fd00:200:2::/48` (FRR, node uSID `0x0002`), both F3216
  (block 32 / node 16 / function 16);
  customer subnets `10.1.0.0/24` and `10.2.0.0/24`, both in one VRF.
- Data plane: Each PE encapsulates customer traffic toward the far PE's
  service SID and runs an End.DT4 decap for the return direction; the
  core forwards purely by the outer IPv6 header. Vinbero attaches XDP on
  both ports, with `eth2` handling encap and `eth1` handling End.DT4 decap.

Container images are shared across the interop-clab library in
`../../images/`.

## The global VRF

This scenario has no VRF binding with import route targets, so every
received VPN route is accepted (default-allow) and installed in the global
VRF. The CE port (`eth2`) has no access circuit, so its packets are looked up
in the global VRF too. `test.sh` checks the routes there (`headend-v4 list --vrf global`).

To run as a tenant VRF instead:

1. Make the CE port (`eth2`) an access circuit of the VRF (`vbctl vrf ac-add`).
2. Bind the VRF to import the routes' route targets (`vbctl vrf-bgp bind`), so
   the routes are installed in that VRF only and packets in the global VRF do
   not reach them.

## Run

Needs Docker, `containerlab` and `sudo`. From `examples/interop-clab/`:

```bash
make all SCENARIO=usid-l3vpn-2site   # build + deploy + test + destroy
```

`make build` / `deploy` / `test` / `destroy` run the steps individually;
`make status` / `logs` dump BGP and daemon state. Name this scenario
explicitly: `make all SCENARIO=usid-l3vpn-2site`.

## What `test.sh` checks

1. iBGP session ESTABLISHED: both sides reach Established.
2. FRR → Vinbero (decode): FRR's `10.2.0.0/24` uSID VPN route lands
   in Vinbero's `headend_v4` map with the full micro-SID `fd00:200:2:1::`
   folded back from the transposed label, and is installed with
   H.Encaps.Red because the SID Structure is uSID-shaped.
3. Vinbero → FRR (encode): Vinbero's advertised `10.1.0.0/24`
   reaches FRR's VPN RIB with the micro-SID `fd00:100:1:1::` intact and
   installs into `vrf-cust`. A BGP capture during a route-refresh proves
   the UPDATE carries the SID Structure Sub-Sub-TLV `32/16/16/0`; because FRR
   accepts the route either way, only the wire capture confirms it.
4. Data plane: `ping` succeeds both ways, and a `tcpdump` on the FRR
   PE's core-facing link proves the Vinbero → FRR direction carries no
   SRH under reduced encapsulation.

The data plane settles asynchronously (XDP attach, BGP convergence, FRR
`seg6` localsid, and NDP), so section 4 gates on every readiness
precondition before pinging. A slow settle cannot cause a spurious
`FAIL`. A pass prints `RESULT: 13 passed, 0 failed`.

## Notes

- FRR version pin: `quay.io/frrouting/frr:10.2.1` is pinned because its SRv6
  L3VPN syntax is version-sensitive; bump only with a `frr.conf` review.
- FRR transposition with `usid-f3216`: The on-wire SID is the bare
  block+node `fd00:200:2::` with the function uSID in the VPN label, and
  Vinbero's decoder folds it back to `fd00:200:2:1::`. The uSID marker
  is therefore the SID Structure shape (`32/16/16/0`), not the absence of
  transposition.
- Non-zero node CSID: A uSID locator requires a non-zero node CSID, hence
  `fd00:100:1::/48` rather than `fd00:100::/48`. `0x0000` is the container
  terminator, and both FRR and Vinbero refuse it in uSID mode.
- XDP mode: XDP attaches in generic mode because containerlab veth links
  do not support native XDP.
- Source locator and remaining setup: `vinbero/vinbero.yml` declares the
  source locator `LOC1` (`behavior: usid`) under `bgp.locators`, so it is
  registered at startup and FRR's first routes are installed as they arrive.
  Creating it over RPC in `start.sh` would work too: registering the source
  locator installs the routes received while it was missing, within that RPC.
  The `core/`, `frr/`, and `vinbero/` `start.sh` scripts and `frr/frr.conf`
  handle VRF creation order, loopback-sourced iBGP, the static
  `fd00:100:1::/48` route in `frr.conf` that FRR validates the SRv6 service
  SID against, and `net.vrf.strict_mode`. See their inline comments for details.
