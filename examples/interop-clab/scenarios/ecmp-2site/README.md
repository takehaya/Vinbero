# ecmp-2site — ECMP path groups + prober fast reroute (Vinbero <-> FRR ×2)

*(日本語: [README.ja.md](./README.ja.md))*

A [containerlab](https://containerlab.dev/) scenario where the far customer
site is dual-homed to **two independent FRR PEs** that both advertise the same
prefix. The Vinbero PE aggregates the two VPNv4 paths into one ECMP path
group, spreads flows across both PEs by inner 5-tuple hash, and runs the SRv6
liveness prober against each path. Cutting one FRR PE's underlay mid-path is
masked by the prober in hundreds of milliseconds — the iBGP hold time is 30
seconds here, deliberately too slow to be the thing that saves the traffic.

## Topology

```mermaid
graph LR
    CET["ce-tokyo<br/>10.1.0.10-21"]
    PET["pe-tokyo<br/>Vinbero PE<br/>fd00:100::/48"]
    CORE["core<br/>IPv6 backbone"]
    PEA["pe-osaka-a<br/>FRR PE<br/>fd00:200::/48"]
    PEB["pe-osaka-b<br/>FRR PE<br/>fd00:300::/48"]
    LAN["lan-osaka<br/>L2 bridge"]
    CEO["ce-osaka<br/>10.2.0.10"]

    CET --- PET
    PET --- CORE
    CORE --- PEA
    CORE --- PEB
    PEA --- LAN
    PEB --- LAN
    LAN --- CEO
```

All three PEs are in provider AS 65100. Vinbero peers iBGP over loopbacks
with both FRR PEs; each FRR PE exports the connected `10.2.0.0/24` of the
shared site LAN under its own RD (`65200:200` / `65300:200`) and locator
(`fd00:200::/48` / `fd00:300::/48`), with the shared route target
`65000:200`.

## What it proves

1. **Receive-side ECMP aggregation.** The two advertisements of one prefix —
   different RDs, different SIDs — land in a single ECMP path group with two
   members instead of last-write-wins.
2. **Per-flow spread.** Twelve ping flows (distinct inner sources) are hashed
   across both members; the test asserts both FRR PEs actually receive
   encapsulated traffic.
3. **Prober liveness.** `vbctl prober status` shows one probe per path,
   terminating at each FRR PE's loopback, both up.
4. **Fast reroute.** `core` removes its routes towards pe-osaka-b (an
   admin link-down would flush the veth pair's IPv6 addresses and break
   the lab beyond what a path failure means). The prober masks the path
   (three lost 100ms probes) and every flow keeps flowing through
   pe-osaka-a while BGP still believes both paths exist.
5. **Recovery.** Restoring the routes brings the path back (three
   answered probes) and traffic spreads again.

## The global VRF

This scenario has no VRF binding with import route targets, so every
received VPN route is accepted (default-allow) and installed in the global
VRF. The CE port (`eth2`) has no access circuit, so its packets are looked up
in the global VRF too. `test.sh` checks the routes there: the group's trigger
is the bare prefix, which is a trigger of the global VRF (a tenant VRF's is
shown as `<prefix> vrf <name>`).

To run as a tenant VRF instead:

1. Make the CE port (`eth2`) an access circuit of the VRF (`vbctl vrf ac-add`).
2. Bind the VRF to import the routes' route targets (`vbctl vrf-bgp bind`), so
   the routes are installed in that VRF only and packets in the global VRF do
   not reach them.

## Running

```bash
cd examples/interop-clab
make all SCENARIO=ecmp-2site
```

Needs Docker, containerlab and sudo; the host kernel must have the `vrf`
module (`modprobe vrf`). `make test SCENARIO=ecmp-2site` re-runs the
assertions against a deployed lab.

When a CI step fails, `diagnostics.sh` prints the full vinberod log, ECMP
groups and prober state of pe-tokyo, the BGP and SRv6 state and `frr.log` of
pe-osaka-a and pe-osaka-b, and the addresses, routes and neighbours of every
node.
