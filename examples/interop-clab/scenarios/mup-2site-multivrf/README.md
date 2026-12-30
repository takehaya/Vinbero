# mup-2site-multivrf (two VRFs on one GW, overlapping F-TEIDs)

*(日本語: [README.ja.md](./README.ja.md))*

A [containerlab](https://containerlab.dev/) scenario for per-VRF MUP uplink
scoping. Two VPNs (A / B) share one Vinbero MUP-GW and one Vinbero MUP-PE and
deliberately overlap everywhere a VPN may overlap: the same N3 endpoint
(`172.16.0.254`), the same TEID (`256`), the same inner UE (`10.1.0.1`) and the
same DN host (`10.0.0.1`). The only thing separating their uplink traffic is
the GW access interface it arrives on.

## Topology

```mermaid
graph LR
    GNBA["gnb-a<br/>172.16.0.1"]
    GNBB["gnb-b<br/>172.16.0.1"]
    GW["mup-gw<br/>vrf_id 1 / 2"]
    CORE["core<br/>IPv6 backbone"]
    PE["mup-pe<br/>End.DT4 → vrf-a / vrf-b"]
    DNA["dn-a<br/>10.0.0.1"]
    DNB["dn-b<br/>10.0.0.1"]
    MC["mup-c<br/>MUP Controller"]

    GNBA ---|"N3-A GTP-U"| GW
    GNBB ---|"N3-B GTP-U"| GW
    GW --- CORE
    CORE --- PE
    PE ---|N6-A| DNA
    PE ---|N6-B| DNB
    MC -.iBGP SAFI 85.- CORE
```

## What it exercises

The F-TEID maps key uplink sessions as `{vrf_id, endpoint, TEID-prefix}`, and the
ingress front door (`ingress_vrf_map`, resolved into `tailcall_ctx.vrf_id` at
the XDP entry) classifies a packet to its VRF from the ingress access circuit,
`{interface, VLAN}`. Without per-VRF keying, the two T2STs below would collide
on the same `{endpoint, TEID}` key and the second install would overwrite the
first.

- `mup-gw` defines one VRF per VPN at runtime. `vbctl vrf ac-add --vrf vpn-a
  --interface eth1` adds the ingress access circuit (and allocates the VRF's
  `vrf_id`), and `vbctl vrf-bgp bind --vrf vpn-a --rt mup_ipv4:100:6001:import`
  attaches the BGP policy to the same VRF, with the same setup mirrored for
  `vpn-b` on `eth2`. The
  import RT decides which T2STs install under the VRF; the AC membership
  decides which packets classify to it.
- mup-c advertises two SID-less T2STs with identical `{endpoint, TEID}`,
  distinguished only by RD (per advertiser), RT (per uplink VPN) and the MUP
  segment id.
- mup-pe advertises one DSD per VPN (segment ids `1:1` / `1:2`) carrying the
  per-VPN End.DT4 direct SIDs, and hosts kernel VRFs vrf-a / vrf-b whose N6
  interfaces carry the SAME data-network addressing.

RD / RT layout: RDs are per-advertiser (controller sessions `65100:1` /
`65100:2`, the PE's DSDs `65100:21` / `65100:22`); VPN membership and
resolution scoping are the RTs (`100:6001` for A, `100:6002` for B), and the
segment id pairs each T2ST with its VPN's DSD.

## Data path

Uplink only (the downlink and PE-side headend per-VRF keying are out of scope
here; see mup-2site for the full bidirectional path):

- `gnb-a → dn-a`: GTP-U to `172.16.0.254` (TEID 256) enters mup-gw on eth1 →
  vrf_id 1 → F-TEID entry A → SRv6 toward `fd00:d:0:1::` → `End.DT4` into
  vrf-a → dn-a receives the inner `10.1.0.1 → 10.0.0.1`.
- `gnb-b → dn-b`: the byte-identical packet enters on eth2 → vrf_id 2 →
  direct SID `fd00:d:0:2::` → vrf-b → dn-b.

`test.sh` first checks that the alpine nodes have the tools the checks run
with: tcpdump on dn-a / dn-b and python3 on gnb-a / gnb-b. The nodes fetch
them with `apk add` at boot, retried up to five times, with the output kept
in `/tmp/apk.log`. The fetch runs before eth1 gets its address: Docker's
embedded DNS forwards lookups from inside the container, and on a runner
whose resolver is inside the DN subnet (an AWS VPC resolver at `10.0.0.2`)
the DN's eth1 would take them to mup-pe. A node that still lacks its tool
ends its start script with an error, but containerlab goes on with the
deploy, so the test fails at this check and prints the node's
`/tmp/apk.log`.

It then asserts the control plane: mup-gw applied both per-VPN DSDs (for
each of `65100:21` and `65100:22`, the latest DSD log line is an apply, not a
withdraw, and carries that VPN's direct SID; lines are not counted, because
a `vrf-bgp bind` that changes the import filter replays the received MUP
routes and logs the same DSD again), and both T2STs are installed under
distinct vrf_ids, each behind a gate of its own VRF (the gate is a headend
entry, and a packet is looked up in the headend entries of the VRF its AC
classifies it to, so vpn-a and vpn-b each have one and the global VRF none).
For each VPN, the burst must reach its own DN, and the other DN (which would
happily accept the byte-identical inner packet) must capture nothing, proving
there is no cross-VRF leak. Each capture must have opened (tcpdump printed `listening
on`) before the burst and still be running after it; if not, the check that
reads it fails rather than passing on an empty capture.

When a CI step fails, `diagnostics.sh` prints the full vinberod log and the
vbctl and ip state of mup-gw, mup-pe and mup-c, and the tool check and
`/tmp/apk.log` of the gNBs and DNs.

## Run

```bash
make all SCENARIO=mup-2site-multivrf     # build image, deploy, test, destroy
```
