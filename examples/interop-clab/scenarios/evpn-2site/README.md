# evpn-2site (SRv6 EVPN L2VPN over BGP, Vinbero ⇄ Vinbero)

*(日本語: [README.ja.md](./README.ja.md))*

A [containerlab](https://containerlab.dev/) scenario where two Vinbero PEs run
an SRv6 EVPN L2VPN (ELAN). Each PE advertises its local customer MAC as a BGP
EVPN RT2 (MAC/IP, AFI 25 / SAFI 70) carrying its own End.DT2U service SID, and
its BUM flood endpoint as an EVPN RT3 (Inclusive Multicast) carrying an
End.DT2M SID. It installs the peer's RT2 to forward unicast L2 frames and the
peer's RT3 to flood broadcast / unknown-unicast toward it. The two customer
hosts sit in one subnet and are bridged at L2 across the SRv6 core, forming a
stretched broadcast domain signalled entirely by BGP EVPN, with no separate
controller and no FRR.

## Topology

```mermaid
graph LR
    CET["ce-tokyo<br/>10.0.0.10<br/>aa:bb:cc:00:00:10"]
    PET["pe-tokyo<br/>Vinbero PE<br/>End.DT2U fd00:100:0:2::"]
    CORE["core<br/>IPv6 backbone"]
    PEO["pe-osaka<br/>Vinbero PE<br/>End.DT2U fd00:200:0:2::"]
    CEO["ce-osaka<br/>10.0.0.20<br/>aa:bb:cc:00:00:20"]

    CET --- PET
    PET --- CORE
    CORE --- PEO
    PEO --- CEO
```

One bridge domain (bd 100) stretched over SRv6. Both PEs are in provider AS
65100 and peer iBGP over their loopbacks (`2001:db8:ff::1` / `::2`) carrying
the EVPN family. `core` is a plain IPv6 router that forwards by the outer
header.

## What it proves

1. MAC and flood-endpoint exchange over BGP EVPN: Each PE learns the peer's
   customer MAC over RT2 (a `fdb_map` remote entry pointing at a `bd_peer` whose
   segment is the peer's End.DT2U SID) and the peer's BUM flood endpoint over
   RT3, which creates a second `bd_peer` toward the peer's End.DT2M SID. The
   SAFI 70 session and the RT2 / RT3 SRv6 L2 Service TLV + PMSI decode all work.
2. Data plane, both directions: `ce-tokyo` ⇄ `ce-osaka` ping over the
   stretched L2 domain, with the frame encapsulated via H.Encaps.L2 toward the
   peer's End.DT2U SID (the outer DA captured on the core link) and decapped
   into the far bridge, confirming BGP-learned RT2 actually drives the L2
   forwarding path.
3. BUM flood: The customer hosts carry no static ARP: the ARP broadcast is
   flooded over the EVPN toward each peer's End.DT2M SID and resolved
   dynamically, after which unicast follows over RT2. To see the flood
   itself, `ce-tokyo` drops its entry for `ce-osaka` with busybox `ip neigh flush`
   right before each of three pings, so each ping starts with a broadcast ARP
   request, and `core` must capture one encapsulated toward `pe-osaka`'s End.DT2M
   SID. The capture must have opened before the pings and still be running
   after them.
4. Binding and locator across a restart: `pe-osaka`'s `vbctl vrf-bgp bind`
   and `vbctl locator create` are not repeated after its `vinberod` restarts:
   the binding and `LOC1` (the source locator) come back from the state file,
   and `pe-tokyo`'s RT2 installs `ce-tokyo`'s MAC into bd 100 again. `state.json`
   also restores `br100`, the `hl2` circuit, and the `bgp advertise-evpn-*`
   routes, whereas the `END_DT2` and `END_DT2M` SIDs from `vbctl sid create`
   are map-only and require `settings.pin_maps.enabled`. `test.sh` checks the
   restored control plane and RT2 FDB entry rather than data-plane decap after
   the restart; see
   [persistence.md](../../../../docs/design/en/persistence.md).

`test.sh` first checks that core has tcpdump, which the captures on the core
links run with. core fetches it with `apk add` at boot, retried up to five
times, with the output kept in `/tmp/apk.log`. If it is still missing, core's
start script ends with an error, but containerlab goes on with the deploy, so
the test fails at this check and prints core's `/tmp/apk.log`. The test
itself installs nothing.

When a CI step fails, `diagnostics.sh` prints the full vinberod log and the
vbctl, ip and bridge state of both PEs, core's tool check, `/tmp/apk.log` and
`resolv.conf`, and the addresses, routes and neighbours of every node.

## Scope

RT2 (unicast) + RT3 (Inclusive Multicast / BUM flood); the customer hosts
resolve ARP dynamically over the flood. This scenario does not use
multi-homing (RT4 / ESI / DF election; see
[evpn-multihoming](../evpn-multihoming/)) or auto-advertising of
data-plane-learned MACs (`bgp.global.evpn_auto_advertise`); each PE advertises
its customer MAC and its flood endpoint explicitly at boot.

## Run

```bash
cd examples/interop-clab
make all SCENARIO=evpn-2site      # build + deploy + test + destroy
# or step by step:
make build  SCENARIO=evpn-2site
make deploy SCENARIO=evpn-2site
make test   SCENARIO=evpn-2site
make destroy SCENARIO=evpn-2site
```

Needs Docker, containerlab, and sudo. Because this is an L2VPN with no
customer VRF, the `vrf` kernel module is not required.

## How it is wired

Each PE (see `pe-*/start.sh` and `pe-*/vinbero.yml`):

- bridges its customer port (`eth2`) into bd 100 via `br100` and an `hl2`
  (headend-L2) entry, and registers an `END_DT2` SID (unicast decap) and an
  `END_DT2M` SID (BUM flood decap) that both deliver a core-bound frame into
  `br100`;
- binds bd 100 (the bridge facet of VRF `evi-100`) to the EVPN import route
  target `65000:100` with `vbctl vrf-bgp bind` in `start.sh`, after attaching
  `br100` and before the SID/headend setup. An RT2 or RT3 that arrives before
  the bind is dropped on arrival and replayed from the BGP RIB when the bind
  adds the import RT; binding early avoids that initial gap;
- advertises its customer MAC with `vbctl bgp advertise-evpn-mac` using its
  End.DT2U SID and its flood endpoint with `vbctl bgp advertise-evpn-imet`
  using its End.DT2M SID.

A received RT2 installs `fdb_map[bd, peer-MAC] → bd_peer(End.DT2U SID)` so the
XDP headend H.Encaps.L2's unicast frames toward it; a received RT3 installs a
flood `bd_peer(End.DT2M SID)` that the TC BUM path replicates to, one clone per peer.
