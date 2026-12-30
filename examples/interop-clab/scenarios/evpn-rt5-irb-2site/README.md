# evpn-rt5-irb-2site (routing between subnets with EVPN RT5 and IRB, Vinbero ⇄ Vinbero)

*(日本語: [README.ja.md](./README.ja.md))*

A [containerlab](https://containerlab.dev/) scenario that runs the example
[Routing between subnets with RT5 and IRB](../../../../docs/design/en/srv6_bgp.md#routing-between-subnets-with-rt5-and-irb)
as written, on two Vinbero PEs with one subnet each.
Each PE has an IRB gateway on its bridge in the L3 VRF `blue`.
It advertises its subnet and its gateway address as EVPN RT5s and each host it learns as an RT2 with an L3 service SID.
The other PE routes to the subnet over the RT5 before it knows any host there.

## Topology

```mermaid
graph LR
    H1["host1<br/>10.1.0.10/24<br/>gw 10.1.0.1"]
    PE1["pe1<br/>Vinbero PE<br/>br100, BD 100<br/>LOC1 fd00:1::/48"]
    CORE["core<br/>IPv6 backbone"]
    PE2["pe2<br/>Vinbero PE<br/>br200, BD 200<br/>LOC1 fd00:2::/48"]
    H2["host2<br/>10.2.0.20/24<br/>gw 10.2.0.1"]

    H1 --- PE1
    PE1 --- CORE
    CORE --- PE2
    PE2 --- H2
```

Both PEs are in AS 65000 and peer iBGP over their loopbacks (`2001:db8::1` / `::2`) with the VPNv4 and EVPN families.
`core` is a plain IPv6 router that forwards by the outer header.
Each host's default route points at its gateway.

## What it proves

`pe*/start.sh` sets each PE up with the commands of the guide, in its order: the configuration file, underlay routes, bridge and L2 headend circuit of [Example: BGP L3VPN and EVPN setup](../../../../docs/design/en/getting_started.md#example-bgp-l3vpn-and-evpn-setup), then the `vrf create`, `vrf-bgp bind` and `vrf irb-attach` commands of the section for each PE.
Each command is logged to `/var/log/setup.log`, and `test.sh` fails first if one of them failed.
`test.sh` then checks:

1. Checks with RT5s only: Before either host has sent a packet, `vinbero vrf irb-list` shows the gateway with `L3_VRF` `blue` and `MODE` `symmetric`, `vinbero sid list` has the End.DT4 SID of `blue`, and `vinbero headend-v4 list --vrf blue` has the other PE's `/24` and gateway `/32` with the other PE's End.DT4 SID in `SEGMENTS`, and no host `/32`.
2. Host routes: As the guide says, each host pings its gateway as the first packet it sends. `pe1` then has `10.2.0.20/32` and `pe2` has `10.1.0.10/32` (the RT2s) toward the other PE's End.DT4 SID.
3. Host to host: `host1` and `host2` ping each other both ways, and `core` must see each echo request encapsulated toward the other PE's End.DT4 SID.
4. Pings over the RT5 only: Each host gets a second address that nothing has used, `10.1.0.11` and `10.2.0.21`. While the ingress PE has only the other PE's `/24` for it, `host1` pings `10.2.0.21` and `host2` pings `10.1.0.11`. Each ping must be answered, with the echo request encapsulated toward the other PE's End.DT4 SID.
5. Restart: `pe2`'s `vinberod` is stopped with SIGTERM. `pe1` removes `pe2`'s routes, and a new `vinberod` is started with nothing done again. It restores the gateway from the IRB record and keeps its End.DT4 SID. `pe1` gets `pe2`'s RT5s and `host2`'s RT2 again before `host2` has sent anything after the restart, and the pings pass both ways again.
6. Asymmetric IRB: On `pe1`, as [IRB forwarding](../../../../docs/design/en/fdb_vrf.md#asymmetric-irb) describes, egress BD 200 (`br200`, no port) imports the RT2s of RT `65000:200` and gets a gateway in `10.2.0.0/24`, and both gateways switch to `--mode asymmetric`. `pe1`'s `br200` then has `host2`'s address at `host2`'s MAC from `pe2`'s RT2. `pe1` routes `host1`'s packets into BD 200 and encapsulates them at L2 toward `pe2`'s End.DT2U SID, which `core` sees. `pe1` keeps `host1` in `br100`'s neighbour table, and its RT2 for `host1` no longer carries an L3 SID, so `pe2` removes `10.1.0.10/32` and replies over `pe1`'s RT5 `/24`.
   `pe1` now also has `br200`'s connected `10.2.0.0/24` and `10.2.0.1/32` and advertises them as RT5s; `pe2` keeps delivering its own subnet locally ([connected prefixes](../../../../docs/design/en/vrf.md#connected-prefixes-and-own-addresses)), which this section does not check further.

When a CI step fails, `diagnostics.sh` prints the setup log, the full vinberod log and the vinbero, ip and bridge state of both PEs, core's tool check, and the addresses, routes and neighbours of every node.

## Scope

IPv4 only, one L3 VRF, one host per PE.
The RT5s carry no router MAC and use End.DT4 (no `--evpn-rt5-dt46`).
This scenario does not check the log, and the log has warnings that are expected here.
Each PE warns `EVPN route is not usable` for each RT2 and RT3 of the other PE's bridge domain, because it binds no bridge domain to that RT; the host route of such an RT2 is installed in `blue` all the same.
The PE whose binding comes up after the other's routes arrive also warns once that RT5s and host routes are installed in the global VRF until a binding declares EVPN route targets.

## Run

```bash
cd examples/interop-clab
make all SCENARIO=evpn-rt5-irb-2site      # build + deploy + test + destroy
# or step by step:
make build   SCENARIO=evpn-rt5-irb-2site
make deploy  SCENARIO=evpn-rt5-irb-2site
make test    SCENARIO=evpn-rt5-irb-2site
make destroy SCENARIO=evpn-rt5-irb-2site
```

Needs Docker, containerlab, and sudo, plus the `vrf` kernel module for `blue`, which `make deploy` loads.
