# Vinbero interop labs (containerlab)

An interop test library where each lab peers Vinbero against an
independent, third-party routing implementation and asserts that
they interoperate on the wire. Tests cover both the control plane
(BGP and RFC 9252 SRv6 Service TLVs) and the data plane, sending real
traffic over SRv6.

Vinbero is always the implementation under test. The peer is
whatever independent implementation best exercises the feature a given
scenario targets, such as FRRouting today, or SR Linux and others as
future scenarios need a peer that supports a feature FRR lacks. The peer
is therefore scoped to a *scenario*, never to the lab as a whole.

```mermaid
graph LR
    CE_A[Customer site A] --- VIN["Vinbero PE<br/>(under test)"]
    VIN === CORE[Provider core]
    CORE === PEER["Third-party PE<br/>(FRR / SR Linux / …)"]
    PEER --- CE_B[Customer site B]
```

Each scenario lives under `scenarios/<name>/` and is driven through the
shared `Makefile` with the `SCENARIO` variable. The exception is
`usid-te-3node`, which takes its PE configuration from `usid-l3vpn-2site`.

## Scenarios

Each row links to the scenario's own README.

| Scenario | Peer | What it proves |
|----------|------|----------------|
| [`l3vpn-2site`](scenarios/l3vpn-2site/README.md) | FRR 10.2.1 | 2-site SRv6 L3VPN: VPNv4/VPNv6 Service TLV encode and decode (RFC 9252 §4 transposition) and a bidirectional SRv6 data-plane ping. |
| [`l3vpn-2site-auto`](scenarios/l3vpn-2site-auto/README.md) | FRR 10.2.1 | The same L3VPN, with Vinbero originating its VRF route automatically from config (`auto_advertise` and a `vbctl vrf-bgp bind` binding) via the `pkg/bgp/export` exporter, with no `vbctl` advertise call. |
| [`l3vpn-2site-gr`](scenarios/l3vpn-2site-gr/README.md) | FRR 10.2.1 | The auto-advertise L3VPN with `settings.graceful_restart`: vinberod is restarted with SIGTERM and SIGKILL while the CEs ping every 2 ms, FRR acts as the graceful restart helper, and no ping may be lost. |
| [`usid-l3vpn-2site`](scenarios/usid-l3vpn-2site/README.md) | FRR 10.2.1 | The 2-site L3VPN over uSID (NEXT-C-SID F3216, RFC 9800): both PEs use uSID locators, routes carry the RFC 9252 SID Structure, and Vinbero installs H.Encaps.Red with no SRH on the wire. |
| [`usid-te-3node`](scenarios/usid-te-3node/README.md) | FRR 10.2.1 ×2 | Color steers VPNv4 traffic through a Linux uN. Captures on both links check the destination and packet length with a folded service SID and with an SRH. |
| [`ecmp-2site`](scenarios/ecmp-2site/README.md) | FRR 10.2.1 ×2 | A dual-homed far site: two FRR PEs advertise one prefix, Vinbero aggregates them into an ECMP group, spreads flows over both, and the SRv6 prober masks a cut path in hundreds of milliseconds. |
| [`sr-policy-2site`](scenarios/sr-policy-2site/README.md) | FRR 10.2.1 | Color-based SR Policy steering (RFC 9256 / RFC 9252 §8): FRR tags a route with a Color Extended Community and Vinbero steers it onto an operator-defined SR Policy carrying a two-segment service chain. |
| [`sr-policy-bgp-2site`](scenarios/sr-policy-bgp-2site/README.md) | Vinbero | Edge-to-edge SR Policy exchange over BGP (SAFI 73): both PEs advertise and receive SR Policies and steer their L3VPN traffic through a shared TE waypoint, exercising the SR Policy receive and decode path. |
| [`evpn-2site`](scenarios/evpn-2site/README.md) | Vinbero | SRv6 EVPN L2VPN (ELAN): RT2 (MAC/IP) unicast + RT3 (Inclusive Multicast) BUM flood, a stretched broadcast domain signalled entirely by BGP EVPN. |
| [`evpn-rt5-irb-2site`](scenarios/evpn-rt5-irb-2site/README.md) | Vinbero | The RT5 and IRB example of the guide as written: two subnets routed over SRv6 by RT5 (subnets) and RT2 (hosts) with a symmetric IRB gateway on each PE, before and after the hosts are learned, across a vinberod restart, and with asymmetric IRB on one PE. |
| [`evpn-irb-usid-ha`](scenarios/evpn-irb-usid-ha/README.md) | FRR | FRR reflects EVPN between two Vinbero PEs and VPNv4 to a third PE. Both paths must carry every ping while one vinberod restarts after SIGKILL. |
| [`evpn-multihoming`](scenarios/evpn-multihoming/README.md) | Vinbero | SRv6 EVPN multi-homing: RT4 (Ethernet Segment) with DF election + split-horizon for a dual-homed CE. |
| [`cplane-plugin-2site`](scenarios/cplane-plugin-2site/README.md) | Vinbero | An operator's own SRv6 endpoint behavior, end to end: one node's control-plane plugin advertises a route carrying a codepoint from IANA Private Use, the other's plugin claims it and declares the forwarding state, and traffic rides state that exists only because a plugin put it there. |
| [`mup-2site`](scenarios/mup-2site/README.md) | Vinbero | SRv6 MUP (SAFI 85, `draft-mpmz-bess-mup-safi` / RFC 9433): a MUP controller signals UE-session state over iBGP, GW/PE nodes program the SRv6 GTP data plane, and emulated gNB/DN endpoints drive real GTP-U ⇄ SRv6 traffic. |
| [`mup-2site-multivrf`](scenarios/mup-2site-multivrf/README.md) | Vinbero | Per-VRF MUP uplink scoping: two VPNs share one Vinbero MUP-GW and one MUP-PE with the same N3 endpoint, TEID, UE address and DN address, and only the GW access interface a packet arrives on separates their uplink traffic. |

## Layout

```
examples/interop-clab/
├── README.md                 # this file — overview + scenario index
├── Makefile                  # build shared images; deploy/test/destroy a scenario
├── images/                   # shared container images, one subdir per implementation
│   ├── vinbero/Dockerfile     # vinberod + vbctl runtime image
│   └── frr/                   # FRR peer image
│       ├── Dockerfile
│       └── daemons
└── scenarios/                 # one subdir per scenario (see the table above)
    ├── l3vpn-2site/
    │   ├── README.md          # this scenario's detailed doc (+ README.ja.md)
    │   ├── clab.yml           # containerlab topology
    │   ├── test.sh            # scenario assertions
    │   ├── core/start.sh
    │   ├── frr/{frr.conf,start.sh}
    │   └── vinbero/{vinbero.yml,start.sh}
    ├── l3vpn-2site-auto/
    ├── l3vpn-2site-gr/
    ├── usid-l3vpn-2site/
    ├── usid-te-3node/
    ├── ecmp-2site/
    ├── sr-policy-2site/
    ├── sr-policy-bgp-2site/
    ├── evpn-2site/
    ├── evpn-rt5-irb-2site/
    ├── evpn-irb-usid-ha/
    ├── evpn-multihoming/
    ├── cplane-plugin-2site/
    ├── mup-2site/
    └── mup-2site-multivrf/
```

`images/` is per-implementation so a future `images/srlinux/` slots in
naturally. The shared images are built once and reused by every
scenario.

## Prerequisites

* Docker
* [containerlab](https://containerlab.dev/install/)
* `sudo` (containerlab needs it)
* `python3` (scenarios may parse router JSON output)

The Vinbero runtime image is built straight from the repo. The BPF
objects are committed under `pkg/bpf/` and embedded via `go:embed`, so
no `make bpf-gen` is required.

## Run

```bash
make build                       # build the shared container images
make deploy                      # bring the default scenario up
make test                        # run the scenario's assertions
make destroy                     # tear it down

make all                         # build + deploy + test + destroy
make all SCENARIO=l3vpn-2site     # pick a scenario explicitly
```

`SCENARIO` defaults to `l3vpn-2site`. Other targets:

| Target           | Effect                                                       |
|------------------|--------------------------------------------------------------|
| `make scenarios` | List the available scenarios under `scenarios/`.             |
| `make status`    | Dump BGP / headend state for the selected scenario.          |
| `make logs`      | Dump the daemon logs for the selected scenario.              |
| `make reload`    | `destroy` then `deploy` the selected scenario.               |

Containers are named `clab-<scenario>-<node>` (e.g.
`clab-l3vpn-2site-pe-tokyo`).

## FRR peers and VPNv4

Vinbero sends its VPNv4 routes with an IPv6 next hop, and RFC 8950 allows that only to a peer that lists VPNv4 in its Extended Next Hop Encoding capability. FRR lists it for a neighbor given by a global IPv6 address only with `neighbor <peer> capability extended-nexthop`, which every FRR config here carries. Without it the session comes up and VPNv6 works, but no VPNv4 route reaches FRR and vinberod logs a warning that names the peer and `vpnv4`. See [srv6_bgp.md](../../docs/design/en/srv6_bgp.md#vpnv4-routes-and-extended-next-hop-encoding) for details.

## How to add a scenario

1. Create `scenarios/<name>/` with at least a `clab.yml` and a
   `test.sh`.
2. Set the topology's `name:` to the scenario name (`name: <name>`) so
   its containers are `clab-<name>-<node>` and do not collide with other
   scenarios. Reference the container names that way in `test.sh`.
3. Reuse the shared images from `images/` where possible. If the
   scenario needs a peer implementation that does not yet have an image,
   add `images/<impl>/` and a matching `build-<impl>` target to the
   `Makefile`.
4. Keep `clab.yml` `binds:` relative to the `clab.yml` file; bind
   sources like `vinbero/start.sh` resolve against `scenarios/<name>/`.
5. Make `test.sh` self-contained: it should gate on readiness rather
   than sleep, and exit non-zero on the first failed assertion.
6. Add a row to the scenario index table above and a
   `scenarios/<name>/README.md` describing the scenario.

Run it with `make all SCENARIO=<name>`.
