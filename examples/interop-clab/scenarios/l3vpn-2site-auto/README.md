# l3vpn-2site-auto — auto-advertise SRv6 L3VPN interop (Vinbero ⇄ FRR)

*(日本語: [README.ja.md](./README.ja.md))*

The auto-advertise variant of [l3vpn-2site](../l3vpn-2site/). The topology,
addressing, and FRR PE are identical; the only difference is how the Vinbero PE
originates its customer route.

In `l3vpn-2site`, Vinbero advertises `10.1.0.0/24` with explicit
`vbctl sid create` + `vbctl bgp advertise-vpn` calls. Here, Vinbero advertises
it **automatically from config**: `bgp.global.auto_advertise: true` plus a
VRF binding with `redistribute: [static]` (`vbctl vrf-bgp bind` in
`start.sh`). The exporter (`pkg/bgp/export`) mints the End.DT4/DT6 service SID
from `LOC1` and advertises the VRF-local prefix on its own — no `vbctl`
advertise call, the receive-direction mirror of `pkg/bgp/apply`.

## What differs from l3vpn-2site

- **vinbero/vinbero.yml**: `bgp.locators` declares `LOC1` statically so
  `bgp.global.source_locator` is registered before the BGP session receives
  routes, and `LOC1` is already registered when `start.sh` binds `vrf-cust`
  (the exporter resolves `default_locator` at bind time);
  `bgp.global.auto_advertise: true`; `bgp.global.next_hop` is the PE loopback
  (the BGP next hop must be a normal node address — a locator base is a
  subnet-router anycast address that a receiving PE treats as local, breaking
  forwarding).
- **vinbero/start.sh**: no `vbctl sid create` / `bgp advertise-vpn`. It binds
  `vrf-cust` with `vbctl vrf-bgp bind` (`--rd`, `--rt`, `--default-locator`,
  `--redistribute static`). The customer route is added with `proto static` so
  the `redistribute: [static]` allowlist forwards it (a bare `ip route` is
  `RTPROT_BOOT`, excluded to avoid leaking casual routes into the VPN).
- **vinbero/start.sh** also makes `eth2` (the ce-tokyo port) an access circuit
  of `vrf-cust` (`vbctl vrf ac-add`). A received VPN route is installed in the
  VRF that imports it, and a packet is looked up in the VRF of the AC it
  enters on, so without the AC ce-tokyo's packets would be looked up in the
  global VRF and miss. `eth2` is not enslaved to `vrf-cust`: a packet with no
  route in `vrf-cust` is passed to the kernel, which looks it up in the main
  table. `test.sh` checks `10.2.0.0/24` with `headend-v4 list --vrf vrf-cust`
  and that the global VRF does not have it.
- **frr/start.sh**: needs no per-SID `/128` glue route. The auto-minted SID
  `fd00:100:0:10::` (function `0x10`, the first auto-allocated End.DT4) falls
  inside `frr.conf`'s static `fd00:100::/48` route via the core.

The advertised SID is dynamic, so `test.sh` discovers Vinbero's End.DT4 SID
rather than hard-coding it.

## Run

Needs Docker, `containerlab`, and `sudo`. From `examples/interop-clab/`:

```bash
make all SCENARIO=l3vpn-2site-auto
```

## What test.sh checks

The same four things as `l3vpn-2site` — iBGP Established, FRR → Vinbero SRv6
Service TLV decode (with RFC 9252 §4 transposition), Vinbero → FRR encode, and a
bidirectional `ping` between `ce-tokyo` and `ce-osaka` over the SRv6 L3VPN —
except the Vinbero → FRR route is originated by the auto-advertise exporter with
no operator RPC.
