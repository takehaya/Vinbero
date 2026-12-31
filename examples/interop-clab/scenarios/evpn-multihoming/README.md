# evpn-multihoming (SRv6 EVPN multi-homing, RT4 DF election + split-horizon + RT1 aliasing)

*(日本語: [README.ja.md](./README.ja.md))*

A [containerlab](https://containerlab.dev/) scenario where three Vinbero PEs run
an SRv6 EVPN L2VPN (ELAN) in which one customer is dual-homed. `ce-mh`
attaches to both `pe1` and `pe2` through a shared Ethernet Segment (ES-1); `pe3`
is the remote PE for the single-homed `ce-remote`. `pe1` and `pe2` advertise the
segment as a BGP EVPN RT4 (Ethernet Segment route, AFI 25 / SAFI 70) carrying an
ES-Import route target, each independently runs DF election (the lowest PE
address of the segment, see
[srv6_bgp.md](../../../../docs/design/en/srv6_bgp.md#multi-homing-rt4--df-election--split-horizon)),
and they agree on a single Designated Forwarder. Combined with split-horizon,
this keeps BUM traffic from reaching the dual-homed CE more than once and stops a
forwarding loop. Multi-homing is signalled entirely by BGP EVPN, with no separate
controller and no FRR.

## Topology

```mermaid
graph LR
    CEMH["ce-mh<br/>10.0.0.10<br/>aa:bb:cc:00:00:10<br/>(dual-homed, ES-1)"]
    PE1["pe1<br/>Vinbero PE — DF<br/>fd00:100::"]
    PE2["pe2<br/>Vinbero PE — non-DF<br/>fd00:200::"]
    CORE["core<br/>IPv6 backbone"]
    PE3["pe3<br/>Vinbero PE<br/>fd00:300::"]
    CER["ce-remote<br/>10.0.0.30<br/>aa:bb:cc:00:00:30"]

    CEMH --- PE1
    CEMH --- PE2
    PE1 --- CORE
    PE2 --- CORE
    CORE --- PE3
    PE3 --- CER
```

One bridge domain (bd 100) stretched over SRv6. All three PEs are in provider AS
65100 and peer iBGP in a full mesh over their loopbacks
(`2001:db8:ff::1` / `::2` / `::3`) carrying the EVPN family. `ce-mh` reaches both
`pe1` and `pe2` through a bond of its two links (a LAG) with a pinned MAC, so
the same customer MAC is learned on the one Ethernet Segment ES-1
(`00:00:00:00:00:00:00:00:00:01`). An All-Active segment needs a LAG per
RFC 7432 Section 8.5. A CE that bridged its two links instead would send the
BUM one PE delivers (the DF, or either PE before the election) back out on the
other link, and the other PE would take the remote hosts' MACs as moved onto
the segment; a bridged network without a LAG belongs on a Single-Active
segment. The bond is balance-rr, which spreads the frames of a flow over both
links rather than hashing them to one as the RFC's CE does; no step depends on
it. `core` is a plain IPv6 router that forwards by
the outer header.

## What it proves

1. ES membership and DF election over BGP EVPN: `pe1` and `pe2` each advertise
   ES-1 as an RT4 with the ES-Import RT `00:00:00:00:00:01` and their own encap
   source as the next hop. Each PE collects the candidate set
   {`fd00:100::`, `fd00:200::`} from the received RT4 plus its local source and
   elects the lowest source. Both independently elect `fd00:100::` (`pe1`)
   as DF, showing the election is deterministic and agrees across PEs.
2. MAC exchange over RT2: `pe3` learns `ce-mh`'s MAC and both `pe1`/`pe2`
   learn `ce-remote`'s MAC over RT2 (a `fdb_map` remote entry toward the peer's
   End.DT2U SID).
3. Data plane, both directions: `ce-mh` ⇄ `ce-remote` ping over the stretched
   L2 domain across the SRv6 core.
4. BUM single delivery: A BUM frame flooded from `pe3` toward both `pe1` and
   `pe2`'s End.DT2M reaches the dual-homed `ce-mh` exactly once: the DF
   (`pe1`) forwards while the non-DF (`pe2`) drops at `es_rx_verdict`, and
   split-horizon prevents either PE re-flooding the other's BUM back to the
   shared CE. `test.sh` sends three broadcast ARP probes (`arping -b`, checked
   by `check_bum_arp.py` for one expected reply each) and then pings:
   `ce-remote` sees no duplicate (`DUP!`) replies, and
   both `pe1` and `pe2` keep the RT2's entry for `ce-remote`'s MAC: no frame of
   it comes back from the CE onto the segment.
   Before the probes the test waits until every PE's flood list holds the
   other two PEs' End.DT2M SIDs: DF election needs only the `pe1`–`pe2`
   session, and until `pe3` has `pe1`'s RT3 it floods BUM to the non-DF alone.
5. RT1 aliasing: `pe1` and `pe2` both advertise the two Ethernet A-D forms
   for ES-1: per-ES (MAX-ET, ESI Label extended community with the
   Single-Active bit clear) and per-EVI carrying their own End.DT2U SID. `pe3`
   folds the segment into one EVPN ECMP group with a member per PE and
   points `ce-mh`'s MAC at the group. Known-unicast toward the dual-homed CE
   spreads across both PEs instead of following only the RT2 advertiser,
   per RFC 7432 §8.4.
6. RT1 mass withdraw: Withdrawing `pe2`'s per-ES route alone shrinks
   `pe3`'s group to `pe1` in one BGP update without per-MAC withdraws while
   unicast keeps flowing; re-advertising heals the group back to two members
   per RFC 7432 §8.2.
7. RT2 withdrawal with RT3/RT4 intact: Withdrawing both `pe1` and `pe2`
   RT2s for `ce-mh` removes `ce-mh`'s MAC from `pe3`'s `fdb_map` while flood
   peers (RT3), DF election (RT4) and the two-member ES group (RT1) remain,
   and broadcast ARP stays single-delivery without looping; re-advertising both
   RT2s restores the MAC and ICMP delivery.

## Scope

RT1 (Ethernet A-D: aliasing + mass withdraw) + RT4 (Ethernet Segment) +
DF election + Local-Bias / static-DF split-horizon, layered on the RT2
(unicast) + RT3 (Inclusive Multicast / BUM flood) core from
[evpn-2site](../evpn-2site/). `ALL_ACTIVE` redundancy is required for aliasing,
while BUM stays DF-gated. The customer hosts resolve ARP dynamically over the
flood. Each PE advertises its customer MAC, flood endpoint, and (on the
multi-homed PEs) Ethernet Segment and both A-D forms explicitly at boot.

## Run

```bash
cd examples/interop-clab
make all SCENARIO=evpn-multihoming      # build + deploy + test + destroy
# or step by step:
make build   SCENARIO=evpn-multihoming
make deploy  SCENARIO=evpn-multihoming
make test    SCENARIO=evpn-multihoming
make destroy SCENARIO=evpn-multihoming
```

Needs Docker, containerlab, sudo and the `bonding` kernel module for `ce-mh`,
which `make deploy` loads with `max_bonds=0` (loaded on demand from the
container, it would add a `bond0` to the host). Load it without a `mode`
option: the test checks that the bond is `balance-rr`. Because this is an
L2VPN with no customer VRF, the `vrf` kernel module is not required.

## How it is wired

This scenario advertises RT4 manually and omits `--rd` on `es create`.
`--df-link-tracking` cannot withdraw this operator route on link loss.

The multi-homed PEs (`pe1` / `pe2`, see `pe*/start.sh` and `pe*/vinbero.yml`):

- bridge the ES-facing customer port (`eth2`) into bd 100 and register the
  Ethernet Segment with `vbctl es create --esi <ESI> --local-attached
  --local-pe <encap source> --mode ALL_ACTIVE`, then tag the `hl2` headend
  with the same ESI for TX/RX split-horizon;
- register `END_DT2` (unicast decap) and `END_DT2M` (BUM flood decap) SIDs that
  deliver a core-bound frame into `br100`;
- advertise the customer MAC (`advertise-evpn-mac`, End.DT2U SID), the flood
  endpoint (`advertise-evpn-imet`, End.DT2M SID), and the Ethernet Segment
  using `advertise-evpn-es` with the ES-Import RT and local encap source as
  next hop. A received
  RT4 for a locally attached ESI re-runs the DF election and writes the winner to
  `esi_map`; the non-DF PE then drops End.DT2M-decapped BUM toward the CE;
- advertise both RT1 forms (`advertise-evpn-ad`): `--per-es` emits the MAX-ET
  route whose ESI Label extended community says the segment is all-active (the
  mass-withdraw handle), and `--ethernet-tag 0 --sid <End.DT2U>` emits the
  per-EVI route carrying the SID that aliased traffic lands on.

`pe3` is single-homed: it attaches `ce-remote` normally with no ESI and no RT4,
learns `ce-mh` via RT2, and floods toward both `pe1`/`pe2`'s End.DT2M. From the
received A-D pairs it synthesizes an ES-wide `bd_peer` (peer index 32–63,
between the flood slots 0–31 and the unicast peers 64 and up) backed by an
EVPN ECMP group (group id ≥ 0x80000000) and
repoints `ce-mh`'s FDB entry at it. That group is what `vbctl headend-group
list` shows and the aliasing and mass-withdraw assertions read.

For `diagnostics.sh`, every PE runs with `enable_stats: true` and its
`start.sh` captures BGP and ICMPv6 on `eth1` for the first 60 seconds
(`/var/log/bgp-start.pcap`), so a session that comes up late can be traced.

The ESI uses type 0 (arbitrary): the leading byte is the ESI type, so a
leading `01` would be parsed as a LACP ESI whose last octet must be `0x00` and
gets rejected. Type 0 carries no such structural constraint.

### iBGP full mesh and passive neighbors

A three-node iBGP full mesh has both ends of every pair dial each other at once.
That connection collision makes gobgp tear a freshly ESTABLISHED socket back
down and the session flaps. To pin each pair to a single TCP direction, the
neighbor with the higher loopback (`pe2` toward `pe1`; `pe3` toward `pe1` and
`pe2`) is marked `passive: true` in `vinbero.yml`. Only the lower-loopback end
dials, so no collision occurs.
