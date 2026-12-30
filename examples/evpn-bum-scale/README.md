# EVPN BUM with nine PEs in one bridge domain

*(日本語: [README.ja.md](./README.ja.md))*

Nine Vinbero PEs form one EVPN bridge domain (bd 100) over an iBGP full mesh.
Each PE advertises its host's MAC as an RT2 (End.DT2U SID) and its flood SID
as an RT3 (End.DT2M SID), so every PE installs, per remote PE, one RT3 flood
peer and one RT2 unicast peer. The RT2 peers take no flood slot: the 8 RT3
peers take 8 of the bridge domain's 32 flood slots. A bridge domain floods to
at most 32 remote PEs (33 nodes); [evpn-bum-scale-33](../evpn-bum-scale-33/)
runs the same test at that size. See
[bum_mode.md](../../docs/design/en/bum_mode.md) for the peer index ranges.

```mermaid
graph LR
    subgraph core[ebs-core: one bridge, no XDP]
      cbr((ebs-cbr))
    end
    ce1[ebs-ce1<br/>10.100.0.1] --- pe1[ebs-pe1<br/>locator fd00:0:1::/48]
    ce2[ebs-ce2<br/>10.100.0.2] --- pe2[ebs-pe2<br/>locator fd00:0:2::/48]
    ce9[ebs-ce9<br/>10.100.0.9] --- pe9[ebs-pe9<br/>locator fd00:0:9::/48]
    pe1 ---|2001:db8:e0::1| cbr
    pe2 ---|2001:db8:e0::2| cbr
    pe9 ---|2001:db8:e0::9| cbr
```

PE 3 to 8 are the same. The PEs peer over their core addresses
(`2001:db8:e0::N`, AS 65100, family `evpn`); each routes the other PEs'
locators to them on the core segment. The core bridge carries no Vinbero
program, so captures on its ports show what each PE sends and receives.

## What the test verifies

Run with `BUM_MODE=tc` (default), `xdp` or `xdp-native`:

1. Every PE installs 16 peers in bd 100 (8 RT3, 8 RT2) and 8 remote MACs, and
   logs no peer index shortage.
2. Known unicast: every host pings every other host once, one at a time
   (resolving it over ARP), then pings them all at once; a unicast frame to
   one host reaches that host's PE and host only. The step prints the pairs
   that lost one of their two pings and the drop counters that grew
   meanwhile.
3. Unknown unicast and broadcast from the first and the last host, and an ARP
   request from host 1: each remote PE receives exactly one copy from the
   core, each remote host exactly one, no PE sends a copy back into the core,
   and the sender's host gets none back.
4. Split horizon on an Ethernet Segment: PE 8 and PE 9 attach the same ESI,
   with their circuits to the host on that segment, and PE 8 advertises a MAC
   with that ESI in an RT2 route. A broadcast from host 8 reaches every PE
   once; PE 9 drops it (`SPLIT_HORIZON_RX`) and host 9 gets no copy, while
   the other hosts get one each.

## Running

```bash
make build            # from the repository root
cd examples/evpn-bum-scale
sudo ./setup.sh
sudo BUM_MODE=tc ./test.sh
sudo ./teardown.sh
```

`NUM_PES=<n>` (the same for `setup.sh` and `test.sh`, at most 33) runs the
topology with another number of PEs; the checks scale with it. With more than
33, the PEs cannot install every remote PE's RT3 peer and the first check
fails: that is the limit of 32 flood slots per bridge domain. The daemons log
to `/tmp/vinbero_ebs_pe<N>.log`.
