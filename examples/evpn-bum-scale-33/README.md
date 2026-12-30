# EVPN BUM with 33 PEs in one bridge domain

*(日本語: [README.ja.md](./README.ja.md))*

[evpn-bum-scale](../evpn-bum-scale/) run with `NUM_PES=33`: 33 Vinbero PEs
form one EVPN bridge domain over a 528-session iBGP full mesh. Every PE
installs 32 RT3 flood peers, filling all 32 flood slots of a bridge domain,
which is the maximum a bridge domain can flood to (32 remote PEs, 33 nodes
total). The 32 RT2 unicast peers take no flood slots.

The checks are those of evpn-bum-scale at this size: all 64 peers and 32
remote MACs on every PE, known unicast between every pair of hosts, and
exactly one copy of unknown unicast, broadcast, and ARP at every remote PE
and host with none sent back into the core. It also verifies RX split horizon
on an Ethernet Segment shared by PE 32 and PE 33.

It runs 33 daemons and, during each flood check, about 100 packet captures
at a time; on 4 CPUs a run takes about three minutes. CI runs it in all three
BUM modes, just like evpn-bum-scale.

```bash
make build            # from the repository root
cd examples/evpn-bum-scale-33
sudo ./setup.sh
sudo BUM_MODE=tc ./test.sh        # or xdp, xdp-native
sudo ./teardown.sh
```
