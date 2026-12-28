# evpn-irb-usid-ha

An FRR route reflector (rr) is the only BGP neighbor of each PE in AS 65100.
The two Vinbero PEs use F4816 uSID locators and symmetric IRB. PE1 also
exchanges VPNv4 routes with PE3 through rr. PE2 speaks only EVPN and PE3
only VPNv4, so neither family can provide a fallback for the other.

| Host | Gateway | PE | Routes exchanged through rr |
| --- | --- | --- | --- |
| ce1 (10.10.0.10) | 10.10.0.1 | pe1 (Vinbero) | EVPN and VPNv4 |
| ce2 (10.20.0.10) | 10.20.0.1 | pe2 (Vinbero) | EVPN |
| ce3 (10.30.0.10) | 10.30.0.1 | pe3 (FRR 10.2.1) | VPNv4 |

[clab.yml](clab.yml) uses `quay.io/frrouting/frr:master` for rr because
FRR releases through 10.7.1 drop Prefix-SID when reflecting EVPN routes.
Quay removes old digests when the tag moves. We will pin the first release
that preserves Prefix-SID. Until then, CI runs this scenario only on pushes
to `main` and manual runs (`workflow_dispatch`).

The test prints rr's FRR version and checks that PE2 installs PE1's RT5
for `10.10.0.0/24` with PE1's End.DT4 SID.

Run from [examples/interop-clab](../../README.md) with the usual prerequisites.

```sh
make all SCENARIO=evpn-irb-usid-ha
```

After both subnets appear on the remote PEs, ce1 pings ce2 and ce3 every
20 ms. The test stops pe1's vinberod with SIGKILL. FRR must retain pe1's
10.10.0.0/24 EVPN RT5 as stale while the daemon is down, and both probes
must still receive replies. PE1 keeps its forwarding state in pinned maps.

After restart, pe1 must sweep the previous state on End-of-RIB and rr
must show a fresh RT5. Both probes must receive replies after the sweep
and report zero loss. On failure, inspect the BGP tables, headend routes,
daemon logs and ping output printed by [test.sh](test.sh).
