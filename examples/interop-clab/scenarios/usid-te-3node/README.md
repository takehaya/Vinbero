# usid-te-3node sends VPN traffic through a Linux uN

The Osaka PE (FRR 10.2.1) advertises `10.2.0.0/24` over iBGP with Color 100 and the uDT4 service SID `fd00:200:2:1::`.
The Tokyo PE (Vinbero) matches the color and the BGP next hop `2001:db8:ff::2` to a local SR Policy through `fd00:200:3::`.
On the core, FRR 10.2.1 runs isisd to install the uN (`End` with `next-csid`) for `fd00:200:3::/48` in Linux.
The underlay routes are static.

```text
ce-tokyo --- pe-tokyo --- eth1 [core] eth2 --- pe-osaka --- ce-osaka
10.1.0.10    Vinbero           FRR/Linux       FRR          10.2.0.10
```

## Run the scenario

Use a host with Docker, containerlab, Python 3 and a kernel that supports VRF and `seg6local End flavors next-csid`.
Run from the repository root.

```sh
make -C examples/interop-clab all SCENARIO=usid-te-3node
```

If the check fails, inspect the lab with `make -C examples/interop-clab status SCENARIO=usid-te-3node`, then run `make -C examples/interop-clab destroy SCENARIO=usid-te-3node`.
The topology shares the PE startup scripts and Vinbero configuration with [usid-l3vpn-2site](../usid-l3vpn-2site/README.md).

## What the captures check

[test.sh](test.sh) runs ping from both sites and [check_wire.py](check_wire.py) compares the same Tokyo echo request on both core interfaces.
The inner IPv4 packet is 84 bytes: 20 bytes of IPv4, 8 of ICMP, and 56 of data.
The lengths below include the outer IPv6 header and exclude Ethernet.

| Policy segment metadata | Destination on eth1 | Destination on eth2 | IPv6 bytes on each link |
|---|---|---|---|
| `0x002b:32/16/0/80` | `fd00:200:3:2:1::` | `fd00:200:2:1::` | 124 |
| Omitted | `fd00:200:3::` | `fd00:200:2:1::` | 148 |

With the NEXT-C-SID behavior and structure, Vinbero folds the Osaka node and function into the same container as the uN.
The core shifts out `3`, leaving the service SID for Osaka to decapsulate.
IPv6 Next Header is 4 (IPv4) on both links.

The test then updates the same policy without `--segment-meta`.
Vinbero can no longer assume the waypoint shifts C-SIDs, so H.Encaps.Red carries the service SID in a 24-byte SRH.
The core sees an empty argument and processes the SRH as End, changing Segments Left from 1 to 0.
