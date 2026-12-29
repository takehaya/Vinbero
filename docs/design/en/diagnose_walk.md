# Trace a missing ping reply

Suppose `10.1.0.10` in Tokyo gets no reply when it pings `10.2.0.10` in Osaka in the [two-site L3VPN lab](../../../examples/interop-clab/scenarios/l3vpn-2site/README.md).
If you have confirmed that the request reached the Osaka host, start with the last section on the return path.

| Direction | Destination prefix at ingress | SID at egress |
|---|---|---|
| Forward path from Tokyo | `10.2.0.0/24` | `fd00:200:0:1::` in Osaka |
| Return path from Osaka | `10.1.0.0/24` | `fd00:100:0:1::` in Tokyo |

Set these variables on the host running the lab. Use the same shell for the remaining commands. The Tokyo container provides `vbctl` as an alias for `vinbero`.

```bash
tokyo=clab-l3vpn-2site-pe-tokyo
osaka=clab-l3vpn-2site-pe-osaka
core=clab-l3vpn-2site-core
```

The [lab configuration](../../../examples/interop-clab/scenarios/l3vpn-2site/vinbero/vinbero.yml) sets `enable_stats: false`. Counters that stay at zero in `stats show` cannot tell you whether packets arrived.

## The BGP session stays down

```bash
docker exec "$osaka" vtysh -c 'show bgp summary json'
docker exec "$tokyo" ip -6 route get 2001:db8:ff::2
docker exec "$osaka" ip -6 route get 2001:db8:ff::1
```

In the Osaka summary, find Tokyo’s `2001:db8:ff::1` under `peers` in `ipv4Vpn`. If its state is `Established`, check the VPN route next. Otherwise, inspect the routes to the peer loopbacks on both sides. The Tokyo lookup should show `src 2001:db8:ff::1` because the [Osaka BGP configuration](../../../examples/interop-clab/scenarios/l3vpn-2site/frr/frr.conf) expects connections from that address.

## Tokyo has no route to Osaka in its forwarding table

```bash
docker exec "$tokyo" vbctl headend-v4 list --vrf global
docker exec "$osaka" vtysh -c 'show bgp ipv4 vpn 10.2.0.0/24'
docker exec "$tokyo" vbctl locator list
```

If Tokyo lacks `10.2.0.0/24` under `TRIGGER PREFIX`, check the Osaka VPN table. If the prefix is absent there too, check that FRR exports connected routes from `vrf-cust` into the VPN. If Osaka has the route, check that Tokyo registered `LOC1` (`fd00:100::/48`) as its encapsulation source locator.

If Tokyo has the route, look for `fd00:200:0:1::` under `SEGMENTS`. Osaka’s BGP output can show `fd00:200::`. The difference is expected because Tokyo [reconstructs part of the SID from the VPN label](route_walk.md).

## Tokyo has the route but the request never reaches Osaka

```bash
docker exec "$tokyo" ip -6 route get fd00:200:0:1::
docker exec "$tokyo" ip -6 neigh show dev eth1
docker exec "$core" ip -6 route show
docker exec "$osaka" ip -6 route show table all
docker exec "$osaka" ip route show vrf vrf-cust
```

Check that Tokyo uses next hop `2001:db8:1::2` and that its neighbour entry does not stay in `FAILED`. On the core router, `fd00:200::/48` should use `eth2` toward Osaka. The BGP loopback uses a separate route, so the session can be up even when the SID route is missing.

Osaka needs a `seg6local` entry for `End.DT4` at this SID and a route for `10.2.0.0/24` that sends the recovered IPv4 packet out of `eth1`.

## The reply never makes it back to Tokyo

```bash
docker exec "$osaka" vtysh -c 'show bgp ipv4 vpn 10.1.0.0/24'
docker exec "$osaka" ip route show vrf vrf-cust 10.1.0.0/24
docker exec "$osaka" ip -6 route get fd00:100:0:1::
docker exec "$tokyo" vbctl sid list
docker exec "$tokyo" ip route show table 100
```

If Osaka has the BGP route but the customer VRF lacks an `encap seg6` route, inspect the import policy. Tokyo exports and Osaka imports route target `65000:200` in this lab.

If the return SID has an IPv6 route, check the Tokyo row for `fd00:100:0:1::/128`. Expect `END_DT4` under `ACTION` and `vrf-cust` under `VRF`. Table 100 should route `10.1.0.0/24` through `eth2`. Tokyo uses the global VRF on the forward path. The return IPv4 lookup uses a separate table configured by the [Tokyo startup script](../../../examples/interop-clab/scenarios/l3vpn-2site/vinbero/start.sh).

If the routes are in place, check neighbour resolution and bidirectional connectivity in the [lab test](../../../examples/interop-clab/scenarios/l3vpn-2site/test.sh). When statistics are enabled, the [counter reference](troubleshooting.md) helps distinguish drops before and after encapsulation.
