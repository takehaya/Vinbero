#!/bin/sh
# Provider backbone router for the evpn-2site scenario.
#
# `core` is a plain IPv6 router (no BGP, no SRv6 service). It forwards purely
# by the outer IPv6 header between the two PEs. Static routes (no IGP) keep
# the underlay deterministic.
#
# Links:
#   eth1  pe-tokyo <-> core  2001:db8:1::/64  (core = ::2, pe-tokyo = ::1)
#   eth2  pe-osaka <-> core  2001:db8:2::/64  (core = ::2, pe-osaka = ::1)

set -u

# tcpdump lets the test confirm the SRv6 outer DA on transit (no XDP here).
# alpine:3.20 does not ship it, so it is fetched at boot. A failed fetch is
# retried, and the output is kept in /tmp/apk.log for test.sh to show.
for i in 1 2 3 4 5; do
    apk add --no-cache tcpdump >>/tmp/apk.log 2>&1 && break
    echo "[start.sh] apk add attempt $i failed" >>/tmp/apk.log
    [ "$i" -lt 5 ] && sleep $((i * 2))
done

ip link set eth1 up
ip -6 addr add 2001:db8:1::2/64 dev eth1 2>/dev/null || true
ip link set eth2 up
ip -6 addr add 2001:db8:2::2/64 dev eth2 2>/dev/null || true

sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true

# Towards pe-tokyo: loopback (iBGP) + locator block (End.DT2U service SID).
ip -6 route replace 2001:db8:ff::1/128 via 2001:db8:1::1 dev eth1
ip -6 route replace fd00:100::/48      via 2001:db8:1::1 dev eth1
# Towards pe-osaka: loopback + locator block.
ip -6 route replace 2001:db8:ff::2/128 via 2001:db8:2::1 dev eth2
ip -6 route replace fd00:200::/48      via 2001:db8:2::1 dev eth2

ping6 -c 1 -W 2 2001:db8:1::1 >/dev/null 2>&1 || true
ping6 -c 1 -W 2 2001:db8:2::1 >/dev/null 2>&1 || true

if ! command -v tcpdump >/dev/null 2>&1; then
    echo "[start.sh] core NOT ready: tcpdump is missing after 5 apk add attempts; /tmp/apk.log:"
    cat /tmp/apk.log
    echo "[start.sh] /etc/resolv.conf:"
    cat /etc/resolv.conf
    exit 1
fi

echo "[start.sh] core IPv6 router ready"
