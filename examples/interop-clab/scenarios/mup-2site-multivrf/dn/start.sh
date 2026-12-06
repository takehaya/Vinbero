#!/bin/sh
# Emulated data network (DN) for the mup-2site-multivrf scenario, shared by
# dn-a and dn-b.
#
# Identical for both DNs on purpose: the two VPNs overlap down to the DN host
# address (10.0.0.1), so a packet reaching the wrong DN would be
# indistinguishable by content — only the per-VPN End.DT4 -> kernel VRF on
# mup-pe keeps them apart, which is exactly what test.sh asserts.
#
#   eth1  DN <-> mup-pe  N6  10.0.0.0/24  (DN = .1, mup-pe = .254)
set -u

# tcpdump is what test.sh captures with. alpine:3.20 does not ship it, so it
# is fetched at boot, before eth1 gets its address and route: the DNS server
# the container forwards to can sit inside 10.0.0.0/24 or 10.1.0.0/24 (a
# cloud VPC resolver), and with those subnets on eth1 the lookups would go to
# mup-pe and never be answered. A failed fetch is retried, and the output is
# kept in /tmp/apk.log for test.sh and diagnostics.sh to show.
for i in 1 2 3 4 5; do
    apk add --no-cache tcpdump >>/tmp/apk.log 2>&1 && break
    echo "[start.sh] apk add attempt $i failed" >>/tmp/apk.log
    [ "$i" -lt 5 ] && sleep $((i * 2))
done

ip addr add 10.0.0.1/24 dev eth1 2>/dev/null || true
ip link set eth1 up

# Reach the UE subnet via the data gateway.
ip route replace 10.1.0.0/24 via 10.0.0.254 dev eth1

ping -c 1 -W 2 10.0.0.254 >/dev/null 2>&1 || true

if ! command -v tcpdump >/dev/null 2>&1; then
    echo "[start.sh] dn NOT ready: tcpdump is missing after 5 apk add attempts; /tmp/apk.log:"
    cat /tmp/apk.log
    echo "[start.sh] /etc/resolv.conf:"
    cat /etc/resolv.conf
    exit 1
fi

echo "[start.sh] dn ready (N6 10.0.0.1, UE 10.1.0.0/24 via mup-pe)"
