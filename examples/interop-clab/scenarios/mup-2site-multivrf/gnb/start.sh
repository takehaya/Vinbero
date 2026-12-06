#!/bin/sh
# Emulated gNB for the mup-2site-multivrf scenario, shared by gnb-a and gnb-b.
#
# The script is deliberately identical for both gNBs: the two VPNs fully
# overlap (same N3 subnet, same N3 endpoint, same TEID, same inner
# addressing), so the ONLY thing distinguishing their uplink traffic is the
# GW access interface it arrives on.
#
#   eth1  gNB <-> mup-gw  N3  172.16.0.0/24  (gNB = .1, mup-gw = .254)
set -u

# python3 runs the stdlib send_gtpu.py that test.sh sends with. alpine:3.20
# does not ship it, so it is fetched at boot, before eth1 gets its address
# (so that the DNS lookups cannot be routed to mup-gw, as on the DNs). A
# failed fetch is retried, and the output is kept in /tmp/apk.log for test.sh
# and diagnostics.sh to show.
for i in 1 2 3 4 5; do
    apk add --no-cache python3 >>/tmp/apk.log 2>&1 && break
    echo "[start.sh] apk add attempt $i failed" >>/tmp/apk.log
    [ "$i" -lt 5 ] && sleep $((i * 2))
done

ip addr add 172.16.0.1/24 dev eth1 2>/dev/null || true
ip link set eth1 up

# Pre-resolve the access gateway so the first GTP-U send does not ARP-drop.
ping -c 1 -W 2 172.16.0.254 >/dev/null 2>&1 || true

if ! command -v python3 >/dev/null 2>&1; then
    echo "[start.sh] gnb NOT ready: python3 is missing after 5 apk add attempts; /tmp/apk.log:"
    cat /tmp/apk.log
    echo "[start.sh] /etc/resolv.conf:"
    cat /etc/resolv.conf
    exit 1
fi

echo "[start.sh] gnb ready (N3 172.16.0.1 -> mup-gw 172.16.0.254)"
