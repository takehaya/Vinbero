#!/bin/sh
# Emulated gNB for the mup-2site scenario.
#
# Sends uplink GTP-U/IPv4 toward the N3 endpoint (mup-gw) and receives the
# downlink GTP-U the access gateway's End.M.GTP4.E emits. python3 (stdlib
# send_gtpu.py and check_gtpu.py) + tcpdump are installed at boot.
#
#   eth1  gNB <-> mup-gw  N3  172.16.0.0/24  (gNB = .1, mup-gw = .254)
set -u

# python3 runs the stdlib send_gtpu.py and check_gtpu.py that test.sh sends
# and decodes with, and tcpdump captures the downlink GTP-U. alpine:3.20 ships
# neither, so they are fetched at boot, before eth1 gets its address (so that
# the DNS lookups cannot be routed to mup-gw, as on the DN). A failed fetch is
# retried, and the output is kept in /tmp/apk.log for test.sh to show.
for i in 1 2 3 4 5; do
    apk add --no-cache python3 tcpdump >>/tmp/apk.log 2>&1 && break
    echo "[start.sh] apk add attempt $i failed" >>/tmp/apk.log
    [ "$i" -lt 5 ] && sleep $((i * 2))
done

ip addr add 172.16.0.1/24 dev eth1 2>/dev/null || true
ip link set eth1 up

# UE downlink return subnet is reached through the N3 tunnel; nothing to route
# here.

# Pre-resolve the access gateway so the first GTP-U send does not ARP-drop.
ping -c 1 -W 2 172.16.0.254 >/dev/null 2>&1 || true

missing=
for tool in python3 tcpdump; do
    command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
done
if [ -n "$missing" ]; then
    echo "[start.sh] gnb NOT ready: missing$missing after 5 apk add attempts; /tmp/apk.log:"
    cat /tmp/apk.log
    echo "[start.sh] /etc/resolv.conf:"
    cat /etc/resolv.conf
    exit 1
fi

echo "[start.sh] gnb ready (N3 172.16.0.1 -> mup-gw 172.16.0.254)"
