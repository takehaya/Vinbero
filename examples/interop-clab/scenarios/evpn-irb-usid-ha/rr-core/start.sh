#!/bin/sh
# Bring up rr-core (FRR 10.2.1 Route Reflector + IPv6 underlay + BFD).
sysctl -w net.ipv4.ip_forward=1 2>/dev/null || true
sysctl -w net.ipv6.conf.all.forwarding=1 2>/dev/null || true
sysctl -w net.ipv6.conf.all.seg6_enabled=1 2>/dev/null || true
sysctl -w net.ipv6.conf.default.seg6_enabled=1 2>/dev/null || true

ip link set eth1 up 2>/dev/null || true
ip link set eth2 up 2>/dev/null || true
ip link set eth3 up 2>/dev/null || true

/usr/lib/frr/frrinit.sh start

sleep 2
ping6 -c 1 -W 2 2001:db8:1::1 >/dev/null 2>&1 || true
ping6 -c 1 -W 2 2001:db8:2::1 >/dev/null 2>&1 || true
ping6 -c 1 -W 2 2001:db8:3::1 >/dev/null 2>&1 || true

echo "[start.sh] rr-core (FRR 10.2.1 RR + BFD + GR helper) ready"
