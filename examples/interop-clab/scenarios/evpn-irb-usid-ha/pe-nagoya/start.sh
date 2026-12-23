#!/bin/sh
# Bring up pe-nagoya (FRR 10.2.1 SRv6 L3VPN PE).
sysctl -w net.ipv4.ip_forward=1 2>/dev/null || true
sysctl -w net.ipv6.conf.all.forwarding=1 2>/dev/null || true
sysctl -w net.ipv6.conf.all.seg6_enabled=1 2>/dev/null || true
sysctl -w net.ipv6.conf.default.seg6_enabled=1 2>/dev/null || true
sysctl -w net.ipv6.conf.eth1.seg6_enabled=1 2>/dev/null || true
sysctl -w net.ipv6.conf.eth2.seg6_enabled=1 2>/dev/null || true
sysctl -w net.ipv4.conf.all.rp_filter=0 2>/dev/null || true
sysctl -w net.ipv4.conf.default.rp_filter=0 2>/dev/null || true
sysctl -w net.vrf.strict_mode=1 2>/dev/null || true

if ! ip link show vrf-tenant >/dev/null 2>&1; then
    ip link add vrf-tenant type vrf table 100
fi
if ! ip link show vrf-tenant >/dev/null 2>&1; then
    echo "ERROR: failed to create VRF vrf-tenant -- load kernel vrf module (modprobe vrf)" >&2
    exit 1
fi
ip link set vrf-tenant up
ip link set eth1 master vrf-tenant
ip link set eth1 up
ip link set eth2 up 2>/dev/null || true

/usr/lib/frr/frrinit.sh start

sleep 4
ping6 -c 1 -W 2 2001:db8:3::2 >/dev/null 2>&1 || true

echo "[start.sh] pe-nagoya (FRR 10.2.1 SRv6 L3VPN PE) ready"
