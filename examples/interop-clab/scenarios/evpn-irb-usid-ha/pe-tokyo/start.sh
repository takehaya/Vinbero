#!/bin/bash
# Bring up pe-tokyo (Vinbero PE: F4816 uSID, EVPN BD 100 + Symmetric IRB + RT5,
# TCP-MD5, GR+LLGR, Inbound Route Policy, Color-100 REPLACE-C-SID SR Policy).
set -euo pipefail

setknob() { sysctl -w "$1=$2" >/dev/null 2>&1 || true; }

# --- interface addressing --------------------------------------------------
ip -6 addr add 2001:db8:1::1/64 dev eth1 2>/dev/null || true
ip link set eth1 up
ip link set eth2 up
ip link set lo up

# --- SRv6 / VRF dataplane knobs --------------------------------------------
setknob net.ipv4.ip_forward 1
setknob net.ipv6.conf.all.forwarding 1
setknob net.ipv6.conf.all.seg6_enabled 1
setknob net.ipv6.conf.eth1.seg6_enabled 1
setknob net.ipv6.conf.eth2.seg6_enabled 1
setknob net.ipv4.conf.all.rp_filter 0
setknob net.ipv4.conf.default.rp_filter 0
setknob net.vrf.strict_mode 1

ethtool -K eth1 txvlan off 2>/dev/null || true
ethtool -K eth1 rxvlan off 2>/dev/null || true
ethtool -K eth2 txvlan off 2>/dev/null || true
ethtool -K eth2 rxvlan off 2>/dev/null || true

# --- static IPv6 underlay routes via rr-core -------------------------------
ip -6 route replace 2001:db8:2::/64 via 2001:db8:1::2 dev eth1
ip -6 route replace 2001:db8:3::/64 via 2001:db8:1::2 dev eth1
ip -6 route replace fd00:100:1:2::/64 via 2001:db8:1::2 dev eth1
ip -6 route replace fd00:900:1::/48 via 2001:db8:1::2 dev eth1
ip -6 route replace fd00:200::/48 via 2001:db8:1::2 dev eth1

mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true

mkdir -p /etc/vinbero
cp /vinbero.yml /etc/vinbero/vinbero.yaml

# TCP-MD5 shared secret file (strict 0600 permissions required by auth loader).
printf '%s\n' 'vinbero-ha-md5-secret-2026' > /etc/vinbero/bgp-secret
chmod 0600 /etc/vinbero/bgp-secret

# Start vinberod via /vinberod.sh (also used by test.sh for SIGKILL chaos).
bash /vinberod.sh start

setknob net.ipv4.conf.br100.rp_filter 0

# Static host route for ce-tokyo in vrf-tenant (table 100) so auto-advertise
# originates 10.10.0.10/32 into VPNv4 and EVPN RT5 unambiguously on pe-tokyo.
ip route replace 10.10.0.10/32 dev br100 table 100 proto static

# Headend-L2 ingress circuit for ce-tokyo on eth2 -> BD 100 (persisted).
/usr/local/bin/vbctl hl2 create \
    --interface eth2 \
    --vlan-id 0 \
    --src-addr fd00:100:1:1:: \
    --segments fd00:100:1:1:: \
    --bd-id 100 || true

# Color-100 REPLACE-C-SID SR Policy steering pe-nagoya's Color-100 VPNv4 route
# through pe-osaka's End(REP) waypoint SID fd00:900:1:2::/64 (persisted).
/usr/local/bin/vbctl sr-policy create \
    --color 100 \
    --endpoint 2001:db8:3::1 \
    --segments fd00:900:1:2:: \
    --segment-meta 0x0065:48/0/16/0 || true

# Pre-resolve underlay NDP and local CE ARP so NeighWatcher & FDBWatcher
# immediately learn ce-tokyo and advertise Dual-TLV EVPN RT2.
ping6 -c 1 -W 2 2001:db8:1::2 >/dev/null 2>&1 || true
ip vrf exec vrf-tenant ping -c 1 -W 2 10.10.0.10 >/dev/null 2>&1 || true

echo "[start.sh] pe-tokyo (Vinbero F4816 IRB + MD5 + GR/LLGR + Policy + SR-Policy) ready"
