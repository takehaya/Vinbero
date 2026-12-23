#!/bin/bash
# Bring up pe-osaka (Vinbero PE: F4816 uSID, BD 100 + BD 200 Symmetric IRB +
# RT5, single-hop BFD toward rr-core, and End(REP) REPLACE-C-SID waypoint SID).
set -euo pipefail

setknob() { sysctl -w "$1=$2" >/dev/null 2>&1 || true; }

# --- interface addressing --------------------------------------------------
ip -6 addr add 2001:db8:2::1/64 dev eth1 2>/dev/null || true
ip link set eth1 up
ip link set eth2 up
ip link set eth3 up
ip link set lo up

# --- SRv6 / VRF dataplane knobs --------------------------------------------
setknob net.ipv4.ip_forward 1
setknob net.ipv6.conf.all.forwarding 1
setknob net.ipv6.conf.all.seg6_enabled 1
setknob net.ipv6.conf.eth1.seg6_enabled 1
setknob net.ipv6.conf.eth2.seg6_enabled 1
setknob net.ipv6.conf.eth3.seg6_enabled 1
setknob net.ipv4.conf.all.rp_filter 0
setknob net.ipv4.conf.default.rp_filter 0
setknob net.vrf.strict_mode 1

for dev in eth1 eth2 eth3; do
    ethtool -K "$dev" txvlan off 2>/dev/null || true
    ethtool -K "$dev" rxvlan off 2>/dev/null || true
done

# --- static IPv6 underlay routes via rr-core -------------------------------
ip -6 route replace 2001:db8:1::/64 via 2001:db8:2::2 dev eth1
ip -6 route replace 2001:db8:3::/64 via 2001:db8:2::2 dev eth1
ip -6 route replace fd00:100:1:1::/64 via 2001:db8:2::2 dev eth1
ip -6 route replace fd00:200::/48 via 2001:db8:2::2 dev eth1

mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true

mkdir -p /etc/vinbero
cp /vinbero.yml /etc/vinbero/vinbero.yaml

/usr/local/bin/vinberod --bgp-enabled -c /etc/vinbero/vinbero.yaml \
    > /var/log/vinberod.log 2>&1 &
echo $! > /var/run/vinberod.pid

for _ in $(seq 1 60); do
    if /usr/local/bin/vbctl locator list >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done

setknob net.ipv4.conf.br100.rp_filter 0
setknob net.ipv4.conf.br200.rp_filter 0

# Static subnet route for BD 200 in vrf-tenant so pe-osaka originates
# 10.20.0.0/24 via EVPN RT5 + VPNv4 without colliding with BD 100's 10.10.0.0/24.
ip route replace 10.20.0.0/24 dev br200 table 100 proto static

# REPLACE-C-SID End(REP) waypoint SID (48-bit block fd00:900:1::/48, 16-bit C-SID 0x0002).
# pe-tokyo's Color-100 SR Policy steers pe-nagoya traffic through this waypoint.
/usr/local/bin/vbctl sid create \
    --trigger-prefix fd00:900:1:2::/64 \
    --action END_REPLACE \
    --usid-block-len 48 \
    --csid-len 16 || true

# Headend-L2 ingress circuits for ce-osaka-a (BD 100) and ce-osaka-b (BD 200).
/usr/local/bin/vbctl hl2 create \
    --interface eth2 \
    --vlan-id 0 \
    --src-addr fd00:100:1:2:: \
    --segments fd00:100:1:2:: \
    --bd-id 100 || true

/usr/local/bin/vbctl hl2 create \
    --interface eth3 \
    --vlan-id 0 \
    --src-addr fd00:100:1:2:: \
    --segments fd00:100:1:2:: \
    --bd-id 200 || true

# Pre-resolve underlay NDP and local CE ARP so NeighWatcher & FDBWatcher
# immediately learn ce-osaka-a and ce-osaka-b and advertise Dual-TLV EVPN RT2.
ping6 -c 1 -W 2 2001:db8:2::2 >/dev/null 2>&1 || true
ip vrf exec vrf-tenant ping -c 1 -W 2 10.10.0.20 >/dev/null 2>&1 || true
ip vrf exec vrf-tenant ping -c 1 -W 2 10.20.0.10 >/dev/null 2>&1 || true

echo "[start.sh] pe-osaka (Vinbero F4816 IRB + BFD + End(REP)) ready"
