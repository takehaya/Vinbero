#!/bin/bash
# Bring up PE 1 of the evpn-rt5-irb-2site scenario.
#
# Runs the commands of "Routing between subnets with RT5 and IRB" in
# docs/design/en/srv6_bgp.md for PE 1, after the underlay, bridge and L2
# headend circuit of "Example: BGP L3VPN and EVPN setup" in
# docs/design/en/getting_started.md that the section starts from.
#
# Interfaces:
#   eth1  pe1 <-> core   underlay 2001:db8:1::/64  (pe1 = ::1)
#   eth2  pe1 <-> host1  customer port of bridge br100 (bd 100, untagged)
#   lo    loopback 2001:db8::1 (bgp.global.next_hop, iBGP)
#
# Each command of the guide runs through `step`, which logs it to
# /var/log/setup.log; /var/run/setup.status is "ok" when all succeeded and
# names the first that failed otherwise, for test.sh to check.

ip -6 addr add 2001:db8:1::1/64 dev eth1 2>/dev/null || true
ip link set eth1 up
ip link set eth2 up
ip -6 addr add 2001:db8::1/128 dev lo 2>/dev/null || true
ip link set lo up

# getting_started.md: forwarding, and underlay routes to the peer's loopback
# (src set to this PE's loopback) and locator prefix.
sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip -6 route replace 2001:db8::2/128 via 2001:db8:1::2 dev eth1 src 2001:db8::1
ip -6 route replace fd00:2::/48 via 2001:db8:1::2 dev eth1

mount -t bpf bpf /sys/fs/bpf 2>/dev/null || true
mkdir -p /etc/vinbero
cp /vinbero.yml /etc/vinbero/vinbero.yaml

/usr/local/bin/vinberod --bgp-enabled -c /etc/vinbero/vinbero.yaml \
    > /var/log/vinberod.log 2>&1 &
echo $! > /var/run/vinberod.pid

for _ in $(seq 1 30); do
    vinbero locator list >/dev/null 2>&1 && break
    sleep 1
done

status=ok
step() {
    echo "+ $*" >>/var/log/setup.log
    "$@" >>/var/log/setup.log 2>&1
    local rc=$?
    [ "$rc" -eq 0 ] && return 0
    echo "  (exit $rc)" >>/var/log/setup.log
    [ "$status" = ok ] && status="failed: $*"
}

# getting_started.md: bridge br100 (BD 100) and its L2 headend circuit. The
# bind of evi-100 there is replaced by the one of srv6_bgp.md below.
step vinbero vrf bridge-attach --vrf evi-100 --name br100 --bd-id 100 --members eth2
step vinbero hl2 create --interface eth2 --vlan-id 0 --src-addr fd00:1::1 --bd-id 100

# srv6_bgp.md, PE 1.
step vinbero vrf create --name blue --table-id 500 --enable-l3mdev-rule
step vinbero vrf-bgp bind --vrf blue --rd 65000:501 --default-locator LOC1 \
  --rt evpn:65000:500:both --redistribute connected --evpn-rt5
step vinbero vrf-bgp bind --vrf evi-100 --rd 65000:101 --default-locator LOC1 \
  --rt evpn:65000:100:both
step vinbero vrf irb-attach --vrf evi-100 --l3-vrf blue \
  --anycast-mac 02:00:00:00:01:01 --anycast-ipv4 10.1.0.1/24

echo "$status" > /var/run/setup.status
echo "[start.sh] pe1 setup: $status"
