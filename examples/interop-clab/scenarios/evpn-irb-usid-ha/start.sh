#!/bin/bash
set -euo pipefail
n=$1
gateway=2001:db8:$n::2
ip link set eth1 up
ip link set eth2 up
# Give the PMSI identifiers a route across the core (RFC 7432 §11.2).
ip addr add "10.255.0.$n/31" dev eth1
if [[ $n == 1 ]]; then
    ip route replace 10.255.0.2/32 via 10.255.0.0 dev eth1
else
    ip route replace 10.255.0.1/32 via 10.255.0.3 dev eth1
fi
ip -6 addr add "2001:db8:$n::1/64" dev eth1 nodad
sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip -6 route replace 2001:db8::/32 via "$gateway" dev eth1
ip -6 route replace fd00::/8 via "$gateway" dev eth1
mount -t bpf bpf /sys/fs/bpf || mountpoint -q /sys/fs/bpf
mkdir -p /etc/vinbero
cp /vinbero.yml /etc/vinbero/vinbero.yaml
bash /vinberod.sh start
vinbero hl2 create --interface eth2 --vlan-id 0 --src-addr "fd00:100:1:$n::" --bd-id "${n}00"
