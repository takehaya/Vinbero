#!/bin/sh
set -eu

sysctl -w net.ipv6.conf.all.forwarding=1
sysctl -w net.ipv6.conf.all.seg6_enabled=1
sysctl -w net.ipv6.conf.eth1.seg6_enabled=1
ip link set eth1 up
ip link set eth2 up

# Only the core uses isisd. The shared FRR image defaults to a BGP PE.
sed -i 's/^isisd=no$/isisd=yes/; s/^bgpd=yes$/bgpd=no/' /etc/frr/daemons
/usr/lib/frr/frrinit.sh start
