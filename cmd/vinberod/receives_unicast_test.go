package main

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// The kernel's routes are watched when at least one neighbor can send unicast
// routes.
func TestReceivesUnicast(t *testing.T) {
	vpn := bgp.PeerConfig{Families: []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6}}
	both := bgp.PeerConfig{Families: []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyIPv6Unicast}}
	if receivesUnicast(nil) || receivesUnicast([]bgp.PeerConfig{vpn}) {
		t.Error("true without a neighbor that has ipv6_unicast")
	}
	if !receivesUnicast([]bgp.PeerConfig{vpn, both}) {
		t.Error("false with a neighbor that has ipv6_unicast")
	}
	if !receivesUnicast([]bgp.PeerConfig{vpn, {Neighbor: "fd00:1::2"}}) {
		t.Error("false with a neighbor whose families gobgp chooses")
	}
}
