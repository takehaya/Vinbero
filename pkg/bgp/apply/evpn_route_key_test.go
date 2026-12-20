package apply

import (
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// rt2IP is rt2From for a single-homed MAC advertised with a host address
// ("" for the MAC-only route).
func rt2IP(rd, mac, ip, sid, pe string) *bgp.EVPNRoute {
	r := rt2From(rd, mac, sid, pe, [10]byte{})
	r.IPAddr = ip
	return r
}

// macSID is the End.DT2U SID the FDB entry of mac in bd 100 forwards to, or
// the zero Addr without an entry.
func macSID(t *testing.T, fh *fakeHeadend, mac string) netip.Addr {
	t.Helper()
	fdb := fh.fdb[fdbKey{100, mac}]
	if fdb == nil {
		return netip.Addr{}
	}
	peer := fh.bdPeers[bdPeerKey{100, fdb.PeerIndex}]
	if peer == nil {
		t.Fatalf("FDB entry of %s points at index %d, which holds no bd_peer", mac, fdb.PeerIndex)
	}
	return netip.AddrFrom16(peer.Segments[0])
}

// A PE advertises a MAC alone and with a host address. They are two routes:
// the withdrawal of either leaves the MAC to the other, and the last one
// removes the MAC and its bd_peer.
func TestEVPNMacOnlyAndMacIPRoutesBackTheMacSeparately(t *testing.T) {
	const (
		rd, mac = "65000:100:2", "aa:bb:cc:00:00:01"
		sid, pe = "fd00:2:2:d2::", "fd00::2"
	)
	macOnly := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2IP(rd, mac, "", sid, pe)}
	macIP := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2IP(rd, mac, "10.0.0.5", sid, pe)}
	for name, order := range map[string][2]bgp.RouteEvent{
		"MAC+IP withdrawn first":   {macIP, macOnly},
		"MAC-only withdrawn first": {macOnly, macIP},
	} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			a.Apply(macOnly)
			a.Apply(macIP)
			a.Apply(withdrawn(order[0]))
			if got := macSID(t, fh, mac); got != netip.MustParseAddr(sid) {
				t.Fatalf("MAC forwards to %v after one of its two routes was withdrawn, want %s", got, sid)
			}
			a.Apply(withdrawn(order[1]))
			if len(fh.fdb) != 0 || len(fh.bdPeers) != 0 {
				t.Errorf("after both withdrawals: fdb=%v peers=%v, want none", fh.fdb, fh.bdPeers)
			}
		})
	}
}

// A host moved from PE2 to PE3 and both still advertise it, alone and with
// its address. PE2 withdrawing its routes one by one must not move the MAC
// back to PE2 in between, and PE3 withdrawing the address must not either.
func TestEVPNMacMoveNotUndoneByPartialWithdraw(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	ev := func(rd, ip, sid, pe string) bgp.RouteEvent {
		return bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2IP(rd, mac, ip, sid, pe)}
	}
	oldMac, oldIP := ev("65000:100:2", "", "fd00:2:2:d2::", "fd00::2"), ev("65000:100:2", "10.0.0.5", "fd00:2:2:d2::", "fd00::2")
	newMac, newIP := ev("65000:100:3", "", "fd00:3:3:d2::", "fd00::3"), ev("65000:100:3", "10.0.0.5", "fd00:3:3:d2::", "fd00::3")
	for name, gone := range map[string]bgp.RouteEvent{
		"the old PE withdraws the address": oldIP,
		"the old PE withdraws the MAC":     oldMac,
		"the new PE withdraws the address": newIP,
	} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			for _, e := range []bgp.RouteEvent{oldMac, oldIP, newMac, newIP} {
				a.Apply(e)
			}
			a.Apply(withdrawn(gone))
			if got, want := macSID(t, fh, mac), netip.MustParseAddr("fd00:3:3:d2::"); got != want {
				t.Errorf("MAC forwards to %v, want the new PE %v", got, want)
			}
		})
	}
}
