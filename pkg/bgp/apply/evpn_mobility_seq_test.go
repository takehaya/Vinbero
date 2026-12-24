package apply

import (
	"net"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

const mobilityMAC = "aa:bb:cc:00:00:01"

// mobilityRT2 is an RT2 for mobilityMAC from the PE of rd, with the MAC
// Mobility sequence number seq.
func mobilityRT2(rd, sid, nh string, seq uint32) *bgp.EVPNRoute {
	r := rt2(mobilityMAC, sid)
	r.RD, r.NextHop, r.MobilitySeq = rd, nh, seq
	return r
}

func applyRT2(a *Applier, r *bgp.EVPNRoute) {
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
}

func mobilityEntry(t *testing.T, fh *fakeHeadend) *bpf.FdbEntry {
	t.Helper()
	e := fh.fdb[fdbKey{100, mobilityMAC}]
	if e == nil {
		t.Fatalf("no FDB entry for %s", mobilityMAC)
	}
	return e
}

// Of two RT2s for one MAC, the one with the higher MAC Mobility sequence
// number holds the entry whatever order they arrive in, and when it is
// withdrawn the other takes the entry.
func TestEVPNHigherSequenceNumberHoldsTheMAC(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 2))
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 1)) // arrives later, older move
	peerOf := func(sid string) uint16 {
		for k, p := range fh.bdPeers {
			if p.Segments[0] == [16]byte(net.ParseIP(sid).To16()) {
				return k.index
			}
		}
		t.Fatalf("no bd_peer for %s", sid)
		return 0
	}
	if e := mobilityEntry(t, fh); e.PeerIndex != peerOf("fd00:3:3:d2::") {
		t.Fatalf("FDB entry points at peer %d, want the PE with the higher sequence number", e.PeerIndex)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 2)})
	if e := mobilityEntry(t, fh); e.PeerIndex != peerOf("fd00:2:2:d2::") {
		t.Fatalf("FDB entry points at peer %d after the withdrawal, want the remaining PE", e.PeerIndex)
	}
}
