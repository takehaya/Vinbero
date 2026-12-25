package apply

import (
	"errors"
	"fmt"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// peerWriteCounter counts the writes of a bd_peer at an index it names
// (CreateBdPeerOwned) and the walks of the whole FDB (ListFdb). When
// breakNext is set, the next such write fails and takes the slot's entries
// with it, as a write whose rollback also failed may.
type peerWriteCounter struct {
	*fakeHeadend
	rewrites  int
	fdbWalks  int
	breakNext bool
}

func (c *peerWriteCounter) CreateBdPeerOwned(bdID, index uint16, e *bpf.HeadendEntry, esi [bpf.ESILen]byte, remoteSrc [bpf.IPv6AddrLen]byte, writeReverse bool, owner bpf.OwnerTag) error {
	c.rewrites++
	if c.breakNext {
		c.breakNext = false
		_, _ = c.DeleteBdPeer(bdID, index)
		return errors.New("injected bd_peer write failure, rollback failed")
	}
	return c.fakeHeadend.CreateBdPeerOwned(bdID, index, e, esi, remoteSrc, writeReverse, owner)
}

func (c *peerWriteCounter) ListFdb() (map[bpf.FdbKey]*bpf.FdbEntry, error) {
	c.fdbWalks++
	return c.fakeHeadend.ListFdb()
}

func peerWriteApplier(t *testing.T) (*Applier, *peerWriteCounter) {
	t.Helper()
	a, fh := evpnApplier(t)
	dp := &peerWriteCounter{fakeHeadend: fh}
	a.fdbBd = dp
	return a, dp
}

// The RT2s behind one PE that change nothing about its bd_peer do not write
// it again: each write takes a dozen map operations.
func TestEVPNRT2sBehindOnePEDoNotRewriteItsPeer(t *testing.T) {
	a, dp := peerWriteApplier(t)
	const macs = 100
	for i := range macs {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2(fmt.Sprintf("aa:bb:cc:00:00:%02x", i), "fd00:2:2:d2::")})
	}
	if len(dp.fdb) != macs || len(dp.bdPeers) != 1 {
		t.Fatalf("%d MACs over %d peers installed, want %d over 1", len(dp.fdb), len(dp.bdPeers), macs)
	}
	if dp.rewrites != 0 {
		t.Errorf("%d RT2s behind one PE rewrote its unchanged bd_peer %d times, want 0", macs, dp.rewrites)
	}
	st := a.evpn.peers[evpnPeerKey{bdID: 100, sid: "fd00:2:2:d2::"}]
	if st == nil || st.refs != macs {
		t.Fatalf("peer state = %+v, want %d references", st, macs)
	}
	if len(dp.reverse) != 1 {
		t.Errorf("reverse entries = %v, want the PE's one", dp.reverse)
	}
}

// An RT2 that changes what the peer carries (here the ESI of its side and
// reverse entries) still writes it.
func TestEVPNRT2WithANewESIRewritesThePeer(t *testing.T) {
	a, dp := peerWriteApplier(t)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")})
	r := rt2("aa:bb:cc:00:00:02", "fd00:2:2:d2::")
	r.ESI = [bpf.ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
	if dp.rewrites == 0 {
		t.Fatal("an RT2 with a new ESI did not write the peer")
	}
	st := a.evpn.peers[evpnPeerKey{bdID: 100, sid: "fd00:2:2:d2::"}]
	if got := dp.bdPeerESI[bdPeerKey{100, st.index}]; got != r.ESI {
		t.Errorf("peer ESI = %x, want %x", got, r.ESI)
	}
}

// A write of a peer that failed leaves it unsure: the next RT2 behind it
// writes it again even though it asks for what the peer was last written
// with, so a slot the failed write emptied is filled again. The PE uses two
// SIDs, and the reverse entry they share is held by the other peer, so the
// settlement of that entry does not write this one.
func TestEVPNPeerAFailedWriteEmptiedIsWrittenByTheNextRT2(t *testing.T) {
	a, dp := peerWriteApplier(t)
	const sid1, sid2 = "fd00:2:2:d1::", "fd00:2:2:d2::"
	esiX := [bpf.ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	esiY := [bpf.ESILen]byte{0, 2, 2, 3, 4, 5, 6, 7, 8, 9}
	with := func(r *bgp.EVPNRoute, esi [bpf.ESILen]byte) *bgp.EVPNRoute { r.ESI = esi; return r }
	install := func(r *bgp.EVPNRoute) { a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r}) }

	install(rt2("aa:bb:cc:00:00:01", sid2)) // the lower index
	install(rt2("aa:bb:cc:00:00:02", sid1))
	install(with(rt2("aa:bb:cc:00:00:03", sid2), esiY)) // the reverse entry goes to sid2's peer
	p1 := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid1}]
	p2 := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid2}]
	if p1 == nil || p2 == nil || p2.index >= p1.index || p1.esi != esiY {
		t.Fatalf("setup: peers %+v and %+v, want sid2's at the lower index and both with ESI Y", p1, p2)
	}
	key := bdPeerKey{100, p1.index}

	// An RT2 with a lower ESI needs a write of sid1's peer, and that write
	// fails and empties its slot.
	lower := with(rt2("aa:bb:cc:00:00:04", sid1), esiX)
	dp.breakNext = true
	install(lower)
	if _, ok := dp.bdPeers[key]; ok {
		t.Fatal("the injected failure left the slot filled")
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: lower})

	// The next RT2 asks for what the peer was last written with.
	install(rt2("aa:bb:cc:00:00:05", sid1))
	if _, ok := dp.bdPeers[key]; !ok {
		t.Errorf("after a failed write emptied bd_peer %d, the next RT2 behind it did not write it again", p1.index)
	}
}
