package apply

import (
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

const reverseESIPeerSID = "fd00:2:2:d2::"

var reverseESIPeerSrc = netip.MustParseAddr("fd00:2:2::").As16()

// rt2OnSegment is an RT2 of the PE behind reverseESIPeerSID, on segment esi
// (all zero: single-homed).
func rt2OnSegment(mac string, esi [bpf.ESILen]byte) *bgp.EVPNRoute {
	r := rt2(mac, reverseESIPeerSID)
	r.RemoteSrc = "fd00:2:2::"
	r.ESI = esi
	return r
}

// reverseESI is the ESI of the reverse-map entry of the PE, which the End.DT2M
// receive path decides split horizon on.
func reverseESI(t *testing.T, fh *fakeHeadend) [bpf.ESILen]byte {
	t.Helper()
	rv, ok := fh.reverse[reverseKey{100, reverseESIPeerSrc}]
	if !ok {
		t.Fatal("no reverse entry for the PE")
	}
	return rv.esi
}

// The ESI of a PE's reverse entry is that of the RT2s still behind its peer,
// whichever of them came last: a PE that leaves a segment loses it although a
// single-homed MAC keeps the peer, and a single-homed MAC that comes after one
// of a segment does not clear it.
func TestApplier_EVPNPeerReverseESIFollowsRemainingMACs(t *testing.T) {
	segX := [bpf.ESILen]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99}
	var single [bpf.ESILen]byte
	const macS, macM = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"

	t.Run("segment MAC withdrawn", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macS, single)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macM, segX)})
		if got := reverseESI(t, fh); got != segX {
			t.Fatalf("reverse ESI with a MAC on the segment = %x, want %x", got, segX)
		}
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSegment(macM, segX)})
		if got := reverseESI(t, fh); got != single {
			t.Errorf("reverse ESI after the PE's last MAC on the segment went = %x, want all zero", got)
		}
	})

	t.Run("single-homed MAC after a segment MAC", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macM, segX)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macS, single)})
		if got := reverseESI(t, fh); got != segX {
			t.Errorf("reverse ESI after a single-homed MAC = %x, want %x", got, segX)
		}
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSegment(macS, single)})
		if got := reverseESI(t, fh); got != segX {
			t.Errorf("reverse ESI after the single-homed MAC went = %x, want %x", got, segX)
		}
	})

	t.Run("MAC leaves the segment by re-advertisement", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macS, single)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macM, segX)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macM, single)})
		if got := reverseESI(t, fh); got != single {
			t.Errorf("reverse ESI after the MAC was re-advertised single-homed = %x, want all zero", got)
		}
	})

	t.Run("entry after a failed write rewritten", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macS, single)})
		fh.FailBdPeerWrites(1)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macM, segX)})
		// A failed write may leave the entry changed (its rollback can fail
		// too): what it holds is not known any more.
		rk := reverseKey{100, reverseESIPeerSrc}
		rv := fh.reverse[rk]
		rv.esi = segX
		fh.reverse[rk] = rv
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSegment(macM, segX)})
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		if got := reverseESI(t, fh); got != single {
			t.Errorf("reverse ESI after the tracked pass = %x, want all zero", got)
		}
	})

	t.Run("one of two MACs on the segment withdrawn", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macS, segX)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macM, segX)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSegment(macM, segX)})
		if got := reverseESI(t, fh); got != segX {
			t.Errorf("reverse ESI with one MAC left on the segment = %x, want %x", got, segX)
		}
	})

	t.Run("failed rewrite retried", func(t *testing.T) {
		a, fh := evpnApplier(t)
		asked := 0
		a.SetTrackedRetry(func() { asked++ })
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macS, single)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSegment(macM, segX)})
		fh.FailBdPeerWrites(1)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSegment(macM, segX)})
		if got := reverseESI(t, fh); got != segX {
			t.Fatalf("reverse ESI after a failed rewrite = %x, want the old %x", got, segX)
		}
		if asked == 0 {
			t.Fatal("a failed rewrite did not ask for the tracked pass")
		}
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		if got := reverseESI(t, fh); got != single {
			t.Errorf("reverse ESI after the tracked pass = %x, want all zero", got)
		}
		peer := a.evpn.peers[evpnPeerKey{100, reverseESIPeerSID}]
		if peer == nil || peer.refs != 1 {
			t.Fatalf("peer = %+v, want one RT2 behind it", peer)
		}
	})
}

// rt2OnSID is an RT2 of the same PE (remote source fd00:2:2::) over End.DT2U
// SID sid.
func rt2OnSID(mac, sid string, esi [bpf.ESILen]byte) *bgp.EVPNRoute {
	r := rt2OnSegment(mac, esi)
	r.SRv6SID = sid
	return r
}

// Two SIDs of one PE in a bridge domain are two peers with one reverse entry.
// Its ESI follows from the RT2s behind both, and when the peer it points at
// goes, the other one takes it.
func TestApplier_EVPNSharedReverseEntryFollowsBothPeers(t *testing.T) {
	segX := [bpf.ESILen]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99}
	var single [bpf.ESILen]byte
	const sidA, sidB = "fd00:2:2:d2::", "fd00:2:2:d3::"
	peerIndex := func(t *testing.T, a *Applier, sid string) uint16 {
		t.Helper()
		st := a.evpn.peers[evpnPeerKey{100, sid}]
		if st == nil {
			t.Fatalf("no peer for %s", sid)
		}
		return st.index
	}

	t.Run("segment MAC of one peer withdrawn", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, single)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:02", sidA, segX)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:03", sidB, segX)})
		idxB := peerIndex(t, a, sidB)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSID("aa:bb:cc:00:00:02", sidA, segX)})
		rv := fh.reverse[reverseKey{100, reverseESIPeerSrc}]
		if rv.esi != segX || rv.index != idxB {
			t.Errorf("reverse entry = %+v, want index %d (peer of %s) and ESI %x: that peer still has a MAC on the segment", rv, idxB, sidB, segX)
		}
	})

	t.Run("peer the entry points at removed", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, segX)})
		idxA := peerIndex(t, a, sidA)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:03", sidB, single)})
		if rv := fh.reverse[reverseKey{100, reverseESIPeerSrc}]; rv.index != peerIndex(t, a, sidB) || rv.esi != segX {
			t.Fatalf("reverse entry after the peer of %s was written = %+v, want its index and ESI %x", sidB, rv, segX)
		}
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSID("aa:bb:cc:00:00:03", sidB, single)})
		rv, ok := fh.reverse[reverseKey{100, reverseESIPeerSrc}]
		if !ok || rv.index != idxA || rv.esi != segX {
			t.Errorf("reverse entry after the peer of %s went = (%+v, %v), want index %d (peer of %s) and ESI %x", sidB, rv, ok, idxA, sidA, segX)
		}
		if fh.reverseDrained != 0 {
			t.Errorf("the removal of the peer of %s took the reverse entry with it: it was not handed over first", sidB)
		}
	})

	t.Run("failed handover retried", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, segX)})
		idxA := peerIndex(t, a, sidA)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:03", sidB, single)})
		idxB := peerIndex(t, a, sidB)
		fh.FailBdPeerWrites(1) // the handover before the removal
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSID("aa:bb:cc:00:00:03", sidB, single)})
		if rv, ok := fh.reverse[reverseKey{100, reverseESIPeerSrc}]; !ok || rv.index != idxB {
			t.Fatalf("reverse entry after a failed handover = (%+v, %v), want it kept on index %d", rv, ok, idxB)
		}
		// The tracked pass fails to hand it over, before the removals and
		// after, and to write again the peer it was to go to between them:
		// the peer still stays.
		fh.FailBdPeerWrites(3)
		if err := a.ReconcileTracked(); err == nil {
			t.Fatal("ReconcileTracked reported no failure with the handover failing")
		}
		if rv, ok := fh.reverse[reverseKey{100, reverseESIPeerSrc}]; !ok || rv.index != idxB {
			t.Fatalf("reverse entry after a failed tracked handover = (%+v, %v), want it kept on index %d", rv, ok, idxB)
		}
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		if rv, ok := fh.reverse[reverseKey{100, reverseESIPeerSrc}]; !ok || rv.index != idxA || rv.esi != segX {
			t.Errorf("reverse entry after the tracked pass = (%+v, %v), want index %d and ESI %x", rv, ok, idxA, segX)
		}
		if _, ok := a.evpn.peers[evpnPeerKey{100, sidB}]; ok || fh.reverseDrained != 0 {
			t.Errorf("after the tracked pass: peer of %s kept = %v, reverse entries drained = %d; want false, 0", sidB, ok, fh.reverseDrained)
		}
	})

	t.Run("failed handover of the segment retried", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, single)})
		idxA := peerIndex(t, a, sidA)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:03", sidB, segX)})
		idxB := peerIndex(t, a, sidB)
		fh.FailBdPeerWrites(1) // the handover before the removal
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSID("aa:bb:cc:00:00:03", sidB, segX)})
		if rv, ok := fh.reverse[reverseKey{100, reverseESIPeerSrc}]; !ok || rv.index != idxB {
			t.Fatalf("reverse entry after a failed handover = (%+v, %v), want it kept on index %d", rv, ok, idxB)
		}
		// The handover before the removals fails and the one after them
		// succeeds: the peer stays for one more pass.
		fh.FailBdPeerWrites(1)
		if err := a.ReconcileTracked(); err == nil {
			t.Fatal("ReconcileTracked reported no failure with the peer of the failed handover kept")
		}
		rv, ok := fh.reverse[reverseKey{100, reverseESIPeerSrc}]
		if !ok || rv.index != idxA || rv.esi != single {
			t.Fatalf("reverse entry after the tracked pass = (%+v, %v), want index %d and the single-homed ESI: the segment MAC is withdrawn", rv, ok, idxA)
		}
		if _, kept := a.evpn.peers[evpnPeerKey{100, sidB}]; !kept {
			t.Fatalf("peer of %s removed in the pass whose first handover failed", sidB)
		}
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		if _, kept := a.evpn.peers[evpnPeerKey{100, sidB}]; kept || fh.reverseDrained != 0 {
			t.Errorf("after the next pass: peer of %s kept = %v, reverse entries drained = %d; want false, 0", sidB, kept, fh.reverseDrained)
		}
		if rv := fh.reverse[reverseKey{100, reverseESIPeerSrc}]; rv.index != idxA || rv.esi != single {
			t.Errorf("reverse entry after the next pass = %+v, want index %d and the single-homed ESI", rv, idxA)
		}
	})

	t.Run("ESI side entries of all peers follow the PE", func(t *testing.T) {
		for _, failed := range []int32{0, 1, 2} {
			a, fh := evpnApplier(t)
			sideESIs := func() (a1, b1 [bpf.ESILen]byte) {
				return fh.bdPeerESI[bdPeerKey{100, peerIndex(t, a, sidA)}], fh.bdPeerESI[bdPeerKey{100, peerIndex(t, a, sidB)}]
			}
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, segX)})
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:03", sidB, single)})
			if ea, eb := sideESIs(); ea != segX || eb != segX {
				t.Fatalf("side ESIs with a MAC of %s on the segment = %x, %x; want %x for both", sidA, ea, eb, segX)
			}
			fh.FailBdPeerWrites(failed)
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, single)})
			if failed > 0 {
				_ = a.ReconcileTracked()
				if err := a.ReconcileTracked(); err != nil {
					t.Fatalf("%d failed writes: ReconcileTracked: %v", failed, err)
				}
			}
			if ea, eb := sideESIs(); ea != single || eb != single || reverseESI(t, fh) != single {
				t.Errorf("%d failed writes: side ESIs after the MAC left the segment = %x, %x (reverse %x); want all zero", failed, ea, eb, reverseESI(t, fh))
			}
			a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:04", sidB, segX)})
			if ea, eb := sideESIs(); ea != segX || eb != segX {
				t.Errorf("%d failed writes: side ESIs with a MAC of %s on the segment = %x, %x; want %x for both", failed, sidB, ea, eb, segX)
			}
		}
	})

	t.Run("failed side entry does not hold up a removal", func(t *testing.T) {
		const sidC = "fd00:2:2:d4::"
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:02", sidB, single)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:03", sidC, single)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, segX)})
		idxB, idxC := peerIndex(t, a, sidB), peerIndex(t, a, sidC)
		if eb, ec := fh.bdPeerESI[bdPeerKey{100, idxB}], fh.bdPeerESI[bdPeerKey{100, idxC}]; eb != segX || ec != segX {
			t.Fatalf("side ESIs of %s and %s with a MAC of %s on the segment = %x, %x; want %x", sidB, sidC, sidA, eb, ec, segX)
		}
		// The entry goes to the peer of the lowest index, the other one's
		// side entry fails.
		fh.FailBdPeerUpdates(1)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, segX)})
		if _, kept := a.evpn.peers[evpnPeerKey{100, sidA}]; kept {
			t.Errorf("peer of %s kept after the entry was handed over: only a side entry of another peer failed", sidA)
		}
		if rv := fh.reverse[reverseKey{100, reverseESIPeerSrc}]; rv.index != min(idxB, idxC) || rv.esi != single || fh.reverseDrained != 0 {
			t.Errorf("reverse entry = %+v (drained %d), want index %d with the single-homed ESI", rv, fh.reverseDrained, min(idxB, idxC))
		}
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		if eb, ec := fh.bdPeerESI[bdPeerKey{100, idxB}], fh.bdPeerESI[bdPeerKey{100, idxC}]; eb != single || ec != single {
			t.Errorf("side ESIs after the tracked pass = %x, %x; want all zero", eb, ec)
		}
	})

	t.Run("failed rewrite in place does not hold up a removal", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, segX)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:03", sidB, single)})
		idxB := peerIndex(t, a, sidB)
		// The entry is on the peer of sidB; both rewrites of its ESI fail,
		// before the removal of the peer of sidA and after it.
		fh.FailBdPeerWrites(2)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, segX)})
		if _, kept := a.evpn.peers[evpnPeerKey{100, sidA}]; kept {
			t.Errorf("peer of %s kept: the entry it does not hold failed only to change its ESI", sidA)
		}
		if rv, ok := fh.reverse[reverseKey{100, reverseESIPeerSrc}]; !ok || rv.index != idxB || fh.reverseDrained != 0 {
			t.Fatalf("reverse entry = (%+v, %v), drained %d; want it kept on index %d", rv, ok, fh.reverseDrained, idxB)
		}
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		if rv := fh.reverse[reverseKey{100, reverseESIPeerSrc}]; rv.index != idxB || rv.esi != single {
			t.Errorf("reverse entry after the tracked pass = %+v, want index %d with the single-homed ESI", rv, idxB)
		}
	})

	t.Run("failed rewrites in place keep the holder known", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:02", sidB, single)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, single)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:04", sidA, segX)})
		idxA := peerIndex(t, a, sidA)
		// The rewrite through the peer of sidA, which holds the entry, fails;
		// so do the two when the peer of sidB goes next.
		fh.FailBdPeerWrites(1)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSID("aa:bb:cc:00:00:04", sidA, segX)})
		fh.FailBdPeerWrites(2)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt2OnSID("aa:bb:cc:00:00:02", sidB, single)})
		if _, kept := a.evpn.peers[evpnPeerKey{100, sidB}]; kept {
			t.Errorf("peer of %s kept: the entry is on the peer of %s, only its ESI failed to change", sidB, sidA)
		}
		if rv, ok := fh.reverse[reverseKey{100, reverseESIPeerSrc}]; !ok || rv.index != idxA || fh.reverseDrained != 0 {
			t.Fatalf("reverse entry = (%+v, %v), drained %d; want it kept on index %d", rv, ok, fh.reverseDrained, idxA)
		}
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		if rv := fh.reverse[reverseKey{100, reverseESIPeerSrc}]; rv.index != idxA || rv.esi != single {
			t.Errorf("reverse entry after the tracked pass = %+v, want index %d with the single-homed ESI", rv, idxA)
		}
	})

	t.Run("failing side entry keeps the tracked pass failing", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, single)})
		idxA := peerIndex(t, a, sidA)
		fh.FailBdPeerUpdates(1)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:03", sidB, segX)})
		if got := fh.bdPeerESI[bdPeerKey{100, idxA}]; got != single {
			t.Fatalf("side ESI of %s after a failed update = %x, want it unchanged", sidA, got)
		}
		fh.FailBdPeerUpdates(2) // both settlements of the pass
		fh.FailBdPeerWrites(1)  // the write of the unsure peer between them
		if err := a.ReconcileTracked(); err == nil {
			t.Error("ReconcileTracked reported no failure with a side entry still failing: nothing would retry it")
		}
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		if got := fh.bdPeerESI[bdPeerKey{100, idxA}]; got != segX {
			t.Errorf("side ESI of %s after the tracked pass = %x, want %x", sidA, got, segX)
		}
	})

	t.Run("full unicast range keeps the entry", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:01", sidA, segX)})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:03", sidB, single)})
		idxB := peerIndex(t, a, sidB)
		r := bpf.UnicastPeerRange
		for idx := r.Base; idx < r.End(); idx++ {
			if _, used := fh.bdPeers[bdPeerKey{100, idx}]; !used {
				fh.bdPeers[bdPeerKey{100, idx}] = &bpf.HeadendEntry{Flags: bpf.HeadendFlagFloodExclude}
			}
		}
		writes := fh.reverseWrites
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2OnSID("aa:bb:cc:00:00:05", "fd00:2:2:d4::", single)})
		_ = a.ReconcileTracked()
		if rv := fh.reverse[reverseKey{100, reverseESIPeerSrc}]; rv.index != idxB || rv.esi != segX || fh.reverseWrites != writes {
			t.Errorf("reverse entry after an RT2 found the range full = %+v (%d writes), want it left on index %d with ESI %x: nothing was written",
				rv, fh.reverseWrites-writes, idxB, segX)
		}
	})
}

// A PE whose MACs name several segments is written with the lowest of them,
// however the counts are visited, and never with the single-homed ESI.
func TestEVPNPeerWantESI(t *testing.T) {
	var single [bpf.ESILen]byte
	low := [bpf.ESILen]byte{0x00, 0x01}
	high := [bpf.ESILen]byte{0x00, 0x02}
	for range 32 {
		st := &evpnPeerState{}
		st.addESI(high)
		st.addESI(single)
		st.addESI(low)
		if got := wantESI(st.esis); got != low {
			t.Fatalf("wantESI = %x, want %x", got, low)
		}
		st.dropESI(low)
		if got := wantESI(st.esis); got != high {
			t.Fatalf("wantESI without %x = %x, want %x", low, got, high)
		}
		st.dropESI(high)
		if got := wantESI(st.esis); got != single {
			t.Fatalf("wantESI with single-homed MACs only = %x, want all zero", got)
		}
	}
}
