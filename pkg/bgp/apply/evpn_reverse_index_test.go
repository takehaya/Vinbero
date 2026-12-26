package apply

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// checkReversePeers fails t unless reversePeers holds every unicast peer
// exactly once, under the reverse entry of its own remote source, and no
// empty set; unless the walks over it find what a walk over all the peers
// finds; and unless every reverse entry not in reverseOwed is settled.
func checkReversePeers(t *testing.T, a *Applier, fh *fakeHeadend, when string) {
	t.Helper()
	a.Locked(func() {
		checkReverseSettled(t, a, fh, when)
		indexed := 0
		for rk, set := range a.evpn.reversePeers {
			if len(set) == 0 {
				t.Errorf("%s: empty set left for %+v", when, rk)
			}
			for pk := range set {
				st := a.evpn.peers[pk]
				if st == nil || pk.bdID != rk.bdID || st.rsrc != rk.rsrc {
					t.Errorf("%s: %+v indexed under %+v, peer is %+v", when, pk, rk, st)
				}
				indexed++
			}
		}
		if indexed != len(a.evpn.peers) {
			t.Errorf("%s: %d peers indexed, %d peers", when, indexed, len(a.evpn.peers))
		}
		// An entry with no peer keyed on it carries the ESI of the RT2
		// being written alone.
		for _, extra := range [][bpf.ESILen]byte{{}, {0x00, 0x01, 0x80}} {
			if got := a.reverseESI(evpnReverseKey{bdID: 100, rsrc: mustSrc("fd00:ffff::")}, extra); got != extra {
				t.Errorf("%s: reverseESI of an entry with no peer, with %x = %x", when, extra, got)
			}
		}
		for pk, st := range a.evpn.peers {
			rk := evpnReverseKey{bdID: pk.bdID, rsrc: st.rsrc}
			for _, extra := range [][bpf.ESILen]byte{{}, {0x00, 0x01, 0x80}, {0xff}} {
				if got, want := a.reverseESI(rk, extra), lowerESI(reverseESIOverAll(a, rk), extra); got != want {
					t.Errorf("%s: reverseESI(%+v, %x) = %x, over all peers %x", when, rk, extra, got, want)
				}
			}
			gotPK, _, gotOK := a.lowestReversePeer(rk, evpnPeerKey{})
			wantPK, wantOK := lowestReversePeerOverAll(a, rk)
			if gotPK != wantPK || gotOK != wantOK {
				t.Errorf("%s: lowestReversePeer(%+v) = %+v %v, over all peers %+v %v", when, rk, gotPK, gotOK, wantPK, wantOK)
			}
		}
	})
}

// checkReverseSettled fails t unless every reverse entry with a record or a
// peer keyed on it, and not in reverseOwed, is settled: settling it would
// write nothing. With no live peer it has no record; otherwise its record
// names a live peer keyed on it and the ESI of the RT2s behind its peers, all
// of whose side entries carry that ESI, and the data plane's entry holds the
// index of that peer and the ESI. Caller holds evpnMu.
func checkReverseSettled(t *testing.T, a *Applier, fh *fakeHeadend, when string) {
	t.Helper()
	keys := map[evpnReverseKey]struct{}{}
	for rk := range a.evpn.reverse {
		keys[rk] = struct{}{}
	}
	for rk := range a.evpn.reversePeers {
		keys[rk] = struct{}{}
	}
	for rk := range keys {
		if _, owed := a.evpn.reverseOwed[rk]; owed {
			continue
		}
		rec, recorded := a.evpn.reverse[rk]
		_, _, live := a.lowestReversePeer(rk, evpnPeerKey{})
		if !live {
			if recorded {
				t.Errorf("%s: %+v not owed, with no live peer and a record %+v", when, rk, rec)
			}
			continue
		}
		holder := a.evpn.peers[rec.holder]
		esi := reverseESIOverAll(a, rk)
		_, indexed := a.evpn.reversePeers[rk][rec.holder]
		if !recorded || rec.stale || !indexed || holder == nil || holder.refs == 0 || holder.rsrc != rk.rsrc || rec.esi != esi {
			t.Errorf("%s: %+v not owed, record (%+v, %v) holder %+v, want a live holder keyed on it and ESI %x", when, rk, rec, recorded, holder, esi)
			continue
		}
		for pk := range a.evpn.reversePeers[rk] {
			if st := a.evpn.peers[pk]; st.refs > 0 && st.esi != esi {
				t.Errorf("%s: %+v not owed, side ESI of %+v = %x, want %x", when, rk, pk, st.esi, esi)
			}
		}
		for pk := range a.evpn.reversePeers[rk] {
			if st := a.evpn.peers[pk]; st.refs > 0 && fh.bdPeerESI[bdPeerKey{rk.bdID, st.index}] != esi {
				t.Errorf("%s: %+v not owed, data plane side ESI of %+v = %x, want %x", when, rk, pk, fh.bdPeerESI[bdPeerKey{rk.bdID, st.index}], esi)
			}
		}
		if dp, ok := fh.reverse[reverseKey{rk.bdID, rk.rsrc}]; !ok || dp.index != holder.index || dp.esi != esi {
			t.Errorf("%s: %+v not owed, data plane entry (%+v, %v), want index %d and ESI %x", when, rk, dp, ok, holder.index, esi)
		}
	}
}

// checkNoneOwed fails t if a settlement is owed to a reverse entry: with
// nothing failing, every advertisement and withdrawal settles the entries it
// changes at once, and leaves none to the tracked pass.
func checkNoneOwed(t *testing.T, a *Applier, when string) {
	t.Helper()
	a.Locked(func() {
		if len(a.evpn.reverseOwed) != 0 {
			t.Errorf("%s: settlements owed with nothing failing: %v", when, a.evpn.reverseOwed)
		}
	})
}

// reverseESIOverAll and lowestReversePeerOverAll are reverseESI and
// lowestReversePeer by a walk over every peer.
func reverseESIOverAll(a *Applier, rk evpnReverseKey) [bpf.ESILen]byte {
	merged := map[[bpf.ESILen]byte]int{}
	for pk, st := range a.evpn.peers {
		if st.refs == 0 || pk.bdID != rk.bdID || st.rsrc != rk.rsrc {
			continue
		}
		for esi, n := range st.esis {
			merged[esi] += n
		}
	}
	return wantESI(merged)
}

func lowestReversePeerOverAll(a *Applier, rk evpnReverseKey) (evpnPeerKey, bool) {
	var (
		best  evpnPeerKey
		index uint16
		found bool
	)
	for pk, st := range a.evpn.peers {
		if st.refs == 0 || pk.bdID != rk.bdID || st.rsrc != rk.rsrc {
			continue
		}
		if !found || st.index < index {
			best, index, found = pk, st.index, true
		}
	}
	return best, found
}

// rt2Of is an RT2 over End.DT2U SID sid of the PE with remote source src.
func rt2Of(mac, sid, src string, esi [bpf.ESILen]byte) *bgp.EVPNRoute {
	r := rt2(mac, sid)
	r.RemoteSrc = src
	r.ESI = esi
	return r
}

// The index of the unicast peers by reverse entry stays in step with the
// peers through advertisements, withdrawals, a remote source that changes,
// failed removals and handovers, failed and not.
func TestApplier_EVPNReversePeersIndex(t *testing.T) {
	segX := [bpf.ESILen]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99}
	segY := [bpf.ESILen]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x98}
	var single [bpf.ESILen]byte
	const (
		srcP, srcQ, srcR   = "fd00:2:2::", "fd00:3:3::", "fd00:4:4::"
		sidA, sidB, sidC   = "fd00:2:2:d2::", "fd00:2:2:d3::", "fd00:3:3:d2::"
		macA1, macA2, macB = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:03"
		macC               = "aa:bb:cc:00:00:04"
	)
	adv := func(a *Applier, r *bgp.EVPNRoute) { a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r}) }
	wd := func(a *Applier, r *bgp.EVPNRoute) {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: r})
	}
	setUp := func(t *testing.T) (*Applier, *fakeHeadend) {
		a, fh := evpnApplier(t)
		adv(a, rt2Of(macA1, sidA, srcP, single))
		adv(a, rt2Of(macA2, sidA, srcP, segY))
		adv(a, rt2Of(macB, sidB, srcP, segX))
		adv(a, rt2Of(macC, sidC, srcQ, single))
		checkReversePeers(t, a, fh, "after the adds")
		checkNoneOwed(t, a, "after the adds")
		if got := len(a.evpn.reversePeers); got != 2 {
			t.Fatalf("%d reverse entries indexed, want 2 (two PE sources in one bridge domain)", got)
		}
		return a, fh
	}

	t.Run("withdrawals", func(t *testing.T) {
		a, fh := setUp(t)
		wd(a, rt2Of(macA2, sidA, srcP, segY))
		checkReversePeers(t, a, fh, "after one of two MACs of a peer went")
		wd(a, rt2Of(macB, sidB, srcP, segX))
		checkReversePeers(t, a, fh, "after a peer went")
		wd(a, rt2Of(macC, sidC, srcQ, single))
		checkReversePeers(t, a, fh, "after the last peer of a PE went")
		if _, ok := a.evpn.reversePeers[evpnReverseKey{bdID: 100, rsrc: mustSrc(srcQ)}]; ok {
			t.Error("reverse entry of a PE with no peer left is still indexed")
		}
		wd(a, rt2Of(macA1, sidA, srcP, single))
		checkReversePeers(t, a, fh, "after all went")
		checkNoneOwed(t, a, "after the withdrawals")
		if len(a.evpn.reversePeers) != 0 {
			t.Errorf("index not empty with no peers: %v", a.evpn.reversePeers)
		}
	})

	t.Run("remote source changes", func(t *testing.T) {
		a, fh := setUp(t)
		// A new MAC over the SID, from another source.
		adv(a, rt2Of("aa:bb:cc:00:00:05", sidA, srcR, single))
		checkReversePeers(t, a, fh, "after a peer's remote source changed")
		if _, ok := a.evpn.reversePeers[evpnReverseKey{bdID: 100, rsrc: mustSrc(srcR)}][evpnPeerKey{100, sidA}]; !ok {
			t.Errorf("peer of %s not indexed under its new remote source", sidA)
		}
		// The move settles the old source immediately, leaving it on
		// the peer still using it.
		checkNoneOwed(t, a, "after the move")
		if rv, ok := fh.reverse[reverseKey{100, mustSrc(srcP)}]; !ok || rv.index != a.evpn.peers[evpnPeerKey{100, sidB}].index {
			t.Errorf("reverse entry for %s = (%+v, %v), want the peer of %s", srcP, rv, ok, sidB)
		}
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		checkReversePeers(t, a, fh, "after the tracked pass")
		checkNoneOwed(t, a, "after the tracked pass")
	})

	t.Run("failed removal", func(t *testing.T) {
		a, fh := setUp(t)
		fh.bdPeerDelErr = errors.New("injected bd_peer delete failure")
		wd(a, rt2Of(macC, sidC, srcQ, single))
		if st := a.evpn.peers[evpnPeerKey{100, sidC}]; st == nil || st.refs != 0 {
			t.Fatalf("peer of %s after a failed removal = %+v, want it kept with refs 0", sidC, st)
		}
		checkReversePeers(t, a, fh, "after a failed removal")
		var twe *TrackedWriteError
		if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.EVPN != 1 {
			t.Fatalf("ReconcileTracked with the removal failing = %v, want 1 EVPN failure", err)
		}
		checkReversePeers(t, a, fh, "after a failed tracked removal")
		// Named again, from another source, while it waits for removal.
		adv(a, rt2Of(macC, sidC, srcR, segX))
		checkReversePeers(t, a, fh, "after a peer waiting for removal was named again")
		wd(a, rt2Of(macC, sidC, srcR, segX))
		fh.bdPeerDelErr = nil
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		checkReversePeers(t, a, fh, "after the tracked pass removed it")
		if _, ok := a.evpn.peers[evpnPeerKey{100, sidC}]; ok {
			t.Errorf("peer of %s kept after the tracked pass", sidC)
		}
	})

	t.Run("first RT2 of a source written once", func(t *testing.T) {
		a, fh := setUp(t)
		writes := fh.reverseWrites
		adv(a, rt2Of("aa:bb:cc:00:00:05", "fd00:4:4:d2::", srcR, segX))
		if got := fh.reverseWrites - writes; got != 1 {
			t.Errorf("reverse writes for the first RT2 of %s = %d, want 1", srcR, got)
		}
		if got := fh.reverse[reverseKey{100, mustSrc(srcR)}].esi; got != segX {
			t.Errorf("reverse ESI of %s = %x, want %x", srcR, got, segX)
		}
		checkReversePeers(t, a, fh, "after the first RT2 of a source")
		checkNoneOwed(t, a, "after the first RT2 of a source")
	})

	t.Run("lower ESI written once", func(t *testing.T) {
		a, fh := setUp(t)
		lower := [bpf.ESILen]byte{0x00, 0x11}
		writes := fh.reverseWrites
		adv(a, rt2Of("aa:bb:cc:00:00:05", sidA, srcP, lower))
		if got := fh.reverseWrites - writes; got != 1 {
			t.Errorf("reverse writes for an RT2 with a lower ESI = %d, want 1", got)
		}
		if got := fh.reverse[reverseKey{100, mustSrc(srcP)}].esi; got != lower {
			t.Errorf("reverse ESI of %s = %x, want %x", srcP, got, lower)
		}
		checkReversePeers(t, a, fh, "after a lower ESI")
		checkNoneOwed(t, a, "after a lower ESI")
	})

	t.Run("failed rewrite recovered within the pass", func(t *testing.T) {
		a, fh := setUp(t)
		// The rewrite of the entry of srcP when its MAC on segment X goes
		// fails, and so does the tracked pass's first settlement of it; the
		// second one, after the removals, succeeds.
		fh.FailBdPeerWrites(1)
		wd(a, rt2Of(macA2, sidA, srcP, segY))
		if _, owed := a.evpn.reverseOwed[evpnReverseKey{bdID: 100, rsrc: mustSrc(srcP)}]; !owed {
			t.Fatalf("no settlement owed to the entry of %s after its rewrite failed", srcP)
		}
		fh.FailBdPeerWrites(1)
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked whose second settlement succeeded = %v, want no failure", err)
		}
		checkReversePeers(t, a, fh, "after the tracked pass")
		checkNoneOwed(t, a, "after the tracked pass")
	})

	t.Run("two entries left unsettled", func(t *testing.T) {
		a, fh := setUp(t)
		adv(a, rt2Of("aa:bb:cc:00:00:05", sidC, srcQ, segX))
		// The rewrites of the entries of srcP and srcQ when a MAC on a
		// segment goes fail, and so do both settlements of each in the pass.
		fh.FailBdPeerWrites(1)
		wd(a, rt2Of(macA2, sidA, srcP, segY))
		fh.FailBdPeerWrites(1)
		wd(a, rt2Of("aa:bb:cc:00:00:05", sidC, srcQ, segX))
		if len(a.evpn.reverseOwed) != 2 {
			t.Fatalf("settlements owed after two failed rewrites = %v, want both entries", a.evpn.reverseOwed)
		}
		fh.FailBdPeerWrites(4)
		var twe *TrackedWriteError
		if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.EVPN != 2 {
			t.Fatalf("ReconcileTracked = %v, want 2 EVPN failures, one per entry", err)
		}
		if left := fh.bdPeerFailures.Load(); left != 0 {
			t.Fatalf("%d injected write failures left: the pass did not try each entry twice", left)
		}
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		checkReversePeers(t, a, fh, "after the next pass")
		checkNoneOwed(t, a, "after the next pass")
	})

	t.Run("two peers kept by one failed handover", func(t *testing.T) {
		const sidD = "fd00:2:2:d4::"
		a, fh := setUp(t)
		adv(a, rt2Of("aa:bb:cc:00:00:05", sidD, srcP, single))
		// The entry of srcP is on the peer of sidD, written last. Both its
		// removal and that of the peer of sidB fail to hand it over.
		fh.FailBdPeerWrites(1)
		wd(a, rt2Of("aa:bb:cc:00:00:05", sidD, srcP, single))
		fh.FailBdPeerWrites(1)
		wd(a, rt2Of(macB, sidB, srcP, segX))
		for _, sid := range []string{sidB, sidD} {
			if st := a.evpn.peers[evpnPeerKey{100, sid}]; st == nil || st.refs != 0 {
				t.Fatalf("peer of %s after a failed handover = %+v, want it kept with refs 0", sid, st)
			}
		}
		// The handover before the removals fails, the one after them
		// succeeds: both peers stay for the next pass.
		fh.FailBdPeerWrites(1)
		var twe *TrackedWriteError
		if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.EVPN != 2 {
			t.Fatalf("ReconcileTracked = %v, want 2 EVPN failures, one per peer kept", err)
		}
		checkReversePeers(t, a, fh, "after the tracked pass")
		for _, sid := range []string{sidB, sidD} {
			if st := a.evpn.peers[evpnPeerKey{100, sid}]; st == nil || st.refs != 0 {
				t.Fatalf("peer of %s after the pass = %+v, want it kept with refs 0", sid, st)
			}
		}
		// The second settlement handed the entry to the peer of sidA.
		if _, owed := a.evpn.reverseOwed[evpnReverseKey{bdID: 100, rsrc: mustSrc(srcP)}]; owed {
			t.Error("entry of srcP still owed a settlement after the pass's second one")
		}
		if rv := fh.reverse[reverseKey{100, mustSrc(srcP)}]; rv.index != a.evpn.peers[evpnPeerKey{100, sidA}].index {
			t.Errorf("reverse entry of %s after the pass = %+v, want it on the peer of %s", srcP, rv, sidA)
		}
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		checkReversePeers(t, a, fh, "after the next pass")
		checkNoneOwed(t, a, "after the next pass")
		for _, sid := range []string{sidB, sidD} {
			if _, ok := a.evpn.peers[evpnPeerKey{100, sid}]; ok {
				t.Errorf("peer of %s kept after the next pass", sid)
			}
		}
	})

	t.Run("flood peer of the same SID removed", func(t *testing.T) {
		a, fh := setUp(t)
		// An RT3 over the SID of a unicast peer: its flood peer has the
		// same key, in the other table.
		r3 := rt3(sidA)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r3})
		if _, ok := a.evpn.floods[evpnPeerKey{100, sidA}]; !ok {
			t.Fatalf("no flood peer for %s", sidA)
		}
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: r3})
		if _, ok := a.evpn.floods[evpnPeerKey{100, sidA}]; ok {
			t.Fatalf("flood peer of %s kept after its RT3 was withdrawn", sidA)
		}
		checkReversePeers(t, a, fh, "after the flood peer of a unicast peer's SID went")
		checkNoneOwed(t, a, "after the flood peer of a unicast peer's SID went")
		if _, ok := a.evpn.reversePeers[evpnReverseKey{bdID: 100, rsrc: mustSrc(srcP)}][evpnPeerKey{100, sidA}]; !ok {
			t.Errorf("unicast peer of %s no longer indexed after the flood peer of its SID went", sidA)
		}
	})

	t.Run("peer kept for removal keeps its side entry", func(t *testing.T) {
		a, fh := evpnApplier(t)
		adv(a, rt2Of(macA1, sidA, srcP, single))
		adv(a, rt2Of(macB, sidB, srcP, segX))
		idxB := a.evpn.peers[evpnPeerKey{100, sidB}].index
		fh.FailBdPeerWrites(1)
		wd(a, rt2Of(macB, sidB, srcP, segX))
		// The pass's first handover fails and its second succeeds: the peer
		// of sidB stays for the next pass, and the ESI of the entry drops to
		// all zero. Only live peers take it in their side entries.
		updates := fh.bdPeerUpdateCalls[100]
		fh.FailBdPeerWrites(1)
		var twe *TrackedWriteError
		if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.EVPN != 1 {
			t.Fatalf("ReconcileTracked = %v, want 1 EVPN failure (the peer kept)", err)
		}
		if got := fh.bdPeerESI[bdPeerKey{100, idxB}]; got != segX || fh.bdPeerUpdateCalls[100] != updates {
			t.Errorf("side ESI of the peer kept for removal = %x after %d updates, want %x and none", got, fh.bdPeerUpdateCalls[100]-updates, segX)
		}
		checkReversePeers(t, a, fh, "after the pass")
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		checkNoneOwed(t, a, "after the next pass")
	})

	t.Run("departing peer keeps its side entry", func(t *testing.T) {
		a, fh := evpnApplier(t)
		adv(a, rt2Of(macA1, sidA, srcP, single))
		adv(a, rt2Of(macB, sidB, srcP, segX))
		idxB := a.evpn.peers[evpnPeerKey{100, sidB}].index
		// The entry is handed to the peer of sidA with the ESI all zero,
		// and the removal of the peer of sidB fails: its side entry, which
		// goes with it, is not rewritten.
		updates := fh.bdPeerUpdateCalls[100]
		fh.bdPeerDelErr = errors.New("injected bd_peer delete failure")
		wd(a, rt2Of(macB, sidB, srcP, segX))
		if st := a.evpn.peers[evpnPeerKey{100, sidB}]; st == nil || st.refs != 0 {
			t.Fatalf("peer of %s after a failed removal = %+v, want it kept with refs 0", sidB, st)
		}
		if got := fh.bdPeerESI[bdPeerKey{100, idxB}]; got != segX || fh.bdPeerUpdateCalls[100] != updates {
			t.Errorf("side ESI of the departing peer = %x after %d updates, want %x and none", got, fh.bdPeerUpdateCalls[100]-updates, segX)
		}
		checkReversePeers(t, a, fh, "after a failed removal")
	})

	t.Run("entry owed by a route retried in the pass", func(t *testing.T) {
		a, fh := evpnApplier(t)
		adv(a, rt2Of(macA1, sidA, srcP, single))
		fh.fdbErr = errors.New("injected FDB failure")
		adv(a, rt2Of(macB, sidB, srcP, segX))
		fh.fdbErr = nil
		if len(a.evpn.routePending) == 0 {
			t.Fatal("RT2 whose FDB write failed not pending")
		}
		checkNoneOwed(t, a, "after the rollback")
		// The pass installs the RT2 again, and the side entry of the peer of
		// sidA fails to take its ESI twice: in that settlement and in the
		// pass's first. The second succeeds.
		fh.FailBdPeerUpdates(2)
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked = %v, want no failure: the pass's second settlement succeeded", err)
		}
		if left := fh.bdPeerUpdateFailures.Load(); left != 0 {
			t.Fatalf("%d injected update failures left, want both taken", left)
		}
		checkReversePeers(t, a, fh, "after the tracked pass")
		checkNoneOwed(t, a, "after the tracked pass")
	})

	t.Run("peer left by a withdrawal retried in the pass", func(t *testing.T) {
		a, fh := evpnApplier(t)
		adv(a, rt2Of(macA1, sidA, srcP, single))
		fh.fdbDelErr = errors.New("injected FDB delete failure")
		wd(a, rt2Of(macA1, sidA, srcP, single))
		fh.fdbDelErr = nil
		if len(a.evpn.routePending) == 0 {
			t.Fatal("withdrawal whose FDB delete failed not pending")
		}
		// The pass removes the MAC and releases its peer, whose removal
		// fails: the peer stays, and the pass says so.
		fh.bdPeerDelErr = errors.New("injected bd_peer delete failure")
		var twe *TrackedWriteError
		if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.EVPN != 1 {
			t.Fatalf("ReconcileTracked = %v, want 1 EVPN failure (the peer kept)", err)
		}
		if st := a.evpn.peers[evpnPeerKey{100, sidA}]; st == nil || st.refs != 0 {
			t.Fatalf("peer of %s = %+v, want it kept with refs 0", sidA, st)
		}
		checkReversePeers(t, a, fh, "after the pass")
		fh.bdPeerDelErr = nil
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		if _, ok := a.evpn.peers[evpnPeerKey{100, sidA}]; ok {
			t.Errorf("peer of %s kept after the next pass", sidA)
		}
		checkReversePeers(t, a, fh, "after the next pass")
	})

	t.Run("unicast peer of a flood peer's SID removed", func(t *testing.T) {
		a, fh := setUp(t)
		r3 := rt3(sidA)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r3})
		wd(a, rt2Of(macA1, sidA, srcP, single))
		wd(a, rt2Of(macA2, sidA, srcP, segY))
		if _, ok := a.evpn.peers[evpnPeerKey{100, sidA}]; ok {
			t.Fatalf("unicast peer of %s kept after its RT2s were withdrawn", sidA)
		}
		checkReversePeers(t, a, fh, "after the unicast peer of a flood peer's SID went")
		checkNoneOwed(t, a, "after the unicast peer of a flood peer's SID went")
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: r3})
		checkReversePeers(t, a, fh, "after the flood peer went too")
	})

	t.Run("unspecified remote source", func(t *testing.T) {
		// A source that parses as :: keys the peer on the all-zero source,
		// which flood peers have too.
		a, fh := setUp(t)
		r := rt2Of("aa:bb:cc:00:00:05", "fd00:4:4:d2::", "::", segX)
		r3 := rt3("fd00:4:4:d2::")
		adv(a, r)
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r3})
		checkReversePeers(t, a, fh, "after an RT2 from :: and an RT3 of its SID")
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: r3})
		checkReversePeers(t, a, fh, "after the RT3 went")
		checkNoneOwed(t, a, "after the RT3 went")
		if _, ok := a.evpn.reversePeers[evpnReverseKey{bdID: 100}][evpnPeerKey{100, "fd00:4:4:d2::"}]; !ok {
			t.Fatal("unicast peer of the all-zero source no longer indexed after the flood peer of its SID went")
		}
		wd(a, r)
		checkReversePeers(t, a, fh, "after the RT2 from :: went")
		checkNoneOwed(t, a, "after the RT2 from :: went")
		if _, ok := a.evpn.reversePeers[evpnReverseKey{bdID: 100}]; ok {
			t.Error("entry of the all-zero source still indexed with no peer keyed on it")
		}
	})

	t.Run("handovers", func(t *testing.T) {
		a, fh := setUp(t)
		// The entry of srcP is on the peer of sidB, written last; its
		// removal hands it to the peer of sidA.
		wd(a, rt2Of(macB, sidB, srcP, segX))
		checkReversePeers(t, a, fh, "after a handover")
		adv(a, rt2Of(macB, sidB, srcP, segX))
		fh.FailBdPeerWrites(1)
		wd(a, rt2Of(macB, sidB, srcP, segX))
		if st := a.evpn.peers[evpnPeerKey{100, sidB}]; st == nil || st.refs != 0 {
			t.Fatalf("peer of %s after a failed handover = %+v, want it kept with refs 0", sidB, st)
		}
		checkReversePeers(t, a, fh, "after a failed handover")
		// The handover fails before the removals and after them: the peer
		// is kept and the entry left unsettled.
		fh.FailBdPeerWrites(2)
		var twe *TrackedWriteError
		if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.EVPN != 2 {
			t.Fatalf("ReconcileTracked with both handovers failing = %v, want 2 EVPN failures", err)
		}
		checkReversePeers(t, a, fh, "after a failed tracked handover")
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("ReconcileTracked: %v", err)
		}
		checkReversePeers(t, a, fh, "after the tracked pass")
		if _, ok := a.evpn.peers[evpnPeerKey{100, sidB}]; ok {
			t.Errorf("peer of %s kept after the tracked pass", sidB)
		}
		if got := fh.reverse[reverseKey{100, mustSrc(srcP)}].esi; got != segY {
			t.Errorf("reverse ESI of %s = %x, want %x", srcP, got, segY)
		}
	})
}

// Random advertisements and withdrawals of the RT2s of two PEs over three
// SIDs in two bridge domains, with writes, in-place updates and removals of bd_peers failing at
// random, keep the index in step and leave every reverse entry that is not
// owed a settlement settled. Once nothing fails, the tracked pass settles
// them all.
func TestApplier_EVPNReverseOwedRandom(t *testing.T) {
	esis := [][bpf.ESILen]byte{{}, {0x00, 0x01}, {0x00, 0x02}}
	sids := []string{"fd00:2:2:d2::", "fd00:2:2:d3::", "fd00:3:3:d2::"}
	srcs := []string{"fd00:2:2::", "fd00:3:3::", "::"}
	for seed := range uint64(300) {
		// The first 100 seeds inject no failure and keep the source of each
		// SID: nothing is ever owed.
		clean := seed < 100
		t.Run(fmt.Sprintf("seed=%d", seed), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(seed, 1))
			a, fh := evpnApplier(t)
			addEVPNBridgeDomain(t, a, 200)
			last := map[string]*bgp.EVPNRoute{}
			usedBDs := map[uint16]bool{}
			for step := range 60 {
				if !clean {
					fh.FailBdPeerWrites(int32(rng.IntN(4) / 2))
					fh.FailBdPeerUpdates(int32(rng.IntN(4) / 3))
					fh.bdPeerDelErr = nil
					if rng.IntN(5) == 0 {
						fh.bdPeerDelErr = errors.New("injected bd_peer delete failure")
					}
				}
				bd := 100 * (1 + rng.IntN(2))
				mac := fmt.Sprintf("aa:bb:cc:00:00:%02x", rng.IntN(6))
				var what string
				switch r := last[fmt.Sprint(bd, mac)]; {
				case rng.IntN(8) == 0:
					what = "tracked pass"
					_ = a.ReconcileTracked()
				case r != nil && rng.IntN(3) == 0:
					what = fmt.Sprintf("withdraw %s in %d", mac, bd)
					a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: r})
					delete(last, fmt.Sprint(bd, mac))
				default:
					sid, src := rng.IntN(len(sids)), rng.IntN(len(srcs))
					if clean {
						src = sid * len(srcs) / len(sids)
					}
					r = rt2Of(mac, sids[sid], srcs[src], esis[rng.IntN(len(esis))])
					r.RD, r.RTs = fmt.Sprintf("65000:%d", bd), []string{fmt.Sprintf("65000:%d", bd)}
					what = fmt.Sprintf("advertise %s in %d over %s from %s on %x", mac, bd, r.SRv6SID, r.RemoteSrc, r.ESI)
					a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
					last[fmt.Sprint(bd, mac)] = r
				}
				fh.FailBdPeerWrites(0)
				fh.FailBdPeerUpdates(0)
				checkReversePeers(t, a, fh, fmt.Sprintf("step %d (%s)", step, what))
				if clean {
					checkNoneOwed(t, a, fmt.Sprintf("step %d (%s)", step, what))
				}
				for pk := range a.evpn.peers {
					usedBDs[pk.bdID] = true
				}
				if t.Failed() {
					return
				}
			}
			if !usedBDs[100] || !usedBDs[200] {
				t.Fatalf("peers in bridge domains %v, want both 100 and 200", usedBDs)
			}
			fh.bdPeerDelErr = nil
			var err error
			for range 3 {
				if err = a.ReconcileTracked(); err == nil {
					break
				}
			}
			if err != nil {
				t.Fatalf("ReconcileTracked with nothing failing: %v", err)
			}
			checkReversePeers(t, a, fh, "after the tracked pass")
			if len(a.evpn.reverseOwed) != 0 {
				t.Errorf("settlements still owed after a clean tracked pass: %v", a.evpn.reverseOwed)
			}
		})
	}
}

// addEVPNBridgeDomain gives a's VRF manager a VRF with bridge domain bd that
// imports RT 65000:<bd>.
func addEVPNBridgeDomain(t *testing.T, a *Applier, bd uint16) {
	t.Helper()
	name := fmt.Sprintf("evi-%d", bd)
	if _, err := a.vrfBindings.VRF().SetBridge(name, vrf.Bridge{Name: fmt.Sprintf("br%d", bd), BdID: bd, Ifindex: 1000 + uint32(bd)}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if err := a.vrfBindings.Bind(vrfbgp.Binding{VRFName: name, Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: fmt.Sprintf("65000:%d", bd), Direction: vrfbgp.DirectionImport}}},
	}}); err != nil {
		t.Fatalf("Bind: %v", err)
	}
}

// The ESI two ESI sets merge to is that of either set's own lowest.
func TestEVPNLowerESI(t *testing.T) {
	var zero [bpf.ESILen]byte
	low := [bpf.ESILen]byte{0x00, 0x01}
	high := [bpf.ESILen]byte{0x00, 0x02}
	// The type byte is the first of the ESI and orders it like the rest.
	typed := [bpf.ESILen]byte{0x01, 0x00, 0x01}
	for _, c := range []struct{ x, y, want [bpf.ESILen]byte }{
		{zero, zero, zero}, {zero, low, low}, {low, zero, low},
		{low, high, low}, {high, low, low}, {high, high, high},
		{typed, high, high}, {high, typed, high},
	} {
		if got := lowerESI(c.x, c.y); got != c.want {
			t.Errorf("lowerESI(%x, %x) = %x, want %x", c.x, c.y, got, c.want)
		}
		if bytes.Equal(c.want[:], zero[:]) != (c.x == zero && c.y == zero) {
			t.Errorf("lowerESI(%x, %x): zero only when both are", c.x, c.y)
		}
	}
}

func mustSrc(s string) [bpf.IPv6AddrLen]byte { return netip.MustParseAddr(s).As16() }
