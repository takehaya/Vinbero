package apply

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// breakingUpdates fails the next in-place update and empties its slot, as an
// update whose rollback also failed may.
type breakingUpdates struct {
	*peerWriteCounter
	breakNextUpdate bool
}

func (b *breakingUpdates) UpdateBdPeersOwned(bdID uint16, updates []bpf.BdPeerUpdate, owner bpf.OwnerTag) []error {
	if !b.breakNextUpdate {
		return b.peerWriteCounter.UpdateBdPeersOwned(bdID, updates, owner)
	}
	b.breakNextUpdate = false
	errs := make([]error, len(updates))
	for i, u := range updates {
		_, _ = b.DeleteBdPeer(bdID, u.Index)
		errs[i] = errors.New("injected bd_peer update failure, rollback failed")
	}
	return errs
}

// brokenPeerWrites fails every in-place update and every write at a named
// index while broken is set, and empties the slot, as writes whose
// rollbacks also failed may.
type brokenPeerWrites struct {
	*peerWriteCounter
	broken bool
}

func (b *brokenPeerWrites) UpdateBdPeersOwned(bdID uint16, updates []bpf.BdPeerUpdate, owner bpf.OwnerTag) []error {
	if !b.broken {
		return b.peerWriteCounter.UpdateBdPeersOwned(bdID, updates, owner)
	}
	errs := make([]error, len(updates))
	for i, u := range updates {
		_, _ = b.DeleteBdPeer(bdID, u.Index)
		errs[i] = errors.New("injected bd_peer update failure, rollback failed")
	}
	return errs
}

func (b *brokenPeerWrites) CreateBdPeerOwned(bdID, index uint16, e *bpf.HeadendEntry, esi [bpf.ESILen]byte, remoteSrc [bpf.IPv6AddrLen]byte, writeReverse bool, owner bpf.OwnerTag) error {
	b.peerWriteCounter.breakNext = b.broken
	return b.peerWriteCounter.CreateBdPeerOwned(bdID, index, e, esi, remoteSrc, writeReverse, owner)
}

// A failed ESI refresh of a peer leaves it unsure too: once the ESI it was to
// get is gone again, the next RT2 behind it writes the slot the failed
// refresh emptied.
func TestEVPNPeerAFailedESIRefreshEmptiedIsWrittenByTheNextRT2(t *testing.T) {
	a, counter := peerWriteApplier(t)
	dp := &breakingUpdates{peerWriteCounter: counter}
	a.fdbBd = dp
	const sid1, sid2 = "fd00:2:2:d1::", "fd00:2:2:d2::"
	install := func(r *bgp.EVPNRoute) { a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r}) }

	install(rt2("aa:bb:cc:00:00:01", sid1))
	install(rt2("aa:bb:cc:00:00:02", sid2))
	p1 := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid1}]
	key := bdPeerKey{100, p1.index}

	// sid2's RT2 on a segment gives the PE's reverse entry its ESI, and the
	// refresh of sid1's peer to it fails and empties its slot.
	onES := rt2("aa:bb:cc:00:00:03", sid2)
	onES.ESI = [bpf.ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	dp.breakNextUpdate = true
	install(onES)
	if _, ok := dp.bdPeers[key]; ok {
		t.Fatal("the injected failure left the slot filled")
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: onES})

	install(rt2("aa:bb:cc:00:00:04", sid1))
	if _, ok := dp.bdPeers[key]; !ok {
		t.Errorf("after a failed ESI refresh emptied bd_peer %d, the next RT2 behind it did not write it again", p1.index)
	}
}

// The tracked pass writes an unsure peer again on its own: the RT2 that
// would may never come.
func TestEVPNPeerAFailedESIRefreshEmptiedIsWrittenByTheTrackedPass(t *testing.T) {
	a, counter := peerWriteApplier(t)
	dp := &breakingUpdates{peerWriteCounter: counter}
	a.fdbBd = dp
	const sid1, sid2 = "fd00:2:2:d1::", "fd00:2:2:d2::"
	install := func(r *bgp.EVPNRoute) { a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r}) }

	install(rt2("aa:bb:cc:00:00:01", sid1))
	install(rt2("aa:bb:cc:00:00:02", sid2))
	p1 := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid1}]
	key := bdPeerKey{100, p1.index}
	onES := rt2("aa:bb:cc:00:00:03", sid2)
	onES.ESI = [bpf.ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	dp.breakNextUpdate = true
	install(onES)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: onES})
	if _, ok := dp.bdPeers[key]; ok {
		t.Fatal("the injected failure left the slot filled")
	}

	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if _, ok := dp.bdPeers[key]; !ok {
		t.Errorf("after a failed ESI refresh emptied bd_peer %d, the tracked pass did not write it again", p1.index)
	}
	if rv, ok := dp.reverse[reverseKey{100, p1.src}]; !ok || rv.esi != ([bpf.ESILen]byte{}) {
		t.Errorf("reverse entry = (%+v, %v), want one with no ESI", rv, ok)
	}
}

// The tracked pass also writes an unsure peer whose PE source still owes a
// settlement: the settlement cannot refresh the side entry of a slot the
// failed refresh emptied, so neither may wait for the other. Here the ESI
// the refresh was to write stays wanted.
func TestEVPNPeerAFailedESIRefreshEmptiedIsWrittenWhileTheESIStays(t *testing.T) {
	a, counter := peerWriteApplier(t)
	dp := &breakingUpdates{peerWriteCounter: counter}
	a.fdbBd = dp
	const sid1, sid2 = "fd00:2:2:d1::", "fd00:2:2:d2::"
	install := func(r *bgp.EVPNRoute) { a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r}) }

	install(rt2("aa:bb:cc:00:00:01", sid1))
	install(rt2("aa:bb:cc:00:00:02", sid2))
	p1 := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid1}]
	key := bdPeerKey{100, p1.index}
	onES := rt2("aa:bb:cc:00:00:03", sid2)
	onES.ESI = [bpf.ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	dp.breakNextUpdate = true
	install(onES)
	if _, ok := dp.bdPeers[key]; ok {
		t.Fatal("the injected failure left the slot filled")
	}

	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if _, ok := dp.bdPeers[key]; !ok {
		t.Fatalf("after a failed ESI refresh emptied bd_peer %d, the tracked pass did not write it again", p1.index)
	}
	if got := dp.bdPeerESI[key]; got != onES.ESI {
		t.Errorf("bd_peer %d ESI = %x, want the PE's %x", p1.index, got, onES.ESI)
	}
	if len(a.evpn.reverseOwed) != 0 {
		t.Errorf("settlements still owed after the pass: %v", a.evpn.reverseOwed)
	}
}

// A failed rewrite for a moved source locator leaves a unicast peer unsure
// too: when the locator moves back before a retry, the peer asks for the
// source it was last written with, and is written again all the same (the
// tracked pass may do so at once, with the source it still has).
func TestEVPNPeerAFailedSourceRewriteEmptiedIsWrittenAgain(t *testing.T) {
	locs := locator.NewManager()
	addTestLocator(t, locs, "fd00:1:1::/48")
	a, fh := evpnApplierOn(t, locs)
	dp := &breakingUpdates{peerWriteCounter: &peerWriteCounter{fakeHeadend: fh}}
	a.fdbBd = dp
	const sid = "fd00:2:2:d1::"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", sid)})
	st := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid}]
	key := bdPeerKey{100, st.index}
	move := func(prefix string) {
		t.Helper()
		if err := locs.Delete("LOC1", false); err != nil {
			t.Fatal(err)
		}
		addTestLocator(t, locs, prefix)
	}

	move("fd00:9:9::/48")
	dp.breakNextUpdate = true
	if err := a.ReconcileTracked(); err == nil {
		t.Fatal("ReconcileTracked reported success with the rewrite failing")
	}
	move("fd00:1:1::/48") // back before a retry of the rewrite
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if _, ok := dp.bdPeers[key]; !ok {
		t.Errorf("after a failed source rewrite emptied bd_peer %d, the source moved back and nothing wrote it again", st.index)
	}
}

// A slot a failed rewrite for a moved locator emptied is filled again by the
// tracked pass with the new source, which an in-place rewrite cannot do.
func TestEVPNPeerAFailedSourceRewriteEmptiedIsWrittenWithTheNewSource(t *testing.T) {
	locs := locator.NewManager()
	addTestLocator(t, locs, "fd00:1:1::/48")
	a, fh := evpnApplierOn(t, locs)
	dp := &breakingUpdates{peerWriteCounter: &peerWriteCounter{fakeHeadend: fh}}
	a.fdbBd = dp
	const sid = "fd00:2:2:d1::"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", sid)})
	st := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid}]
	key := bdPeerKey{100, st.index}
	if err := locs.Delete("LOC1", false); err != nil {
		t.Fatal(err)
	}
	addTestLocator(t, locs, "fd00:9:9::/48")
	dp.breakNextUpdate = true
	_ = a.ReconcileTracked() // the rewrite fails and empties the slot
	for range 2 {
		_ = a.ReconcileTracked()
	}
	e, ok := dp.bdPeers[key]
	if !ok {
		t.Fatalf("bd_peer %d is still empty after the tracked passes", st.index)
	}
	if want := netip.MustParseAddr("fd00:9:9::").As16(); e.SrcAddr != want {
		t.Errorf("bd_peer %d source = %v, want the new one %v", st.index, netip.AddrFrom16(e.SrcAddr), netip.AddrFrom16(want))
	}
	// The emptied slot took the reverse entry pointing at it with it.
	if rv, ok := dp.reverse[reverseKey{100, st.rsrc}]; !ok || rv.index != st.index {
		t.Errorf("reverse entry = (%+v, %v), want it on index %d again", rv, ok, st.index)
	}
}

// An RT2 that changes only the source its PE sends with writes the peer
// again: the reverse entry of the new source teaches the MACs behind it.
func TestEVPNRT2WithANewRemoteSourceRewritesThePeer(t *testing.T) {
	a, dp := peerWriteApplier(t)
	r := rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")
	r.RemoteSrc = "fd00:2:2::1"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
	moved := rt2("aa:bb:cc:00:00:02", "fd00:2:2:d2::")
	moved.RemoteSrc = "fd00:2:2::2"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: moved})
	if dp.rewrites == 0 {
		t.Fatal("an RT2 with a new remote source did not write the peer")
	}
	st := a.evpn.peers[evpnPeerKey{bdID: 100, sid: "fd00:2:2:d2::"}]
	if rv, ok := dp.reverse[reverseKey{100, netip.MustParseAddr("fd00:2:2::2").As16()}]; !ok || rv.index != st.index {
		t.Errorf("reverse entry of the new source = (%+v, %v), want index %d", rv, ok, st.index)
	}
}

// After a pass in which the rewrite for a moved locator and every write
// after it failed, the next pass writes the emptied slot with the new
// source and succeeds, and the one after that writes nothing.
func TestEVPNPeerAfterAFailedSourceMoveIsWrittenOnceWithTheNewSource(t *testing.T) {
	locs := locator.NewManager()
	addTestLocator(t, locs, "fd00:1:1::/48")
	a, fh := evpnApplierOn(t, locs)
	dp := &brokenPeerWrites{peerWriteCounter: &peerWriteCounter{fakeHeadend: fh}}
	a.fdbBd = dp
	const sid = "fd00:2:2:d1::"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2("aa:bb:cc:00:00:01", sid)})
	st := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid}]
	key := bdPeerKey{100, st.index}
	if err := locs.Delete("LOC1", false); err != nil {
		t.Fatal(err)
	}
	addTestLocator(t, locs, "fd00:9:9::/48")
	newSrc := netip.MustParseAddr("fd00:9:9::").As16()

	dp.broken = true
	if err := a.ReconcileTracked(); err == nil {
		t.Fatal("pass 1: ReconcileTracked reported success with every write failing")
	}
	if _, ok := dp.bdPeers[key]; ok {
		t.Fatal("pass 1: the injected failures left the slot filled")
	}
	dp.broken = false
	if err := a.ReconcileTracked(); err != nil {
		t.Errorf("pass 2: ReconcileTracked: %v", err)
	}
	e, ok := dp.bdPeers[key]
	if !ok || e.SrcAddr != newSrc {
		t.Fatalf("pass 2: bd_peer %d = (%+v, %v), want it written with the new source", st.index, e, ok)
	}
	if rv, ok := dp.reverse[reverseKey{100, st.rsrc}]; !ok || rv.index != st.index {
		t.Errorf("pass 2: reverse entry = (%+v, %v), want it on index %d", rv, ok, st.index)
	}
	dp.rewrites, dp.bdPeerUpdateCalls[100] = 0, 0
	if err := a.ReconcileTracked(); err != nil {
		t.Errorf("pass 3: ReconcileTracked: %v", err)
	}
	if dp.rewrites != 0 || dp.bdPeerUpdateCalls[100] != 0 {
		t.Errorf("pass 3 wrote the peer %d times and updated it %d times, want 0", dp.rewrites, dp.bdPeerUpdateCalls[100])
	}
}

// A peer a failed ESI refresh left unsure, with its slot as it was, gets
// the new source when the locator moves before the tracked pass: the
// settlement that refreshes its side entry writes it with the current
// source too.
func TestEVPNPeerAFailedESIRefreshIsWrittenWithTheNewSource(t *testing.T) {
	locs := locator.NewManager()
	addTestLocator(t, locs, "fd00:1:1::/48")
	a, fh := evpnApplierOn(t, locs)
	dp := &peerWriteCounter{fakeHeadend: fh}
	a.fdbBd = dp
	const sid1, sid2 = "fd00:2:2:d1::", "fd00:2:2:d2::"
	install := func(r *bgp.EVPNRoute) { a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r}) }
	install(rt2("aa:bb:cc:00:00:01", sid1))
	install(rt2("aa:bb:cc:00:00:02", sid2))
	onES := rt2("aa:bb:cc:00:00:03", sid2)
	onES.ESI = [bpf.ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	fh.FailBdPeerUpdates(1) // the refresh of sid1's peer, which keeps its slot
	install(onES)
	p1 := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid1}]
	if !p1.unsure {
		t.Fatal("setup: the failed refresh left the peer of sid1 sure")
	}
	if err := locs.Delete("LOC1", false); err != nil {
		t.Fatal(err)
	}
	addTestLocator(t, locs, "fd00:9:9::/48")
	newSrc := netip.MustParseAddr("fd00:9:9::").As16()

	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	for _, sid := range []string{sid1, sid2} {
		st := a.evpn.peers[evpnPeerKey{bdID: 100, sid: sid}]
		key := bdPeerKey{100, st.index}
		if e := dp.bdPeers[key]; e == nil || e.SrcAddr != newSrc {
			t.Errorf("peer of %s: bd_peer %d = %+v after a pass that succeeded, want the new source", sid, st.index, e)
		}
		if got := dp.bdPeerESI[key]; got != onES.ESI {
			t.Errorf("peer of %s: ESI = %x, want %x", sid, got, onES.ESI)
		}
	}
}

// Same RT2 NLRI and SID, initially no SID Structure (fallback /48).
// A replacement now carries a /64 locator, with the same encap mode.
func TestEVPNSameMACChangesRemoteSource(t *testing.T) {
	a, dp := peerWriteApplier(t)
	const sid = "fd00:2:2:d2:1::"
	r := rt2("aa:bb:cc:00:00:01", sid)
	r.RemoteSrc = "fd00:2:2::"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
	moved := *r
	moved.SIDStructure = bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 32}
	moved.RemoteSrc = "fd00:2:2:d2::"
	if isNextCSIDL2Route(r) != isNextCSIDL2Route(&moved) {
		t.Fatal("test setup changed encapsulation mode")
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &moved})
	st := a.evpn.peers[evpnPeerKey{100, sid}]
	if st == nil || st.refs != 1 {
		t.Fatalf("peer after RT2 replacement: %+v", st)
	}
	if rv, ok := dp.reverse[reverseKey{100, netip.MustParseAddr(moved.RemoteSrc).As16()}]; !ok || rv.index != st.index {
		t.Errorf("new reverse entry = (%+v, %v), want index %d", rv, ok, st.index)
	}
	if _, ok := dp.reverse[reverseKey{100, netip.MustParseAddr(r.RemoteSrc).As16()}]; ok {
		t.Error("old source still points at the peer")
	}
	// A different spelling of the same address must not write again.
	moved.RemoteSrc = "fd00:2:2:00d2::"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &moved})
	if dp.rewrites != 1 {
		t.Errorf("got %d rewrites, want one", dp.rewrites)
	}
}

// The old source still belongs to the other SID of the same PE.
func TestEVPNRemoteSourceMoveHandsOverSharedKey(t *testing.T) {
	a, dp := peerWriteApplier(t)
	other := rt2("aa:bb:cc:00:00:01", "fd00:2:2:1::")
	moved := rt2("aa:bb:cc:00:00:02", "fd00:2:2:2::")
	other.RemoteSrc, moved.RemoteSrc = "fd00:2:2::", "fd00:2:2::"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: other})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: moved})
	replacement := *moved
	replacement.RemoteSrc = "fd00:2:2:2::"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &replacement})
	for _, r := range []*bgp.EVPNRoute{other, &replacement} {
		st := a.evpn.peers[evpnPeerKey{100, r.SRv6SID}]
		if rv, ok := dp.reverse[reverseKey{100, netip.MustParseAddr(r.RemoteSrc).As16()}]; !ok || rv.index != st.index {
			t.Errorf("reverse entry for %s = (%+v, %v), want index %d", r.RemoteSrc, rv, ok, st.index)
		}
	}
}

// A failed write through another SID can leave the reverse key on its
// previous holder. That peer can move before the tracked pass runs.
func TestEVPNRemoteSourceMoveAfterFailedHandover(t *testing.T) {
	a, dp := peerWriteApplier(t)
	first := rt2("aa:bb:cc:00:00:01", "fd00:2:2:1::")
	other := rt2("aa:bb:cc:00:00:02", "fd00:2:2:2::")
	first.RemoteSrc, other.RemoteSrc = "fd00:2:2::", "fd00:2:2::"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: first})
	dp.FailBdPeerWrites(1)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: other})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: other, IsWithdraw: true})
	moved := *first
	moved.RemoteSrc = "fd00:2:2:1::"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &moved})
	if err := a.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	if _, ok := dp.reverse[reverseKey{100, netip.MustParseAddr(first.RemoteSrc).As16()}]; ok {
		t.Fatal("failed handover left a reverse entry pointing at a peer that changed source")
	}
}

func TestEVPNRemoteSourceFallsBackWhenWithdrawnFromRT2(t *testing.T) {
	a, dp := peerWriteApplier(t)
	r := rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")
	r.RemoteSrc = "fd00:2:2::"
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
	without := *r
	without.RemoteSrc = ""
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &without})
	st := a.evpn.peers[evpnPeerKey{100, r.SRv6SID}]
	if rv, ok := dp.reverse[reverseKey{100, st.src}]; !ok || rv.index != st.index || len(dp.reverse) != 1 {
		t.Errorf("reverse entries = %v, want only the fallback source on %d", dp.reverse, st.index)
	}
}

// The peer can have moved even if the FDB write for that RT2 failed.
// A replacement before the retry must compare with the peer's source.
func TestEVPNRemoteSourceFallsBackAfterFailedFDBWrite(t *testing.T) {
	a, dp := peerWriteApplier(t)
	r := rt2("aa:bb:cc:00:00:01", "fd00:2:2:d2::")
	r.RemoteSrc = ""
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
	moved := *r
	moved.RemoteSrc = "fd00:2:2::"
	dp.fdbErr = errors.New("injected FDB write failure")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &moved})
	dp.fdbErr = nil
	if _, ok := dp.reverse[reverseKey{100, netip.MustParseAddr(moved.RemoteSrc).As16()}]; !ok || len(a.evpn.routePending) == 0 {
		t.Fatal("expected peer move with FDB write pending")
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: r})
	if err := a.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	st := a.evpn.peers[evpnPeerKey{100, r.SRv6SID}]
	if st.rsrc != st.src {
		t.Fatalf("peer still uses %s, want fallback %s", netip.AddrFrom16(st.rsrc), netip.AddrFrom16(st.src))
	}
}
