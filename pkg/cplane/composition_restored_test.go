package cplane

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

const (
	restoredMACA, restoredMACB, restoredMACC = "02:00:00:00:00:0a", "02:00:00:00:00:0b", "02:00:00:00:00:0c"
	restoredPE2, restoredPE3                 = "fd00:c::2", "fd00:c::3"
)

// evpnForward is one MAC of bridge domain 100 behind the PE whose End.DT2U
// SID and source are pe.
func evpnForward(mac, pe string) *v1.PluginEvpnForward {
	return &v1.PluginEvpnForward{Context: "mobile", Mac: mac, Segments: []string{pe}, SrcAddr: "fd00:feed::1", RemoteSrc: pe}
}

func evpnSet(revision uint64, forwards ...*v1.PluginEvpnForward) *v1.PluginApplyChunk {
	return &v1.PluginApplyChunk{DesiredRevision: revision, EvpnForwards: forwards}
}

func fdbPeer(t *testing.T, f *serviceFake, mac string) uint16 {
	t.Helper()
	hw, err := net.ParseMAC(mac)
	if err != nil {
		t.Fatal(err)
	}
	e := f.fdbEntries[fk(100, hw)]
	if e == nil {
		t.Fatalf("no FDB entry for %s", mac)
	}
	return e.PeerIndex
}

func hasFdb(f *serviceFake, mac string) bool {
	hw, _ := net.ParseMAC(mac)
	_, ok := f.fdb[fk(100, hw)]
	return ok
}

// earlierEVPNComposition leaves what a run's plugin declared: A and B behind
// PE2, C behind PE3.
func earlierEVPNComposition(t *testing.T) *serviceFake {
	t.Helper()
	p, f := compositionOps(t)
	if err := putComposition(p, evpnSet(1, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2), evpnForward(restoredMACC, restoredPE3))); err != nil {
		t.Fatal(err)
	}
	if len(f.fdb) != 3 || len(f.peers) != 2 {
		t.Fatalf("earlier run wrote %d FDB entries and %d peers, want 3 and 2", len(f.fdb), len(f.peers))
	}
	f.fdbDeletes, f.peerDeletes = 0, 0
	return f
}

// restartedEVPNOps is the next run's plugin over the earlier run's maps: its
// first-start flush runs with graceful restart's decision still to come
// (keep) or already made.
func restartedEVPNOps(t *testing.T, f *serviceFake, keep bool) *PluginOps {
	t.Helper()
	p := compositionOpsOn(t, f)
	p.keepRestoredEVPN(keep)
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	p.keepRestoredEVPN(false)
	publishComposition(t, p)
	return p
}

// Without graceful restart's decision to wait for, a first start flushes the
// owner's EVPN entries, as it does every other entry.
func TestRestoredEVPNFlushedWithoutRestartDecision(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, false)
	if len(f.fdb) != 0 || len(f.peers) != 0 || p.services.holdsRestoredEVPN(p.owner) {
		t.Fatalf("flush left %d FDB entries and %d peers", len(f.fdb), len(f.peers))
	}
}

// Under graceful restart the earlier run's EVPN entries stay through the
// first-start flush. A declaration writes the MACs it names in place and
// its peers at the indexes the earlier run gave them, and removes nothing
// of the rest. A declaration of a replay begun after the decision removes
// what none took over.
func TestRestoredEVPNKeptUntilDecisionReplay(t *testing.T) {
	f := earlierEVPNComposition(t)
	idxPE2, idxPE3 := fdbPeer(t, f, restoredMACA), fdbPeer(t, f, restoredMACC)
	p := restartedEVPNOps(t, f, true)
	if len(f.fdb) != 3 || len(f.peers) != 2 || f.fdbDeletes+f.peerDeletes != 0 {
		t.Fatalf("first start left %d FDB entries and %d peers after %d removals, want the earlier run's untouched",
			len(f.fdb), len(f.peers), f.fdbDeletes+f.peerDeletes)
	}
	if !p.services.holdsRestoredEVPN(p.owner) {
		t.Fatal("no restored EVPN entries recorded")
	}

	// A came again; B moved to PE3 while the daemon was down; C has not
	// come yet.
	if err := putComposition(p, evpnSet(1, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE3))); err != nil {
		t.Fatal(err)
	}
	if f.fdbDeletes+f.peerDeletes != 0 {
		t.Fatalf("the declaration removed %d FDB entries and %d peers, want none before the decision", f.fdbDeletes, f.peerDeletes)
	}
	if got := fdbPeer(t, f, restoredMACA); got != idxPE2 {
		t.Errorf("A points at peer %d, want the earlier run's %d", got, idxPE2)
	}
	if got := fdbPeer(t, f, restoredMACB); got != idxPE3 {
		t.Errorf("moved B points at peer %d, want PE3's %d", got, idxPE3)
	}
	if !hasFdb(f, restoredMACC) || len(f.peers) != 2 {
		t.Fatalf("C or a peer went before the decision: %d FDB entries, %d peers", len(f.fdb), len(f.peers))
	}

	// The same declaration again, still before the decision, removes nothing.
	if err := putComposition(p, evpnSet(2, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE3))); err != nil {
		t.Fatal(err)
	}
	if !hasFdb(f, restoredMACC) {
		t.Fatal("C went before the decision")
	}

	if !p.decideRestored(time.Now()) {
		t.Fatal("the decision found no restored entries")
	}
	p.beginInputReplay()
	publishComposition(t, p)
	if err := putComposition(p, evpnSet(3, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE3))); err != nil {
		t.Fatal(err)
	}
	if hasFdb(f, restoredMACC) || p.services.holdsRestoredEVPN(p.owner) {
		t.Fatal("C, which no declaration named, is left after the replay that follows the decision")
	}
	if !hasFdb(f, restoredMACA) || !hasFdb(f, restoredMACB) || len(f.peers) != 2 {
		t.Fatalf("the sweep removed an entry a declaration named: %d FDB entries, %d peers", len(f.fdb), len(f.peers))
	}
}

// A plugin that declares nothing after the decision loses the restored
// entries at the bound.
func TestRestoredEVPNExpiresAtTheBound(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, true)
	p.groups.sources = newSourceTracker(p.policy, p.logger)
	p.restoredHoldOverride = time.Hour
	if wait := p.expireRestored(); wait != 0 || len(f.fdb) != 3 {
		t.Fatalf("before the decision: wait %v, %d FDB entries; want nothing due and nothing removed", wait, len(f.fdb))
	}
	p.decideRestored(time.Now())
	if wait := p.expireRestored(); wait <= 0 || len(f.fdb) != 3 {
		t.Fatalf("before the bound: wait %v, %d FDB entries; want a wait and nothing removed", wait, len(f.fdb))
	}
	p.restoredHoldOverride = time.Nanosecond
	time.Sleep(time.Millisecond)
	if wait := p.expireRestored(); wait != 0 {
		t.Fatalf("at the bound: wait %v, want done", wait)
	}
	if len(f.fdb) != 0 || len(f.peers) != 0 || p.services.holdsRestoredEVPN(p.owner) {
		t.Fatalf("at the bound %d FDB entries and %d peers are left", len(f.fdb), len(f.peers))
	}
}

// Entries in a bridge domain the input policy no longer delegates go at the
// first start, and so do the owner's MUP uplinks: only the delegated EVPN
// entries are kept.
func TestRestoredEVPNKeepsOnlyDelegatedBridgeDomains(t *testing.T) {
	f := earlierEVPNComposition(t)
	owner := bpf.OwnerPluginBundle("compose")
	other, _ := net.ParseMAC("02:00:00:00:00:0d")
	entry := &bpf.HeadendEntry{NumSegments: 1, FloodExclude: 1}
	idx, err := f.CreateBdPeerAtFreeIndexOwned(200, entry, [bpf.ESILen]byte{}, [16]byte{}, false, owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.CreateFdbOwned(200, other, &bpf.FdbEntry{BdId: 200, PeerIndex: idx, IsRemote: 1}, owner); err != nil {
		t.Fatal(err)
	}
	p := compositionOpsOn(t, f)
	removals := 0
	p.services.fdbRemoved = func() { removals++ }
	p.keepRestoredEVPN(true)
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	if removals != 1 {
		t.Errorf("removing the entries out of scope asked for the bridge FDB %d times, want once", removals)
	}
	if _, ok := f.fdb[fk(200, other)]; ok {
		t.Error("the FDB entry of a bridge domain no longer delegated is left")
	}
	if _, ok := f.peers[bpf.BdPeerKey{BdId: 200, Index: idx}]; ok {
		t.Error("the peer of a bridge domain no longer delegated is left")
	}
	if len(f.fdb) != 3 || len(f.peers) != 2 {
		t.Fatalf("%d FDB entries and %d peers of the delegated bridge domain left, want 3 and 2", len(f.fdb), len(f.peers))
	}
}

// A flush after the first start (an unregistration, an input cleanup)
// removes the restored entries with the rest.
func TestRestoredEVPNFlushedWithTheOwner(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, true)
	removals := 0
	p.services.fdbRemoved = func() { removals++ }
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	if len(f.fdb) != 0 || len(f.peers) != 0 || p.services.holdsRestoredEVPN(p.owner) {
		t.Fatalf("flush left %d FDB entries and %d peers", len(f.fdb), len(f.peers))
	}
	if removals != 1 {
		t.Errorf("the flush of restored entries asked for the bridge FDB %d times, want once", removals)
	}
	// Nothing restored is left: a second flush does not ask again.
	if err := p.Flush(); err != nil || removals != 1 {
		t.Errorf("second flush: err=%v, asked %d times in all, want 1", err, removals)
	}
}

// A peer a declaration took over and then stops naming stays while restored
// FDB entries no declaration took over point at it, and goes with them.
func TestRestoredEVPNPeerStaysWhileRestoredMACsPointAtIt(t *testing.T) {
	f := earlierEVPNComposition(t)
	idxPE2 := fdbPeer(t, f, restoredMACA)
	p := restartedEVPNOps(t, f, true)
	if err := putComposition(p, evpnSet(1, evpnForward(restoredMACA, restoredPE2))); err != nil {
		t.Fatal(err)
	}
	// A is withdrawn before B's route came again.
	if err := putComposition(p, evpnSet(2)); err != nil {
		t.Fatal(err)
	}
	if hasFdb(f, restoredMACA) {
		t.Fatal("withdrawn A is left")
	}
	if _, ok := f.peers[bpf.BdPeerKey{BdId: 100, Index: idxPE2}]; !ok || !hasFdb(f, restoredMACB) {
		t.Fatal("PE2's peer or B went while B of the earlier run still points at it")
	}
	if err := putComposition(p, evpnSet(3, evpnForward(restoredMACB, restoredPE2))); err != nil {
		t.Fatal(err)
	}
	if got := fdbPeer(t, f, restoredMACB); got != idxPE2 {
		t.Errorf("B points at peer %d, want the one it had, %d", got, idxPE2)
	}
	if left, err := p.services.sweepRestoredEVPN(p.owner); err != nil || left {
		t.Fatalf("sweep: left=%v err=%v", left, err)
	}
	if !hasFdb(f, restoredMACB) || hasFdb(f, restoredMACC) || len(f.peers) != 1 {
		t.Fatalf("after the sweep: B=%v C=%v peers=%d; want B at its peer only", hasFdb(f, restoredMACB), hasFdb(f, restoredMACC), len(f.peers))
	}
}

// A declared peer whose segment list changes is not rewritten in place
// while restored FDB entries no declaration took over point at it: they
// would follow the new segment list.
func TestRestoredEVPNPeerIsNotRewrittenUnderRestoredMACs(t *testing.T) {
	p0, f := compositionOps(t)
	if err := putComposition(p0, evpnSet(1, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2))); err != nil {
		t.Fatal(err)
	}
	idxPE2 := fdbPeer(t, f, restoredMACA)
	p := restartedEVPNOps(t, f, true)
	if err := putComposition(p, evpnSet(1, evpnForward(restoredMACA, restoredPE2))); err != nil {
		t.Fatal(err)
	}
	// A's segment list changes; its remote source does not. B has not come.
	moved := evpnForward(restoredMACA, restoredPE3)
	moved.RemoteSrc = restoredPE2
	if err := putComposition(p, evpnSet(2, moved)); err != nil {
		t.Fatal(err)
	}
	pe2, pe3 := netip.MustParseAddr(restoredPE2).As16(), netip.MustParseAddr(restoredPE3).As16()
	if got := fdbPeer(t, f, restoredMACB); got != idxPE2 {
		t.Fatalf("B points at peer %d, want the earlier run's %d", got, idxPE2)
	}
	if e := f.peerEntries[bpf.BdPeerKey{BdId: 100, Index: idxPE2}]; e == nil || e.Segments[0] != pe2 {
		t.Fatalf("the peer B of the earlier run points at was rewritten: %+v", e)
	}
	idxA := fdbPeer(t, f, restoredMACA)
	if e := f.peerEntries[bpf.BdPeerKey{BdId: 100, Index: idxA}]; idxA == idxPE2 || e == nil || e.Segments[0] != pe3 {
		t.Fatalf("A points at peer %d (%+v), want a peer of its own with the new segment list", idxA, e)
	}
}

// A declared MAC whose new peer cannot be written keeps pointing at the
// restored peer it had. The sweep that follows the decision removes that
// peer with the MAC, so the index it held is free for the retry.
func TestRestoredEVPNSweepFreesThePeerAFailedMoveHolds(t *testing.T) {
	f := earlierEVPNComposition(t)
	idxPE3 := fdbPeer(t, f, restoredMACC)
	// Every other unicast index of the bridge domain is taken.
	filler := &bpf.HeadendEntry{FloodExclude: 1, NumSegments: 1}
	for i := bpf.UnicastPeerRange.Base; i < bpf.UnicastPeerRange.End(); i++ {
		if k := (bpf.BdPeerKey{BdId: 100, Index: i}); f.peers[k] == "" {
			f.peers[k], f.peerEntries[k] = bpf.OwnerRPC, filler
		}
	}
	p := restartedEVPNOps(t, f, true)
	const pe4 = "fd00:c::4"
	declared := func(rev uint64) *v1.PluginApplyChunk {
		return evpnSet(rev, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2), evpnForward(restoredMACC, pe4))
	}
	if err := putComposition(p, declared(1)); err == nil {
		t.Fatal("C's new peer was written into a full range")
	}
	if got := fdbPeer(t, f, restoredMACC); got != idxPE3 {
		t.Fatalf("C points at peer %d before the decision, want the restored %d", got, idxPE3)
	}
	if !p.decideRestored(time.Now()) {
		t.Fatal("the decision found no restored entries")
	}
	p.beginInputReplay()
	publishComposition(t, p)
	if err := putComposition(p, declared(2)); err == nil {
		t.Fatal("the declaration that could not write C's peer reported no error")
	}
	if _, ok := f.peers[bpf.BdPeerKey{BdId: 100, Index: idxPE3}]; ok || hasFdb(f, restoredMACC) {
		t.Fatal("the restored peer the failed move held is left after the sweep")
	}
	if err := putComposition(p, declared(3)); err != nil {
		t.Fatalf("the retry after the sweep: %v", err)
	}
	if got := f.peerEntries[bpf.BdPeerKey{BdId: 100, Index: fdbPeer(t, f, restoredMACC)}]; got == nil || got.Segments[0] != netip.MustParseAddr(pe4).As16() {
		t.Fatalf("C's peer after the retry: %+v, want PE4's", got)
	}
	if !hasFdb(f, restoredMACA) || !hasFdb(f, restoredMACB) {
		t.Fatal("the sweep removed a MAC a declaration wrote")
	}
}

// A declared MAC whose new peer cannot be written keeps pointing at the
// peer it had, which another declared MAC took over. It is still a restored
// entry: the sweep that follows the decision removes it, where it would
// otherwise forward to the earlier PE for as long as the write fails.
func TestRestoredEVPNSweepRemovesAMACWhoseMoveFailed(t *testing.T) {
	f := earlierEVPNComposition(t)
	idxPE2 := fdbPeer(t, f, restoredMACA)
	// Every other unicast index of the bridge domain is taken.
	filler := &bpf.HeadendEntry{FloodExclude: 1, NumSegments: 1}
	var filled []bpf.BdPeerKey
	for i := bpf.UnicastPeerRange.Base; i < bpf.UnicastPeerRange.End(); i++ {
		if k := (bpf.BdPeerKey{BdId: 100, Index: i}); f.peers[k] == "" {
			f.peers[k], f.peerEntries[k] = bpf.OwnerRPC, filler
			filled = append(filled, k)
		}
	}
	p := restartedEVPNOps(t, f, true)
	const pe4 = "fd00:c::4"
	declared := func(rev uint64) *v1.PluginApplyChunk {
		return evpnSet(rev, evpnForward(restoredMACA, pe4), evpnForward(restoredMACB, restoredPE2), evpnForward(restoredMACC, restoredPE3))
	}
	if err := putComposition(p, declared(1)); err == nil {
		t.Fatal("A's new peer was written into a full range")
	}
	if got := fdbPeer(t, f, restoredMACA); got != idxPE2 {
		t.Fatalf("A points at peer %d before the decision, want the restored %d", got, idxPE2)
	}
	if !p.decideRestored(time.Now()) {
		t.Fatal("the decision found no restored entries: A, named but not written, is one")
	}
	p.beginInputReplay()
	publishComposition(t, p)
	if err := putComposition(p, declared(2)); err == nil {
		t.Fatal("the declaration that could not write A's peer reported no error")
	}
	if hasFdb(f, restoredMACA) {
		t.Fatalf("A still points at PE2's peer %d after the sweep; the declaration names PE4", fdbPeer(t, f, restoredMACA))
	}
	if got := fdbPeer(t, f, restoredMACB); got != idxPE2 || !hasFdb(f, restoredMACC) {
		t.Fatalf("B at peer %d (want %d), C present %v: the sweep removed entries a declaration wrote", got, idxPE2, hasFdb(f, restoredMACC))
	}
	delete(f.peers, filled[0])
	delete(f.peerEntries, filled[0])
	if err := putComposition(p, declared(3)); err != nil {
		t.Fatalf("the retry once an index is free: %v", err)
	}
	if got := f.peerEntries[bpf.BdPeerKey{BdId: 100, Index: fdbPeer(t, f, restoredMACA)}]; got == nil || got.Segments[0] != netip.MustParseAddr(pe4).As16() {
		t.Fatalf("A's peer after the retry: %+v, want PE4's", got)
	}
}

// A MAC a declaration wrote and then moves away does not stay on its former
// peer when that peer is kept for restored entries of other MACs: it goes
// as it does when the peer goes, and the declaration writes it at its new
// peer when that can be written.
func TestRestoredEVPNMovedMACLeavesAPeerKeptForOthers(t *testing.T) {
	p0, f := compositionOps(t)
	if err := putComposition(p0, evpnSet(1, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2))); err != nil {
		t.Fatal(err)
	}
	idxPE2 := fdbPeer(t, f, restoredMACA)
	// Every other unicast index of the bridge domain is taken.
	filler := &bpf.HeadendEntry{FloodExclude: 1, NumSegments: 1}
	for i := bpf.UnicastPeerRange.Base; i < bpf.UnicastPeerRange.End(); i++ {
		if k := (bpf.BdPeerKey{BdId: 100, Index: i}); f.peers[k] == "" {
			f.peers[k], f.peerEntries[k] = bpf.OwnerRPC, filler
		}
	}
	p := restartedEVPNOps(t, f, true)
	if err := putComposition(p, evpnSet(1, evpnForward(restoredMACA, restoredPE2))); err != nil {
		t.Fatal(err)
	}
	// A moves to PE4, whose peer finds no index; B has not come again.
	const pe4 = "fd00:c::4"
	if err := putComposition(p, evpnSet(2, evpnForward(restoredMACA, pe4))); err == nil {
		t.Fatal("A's new peer was written into a full range")
	}
	if hasFdb(f, restoredMACA) {
		t.Fatalf("A still points at peer %d, which stays only for B of the earlier run", fdbPeer(t, f, restoredMACA))
	}
	if got := fdbPeer(t, f, restoredMACB); got != idxPE2 {
		t.Fatalf("B points at peer %d, want the earlier run's %d", got, idxPE2)
	}
	// B comes again at PE2; A still cannot be written.
	if err := putComposition(p, evpnSet(3, evpnForward(restoredMACA, pe4), evpnForward(restoredMACB, restoredPE2))); err == nil {
		t.Fatal("the declaration that could not write A's peer reported no error")
	}
	if hasFdb(f, restoredMACA) || fdbPeer(t, f, restoredMACB) != idxPE2 {
		t.Fatalf("A present %v, B at peer %d; want A absent and B at %d", hasFdb(f, restoredMACA), fdbPeer(t, f, restoredMACB), idxPE2)
	}
}

// A peer whose segment list changes is rewritten in place when the only
// restored FDB entries that point at it are ones the declaration names at
// that peer: they are meant to follow the new segment list.
func TestRestoredEVPNPeerIsRewrittenUnderMACsItNames(t *testing.T) {
	p0, f := compositionOps(t)
	if err := putComposition(p0, evpnSet(1, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2))); err != nil {
		t.Fatal(err)
	}
	idxPE2 := fdbPeer(t, f, restoredMACA)
	p := restartedEVPNOps(t, f, true)
	// B takes the peer over; A is still a restored entry at it.
	if err := putComposition(p, evpnSet(1, evpnForward(restoredMACB, restoredPE2))); err != nil {
		t.Fatal(err)
	}
	// The peer's segment list changes, and the declaration names A and B at it.
	movedA, movedB := evpnForward(restoredMACA, restoredPE3), evpnForward(restoredMACB, restoredPE3)
	movedA.RemoteSrc, movedB.RemoteSrc = restoredPE2, restoredPE2
	if err := putComposition(p, evpnSet(2, movedA, movedB)); err != nil {
		t.Fatal(err)
	}
	pe3 := netip.MustParseAddr(restoredPE3).As16()
	if e := f.peerEntries[bpf.BdPeerKey{BdId: 100, Index: idxPE2}]; e == nil || e.Segments[0] != pe3 {
		t.Fatalf("the peer at %d was not rewritten in place: %+v", idxPE2, e)
	}
	if a, b := fdbPeer(t, f, restoredMACA), fdbPeer(t, f, restoredMACB); a != idxPE2 || b != idxPE2 {
		t.Fatalf("A at peer %d and B at peer %d, want both at %d", a, b, idxPE2)
	}
}

// A flush that fails has not removed the restored FDB entries yet: the
// bridge FDB is asked for when a flush has removed them.
func TestRestoredEVPNFailedFlushAsksOnceItSucceeds(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, true)
	removals := 0
	p.services.fdbRemoved = func() { removals++ }
	f.failFDBDelete = true
	if err := p.Flush(); err == nil {
		t.Fatal("the flush whose FDB deletes fail reported no error")
	}
	if removals != 0 {
		t.Fatalf("a failed flush asked for the bridge FDB %d times; the entries are still there", removals)
	}
	f.failFDBDelete = false
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	if removals != 1 || len(f.fdb) != 0 {
		t.Fatalf("after the flush that succeeded: asked %d times, %d FDB entries left; want 1 and 0", removals, len(f.fdb))
	}
}

// Rewriting a peer in place is held back by the restored FDB entries that
// point at it, except the ones the declaration names at that very peer.
func TestRestoredEVPNEntriesNamedAtThePeerDoNotHoldItsRewrite(t *testing.T) {
	a, b := bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 0xa}}, bpf.FdbKey{BdId: 100, Mac: [6]byte{2, 0, 0, 0, 0, 0xb}}
	pk := bpf.BdPeerKey{BdId: 100, Index: 70}
	entries := map[bpf.FdbKey]*bpf.FdbEntry{
		a: {BdId: 100, PeerIndex: 70, IsRemote: 1},
		b: {BdId: 100, PeerIndex: 70, IsRemote: 1},
	}
	rs := &restoredEVPN{fdb: map[bpf.FdbKey]struct{}{a: {}}, peers: map[bpf.BdPeerKey]struct{}{}}
	if !rs.fdbPointsAt(pk, entries) {
		t.Fatal("restored A at the peer is not seen")
	}
	if rs.fdbPointsAtBeside(pk, entries, map[bpf.FdbKey]string{a: "new"}, "new") {
		t.Error("A, named at the peer being rewritten, holds the rewrite back")
	}
	if !rs.fdbPointsAtBeside(pk, entries, map[bpf.FdbKey]string{a: "other"}, "new") {
		t.Error("A, named at another peer, does not hold the rewrite back")
	}
	if !rs.fdbPointsAtBeside(pk, entries, map[bpf.FdbKey]string{b: "new"}, "new") {
		t.Error("A, not named, does not hold the rewrite back")
	}
}

// A MAC another owner holds fails its own write and nothing else: the other
// MACs of the declaration are written, and the error asks for a retry.
func TestCompositionEVPNWriteGoesOnPastARefusedMAC(t *testing.T) {
	p, f := compositionOps(t)
	held, _ := net.ParseMAC(restoredMACA)
	if err := f.CreateFdbOwned(100, held, &bpf.FdbEntry{BdId: 100, IsRemote: 1}, bpf.OwnerBGPEVPN(65000)); err != nil {
		t.Fatal(err)
	}
	err := putComposition(p, evpnSet(1, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACB, restoredPE2), evpnForward(restoredMACC, restoredPE3)))
	if err == nil {
		t.Fatal("a refused MAC was not reported")
	}
	if !hasFdb(f, restoredMACB) || !hasFdb(f, restoredMACC) {
		t.Fatalf("the MACs after the refused one were not written: %v", f.fdb)
	}
	if got := f.fdb[fk(100, held)]; got != bpf.OwnerBGPEVPN(65000) {
		t.Errorf("the refused MAC changed owner to %q", got)
	}
}

// Removing a peer removes the MACs that point at it and no other: a MAC of
// the same bridge domain behind another peer keeps forwarding.
func TestCompositionEVPNPeerRemovalLeavesOtherPeersMACs(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, evpnSet(1, evpnForward(restoredMACA, restoredPE2), evpnForward(restoredMACC, restoredPE3))); err != nil {
		t.Fatal(err)
	}
	f.fdbDeletes, f.peerDeletes = 0, 0
	if err := putComposition(p, evpnSet(2, evpnForward(restoredMACA, restoredPE2))); err != nil {
		t.Fatal(err)
	}
	if f.fdbDeletes != 1 || f.peerDeletes != 1 {
		t.Fatalf("removed %d FDB entries and %d peers, want C and PE3's peer only", f.fdbDeletes, f.peerDeletes)
	}
	if !hasFdb(f, restoredMACA) || hasFdb(f, restoredMACC) {
		t.Fatal("A was removed with PE3's peer, or C is left")
	}
}

// One plugin across a restart of the daemon, through the manager: under
// graceful restart the restore keeps the EVPN entries of the earlier run,
// the replay takes over what the rib still holds, and the decision's replay
// removes the rest. Without graceful restart the restore flushes first.
func TestRestoreKeepsEVPNEntriesUnderGracefulRestart(t *testing.T) {
	for _, await := range []bool{true, false} {
		name := "graceful restart"
		if !await {
			name = "no graceful restart"
		}
		t.Run(name, func(t *testing.T) {
			maps := newServiceFake()
			evpnRestartLifecycle(t, maps, await, func() int { return maps.fdbDeletes + maps.peerDeletes })
		})
	}
}

// The same on BPF maps. Like TestEVPNControllerOwnedBPFMaps, this opt-in
// fixture loads anonymous maps only.
func TestRestoreKeepsEVPNEntriesOnBPFMaps(t *testing.T) {
	if os.Getenv("VINBERO_CPLANE_EVPN_BPF") != "1" {
		t.Skip("set VINBERO_CPLANE_EVPN_BPF=1 with BPF map privileges")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	makeMap := func(key, value any) *ebpf.Map {
		m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: uint32(binary.Size(key)), ValueSize: uint32(binary.Size(value)), MaxEntries: 32})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.Close() })
		return m
	}
	objects := &bpf.BpfObjects{}
	objects.SidAuxMap = makeMap(uint32(0), uint32(0))
	objects.FdbMap = makeMap(bpf.FdbKey{}, bpf.FdbEntry{})
	objects.FdbOwnerMap = makeMap(bpf.FdbKey{}, [64]byte{})
	objects.BdPeerMap = makeMap(bpf.BdPeerKey{}, bpf.HeadendEntry{})
	objects.BdPeerOwnerMap = makeMap(bpf.BdPeerKey{}, [64]byte{})
	objects.BdPeerReverseMap = makeMap(bpf.BdPeerReverseKey{}, bpf.BdPeerReverseVal{})
	objects.BdPeerL2ExtMap = makeMap(bpf.BpfBdPeerL2ExtKey{}, bpf.BpfBdPeerL2ExtVal{})
	evpnRestartLifecycle(t, bpf.NewMapOperations(objects), true, nil)
}

// evpnRestartLifecycle runs the EVPN IMET plugin over maps for two runs of
// the daemon. The first learns MACs A and B behind PE2 and C behind PE3.
// While the daemon is down B moves to PE3 and C is withdrawn. The second
// run awaits graceful restart's decision or not. removals, when the maps
// can count them, is how many entries have been removed.
func evpnRestartLifecycle(t *testing.T, maps evpnFixtureMaps, await bool, removals func() int) {
	t.Helper()
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := func(rd uint32, mac, remote, sid string) bgp.RouteEvent {
		return evpnPolicyPath(t, false, "65000:7", rd, mac, remote, sid)
	}
	macA, macB, macC := "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
	a := path(7, macA, "2001:db8::2", "fd00:2::1")
	b := path(7, macB, "2001:db8::2", "fd00:2::1")
	c := path(9, macC, "2001:db8::3", "fd00:3::1")
	bMoved := path(9, macB, "2001:db8::3", "fd00:3::1")
	// The plugin forwards to a PE once it holds the PE's RT3.
	imet2 := evpnPolicyPath(t, true, "65000:7", 8, "", "2001:db8::2", "fd00:2::3")
	imet3 := evpnPolicyPath(t, true, "65000:7", 11, "", "2001:db8::3", "fd00:3::3")
	// removedCalls counts the calls that report removed restored FDB entries.
	var removedCalls atomic.Int32
	run := func(await bool, rib ...bgp.RouteEvent) *Manager {
		source := &compositionSource{newFakeSource()}
		source.rib = rib
		m, err := NewManager(ManagerConfig{AllowNative: true, Source: source, Headend: newFakeHeadendOps(), ForwardingMaps: maps,
			Store: store, AwaitRestartDecision: await, EVPNEntriesRemoved: func() { removedCalls.Add(1) },
			ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return "", 100, true }})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close(context.Background()) })
		return m
	}
	idle := func(m *Manager) {
		t.Helper()
		if !m.WaitIdle("imet", 5*time.Second) {
			t.Fatal("worker did not drain")
		}
	}
	// peerOf is the peer index mac's FDB entry holds, and whether it has one.
	peerOf := func(m *Manager, mac string) (uint16, bool) {
		t.Helper()
		m.applyMu.Lock()
		defer m.applyMu.Unlock()
		fdb, err := maps.ListFdb()
		if err != nil {
			t.Fatal(err)
		}
		hw, _ := net.ParseMAC(mac)
		e := fdb[fk(100, hw)]
		if e == nil {
			return 0, false
		}
		return e.PeerIndex, true
	}
	counts := func() (macs, peers int) {
		t.Helper()
		fdb, err := maps.ListFdb()
		if err != nil {
			t.Fatal(err)
		}
		ps, err := maps.ListBdPeers()
		if err != nil {
			t.Fatal(err)
		}
		return len(fdb), len(ps)
	}

	first := run(false, a, b, c, imet2, imet3)
	policy := &v1.CplaneInputPolicy{Version: 1, Contexts: []*v1.CplaneInputContext{{Name: "l2",
		Grants: []*v1.CplaneInputGrant{{Families: []string{"evpn"}, RouteTargets: []string{"65000:7"}}}, DelegateEvpn: true, BridgeDomain: 100}}}
	reg := Registration{Name: "imet", Backend: BackendNative, NativeID: native.EVPNIMET, NativeVersion: native.ImplementationVersion,
		Config: []byte(`{"context":"l2","source":"fd00:feed::1","observe_only":false}`), Capabilities: wasm.Capabilities{wasm.CapEVPN: {}}, Input: policy}
	if err := first.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	idle(first)
	if macs, peers := counts(); macs != 3 || peers != 2 {
		t.Fatalf("first run wrote %d FDB entries and %d peers, want 3 and 2", macs, peers)
	}
	idxPE2, _ := peerOf(first, macA)
	idxPE3, _ := peerOf(first, macC)
	first.Close(context.Background())
	if macs, peers := counts(); macs != 3 || peers != 2 {
		t.Fatalf("stopping the daemon left %d FDB entries and %d peers, want 3 and 2", macs, peers)
	}
	removedBefore := 0
	if removals != nil {
		removedBefore = removals()
	}

	next := run(await, a, bMoved, imet2, imet3)
	if err := next.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	idle(next)
	if !await {
		if _, ok := peerOf(next, macC); ok {
			t.Fatal("without graceful restart C is left")
		}
		if removals != nil && removals() == removedBefore {
			t.Fatal("without graceful restart nothing was flushed")
		}
		return
	}
	if removals != nil && removals() != removedBefore {
		t.Fatalf("the restore removed %d entries, want none before the decision", removals()-removedBefore)
	}
	if got, ok := peerOf(next, macA); !ok || got != idxPE2 {
		t.Errorf("A points at peer %d (installed %v), want the earlier run's %d", got, ok, idxPE2)
	}
	if got, ok := peerOf(next, macB); !ok || got != idxPE3 {
		t.Errorf("moved B points at peer %d (installed %v), want PE3's %d", got, ok, idxPE3)
	}
	if _, ok := peerOf(next, macC); !ok {
		t.Fatal("C went before the decision")
	}
	if n := removedCalls.Load(); n != 0 {
		t.Fatalf("%d reports of removed restored FDB entries before the decision, want none", n)
	}
	next.RestartDecided()
	waitFor(t, "C, which the rib no longer holds, to go", func() bool {
		_, ok := peerOf(next, macC)
		return !ok
	})
	idle(next)
	if n := removedCalls.Load(); n == 0 {
		t.Fatal("the removal of the restored FDB entry of C was not reported")
	}
	_, okA := peerOf(next, macA)
	_, okB := peerOf(next, macB)
	if macs, peers := counts(); !okA || !okB || macs != 2 || peers != 2 {
		t.Fatalf("after the decision: A=%v B=%v, %d FDB entries, %d peers; want A and B over both peers", okA, okB, macs, peers)
	}
	if st, _ := next.StatsFor("imet"); st.OutputFailure != "" || st.InputFault != "" {
		t.Fatalf("unhealthy after the decision: %+v", st)
	}
}
