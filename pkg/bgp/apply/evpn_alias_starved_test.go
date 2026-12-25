package apply

import (
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// listCountingHeadend counts the walks of bd_peer_map and can fail them.
type listCountingHeadend struct {
	*fakeHeadend
	peerWalks int
	listErr   error
}

func (c *listCountingHeadend) ListBdPeers() (map[bpf.BdPeerKey]*bpf.HeadendEntry, error) {
	c.peerWalks++
	if c.listErr != nil {
		return nil, c.listErr
	}
	return c.fakeHeadend.ListBdPeers()
}

// starvedESLab is evpnApplier over a headend that counts bd_peer_map walks,
// with a logger the test reads.
func starvedESLab(t *testing.T) (*Applier, *listCountingHeadend, *observer.ObservedLogs) {
	t.Helper()
	a, fh := evpnApplier(t)
	dp := &listCountingHeadend{fakeHeadend: fh}
	a.fdbBd = dp
	core, logs := observer.New(zapcore.WarnLevel)
	a.logger = zap.New(core)
	return a, dp, logs
}

func starvedESI(i int) [10]byte { return [10]byte{0, 1, 2, 3, 4, 5, 6, 7, byte(i >> 8), byte(i)} }

// starvedSegment is the four A-D routes of an all-active segment over two PEs
// in bd 100.
func starvedSegment(i int) []bgp.RouteEvent {
	esi := starvedESI(i)
	return []bgp.RouteEvent{
		perESAD("fd00::2", esi, false), perESAD("fd00::3", esi, false),
		perEVIAD(fmt.Sprintf("65000:%d:2", i), "fd00::2", "fd00:2:2:ad::", esi),
		perEVIAD(fmt.Sprintf("65000:%d:3", i), "fd00::3", "fd00:3:3:ad::", esi),
	}
}

func applyAll(a *Applier, evs []bgp.RouteEvent) {
	for _, ev := range evs {
		a.Apply(ev)
	}
}

func withdrawAll(a *Applier, evs []bgp.RouteEvent) {
	for _, ev := range evs {
		a.Apply(withdrawn(ev))
	}
}

// A segment that finds its bridge domain's ES peer range full forwards per PE,
// says so once, does not look for an index again on its next route, and is
// aliased as soon as another segment of the bridge domain releases one.
func TestESRangeFullSegmentAliasedWhenIndexReleased(t *testing.T) {
	a, dp, logs := starvedESLab(t)
	const starved = bpf.MaxEsPeersPerBd + 1
	for i := 1; i <= starved; i++ {
		applyAll(a, starvedSegment(i))
	}
	dk := esDestKey{bdID: 100, esi: starvedESI(starved)}
	if _, aliased := a.evpn.esDests[dk]; aliased {
		t.Fatalf("segment %d is aliased: the range is not full", starved)
	}
	first := a.evpn.esDests[esDestKey{bdID: 100, esi: starvedESI(1)}]
	if first == nil {
		t.Fatal("segment 1 is not aliased")
	}
	freedIdx := first.peerIdx

	walks := dp.peerWalks
	applyAll(a, starvedSegment(starved)) // the same routes again
	if n := dp.peerWalks - walks; n != 0 {
		t.Errorf("the starved segment's routes walked bd_peer_map %d times again, want 0", n)
	}
	if n := logs.FilterMessageSnippet("ES peer range full").Len(); n != 1 {
		t.Errorf("logged the full range %d times, want once", n)
	}

	withdrawAll(a, starvedSegment(1))
	d := a.evpn.esDests[dk]
	if d == nil || !d.active {
		t.Fatalf("segment %d is not aliased after segment 1 released index %d", starved, freedIdx)
	}
	if d.peerIdx != freedIdx {
		t.Errorf("segment %d took index %d, want the released %d", starved, d.peerIdx, freedIdx)
	}
	if _, ok := dp.bdPeers[bdPeerKey{bdID: 100, index: freedIdx}]; !ok {
		t.Errorf("no ES peer at index %d", freedIdx)
	}
	if a.evpn.esStarved.starved(dk) {
		t.Error("the aliased segment is still recorded as starved")
	}
}

// A segment withdrawn while it waits for an index is forgotten: the index a
// later release frees goes to nobody, and nothing of it is kept.
func TestESRangeFullSegmentForgottenWhenWithdrawn(t *testing.T) {
	a, _, _ := starvedESLab(t)
	const starved = bpf.MaxEsPeersPerBd + 1
	for i := 1; i <= starved; i++ {
		applyAll(a, starvedSegment(i))
	}
	withdrawAll(a, starvedSegment(starved))
	if len(a.evpn.esStarved.byBD) != 0 {
		t.Errorf("a withdrawn segment is still recorded as starved: %v", a.evpn.esStarved.byBD)
	}
	withdrawAll(a, starvedSegment(1))
	if _, aliased := a.evpn.esDests[esDestKey{bdID: 100, esi: starvedESI(starved)}]; aliased {
		t.Error("a withdrawn segment was aliased")
	}
}

// A segment refused at the segment table's bound is aliased when another
// segment is released.
func TestESTableFullSegmentAliasedWhenSlotReleased(t *testing.T) {
	old := maxTrackedESDest
	maxTrackedESDest = 2
	t.Cleanup(func() { maxTrackedESDest = old })
	a, dp, logs := starvedESLab(t)
	for i := 1; i <= 3; i++ {
		applyAll(a, starvedSegment(i))
	}
	dk := esDestKey{bdID: 100, esi: starvedESI(3)}
	if _, aliased := a.evpn.esDests[dk]; aliased {
		t.Fatal("segment 3 is aliased: the table is not full")
	}
	walks := dp.peerWalks
	applyAll(a, starvedSegment(3))
	if n := dp.peerWalks - walks; n != 0 {
		t.Errorf("the refused segment's routes walked bd_peer_map %d times again, want 0", n)
	}
	if n := logs.FilterMessageSnippet("segment table full").Len(); n != 1 {
		t.Errorf("logged the full table %d times, want once", n)
	}
	withdrawAll(a, starvedSegment(1))
	if d := a.evpn.esDests[dk]; d == nil || !d.active {
		t.Fatal("segment 3 is not aliased after segment 1 released its slot")
	}
}

// A segment whose index could not be looked for, because bd_peer_map could
// not be read, is a failure the tracked pass retries, not a segment done.
func TestESIndexListFailureRetried(t *testing.T) {
	a, dp, _ := starvedESLab(t)
	dp.listErr = errors.New("injected")
	applyAll(a, starvedSegment(1))
	dk := esDestKey{bdID: 100, esi: starvedESI(1)}
	if _, aliased := a.evpn.esDests[dk]; aliased {
		t.Fatal("aliased without a listing")
	}
	if _, pending := a.evpn.esPending[dk]; !pending {
		t.Fatal("the segment is not pending after the listing failed")
	}
	dp.listErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if d := a.evpn.esDests[dk]; d == nil || !d.active {
		t.Fatal("the segment is not aliased after the tracked pass")
	}
}

// A segment given a released index by the tracked pass, whose write then
// fails, makes the pass report a failure, so that it runs again.
func TestESRetriedSegmentFailureReportedByTrackedPass(t *testing.T) {
	a, dp, _ := starvedESLab(t)
	const starved = bpf.MaxEsPeersPerBd + 1
	for i := 1; i <= starved; i++ {
		applyAll(a, starvedSegment(i))
	}
	dk := esDestKey{bdID: 100, esi: starvedESI(starved)}
	dp.delEcmpErr = errors.New("injected")
	withdrawAll(a, starvedSegment(1)) // the dissolve fails and waits for the tracked pass
	if _, kept := a.evpn.esDests[esDestKey{bdID: 100, esi: starvedESI(1)}]; !kept {
		t.Fatal("segment 1 was dissolved: the injected failure did not hold it")
	}
	dp.delEcmpErr = nil
	dp.putEcmpFailures.Store(1) // the retried segment's group write fails
	if err := a.ReconcileTracked(); err == nil {
		t.Error("ReconcileTracked reported success with the retried segment's write failed")
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("second ReconcileTracked: %v", err)
	}
	if d := a.evpn.esDests[dk]; d == nil || !d.active {
		t.Fatal("the retried segment is not aliased after the second tracked pass")
	}
}

// A replay that finds an index an operator freed, but cannot read
// bd_peer_map for it, leaves the segment pending, and the tracked pass after
// the replay aliases it.
func TestESReplayListFailureRetriedByTrackedPass(t *testing.T) {
	a, dp, _ := starvedESLab(t)
	op := bdPeerKey{bdID: 100, index: bpf.EsPeerIndexBase}
	dp.bdPeers[op] = &bpf.HeadendEntry{} // an operator's peer in the range
	const n = bpf.MaxEsPeersPerBd
	for i := 1; i <= n; i++ {
		applyAll(a, starvedSegment(i))
	}
	dk := esDestKey{bdID: 100, esi: starvedESI(n)}
	if _, aliased := a.evpn.esDests[dk]; aliased {
		t.Fatalf("segment %d is aliased: the range is not full", n)
	}
	delete(dp.bdPeers, op) // the operator removes it
	err := a.ReplayAndReconcile(func(scope ReplayScope) error {
		return scope(func() error {
			dp.listErr = errors.New("injected")
			applyAll(a, starvedSegment(n))
			dp.listErr = nil
			return nil
		})
	})
	if err != nil {
		t.Fatalf("ReplayAndReconcile: %v", err)
	}
	if d := a.evpn.esDests[dk]; d == nil || !d.active {
		t.Fatalf("segment %d is not aliased at the freed index after the replay", n)
	}
}

// Several waiting segments take released indexes in ESI order, and one that
// still finds no room is not logged again.
func TestESRangeFullSegmentsTakeIndexesInOrderAndLogOnce(t *testing.T) {
	a, _, logs := starvedESLab(t)
	const last = bpf.MaxEsPeersPerBd + 3
	for i := 1; i <= last; i++ {
		applyAll(a, starvedSegment(i))
	}
	if n := logs.FilterMessageSnippet("ES peer range full").Len(); n != 3 {
		t.Fatalf("logged the full range %d times, want once per waiting segment (3)", n)
	}
	aliased := func(i int) bool {
		d := a.evpn.esDests[esDestKey{bdID: 100, esi: starvedESI(i)}]
		return d != nil && d.active
	}
	withdrawAll(a, starvedSegment(1))
	if !aliased(last-2) || aliased(last-1) || aliased(last) {
		t.Errorf("after one release: aliased %v %v %v, want only the lowest ESI", aliased(last-2), aliased(last-1), aliased(last))
	}
	withdrawAll(a, starvedSegment(2))
	if !aliased(last-1) || aliased(last) {
		t.Errorf("after two releases: aliased %v %v, want the next ESI only", aliased(last-1), aliased(last))
	}
	if n := logs.FilterMessageSnippet("ES peer range full").Len(); n != 3 {
		t.Errorf("logged the full range %d times after the releases, want still 3", n)
	}
}

// An aliased segment whose group write fails once keeps its index for its own
// retry instead of handing it to a waiting segment; when it leaves while it
// waits for that retry, the waiting segment takes the index.
func TestESUnwoundSegmentKeepsIndexUntilItLeaves(t *testing.T) {
	a, dp, _ := starvedESLab(t)
	const starved = bpf.MaxEsPeersPerBd + 1
	for i := 1; i <= starved; i++ {
		applyAll(a, starvedSegment(i))
	}
	five := esDestKey{bdID: 100, esi: starvedESI(5)}
	waiting := esDestKey{bdID: 100, esi: starvedESI(starved)}
	idx := a.evpn.esDests[five].peerIdx
	dp.putEcmpFailures.Store(1)
	a.Apply(withdrawn(starvedSegment(5)[3])) // a member leaves; the rewrite fails
	if _, unwound := a.evpn.esDests[five]; unwound {
		t.Fatal("segment 5 was not unwound by the failed write")
	}
	if _, taken := a.evpn.esDests[waiting]; taken {
		t.Fatal("the waiting segment took the index of a segment that failed a write")
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if d := a.evpn.esDests[five]; d == nil || !d.active || d.peerIdx != idx {
		t.Fatalf("segment 5 was not formed again at index %d: %+v", idx, d)
	}

	dp.putEcmpFailures.Store(1)
	a.Apply(starvedSegment(5)[3]) // the member comes back; the rewrite fails
	if _, unwound := a.evpn.esDests[five]; unwound {
		t.Fatal("segment 5 was not unwound by the second failed write")
	}
	// Segment 5 leaves at once, before its retry: a Single-Active per-ES
	// route takes all its members away.
	a.Apply(perESAD("fd00::2", starvedESI(5), true))
	if d := a.evpn.esDests[waiting]; d == nil || !d.active || d.peerIdx != idx {
		t.Fatalf("the waiting segment did not take index %d after segment 5 left: %+v", idx, d)
	}
}

// The retry after a segment leaves stops at the first waiting segment that
// does not take the index, here because bd_peer_map cannot be read: that one
// is pending and takes the index on the tracked pass, and the others are not
// looked at.
func TestESRetryStopsAtPendingSegment(t *testing.T) {
	a, dp, _ := starvedESLab(t)
	const last = bpf.MaxEsPeersPerBd + 3
	for i := 1; i <= last; i++ {
		applyAll(a, starvedSegment(i))
	}
	dp.listErr = errors.New("injected")
	walks := dp.peerWalks
	a.Apply(perESAD("fd00::2", starvedESI(1), true)) // segment 1 leaves
	if n := dp.peerWalks - walks; n != 1 {
		t.Errorf("the retry walked bd_peer_map %d times, want once", n)
	}
	first := esDestKey{bdID: 100, esi: starvedESI(last - 2)}
	if _, pending := a.evpn.esPending[first]; !pending {
		t.Fatal("the first waiting segment is not pending after its listing failed")
	}
	dp.listErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if d := a.evpn.esDests[first]; d == nil || !d.active {
		t.Fatal("the first waiting segment is not aliased after the tracked pass")
	}
	for _, i := range []int{last - 1, last} {
		dk := esDestKey{bdID: 100, esi: starvedESI(i)}
		if _, aliased := a.evpn.esDests[dk]; aliased || !a.evpn.esStarved.starved(dk) {
			t.Errorf("segment %d: aliased %v, waiting %v; want it still waiting", i, aliased, a.evpn.esStarved.starved(dk))
		}
	}
}

// Two segments leave while bd_peer_map cannot be read. The first waiting
// segment stops both retries, pending; when it takes an index on the tracked
// pass, the next waiting segment gets the other.
func TestESPendingSegmentHandsOnTheOtherFreedIndex(t *testing.T) {
	a, dp, _ := starvedESLab(t)
	const last = bpf.MaxEsPeersPerBd + 2
	for i := 1; i <= last; i++ {
		applyAll(a, starvedSegment(i))
	}
	dp.listErr = errors.New("injected")
	a.Apply(perESAD("fd00::2", starvedESI(1), true)) // segment 1 leaves
	a.Apply(perESAD("fd00::2", starvedESI(2), true)) // segment 2 leaves
	dp.listErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	for _, i := range []int{last - 1, last} {
		if d := a.evpn.esDests[esDestKey{bdID: 100, esi: starvedESI(i)}]; d == nil || !d.active {
			t.Errorf("segment %d is not aliased with two indexes freed", i)
		}
	}
}

// twoBDLab is an applier with bridge domains 100 and 200, importing RTs
// 65000:100 and 65000:200, and a segment table bound of 2.
func twoBDLab(t *testing.T) (*Applier, *fakeHeadend) {
	t.Helper()
	old := maxTrackedESDest
	maxTrackedESDest = 2
	t.Cleanup(func() { maxTrackedESDest = old })
	fh := newFakeHeadend()
	vm := vrfbgp.NewManager()
	for _, bd := range []uint16{100, 200} {
		name := fmt.Sprintf("evi-%d", bd)
		if _, err := vm.VRF().SetBridge(name, vrf.Bridge{Name: fmt.Sprintf("br%d", bd), BdID: bd, Ifindex: uint32(bd)}); err != nil {
			t.Fatalf("SetBridge: %v", err)
		}
		if err := vm.Bind(vrfbgp.Binding{VRFName: name, Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: fmt.Sprintf("65000:%d", bd), Direction: vrfbgp.DirectionImport}}},
		}}); err != nil {
			t.Fatalf("Bind: %v", err)
		}
	}
	return NewApplier(fh, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop()), fh
}

// segmentIn is starvedSegment with its per-EVI routes imported by rt.
func segmentIn(rt string, i int) []bgp.RouteEvent {
	evs := starvedSegment(i)
	for _, ev := range evs[2:] {
		ev.EVPN.RD += "/" + rt
		ev.EVPN.RTs = []string{rt}
	}
	return evs
}

// The table walk goes on past a segment its bridge domain's range turns away,
// so a segment of another bridge domain takes the slot.
func TestESTableWalkGoesOnPastRangeRefusal(t *testing.T) {
	a, fh := twoBDLab(t)
	// An operator's peers hold bd 100's range but one index.
	for i := 0; i < bpf.MaxEsPeersPerBd-1; i++ {
		fh.bdPeers[bdPeerKey{bdID: 100, index: uint16(bpf.EsPeerIndexBase + i)}] = &bpf.HeadendEntry{}
	}
	applyAll(a, segmentIn("65000:100", 1)) // bd 100's last index; slot 1
	applyAll(a, segmentIn("65000:200", 2)) // slot 2: the table is full
	delete(fh.bdPeers, bdPeerKey{bdID: 100, index: bpf.EsPeerIndexBase})
	applyAll(a, segmentIn("65000:100", 4))                                             // an index, but no slot
	applyAll(a, segmentIn("65000:200", 5))                                             // an index, but no slot
	fh.bdPeers[bdPeerKey{bdID: 100, index: bpf.EsPeerIndexBase}] = &bpf.HeadendEntry{} // the operator's peer is back
	a.Apply(perESAD("fd00::2", starvedESI(2), true))                                   // segment 2 (bd 200) leaves
	if d := a.evpn.esDests[esDestKey{bdID: 200, esi: starvedESI(5)}]; d == nil || !d.active {
		t.Error("segment 5 of bd 200 is not aliased with a slot and an index free")
	}
}

// A segment refused by the table bound, while its bridge domain had a free
// index, leaves; the segment of that bridge domain waiting for an index takes
// it once a slot is free too.
func TestESTableRefusedSegmentLeavingHandsOnItsIndex(t *testing.T) {
	a, fh := twoBDLab(t)
	// An operator's peers hold bd 100's range but its first index.
	for i := 1; i < bpf.MaxEsPeersPerBd; i++ {
		fh.bdPeers[bdPeerKey{bdID: 100, index: uint16(bpf.EsPeerIndexBase + i)}] = &bpf.HeadendEntry{}
	}
	seg1 := segmentIn("65000:100", 1)
	applyAll(a, seg1)                       // bd 100's last index; slot 1
	applyAll(a, segmentIn("65000:100", 2))  // waits for an index of bd 100
	applyAll(a, segmentIn("65000:200", 10)) // slot 2: the table is full
	fh.putEcmpFailures.Store(1)
	a.Apply(withdrawn(seg1[3]))             // segment 1's rewrite fails: it unwinds
	applyAll(a, segmentIn("65000:200", 11)) // a new segment takes the slot
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	k1 := esDestKey{bdID: 100, esi: starvedESI(1)}
	if _, refused := a.evpn.esStarved.table[k1]; !refused {
		t.Fatal("segment 1 was not refused by the table bound on its retry")
	}
	a.Apply(perESAD("fd00::2", starvedESI(1), true))  // segment 1 leaves, holding nothing
	a.Apply(perESAD("fd00::2", starvedESI(10), true)) // segment 10 leaves: a slot is free
	if d := a.evpn.esDests[esDestKey{bdID: 100, esi: starvedESI(2)}]; d == nil || !d.active {
		t.Error("segment 2 waits with an index of bd 100 and a slot free")
	}
}

// A segment the table refused, which stopped a retry pending for a failed
// listing, finds its range filled by an operator on the tracked pass; the
// slot it waited for goes to a segment of another bridge domain.
func TestESRangeRefusedClaimantHandsOnItsSlot(t *testing.T) {
	a, fh := twoBDLab(t)
	dp := &listCountingHeadend{fakeHeadend: fh}
	a.fdbBd = dp
	applyAll(a, segmentIn("65000:100", 1))  // slot 1
	applyAll(a, segmentIn("65000:200", 10)) // slot 2: the table is full
	applyAll(a, segmentIn("65000:100", 2))  // refused by the table
	applyAll(a, segmentIn("65000:200", 11)) // refused by the table
	dp.listErr = errors.New("injected")
	a.Apply(perESAD("fd00::2", starvedESI(10), true)) // segment 10 leaves; segment 2's retry fails
	dp.listErr = nil
	for i := 0; i < bpf.MaxEsPeersPerBd; i++ { // an operator fills bd 100's free indexes
		k := bdPeerKey{bdID: 100, index: uint16(bpf.EsPeerIndexBase + i)}
		if _, held := fh.bdPeers[k]; !held {
			fh.bdPeers[k] = &bpf.HeadendEntry{}
		}
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if d := a.evpn.esDests[esDestKey{bdID: 200, esi: starvedESI(11)}]; d == nil || !d.active {
		t.Error("segment 11 of bd 200 waits with a slot and an index free")
	}
}

// A waiting segment that stops two retries pending, for failed listings, and
// is then refused by the table bound gives up the index it claimed: the next
// waiting segment of its bridge domain takes the other freed index once
// slots are free.
func TestESPendingTableRefusedSegmentHandsOnItsIndex(t *testing.T) {
	a, fh := twoBDLab(t)
	maxTrackedESDest = bpf.MaxEsPeersPerBd
	dp := &listCountingHeadend{fakeHeadend: fh}
	a.fdbBd = dp
	n := bpf.MaxEsPeersPerBd
	for i := 1; i <= n+2; i++ { // bd 100's range and the table are full; two wait
		applyAll(a, segmentIn("65000:100", i))
	}
	dp.listErr = errors.New("injected")
	a.Apply(perESAD("fd00::2", starvedESI(1), true)) // two leave; the retries fail
	a.Apply(perESAD("fd00::2", starvedESI(2), true))
	dp.listErr = nil
	applyAll(a, segmentIn("65000:200", 40)) // bd 200 takes both slots
	applyAll(a, segmentIn("65000:200", 41))
	if err := a.ReconcileTracked(); err != nil { // the first waiter: refused by the table
		t.Fatalf("ReconcileTracked: %v", err)
	}
	a.Apply(perESAD("fd00::2", starvedESI(40), true)) // two slots are free again
	a.Apply(perESAD("fd00::2", starvedESI(41), true))
	for _, i := range []int{n + 1, n + 2} {
		if d := a.evpn.esDests[esDestKey{bdID: 100, esi: starvedESI(i)}]; d == nil || !d.active {
			t.Errorf("segment %d waits with an index of bd 100 and a slot free", i)
		}
	}
}

// Random joins, leaves, withdrawals, route flaps, failed listings and
// writes, tracked passes, replays and a source locator that goes and comes
// back, over two bridge domains with few free indexes each, never leave a
// segment waiting with an index of its bridge domain and a table slot free
// once the faults stop and the tracked passes and replays that were asked for
// have run.
func TestESWaitingSegmentsNeverStrandedRandomized(t *testing.T) {
	for seed := int64(1); seed <= 500; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) { esStrandingRun(t, seed) })
	}
}

// esStrandingLab is twoBDLab with random bounds, a recorded loc-rib to replay,
// and records of the retries the applier asks for.
type esStrandingLab struct {
	a          *Applier
	fh         *fakeHeadend
	dp         *listCountingHeadend
	routes     map[string]bgp.RouteEvent
	asked      bool
	replayOwed bool
	locOn      bool
}

func newESStrandingLab(t *testing.T, rng *rand.Rand) *esStrandingLab {
	a, fh := twoBDLab(t)
	maxTrackedESDest = 3 + rng.Intn(4)
	l := &esStrandingLab{a: a, fh: fh, dp: &listCountingHeadend{fakeHeadend: fh}, routes: map[string]bgp.RouteEvent{}, locOn: true}
	a.fdbBd = l.dp
	// An operator's peers leave each bridge domain a few free indexes.
	for bd, free := range map[uint16]int{100: 2 + rng.Intn(3), 200: 1 + rng.Intn(4)} {
		for i := free; i < bpf.MaxEsPeersPerBd; i++ {
			fh.bdPeers[bdPeerKey{bdID: bd, index: uint16(bpf.EsPeerIndexBase + i)}] = &bpf.HeadendEntry{}
		}
	}
	a.SetTrackedRetry(func() { l.asked = true })
	a.SetCapacityRetry(func(f []bgp.Family) {
		if len(f) == 0 {
			l.asked = true
		} else {
			l.replayOwed = true
		}
	})
	return l
}

func (l *esStrandingLab) apply(ev bgp.RouteEvent) {
	r := ev.EVPN
	k := fmt.Sprintf("%d|%s|%x|%s", r.Type, r.RD, r.ESI, r.NextHop)
	if ev.IsWithdraw {
		delete(l.routes, k)
	} else {
		l.routes[k] = ev
	}
	l.a.Apply(ev)
}

func (l *esStrandingLab) replay() {
	_ = l.a.ReplayAndReconcile(func(scope ReplayScope) error {
		return scope(func() error {
			for _, k := range slices.Sorted(maps.Keys(l.routes)) {
				l.a.Apply(l.routes[k])
			}
			return nil
		})
	})
}

func (l *esStrandingLab) toggleLocator(t *testing.T) {
	if l.locOn {
		_ = l.a.locators.Delete("LOC1", true)
		if _, ok := l.a.locators.Get("LOC1"); ok {
			t.Fatal("locator not deleted")
		}
		l.locOn = false
		return
	}
	loc := locator.Locator{
		Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"), BlockLen: 32, NodeLen: 16,
		FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic,
		FunctionAutoStart: 0x10, FunctionAutoEnd: 0xFFFF,
	}
	_ = l.a.locators.Add(&loc)
	l.locOn = true
	// What the daemon does when the source locator is registered.
	_ = l.a.ReconcileTracked()
	l.replay()
}

// injectFaults clears the faults of the last event and picks new ones.
func (l *esStrandingLab) injectFaults(rng *rand.Rand) string {
	l.dp.listErr, l.fh.bdPeerDelErr, l.fh.delEcmpErr = nil, nil, nil
	l.fh.putEcmpFailures.Store(0)
	l.fh.bdPeerFailures.Store(0)
	if rng == nil {
		return ""
	}
	var faults []string
	if rng.Intn(5) == 0 {
		l.dp.listErr = errors.New("injected")
		faults = append(faults, "list")
	}
	if rng.Intn(5) == 0 {
		l.fh.putEcmpFailures.Store(1)
		faults = append(faults, "put")
	}
	if rng.Intn(6) == 0 {
		l.fh.bdPeerFailures.Store(1)
		faults = append(faults, "bdpeer")
	}
	if rng.Intn(8) == 0 {
		l.fh.bdPeerDelErr = errors.New("injected")
		faults = append(faults, "bdpeerdel")
	}
	if rng.Intn(8) == 0 {
		l.fh.delEcmpErr = errors.New("injected")
		faults = append(faults, "delecmp")
	}
	return strings.Join(faults, ",")
}

func esStrandingRun(t *testing.T, seed int64) {
	rng := rand.New(rand.NewSource(seed))
	l := newESStrandingLab(t, rng)
	type seg struct {
		rt string
		i  int
	}
	var segs []seg
	for i := 1; i <= 6; i++ {
		segs = append(segs, seg{"65000:100", i}, seg{"65000:200", 100 + i})
	}
	var trace []string
	for op := 0; op < 150; op++ {
		f := l.injectFaults(rng)
		s := segs[rng.Intn(len(segs))]
		switch rng.Intn(10) {
		case 0, 1:
			trace = append(trace, fmt.Sprintf("join %d [%s]", s.i, f))
			for _, ev := range segmentIn(s.rt, s.i) {
				l.apply(ev)
			}
		case 2, 3:
			trace = append(trace, fmt.Sprintf("leave %d [%s]", s.i, f))
			l.apply(perESAD("fd00::2", starvedESI(s.i), true))
		case 4:
			trace = append(trace, fmt.Sprintf("withdraw %d [%s]", s.i, f))
			for _, ev := range segmentIn(s.rt, s.i) {
				l.apply(withdrawn(ev))
			}
		case 5:
			trace = append(trace, fmt.Sprintf("tracked [%s]", f))
			_ = l.a.ReconcileTracked()
		case 6:
			trace = append(trace, fmt.Sprintf("replay [%s]", f))
			l.replay()
		case 7:
			trace = append(trace, fmt.Sprintf("locator on=%v [%s]", !l.locOn, f))
			l.toggleLocator(t)
		default: // a per-EVI route of one PE goes and comes back
			trace = append(trace, fmt.Sprintf("flap %d [%s]", s.i, f))
			evs := segmentIn(s.rt, s.i)
			l.apply(withdrawn(evs[3]))
			l.apply(evs[3])
		}
	}
	l.injectFaults(nil)
	if !l.locOn {
		trace = append(trace, "locator on")
		l.toggleLocator(t)
	}
	// Run only what the applier asked for, as the daemon would.
	for range 20 {
		switch {
		case l.replayOwed:
			l.replayOwed = false
			trace = append(trace, "owed replay")
			l.replay()
		case l.asked:
			l.asked = false
			trace = append(trace, "owed tracked")
			if err := l.a.ReconcileTracked(); err != nil {
				l.asked = true
			}
		}
	}
	a := l.a
	slotFree := len(a.evpn.esDests) < maxTrackedESDest
	for _, s := range segs {
		dk := esDestKey{bdID: 100, esi: starvedESI(s.i)}
		if s.rt == "65000:200" {
			dk.bdID = 200
		}
		if len(a.collectESMembers(dk)) == 0 {
			continue
		}
		if d := a.evpn.esDests[dk]; d != nil && d.active {
			continue
		}
		if idx, _ := a.freeESPeerIndex(dk.bdID); idx < bpf.EsPeerIndexBase+bpf.MaxEsPeersPerBd && slotFree {
			t.Fatalf("segment %d of bd %d waits with index %d and a slot free (%d of %d); events:\n%s",
				s.i, dk.bdID, idx, len(a.evpn.esDests), maxTrackedESDest, strings.Join(trace, "\n"))
		}
	}
}
