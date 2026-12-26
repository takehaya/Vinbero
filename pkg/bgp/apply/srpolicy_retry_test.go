package apply

import (
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/prober"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// activeCandidates lists the distinguishers list() marks Active for color.
func activeCandidates(t *testing.T, tbl *srPolicyTable, color uint32) []uint32 {
	t.Helper()
	var out []uint32
	for _, snap := range tbl.list() {
		if snap.Color != color {
			continue
		}
		for _, c := range snap.Candidates {
			if c.Active {
				out = append(out, c.Distinguisher)
			}
		}
	}
	return out
}

// A write the map refuses (a full sr_policy_map) is kept and made by
// retryFailed once there is room; until then list reports no active path,
// and the failure asks for a tracked pass.
func TestSRPolicyTable_FailedUpsertIsRetried(t *testing.T) {
	tbl, fm := newTestTable()
	var asked atomic.Int32
	tbl.onWriteFailed = func() { asked.Add(1) }
	ep := netip.MustParseAddr("2001:db8::2")

	fm.upsertErr = errors.New("map full")
	tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:1::")), testSource, false)
	id := tbl.idOf(100, ep)
	if _, ok := fm.current[id]; ok {
		t.Fatalf("map[%d] written although the write failed", id)
	}
	if got := activeCandidates(t, tbl, 100); len(got) != 0 {
		t.Fatalf("active candidates = %v while nothing is written, want none", got)
	}
	if asked.Load() == 0 {
		t.Fatalf("a failed write did not ask for a tracked pass")
	}
	if n := tbl.retryFailed(); n != 1 {
		t.Fatalf("retryFailed with the map still full = %d, want 1", n)
	}

	fm.upsertErr = nil
	if n := tbl.retryFailed(); n != 0 {
		t.Fatalf("retryFailed after room was freed = %d, want 0", n)
	}
	if got := fm.current[id]; !slices.Equal(got, segs("fd00:1::")) {
		t.Fatalf("map[%d] = %v after the retry, want [fd00:1::]", id, got)
	}
	if got := activeCandidates(t, tbl, 100); !slices.Equal(got, []uint32{1}) {
		t.Fatalf("active candidates = %v after the retry, want [1]", got)
	}
}

// When the write of a newly selected path fails, the map still holds the
// transport of the earlier one: that one is reported active until the retry
// writes the new one.
func TestSRPolicyTable_FailedReplacementKeepsEarlierActive(t *testing.T) {
	tbl, fm := newTestTable()
	ep := netip.MustParseAddr("2001:db8::2")
	tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:1::")), testSource, false)
	id := tbl.idOf(100, ep)

	fm.upsertErr = errors.New("transient")
	tbl.apply(policy(100, ep.String(), bgpCand(2, 200, "fd00:2::")), testSource, false)
	if got := activeCandidates(t, tbl, 100); !slices.Equal(got, []uint32{1}) {
		t.Fatalf("active candidates = %v while the map holds candidate 1, want [1]", got)
	}

	fm.upsertErr = nil
	if n := tbl.retryFailed(); n != 0 {
		t.Fatalf("retryFailed = %d, want 0", n)
	}
	if got := fm.current[id]; !slices.Equal(got, segs("fd00:2::")) {
		t.Fatalf("map[%d] = %v, want the new path's [fd00:2::]", id, got)
	}
	if got := activeCandidates(t, tbl, 100); !slices.Equal(got, []uint32{2}) {
		t.Fatalf("active candidates = %v, want [2]", got)
	}
}

// A removal that failed on withdraw leaves the old transport in the map for
// the routes still referencing the id; retryFailed removes it so they fall
// back to their service SID.
func TestSRPolicyTable_FailedWithdrawDeleteIsRetried(t *testing.T) {
	tbl, fm := newTestTable()
	ep := netip.MustParseAddr("2001:db8::2")
	id := tbl.ref(100, ep) // a steering route keeps the state
	tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:1::")), testSource, false)

	fm.deleteErr = errors.New("boom")
	tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:1::")), testSource, true)
	if _, ok := fm.current[id]; !ok {
		t.Fatalf("fake removed map[%d] despite the error", id)
	}
	if n := tbl.retryFailed(); n != 1 {
		t.Fatalf("retryFailed with removals failing = %d, want 1", n)
	}

	fm.deleteErr = nil
	if n := tbl.retryFailed(); n != 0 {
		t.Fatalf("retryFailed = %d, want 0", n)
	}
	if got, ok := fm.current[id]; ok {
		t.Fatalf("map[%d] = %v after the retry, want removed", id, got)
	}
	if tbl.idOf(100, ep) != id {
		t.Fatalf("referenced policy reaped")
	}
}

// A policy whose last reference and candidate went while its removal failed
// is removed and reaped by retryFailed, without another event for its key.
func TestSRPolicyTable_FailedGCDeleteIsRetried(t *testing.T) {
	tbl, fm := newTestTable()
	ep := netip.MustParseAddr("2001:db8::2")
	id := tbl.ref(100, ep)
	tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:1::")), testSource, false)

	fm.deleteErr = errors.New("boom")
	tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:1::")), testSource, true)
	tbl.unref(100, ep)
	if tbl.idOf(100, ep) != id {
		t.Fatalf("state reaped while its map entry stays")
	}

	fm.deleteErr = nil
	if n := tbl.retryFailed(); n != 0 {
		t.Fatalf("retryFailed = %d, want 0", n)
	}
	if _, ok := fm.current[id]; ok {
		t.Fatalf("map[%d] still present after the retry", id)
	}
	if tbl.idOf(100, ep) != 0 {
		t.Fatalf("state not reaped after the retry")
	}
}

// failingPolicyDP is a data plane whose sr_policy_map refuses writes while
// full is set.
type failingPolicyDP struct {
	*fakeHeadend
	full    atomic.Bool
	written map[uint32][]netip.Addr
}

func (d *failingPolicyDP) UpsertSRPolicyWithFold(id uint32, transport []netip.Addr, fold bpf.PolicyFold) error {
	if d.full.Load() {
		return errMapFull("sr_policy_map")
	}
	d.written[id] = slices.Clone(transport)
	return nil
}

func (d *failingPolicyDP) DeleteSRPolicy(id uint32) error {
	delete(d.written, id)
	return nil
}

func (d *failingPolicyDP) HighestSRPolicyIDInUse() (uint32, error) { return 0, nil }

// A local SR Policy whose write the map refuses is still created (the RPC
// succeeds), asks for a tracked pass, and the tracked pass reports it until
// it writes it.
func TestApplier_LocalSRPolicyWriteRetriedByTrackedPass(t *testing.T) {
	dp := &failingPolicyDP{fakeHeadend: newFakeHeadend(), written: map[uint32][]netip.Addr{}}
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	defer a.Close()
	var asked atomic.Int32
	a.SetTrackedRetry(func() { asked.Add(1) })

	ep := netip.MustParseAddr("2001:db8::1")
	dp.full.Store(true)
	if err := a.ApplyLocalSRPolicyCapped(LocalSRPolicy(5, ep, oneSeg("fd00:1::"), 0), 0); err != nil {
		t.Fatalf("create with the map full: %v, want the policy recorded", err)
	}
	if asked.Load() == 0 {
		t.Fatalf("the refused write asked for no tracked pass")
	}
	snaps := a.ListSRPolicies()
	if len(snaps) != 1 || len(snaps[0].Candidates) != 1 || snaps[0].Candidates[0].Active {
		t.Fatalf("snapshot = %+v, want one recorded candidate, not active", snaps)
	}

	var twe *TrackedWriteError
	if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.SRPolicy != 1 {
		t.Fatalf("tracked pass with the map full = %v, want one failure", err)
	}
	dp.full.Store(false)
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass after room was freed: %v", err)
	}
	id := snaps[0].PolicyID
	if got := dp.written[id]; !slices.Equal(got, oneSeg("fd00:1::")) {
		t.Fatalf("sr_policy_map[%d] = %v, want [fd00:1::]", id, got)
	}
	if snaps = a.ListSRPolicies(); !snaps[0].Candidates[0].Active {
		t.Fatalf("candidate not active after the tracked pass wrote it")
	}
}

// A key that keeps failing asks for a tracked pass once, when it starts to
// fail; an unref that does not fail asks for none.
func TestSRPolicyTable_FailureAsksOnce(t *testing.T) {
	tbl, fm := newTestTable()
	var asked atomic.Int32
	tbl.onWriteFailed = func() { asked.Add(1) }
	ep := netip.MustParseAddr("2001:db8::2")
	tbl.ref(100, ep)
	tbl.ref(100, ep)

	fm.upsertErr = errors.New("map full")
	tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:1::")), testSource, false)
	tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:2::")), testSource, false)
	tbl.unref(100, ep)
	if got := asked.Load(); got != 1 {
		t.Fatalf("tracked pass asked %d times, want 1", got)
	}
}

// With the id space exhausted a key gets policy id 0, which never steers and
// is not a map key: nothing is written and nothing is retried.
func TestSRPolicyTable_ExhaustedIDIsNotRetried(t *testing.T) {
	tbl, fm := newTestTable()
	tbl.nextID = ^uint32(0)
	ep := netip.MustParseAddr("2001:db8::2")
	tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:1::")), testSource, false)
	if id := tbl.idOf(100, ep); id != 0 {
		t.Fatalf("id = %d, want 0 with the id space exhausted", id)
	}
	if len(fm.upserts) != 0 {
		t.Fatalf("upserts = %v, want none for policy id 0", fm.upserts)
	}
	if n := tbl.retryFailed(); n != 0 {
		t.Fatalf("retryFailed = %d, want 0", n)
	}
}

// Under graceful restart a policy that adopted its earlier id and whose new
// transport cannot be written loses the earlier transport at the sweep, as a
// policy that is not received again does: the routes then go to their service
// SID, as their liveness probes do. The retry writes the new transport.
func TestSRPolicyGR_SweepRemovesEarlierTransportWhileWriteFails(t *testing.T) {
	ep := netip.MustParseAddr("2001:db8::2")
	tbl, fm := newTestTable()
	fm.current[7] = segs("fd00:a::", "fd00:a:1::")
	tbl.initGracefulRestart(&memSRPolicyStore{ids: map[string]uint32{"100/2001:db8::2": 7}}, true)
	t.Cleanup(tbl.close)
	if id := tbl.ref(100, ep); id != 7 {
		t.Fatalf("adopted id = %d, want 7", id)
	}
	fm.upsertErr = errors.New("transient")
	tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:b::")), testSource, false)
	if removed, failed, _ := tbl.sweepRetained(nil); removed != 1 || failed != 0 {
		t.Fatalf("sweep removed %d, failed %d; want the earlier transport removed", removed, failed)
	}
	if got, ok := fm.current[7]; ok {
		t.Fatalf("map[7] = %v after the sweep, want no entry while the write fails", got)
	}
	if tr := (prober.Target{Policy: tbl.probePolicy(7)}).Transport(); len(tr) != 0 {
		t.Fatalf("probe transport = %v, want none while the map holds none", tr)
	}
	if n := tbl.retryFailed(); n != 1 {
		t.Fatalf("retryFailed = %d, want 1 while the write fails", n)
	}
	fm.upsertErr = nil
	if n := tbl.retryFailed(); n != 0 {
		t.Fatalf("retryFailed = %d, want 0", n)
	}
	if got := fm.current[7]; !slices.Equal(got, segs("fd00:b::")) {
		t.Fatalf("map[7] = %v, want [fd00:b::]", got)
	}
	if tbl.hasPendingSweep() {
		t.Fatalf("id 7 still waits for the sweep after its write")
	}
}

// When the written candidate moves to a transport whose write fails, another
// candidate with the transport the map still holds is reported active.
func TestSRPolicyTable_ActiveFollowsTransportInMap(t *testing.T) {
	tbl, fm := newTestTable()
	ep := netip.MustParseAddr("2001:db8::2")
	tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:1::")), testSource, false)
	tbl.apply(policy(100, ep.String(), bgpCand(2, 200, "fd00:1::")), testSource, false)
	if got := activeCandidates(t, tbl, 100); !slices.Equal(got, []uint32{2}) {
		t.Fatalf("active candidates = %v, want [2]", got)
	}

	fm.upsertErr = errors.New("transient")
	tbl.apply(policy(100, ep.String(), bgpCand(2, 200, "fd00:2::")), testSource, false)
	if got := activeCandidates(t, tbl, 100); !slices.Equal(got, []uint32{1}) {
		t.Fatalf("active candidates = %v while the map holds fd00:1::, want [1]", got)
	}
}

// A write that fails during a replay asks for no pass of its own: the tracked
// pass after the replay reports it.
func TestApplier_SRPolicyWriteFailedInReplayReportedByItsPass(t *testing.T) {
	dp := &failingPolicyDP{fakeHeadend: newFakeHeadend(), written: map[uint32][]netip.Addr{}}
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	defer a.Close()
	var asked atomic.Int32
	a.SetTrackedRetry(func() { asked.Add(1) })

	dp.full.Store(true)
	err := a.ReplayAndReconcile(func(scope ReplayScope) error {
		return scope(func() error {
			a.ApplyLocalSRPolicy(LocalSRPolicy(5, netip.MustParseAddr("2001:db8::1"), oneSeg("fd00:1::"), 0), false)
			return nil
		})
	})
	var twe *TrackedWriteError
	if !errors.As(err, &twe) || twe.SRPolicy != 1 {
		t.Fatalf("replay = %v, want the tracked pass to report one failure", err)
	}
	if got := asked.Load(); got != 0 {
		t.Fatalf("tracked pass asked %d times during the replay, want 0", got)
	}
}

// Removing an SR Policy's entry while another's write waits asks for the
// tracked pass at once, through the capacity retry, which does not wait out
// the retry's cool-down: the write may have failed for want of that room. A
// removal while nothing waits asks for nothing.
func TestApplier_SRPolicyRemovalFreeingRoomAsksForTrackedPass(t *testing.T) {
	dp := &failingPolicyDP{fakeHeadend: newFakeHeadend(), written: map[uint32][]netip.Addr{}}
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	defer a.Close()
	var freed atomic.Int32
	a.SetCapacityRetry(func(families []bgp.Family) {
		if len(families) != 0 {
			t.Errorf("capacity retry asked to replay %v, want the tracked pass alone", families)
		}
		freed.Add(1)
	})
	ep := netip.MustParseAddr("2001:db8::1")
	a.ApplyLocalSRPolicy(LocalSRPolicy(5, ep, oneSeg("fd00:5::"), 0), false)
	a.ApplyLocalSRPolicy(LocalSRPolicy(6, ep, oneSeg("fd00:6::"), 0), false)
	a.ApplyLocalSRPolicy(LocalSRPolicy(6, ep, oneSeg("fd00:6::"), 0), true)
	if got := freed.Load(); got != 0 {
		t.Fatalf("capacity retry asked %d times for a removal while nothing waits, want 0", got)
	}

	dp.full.Store(true)
	a.ApplyLocalSRPolicy(LocalSRPolicy(7, ep, oneSeg("fd00:7::"), 0), false)
	dp.full.Store(false)
	a.ApplyLocalSRPolicy(LocalSRPolicy(5, ep, oneSeg("fd00:5::"), 0), true)
	if got := freed.Load(); got != 1 {
		t.Fatalf("capacity retry asked %d times after a removal freed room for a waiting write, want 1", got)
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass: %v", err)
	}
	if got := dp.written[a.srPolicy.idOf(7, ep)]; !slices.Equal(got, oneSeg("fd00:7::")) {
		t.Fatalf("sr_policy_map for color 7 = %v, want [fd00:7::]", got)
	}
}

// cappedPolicyMap is fakePolicyMap with room for capacity entries: a write
// of a new id beyond it is refused, as a full sr_policy_map refuses it.
type cappedPolicyMap struct {
	*fakePolicyMap
	capacity int
}

func (c *cappedPolicyMap) UpsertSRPolicyWithFold(id uint32, transport []netip.Addr, fold bpf.PolicyFold) error {
	if _, ok := c.current[id]; !ok && len(c.current) >= c.capacity {
		return errMapFull("sr_policy_map")
	}
	return c.fakePolicyMap.UpsertSRPolicyWithFold(id, transport, fold)
}

// In one tracked pass the removals come before the writes, so a write that
// waits for the room a failed removal holds is made in the same pass
// whatever order the keys are in.
func TestSRPolicyTable_RetryRemovesBeforeWriting(t *testing.T) {
	ep := netip.MustParseAddr("2001:db8::2")
	for i := range 32 {
		cm := &cappedPolicyMap{fakePolicyMap: newFakePolicyMap(), capacity: 1}
		tbl := newSRPolicyTable(cm, zap.NewNop())
		tbl.apply(policy(200, ep.String(), bgpCand(1, 100, "fd00:2::")), testSource, false)
		tbl.apply(policy(100, ep.String(), bgpCand(1, 100, "fd00:1::")), testSource, false)
		cm.deleteErr = errors.New("transient")
		tbl.apply(policy(200, ep.String(), bgpCand(1, 100, "fd00:2::")), testSource, true)
		cm.deleteErr = nil
		if n := tbl.retryFailed(); n != 0 {
			t.Fatalf("run %d: retryFailed = %d, want 0: the removal frees the room the write needs", i, n)
		}
		if got := cm.current[tbl.idOf(100, ep)]; !slices.Equal(got, segs("fd00:1::")) {
			t.Fatalf("run %d: map for color 100 = %v, want [fd00:1::]", i, got)
		}
	}
}

// cappedGRDP is srPolicyGRDP with room for capacity sr_policy_map entries.
type cappedGRDP struct {
	*srPolicyGRDP
	capacity int
}

func (d *cappedGRDP) UpsertSRPolicyWithFold(id uint32, tr []netip.Addr, fold bpf.PolicyFold) error {
	d.mu.Lock()
	_, ok := d.policies[id]
	full := !ok && len(d.policies) >= d.capacity
	d.mu.Unlock()
	if full {
		return errMapFull("sr_policy_map")
	}
	return d.srPolicyGRDP.UpsertSRPolicyWithFold(id, tr, fold)
}

// Under graceful restart the earlier run's entries take room in
// sr_policy_map until the sweep. When the sweep removes them while a policy
// of this run waits for its write, it asks for the tracked pass at once
// through the capacity retry, which does not wait out the retry's cool-down.
func TestSweepRetained_SRPolicyRoomFreedAsksForTrackedPass(t *testing.T) {
	dp := &cappedGRDP{srPolicyGRDP: newSRPolicyGRDP(), capacity: 1}
	dp.policies[12] = segs("fc00:2::1")
	store := &memSRPolicyStore{ids: map[string]uint32{"200/2001:db8::2": 12}}
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
		WithGracefulRestart(), WithSRPolicyIDStore(store))
	t.Cleanup(a.Close)
	var freed atomic.Int32
	a.SetCapacityRetry(func(families []bgp.Family) {
		if len(families) != 0 {
			t.Errorf("capacity retry asked to replay %v, want the tracked pass alone", families)
		}
		freed.Add(1)
	})

	ep := netip.MustParseAddr("2001:db8::1")
	a.ApplyLocalSRPolicy(LocalSRPolicy(300, ep, oneSeg("fd00:3::"), 0), false)
	if len(dp.policies) != 1 {
		t.Fatalf("sr_policy_map = %v, want only the earlier entry while the map is full", dp.policies)
	}
	if _, err := a.SweepRetained(); err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if got := freed.Load(); got != 1 {
		t.Fatalf("capacity retry asked %d times after the sweep freed room for a waiting write, want 1", got)
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass: %v", err)
	}
	if got := dp.policies[a.srPolicy.idOf(300, ep)]; !slices.Equal(got, oneSeg("fd00:3::")) {
		t.Fatalf("sr_policy_map for color 300 = %v, want [fd00:3::]", got)
	}
}
