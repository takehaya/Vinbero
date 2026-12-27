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
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// srPolicyRefDP is srPolicyGRDP that also reports the policy ids the headend
// triggers and ECMP paths refer to.
type srPolicyRefDP struct {
	*srPolicyGRDP
	refs    map[uint32]struct{}
	refsErr error
}

func (d *srPolicyRefDP) ReferencedSRPolicyIDs() (map[uint32]struct{}, error) {
	return d.refs, d.refsErr
}

// A start without graceful restart removes the sr_policy_map entries the
// earlier run left, keeps one a headend entry still refers to, and has the
// tracked pass retry a removal that failed. Without it every restart with
// pinned maps leaves one entry per policy behind until the map is full.
func TestNewApplier_RemovesEarlierRunSRPolicies(t *testing.T) {
	dp := &srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refs: map[uint32]struct{}{5: {}}}
	stale := []netip.Addr{netip.MustParseAddr("fc00:dead::1")}
	for _, id := range []uint32{3, 5, 8} {
		dp.policies[id] = stale
	}
	dp.delErr[8] = errors.New("transient delete error")

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)
	var asked atomic.Int32
	a.SetTrackedRetry(func() { asked.Add(1) })

	if _, ok := dp.policies[3]; ok {
		t.Fatalf("unreferenced sr_policy_map[3] of the earlier run was not removed")
	}
	if _, ok := dp.policies[5]; !ok {
		t.Fatalf("sr_policy_map[5], which a headend entry refers to, was removed")
	}
	if asked.Load() == 0 {
		t.Fatalf("a failed removal asked for no tracked pass")
	}
	var twe *TrackedWriteError
	if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.SRPolicy != 1 {
		t.Fatalf("tracked pass with the removal failing = %v, want one failure", err)
	}
	delete(dp.delErr, 8)
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass: %v", err)
	}
	if _, ok := dp.policies[8]; ok {
		t.Fatalf("sr_policy_map[8] still present after the tracked pass")
	}
	if _, ok := dp.policies[5]; !ok {
		t.Fatalf("the tracked pass removed sr_policy_map[5], which is in use")
	}
	if id := a.srPolicy.reserveID(100, netip.MustParseAddr("2001:db8::1")); id <= 8 {
		t.Fatalf("new policy id %d, want one above the earlier run's ids", id)
	}
}

// When the references cannot be read, what is in use is unknown and nothing
// is removed.
func TestNewApplier_KeepsEarlierSRPoliciesWhenReferencesUnknown(t *testing.T) {
	dp := &srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refsErr: errors.New("iterate failed")}
	dp.policies[3] = []netip.Addr{netip.MustParseAddr("fc00:dead::1")}

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)
	if _, ok := dp.policies[3]; !ok {
		t.Fatalf("sr_policy_map[3] removed although the references could not be read")
	}
}

// Under graceful restart the earlier run's entries stay for the routes BGP
// delivers again; the restart sweep removes the rest.
func TestNewApplier_GracefulRestartKeepsEarlierSRPolicies(t *testing.T) {
	dp := &srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refs: map[uint32]struct{}{}}
	dp.policies[3] = []netip.Addr{netip.MustParseAddr("fc00:dead::1")}

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
		WithGracefulRestart())
	t.Cleanup(a.Close)
	if _, ok := dp.policies[3]; !ok {
		t.Fatalf("sr_policy_map[3] removed at a graceful restart before the sweep")
	}
}

// srPolicyNoHighestDP fails to read the highest id in use.
type srPolicyNoHighestDP struct{ *srPolicyRefDP }

func (d *srPolicyNoHighestDP) HighestSRPolicyIDInUse() (uint32, error) {
	return 0, errors.New("iterate failed")
}

// When the highest id in use could not be read, the startup inventory still
// keeps new ids above the earlier run's entries and the ids still referred
// to.
func TestNewApplier_EarlierRunInventoryRaisesIDs(t *testing.T) {
	dp := &srPolicyNoHighestDP{&srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refs: map[uint32]struct{}{12: {}}}}
	dp.policies[3] = []netip.Addr{netip.MustParseAddr("fc00:dead::1")}

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)
	if id := a.srPolicy.reserveID(100, netip.MustParseAddr("2001:db8::1")); id <= 12 {
		t.Fatalf("new policy id %d, want one above the referenced id 12", id)
	}
}

// With neither the highest id nor the references readable, the earlier
// run's entries stay and new ids go above them.
func TestNewApplier_EarlierRunInventoryRaisesIDsWithoutReferences(t *testing.T) {
	dp := &srPolicyNoHighestDP{&srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refsErr: errors.New("iterate failed")}}
	dp.policies[9] = []netip.Addr{netip.MustParseAddr("fc00:dead::1")}

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)
	if _, ok := dp.policies[9]; !ok {
		t.Fatalf("sr_policy_map[9] removed although the references could not be read")
	}
	if id := a.srPolicy.reserveID(100, netip.MustParseAddr("2001:db8::1")); id <= 9 {
		t.Fatalf("new policy id %d, want one above 9", id)
	}
}

// A failed read of the highest id in use still keeps allocation above the
// ids read before the failure.
func TestSRPolicyTable_PartialHighestKeepsFloor(t *testing.T) {
	fm := newFakePolicyMap()
	fm.highestInUse, fm.highestErr = 5, errors.New("iterate ecmp path map")
	tbl := newSRPolicyTable(fm, zap.NewNop())
	if id := tbl.ref(100, netip.MustParseAddr("2001:db8::2")); id <= 5 {
		t.Fatalf("new policy id %d, want one above 5", id)
	}
}

// When the references could not be read at startup, the tracked pass reads
// them again and removes the earlier run's entries then, leaving the entries
// of this run's policies alone.
func TestNewApplier_EarlierRunRemovalRetriedAfterReadFailure(t *testing.T) {
	dp := &srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refs: map[uint32]struct{}{}, refsErr: errors.New("iterate failed")}
	dp.policies[3] = []netip.Addr{netip.MustParseAddr("fc00:dead::1")}

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)
	var asked atomic.Int32
	a.SetTrackedRetry(func() { asked.Add(1) })
	if asked.Load() == 0 {
		t.Fatalf("the failed read asked for no tracked pass")
	}
	ep := netip.MustParseAddr("2001:db8::1")
	a.ApplyLocalSRPolicy(LocalSRPolicy(5, ep, oneSeg("fd00:1::"), 0), false)
	mine := a.srPolicy.idOf(5, ep)

	var twe *TrackedWriteError
	if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.SRPolicy != 1 {
		t.Fatalf("tracked pass with the read failing = %v, want one failure", err)
	}
	dp.refsErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass: %v", err)
	}
	if _, ok := dp.policies[3]; ok {
		t.Fatalf("sr_policy_map[3] of the earlier run still present")
	}
	if _, ok := dp.policies[mine]; !ok {
		t.Fatalf("sr_policy_map[%d] of this run's policy removed", mine)
	}
}

// When the tracked pass that reads the references again then fails to remove
// an entry, it reports that failure, so the retry goes on until the removal
// succeeds; the restart sweep, which retries it later, has already run in
// that pass.
func TestNewApplier_EarlierRunRemovalFailingAfterReadRetry(t *testing.T) {
	dp := &srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refs: map[uint32]struct{}{}, refsErr: errors.New("iterate failed")}
	dp.policies[3] = []netip.Addr{netip.MustParseAddr("fc00:dead::1")}

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)
	dp.refsErr = nil
	dp.delErr[3] = errors.New("transient delete error")

	var twe *TrackedWriteError
	if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.SRPolicy != 1 {
		t.Fatalf("tracked pass with the removal failing = %v, want one SR Policy failure", err)
	}
	if _, ok := dp.policies[3]; !ok {
		t.Fatalf("sr_policy_map[3] gone although its removal failed")
	}
	delete(dp.delErr, 3)
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass: %v", err)
	}
	if _, ok := dp.policies[3]; ok {
		t.Fatalf("sr_policy_map[3] of the earlier run still present")
	}
}

// An earlier run's ECMP group that a start without graceful restart could
// not delete is deleted by the tracked pass, which the start asks for, and
// so then is the sr_policy_map entry only its paths named.
func TestNewApplier_RetriesEarlierRunGroupDelete(t *testing.T) {
	dp := &srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refs: map[uint32]struct{}{5: {}}}
	dp.policies[5] = []netip.Addr{netip.MustParseAddr("fc00:dead::1")}
	dp.ecmpGroups = map[uint32][]bpf.EcmpPath{7: {{}}} // its path names sr_policy_map[5] (refs)
	dp.ecmpOwners[7] = bpf.OwnerBGPVPNGroup(65000)
	dp.delEcmpErr = errors.New("transient delete error")

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)
	var asked atomic.Int32
	a.SetTrackedRetry(func() { asked.Add(1) })
	if asked.Load() == 0 {
		t.Fatal("a failed delete of an earlier run's group asked for no tracked pass")
	}
	var twe *TrackedWriteError
	if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.VPN != 1 {
		t.Fatalf("tracked pass with the delete failing = %v, want one VPN failure", err)
	}
	if _, ok := dp.policies[5]; !ok {
		t.Fatal("sr_policy_map[5] removed while the earlier group's path names it")
	}
	dp.delEcmpErr = nil
	dp.refs = map[uint32]struct{}{} // the group's path was the reference
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass: %v", err)
	}
	if _, ok := dp.ecmpGroups[7]; ok {
		t.Fatal("the earlier run's group 7 is still there after the tracked pass")
	}
	if _, ok := dp.policies[5]; ok {
		t.Fatal("sr_policy_map[5], which only the deleted group named, is still there")
	}
}

// partialGroupDeleteDP removes a group's metadata before failing to
// delete its path. The owner and the reference to sr_policy_map[5] survive
// until a successful delete or a write of the same group.
type partialGroupDeleteDP struct {
	*srPolicyRefDP
	id       uint32
	failures int
	deletes  int
}

func newPartialGroupDeleteDP(id uint32, failures int) *partialGroupDeleteDP {
	d := &partialGroupDeleteDP{
		srPolicyRefDP: &srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refs: map[uint32]struct{}{5: {}}},
		id:            id,
		failures:      failures,
	}
	d.policies[5] = []netip.Addr{netip.MustParseAddr("fc00:dead::1")}
	d.ecmpGroups[id] = []bpf.EcmpPath{{Entry: &bpf.HeadendEntry{PolicyId: 5}}}
	d.ecmpOwners[id] = bpf.OwnerBGPVPNGroup(65000)
	return d
}

func (d *partialGroupDeleteDP) DeleteEcmpGroup(id uint32, owner bpf.OwnerTag) error {
	if id == d.id && owner == bpf.OwnerBGPVPNGroup(65000) {
		d.deletes++
		if d.deletes <= d.failures {
			delete(d.ecmpGroups, id)
			return errors.New("delete ecmp_path_map failed")
		}
		delete(d.refs, 5)
	}
	return d.srPolicyRefDP.DeleteEcmpGroup(id, owner)
}

func (d *partialGroupDeleteDP) PutEcmpGroup(id uint32, paths []bpf.EcmpPath, owner bpf.OwnerTag) error {
	if id == d.id {
		delete(d.refs, 5)
	}
	return d.srPolicyRefDP.PutEcmpGroup(id, paths, owner)
}

// Restart with only the owner and path left, then finish the deletion on
// the tracked pass. Even the highest stale id must leave low ids available.
func TestNewApplier_PartialGroupDeleteAcrossRestarts(t *testing.T) {
	for _, tc := range []struct {
		name string
		id   uint32
	}{
		{"first", 1},
		{"last", esGroupIDBase - 1},
		{"penultimate", esGroupIDBase - 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := newPartialGroupDeleteDP(tc.id, 2)
			boot := func() *Applier {
				return NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			}
			boot().Close()
			if len(dp.ecmpGroups) != 0 || len(dp.ecmpOwners) != 1 {
				t.Fatal("first boot did not leave a partially deleted group")
			}
			a := boot()
			t.Cleanup(a.Close)
			if dp.deletes != 2 {
				t.Fatalf("delete attempts after second boot = %d, want 2", dp.deletes)
			}
			if err := a.ReconcileTracked(); err != nil {
				t.Fatal(err)
			}
			if dp.deletes != 3 || len(dp.ecmpOwners) != 0 || len(dp.policies) != 0 {
				t.Fatal("tracked pass did not finish group and policy cleanup")
			}
			for i, prefix := range []string{"10.1.0.0/24", "10.2.0.0/24"} {
				a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false))
				if err := a.ReconcileTracked(); err != nil {
					t.Fatal(err)
				}
				entry := dp.v4created[prefix]
				if entry == nil {
					t.Fatalf("%s has no trigger", prefix)
				}
				if entry.GroupId != uint32(i+1) {
					t.Errorf("%s group = %d, want %d", prefix, entry.GroupId, i+1)
				}
			}
		})
	}
}

// The last VPN id can be the only one left. If allocID passed it while
// deletion was pending, only freeIDs can supply it after the retry.
func TestVPNGroup_LastIDAfterPartialDelete(t *testing.T) {
	const last = bpf.PluginGroupBase - 1
	for _, tc := range []struct {
		name    string
		trigger uint32
	}{
		{"skipped", last - 1},
		{"still named by trigger", last},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dp := newPartialGroupDeleteDP(last, 1)
			a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			t.Cleanup(a.Close)
			groups := a.vpnGroups
			groups.reserveID(tc.trigger)
			var asked [][]bgp.Family
			a.SetCapacityRetry(func(f []bgp.Family) { asked = append(asked, f) })
			const prefix = "10.1.0.0/24"
			route := vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false)
			a.Apply(route)
			if len(groups.dests) != 0 || len(asked) != 0 {
				t.Fatal("admitted or replayed a route while the last id was reserved")
			}
			if err := a.ReconcileTracked(); err != nil {
				t.Fatal(err)
			}
			if groups.staleIDs != nil {
				t.Fatal("kept stale ids after the last deletion succeeded")
			}
			if tc.trigger == last {
				if len(asked) != 0 {
					t.Fatalf("requested %v with the last id still reserved", asked)
				}
			} else {
				if len(asked) != 1 || len(asked[0]) != 1 || asked[0][0] != bgp.FamilyVPNv4 {
					t.Fatalf("requested %v after releasing the last id, want one vpnv4 replay", asked)
				}
				a.Apply(route)
				if entry := dp.v4created[prefix]; entry == nil || entry.GroupId != last {
					t.Fatal("replayed route did not get the last VPN id")
				}
			}
			if id, err := groups.allocID(); err == nil {
				t.Fatalf("allocated %d after exhausting the VPN range", id)
			}
		})
	}
}

// The id of an earlier run's group whose delete failed stays off the
// allocator even when the group listing no longer shows it: a route waiting
// for the source locator took it otherwise, the tracked pass took the group
// for this run's and gave up its delete, and the sr_policy_map entry only
// the earlier path named stayed after the route's write overwrote that path.
func TestNewApplier_PartlyDeletedEarlierGroupKeepsItsID(t *testing.T) {
	dp := newPartialGroupDeleteDP(1, 1)
	mgr := locator.NewManager()
	a := NewApplier(dp, mgr, vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)
	const prefix = "10.1.0.0/24"
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false)) // waits for the locator
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass: %v", err)
	}
	if dp.deletes != 2 {
		t.Fatalf("group 1 of the earlier run deleted %d times, want a retry by the tracked pass", dp.deletes)
	}
	loc, _ := testLocatorManager(t).Get("LOC1")
	if err := mgr.Add(&loc); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := a.ReconcileTracked(); err != nil {
			t.Fatalf("tracked pass: %v", err)
		}
	}
	if id := dp.v4created[prefix].GroupId; id == 1 {
		t.Fatalf("%s took group id 1 of the earlier run's group whose delete failed", prefix)
	}
	if _, ok := dp.policies[5]; ok {
		t.Fatal("sr_policy_map[5], which only the earlier run's group named, is still there")
	}
}

// snapshotRefDP runs afterRead once after taking a snapshot of the references
// but before the caller acts on it.
type snapshotRefDP struct {
	*srPolicyRefDP
	afterRead func()
}

func (d *snapshotRefDP) ReferencedSRPolicyIDs() (map[uint32]struct{}, error) {
	refs, err := d.srPolicyRefDP.ReferencedSRPolicyIDs()
	if f := d.afterRead; f != nil {
		d.afterRead = nil
		f()
	}
	return refs, err
}

func TestEarlierRunGroupRemovedDuringPolicyScan(t *testing.T) {
	dp := &snapshotRefDP{srPolicyRefDP: &srPolicyRefDP{
		srPolicyGRDP: newSRPolicyGRDP(),
		refs:         map[uint32]struct{}{5: {}},
		refsErr:      errors.New("iterate failed"),
	}}
	dp.policies[5] = []netip.Addr{netip.MustParseAddr("fc00:dead::1")}
	dp.ecmpGroups = map[uint32][]bpf.EcmpPath{7: {{}}}
	dp.ecmpOwners[7] = bpf.OwnerBGPVPNGroup(65000)
	dp.delEcmpErr = errors.New("transient delete error")
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)

	// The first pass sees group 7's reference. A second pass deletes the
	// group before the first finishes, so it needs its own scan.
	dp.refsErr = nil
	dp.afterRead = func() {
		dp.delEcmpErr = nil
		a.vpnMu.Lock()
		left := a.retryStaleGroupsLocked()
		a.vpnMu.Unlock()
		if left != 0 {
			t.Fatal("group 7 still pending")
		}
		dp.refs = nil
	}
	var twe *TrackedWriteError
	if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.VPN != 1 {
		t.Fatalf("first pass: %v, want one failed group deletion", err)
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	if _, ok := dp.policies[5]; ok {
		t.Fatal("the older scan lost the request to remove policy 5 after group 7 was deleted")
	}
}

// wholeGroupDeleteDP fails the first delete of each id in fails before it
// removes anything, so the group stays listed.
type wholeGroupDeleteDP struct {
	*srPolicyRefDP
	fails map[uint32]int
}

func newWholeGroupDeleteDP(ids ...uint32) *wholeGroupDeleteDP {
	d := &wholeGroupDeleteDP{
		srPolicyRefDP: &srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refs: map[uint32]struct{}{}},
		fails:         map[uint32]int{},
	}
	for _, id := range ids {
		d.fails[id] = 1
		d.ecmpGroups[id] = []bpf.EcmpPath{{Entry: &bpf.HeadendEntry{}}}
		d.ecmpOwners[id] = bpf.OwnerBGPVPNGroup(65000)
	}
	return d
}

func (d *wholeGroupDeleteDP) DeleteEcmpGroup(id uint32, owner bpf.OwnerTag) error {
	if d.fails[id] > 0 {
		d.fails[id]--
		return errors.New("delete ecmp_group_map failed")
	}
	return d.srPolicyRefDP.DeleteEcmpGroup(id, owner)
}

func applyVPNPrefixes(t *testing.T, a *Applier, dp *wholeGroupDeleteDP, prefixes ...string) []uint32 {
	t.Helper()
	var ids []uint32
	for _, prefix := range prefixes {
		a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false))
		entry := dp.v4created[prefix]
		if entry == nil {
			t.Fatalf("%s has no trigger", prefix)
		}
		ids = append(ids, entry.GroupId)
	}
	return ids
}

// An earlier run's group whose whole delete fails stays listed. Its id is
// reserved by itself, so even the highest VPN id leaves the low ones to new
// prefixes once the tracked pass has deleted it.
func TestNewApplier_StillListedEarlierGroupKeepsLowIDs(t *testing.T) {
	const last = bpf.PluginGroupBase - 1
	dp := newWholeGroupDeleteDP(last)
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)
	if err := a.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	if _, still := dp.ecmpGroups[last]; still || a.vpnGroups.staleIDs != nil {
		t.Fatal("tracked pass did not delete the earlier run's group")
	}
	if got := applyVPNPrefixes(t, a, dp, "10.1.0.0/24", "10.2.0.0/24"); !slices.Equal(got, []uint32{1, 2}) {
		t.Fatalf("group ids %v, want [1 2]", got)
	}
}

// An earlier run's group that another owner holds by the time of the retry
// keeps its id off the allocator, and the earlier groups below it that the
// retry deleted go back to new prefixes.
func TestNewApplier_EarlierGroupTakenOverKeepsLowerIDs(t *testing.T) {
	dp := newWholeGroupDeleteDP(1, 3)
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)
	dp.ecmpOwners[3] = bpf.OwnerTag("rpc:other")
	if err := a.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	if _, kept := dp.ecmpGroups[3]; !kept || a.vpnGroups.staleIDs != nil {
		t.Fatal("retry deleted the group another owner holds, or kept retrying")
	}
	if got := applyVPNPrefixes(t, a, dp, "10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24"); !slices.Equal(got, []uint32{1, 2, 4}) {
		t.Fatalf("group ids %v, want [1 2 4]", got)
	}
}
