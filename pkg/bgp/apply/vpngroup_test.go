package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func vpnEvent(prefix, rd, sid, peer string, withdraw bool) bgp.RouteEvent {
	return bgp.RouteEvent{
		Family:     bgp.FamilyVPNv4,
		Source:     bgp.PathSource{Peer: netip.MustParseAddr(peer)},
		IsWithdraw: withdraw,
		VPN: &bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: prefix, RD: rd, SRv6SID: sid,
			NextHop: peer,
		},
	}
}

func groupSIDs(t *testing.T, fh *fakeHeadend, groupID uint32) []string {
	t.Helper()
	paths, ok := fh.ecmpGroups[groupID]
	if !ok {
		t.Fatalf("group %d was not installed", groupID)
	}
	out := make([]string, len(paths))
	for i, p := range paths {
		out[i] = netip.AddrFrom16(p.Entry.DstAddr).String()
	}
	return out
}

// TestVPNGroup_MultiPEAggregation is the defect this table exists to fix.
// Two PEs advertise one prefix under their own RDs. The old code keyed the
// headend entry by prefix under an RD-scoped owner, so the second PE's
// write failed the cross-owner check and its path was dropped entirely.
func TestVPNGroup_MultiPEAggregation(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent("10.0.0.0/24", "65000:2", "fd00:1:1:b::", "fd00::2", false))

	trigger, ok := fh.v4created["10.0.0.0/24"]
	if !ok {
		t.Fatal("trigger entry was not installed")
	}
	if trigger.GroupId == 0 {
		t.Fatal("trigger must reference an ECMP group")
	}
	sids := groupSIDs(t, fh, trigger.GroupId)
	if len(sids) != 2 {
		t.Fatalf("group holds %d paths (%v), want both PEs", len(sids), sids)
	}
	// Deterministic order: the data plane selects by hash modulo the member
	// list, so map iteration order must not leak into path selection.
	if sids[0] >= sids[1] {
		t.Errorf("members are not sorted: %v", sids)
	}
	// The trigger's own segments are the fallback used when the group cannot
	// be resolved, so they must name a real path rather than stay empty.
	if got := netip.AddrFrom16(trigger.DstAddr).String(); got != sids[0] {
		t.Errorf("trigger fallback = %s, want the first member %s", got, sids[0])
	}
}

func TestVPNGroup_WithdrawOnePathKeepsTheRest(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent("10.0.0.0/24", "65000:2", "fd00:1:1:b::", "fd00::2", false))
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))

	trigger := fh.v4created["10.0.0.0/24"]
	if trigger == nil {
		t.Fatal("prefix must survive one PE withdrawing")
	}
	if sids := groupSIDs(t, fh, trigger.GroupId); len(sids) != 1 || sids[0] != "fd00:1:1:b::" {
		t.Fatalf("after withdraw group = %v, want only the surviving PE", sids)
	}
	if len(fh.v4deleted) != 0 {
		t.Errorf("prefix was torn down while a path remained: %v", fh.v4deleted)
	}
}

func TestVPNGroup_LastWithdrawTearsDown(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	groupID := fh.v4created["10.0.0.0/24"].GroupId
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))

	if len(fh.v4deleted) != 1 || fh.v4deleted[0] != "10.0.0.0/24" {
		t.Errorf("DeleteHeadendV4 = %v, want the prefix torn down", fh.v4deleted)
	}
	if _, still := fh.ecmpGroups[groupID]; still {
		t.Error("group outlived its last path")
	}
}

// One PE re-advertising the same prefix under a second RD is the same
// forwarding outcome; programming it twice would silently double that PE's
// share of the traffic.
func TestVPNGroup_DuplicateSIDsAreDeduped(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent("10.0.0.0/24", "65000:2", "fd00:1:1:a::", "fd00::1", false))

	trigger := fh.v4created["10.0.0.0/24"]
	if sids := groupSIDs(t, fh, trigger.GroupId); len(sids) != 1 {
		t.Fatalf("group holds %v, want one entry for one SID", sids)
	}
}

// ADD-PATH: one peer, one RD, several paths. Without PathSource in the key
// these would overwrite each other and collapse to a single path.
func TestVPNGroup_AddPathFromOnePeer(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	mk := func(pathID uint32, sid string) bgp.RouteEvent {
		ev := vpnEvent("10.0.0.0/24", "65000:1", sid, "fd00::1", false)
		ev.Source.PathID = pathID
		return ev
	}
	a.Apply(mk(1, "fd00:1:1:a::"))
	a.Apply(mk(2, "fd00:1:1:b::"))

	trigger := fh.v4created["10.0.0.0/24"]
	if sids := groupSIDs(t, fh, trigger.GroupId); len(sids) != 2 {
		t.Fatalf("group holds %v, want both ADD-PATH paths", sids)
	}
}

func TestVPNGroup_ProgrammedPathsAreCapped(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	for i := range bpf.EcmpMaxPaths + 4 {
		sid := netip.AddrFrom16([16]byte{0xfd, 0, 0, 1, 0, 1, 0, byte(i + 1)}).String()
		ev := vpnEvent("10.0.0.0/24", "65000:1", sid, "fd00::1", false)
		ev.Source.PathID = uint32(i + 1)
		a.Apply(ev)
	}
	trigger := fh.v4created["10.0.0.0/24"]
	if sids := groupSIDs(t, fh, trigger.GroupId); len(sids) != bpf.EcmpMaxPaths {
		t.Fatalf("programmed %d paths, want the data plane cap of %d", len(sids), bpf.EcmpMaxPaths)
	}
}

// A restart finds the previous run's groups still pinned. Their ids cannot
// be matched back to prefixes, so they are swept rather than left as a new
// generation of orphans, and allocation resumes above anything another
// owner still holds.
func TestVPNGroup_ResetSweepsOwnGroupsAndSkipsOthers(t *testing.T) {
	fh := newFakeHeadend()
	mine := bpf.OwnerBGPVPNGroup(65000)
	fh.ecmpOwners[1] = mine
	fh.ecmpOwners[2] = bpf.OwnerRPC
	fh.ecmpOwners[3] = mine
	fh.ecmpGroups[1] = nil
	fh.ecmpGroups[2] = nil
	fh.ecmpGroups[3] = nil

	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	if _, still := fh.ecmpOwners[1]; still {
		t.Error("group 1 was ours and should have been swept")
	}
	if _, still := fh.ecmpOwners[3]; still {
		t.Error("group 3 was ours and should have been swept")
	}
	if _, kept := fh.ecmpOwners[2]; !kept {
		t.Error("group 2 belongs to another owner and must survive")
	}
	// Allocation must not hand out 2, which another owner still holds.
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	if got := fh.v4created["10.0.0.0/24"].GroupId; got == 2 {
		t.Errorf("allocated group id %d, which another owner holds", got)
	}
}

// A group can exist with no owner recorded -- written by a build that
// predates owner tracking, or one whose owner write was lost. It is not ours
// to sweep, but its id is still occupied, so allocation must step over it.
func TestVPNGroup_ResetSkipsUnownedGroupIDs(t *testing.T) {
	fh := newFakeHeadend()
	fh.ecmpGroups[7] = nil // present in the group table, absent from the owner table

	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	// Not ours to sweep: destroying a group we cannot attribute could take
	// out one another component installed.
	if _, present := fh.ecmpGroups[7]; !present {
		t.Error("swept a group with no recorded owner")
	}
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	if got := fh.v4created["10.0.0.0/24"].GroupId; got == 7 {
		t.Errorf("allocated group id 7, which an unowned group already occupies")
	}
}

// A BGP route never takes over another owner's entry for the same prefix:
// an operator's RPC-installed entry stays as it is.
func TestVPNGroup_LeavesAnotherOwnersEntry(t *testing.T) {
	fh := newFakeHeadend()
	fh.v4owners["10.0.0.0/24"] = bpf.OwnerRPC
	rpcEntry := &bpf.HeadendEntry{}
	fh.v4created["10.0.0.0/24"] = rpcEntry

	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))

	if len(fh.v4forced) != 0 || len(fh.v4deleted) != 0 {
		t.Errorf("removed an entry owned by %q: deleted=%v forced=%v", bpf.OwnerRPC, fh.v4deleted, fh.v4forced)
	}
	if fh.v4created["10.0.0.0/24"] != rpcEntry {
		t.Error("the RPC-owned entry was overwritten")
	}
}

// Two paths can share a SID while carrying different colors. The survivor of
// the dedupe decides the programmed policy id, so it must not depend on map
// iteration order or the group would flap between reconciles.
func TestVPNGroup_DedupeIsDeterministic(t *testing.T) {
	pick := func() string {
		fh := newFakeHeadend()
		a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
		for _, rd := range []string{"65000:3", "65000:1", "65000:2"} {
			ev := vpnEvent("10.0.0.0/24", rd, "fd00:1:1:a::", "fd00::1", false)
			a.Apply(ev)
		}
		d := a.vpnGroups.dests[vpnDestKey{family: bgp.FamilyVPNv4, prefix: "10.0.0.0/24"}]
		ms := d.members()
		if len(ms) != 1 {
			t.Fatalf("expected the shared SID to dedupe to one member, got %d", len(ms))
		}
		// Identify the survivor by the key that still maps to it.
		for k, p := range d.paths {
			if p == ms[0] {
				return k.rd
			}
		}
		t.Fatal("survivor is not one of the tracked paths")
		return ""
	}
	first := pick()
	for range 20 {
		if got := pick(); got != first {
			t.Fatalf("dedupe survivor is not deterministic: %q then %q", first, got)
		}
	}
}

// A group written with a new member set whose trigger write then failed
// holds members nothing recorded. When the member set goes back to what the
// last full write held before a retry succeeds, the reconcile must still
// rewrite the group: otherwise the withdrawn PE stays a member.
func TestVPNGroup_FailedTriggerWriteThenRevertRewritesGroup(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	groupID := fh.v4created["10.0.0.0/24"].GroupId

	fh.createErr = errors.New("trigger map busy")
	a.Apply(vpnEvent("10.0.0.0/24", "65000:2", "fd00:1:1:b::", "fd00::2", false))
	if sids := groupSIDs(t, fh, groupID); len(sids) != 2 {
		t.Fatalf("group after the failed trigger write = %v, want both PEs written", sids)
	}
	fh.createErr = nil

	a.Apply(vpnEvent("10.0.0.0/24", "65000:2", "fd00:1:1:b::", "fd00::2", true))
	if sids := groupSIDs(t, fh, groupID); len(sids) != 1 || sids[0] != "fd00:1:1:a::" {
		t.Fatalf("group after the withdraw = %v, want only fd00:1:1:a::", sids)
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	if sids := groupSIDs(t, fh, groupID); len(sids) != 1 || sids[0] != "fd00:1:1:a::" {
		t.Fatalf("group after the tracked pass = %v, want only fd00:1:1:a::", sids)
	}
}

// countTrackedOnly counts the capacity retries asked for, each of which must be
// for the tracked pass alone.
func countTrackedOnly(t *testing.T, asked *int) func([]bgp.Family) {
	return func(replay []bgp.Family) {
		*asked++
		if len(replay) != 0 {
			t.Errorf("asked for a replay of %v, want the tracked pass alone", replay)
		}
	}
}

// A prefix whose group write failed (ecmp_group_map full) waits for room.
// Removing another prefix's group frees that room, so the applier asks for
// the tracked pass at once, and the pass writes the waiting prefix. A removal
// while no prefix waits asks for nothing.
func TestVPNGroup_FreedGroupAsksForTheWaitingWrite(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	asked := 0
	a.SetCapacityRetry(countTrackedOnly(t, &asked))

	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if asked != 0 {
		t.Fatalf("capacity retry asked for %d times with no write waiting, want 0", asked)
	}

	fh.putEcmpErr = errMapFull("ecmp_group_map")
	a.Apply(vpnEvent("10.2.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	if _, ok := fh.v4created["10.2.0.0/24"]; ok {
		t.Fatal("prefix written although its group write failed")
	}
	fh.putEcmpErr = nil
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if asked != 1 {
		t.Fatalf("capacity retry asked for %d times after a group was freed, want 1", asked)
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	if _, ok := fh.v4created["10.2.0.0/24"]; !ok {
		t.Fatal("the tracked pass did not write the waiting prefix")
	}
	a.Apply(vpnEvent("10.2.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if asked != 1 {
		t.Errorf("capacity retry asked for %d times once nothing waits, want 1", asked)
	}
}

// A prefix whose group write failed for want of room and that then waits for
// the source locator does not wait for room any more: freeing a group asks
// for nothing until the locator is back.
func TestVPNGroup_PrefixWaitingForTheSourceAsksForNoRoom(t *testing.T) {
	fh := newFakeHeadend()
	locs := testLocatorManager(t)
	a := NewApplier(fh, locs, vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	asked := 0
	a.SetCapacityRetry(countTrackedOnly(t, &asked))
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	a.Apply(vpnEvent("10.2.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	fh.putEcmpErr = nil
	if err := locs.Delete("LOC1", false); err != nil {
		t.Fatal(err)
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v, want the prefix left to wait for the locator", err)
	}
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if asked != 0 {
		t.Errorf("capacity retry asked for %d times while the waiting prefix needs the locator, not room, want 0", asked)
	}
}

// fillPathBound advertises maxPathsPerDest paths for prefix, from as many
// PEs, with SIDs fd00:1:1:100:: upwards (which sort in that order).
func fillPathBound(a *Applier, prefix string) {
	for i := range maxPathsPerDest {
		a.Apply(vpnEvent(prefix, fmt.Sprintf("65000:%d", i), fmt.Sprintf("fd00:1:1:1%02x::", i),
			fmt.Sprintf("fd00::%x", i+1), false))
	}
}

// At maxPathsPerDest a prefix keeps the paths that come first in the member
// order, not the ones that arrived first: a path that comes before the last
// one pushes that one out, and is programmed if it is among the members.
func TestVPNGroup_PathBoundKeepsThePathsInMemberOrder(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	fillPathBound(a, "10.0.0.0/24")
	a.Apply(vpnEvent("10.0.0.0/24", "65000:900", "fd00:1:1:0::", "fd00::900", false))

	trigger := fh.v4created["10.0.0.0/24"]
	sids := groupSIDs(t, fh, trigger.GroupId)
	if sids[0] != "fd00:1:1::" {
		t.Fatalf("members = %v, want the path that comes first, fd00:1:1::, among them", sids)
	}
	dk := vpnDestKey{family: bgp.FamilyVPNv4, prefix: "10.0.0.0/24"}
	d := a.vpnGroups.dests[dk]
	if len(d.paths) != maxPathsPerDest {
		t.Fatalf("tracked paths = %d, want %d", len(d.paths), maxPathsPerDest)
	}
	last := vpnPathKey{rd: fmt.Sprintf("65000:%d", maxPathsPerDest-1),
		source: bgp.PathSource{Peer: netip.MustParseAddr(fmt.Sprintf("fd00::%x", maxPathsPerDest))}}
	if _, ok := d.paths[last]; ok {
		t.Error("the path that comes last was kept")
	}
	if p := a.vpnGroups.placed[vpnRouteKey{family: bgp.FamilyVPNv4, prefix: "10.0.0.0/24", path: last}]; len(p) != 0 {
		t.Errorf("the pushed-out path is still recorded as placed in %v", p)
	}
}

// A path left out at maxPathsPerDest is not recorded. Once a withdraw makes
// room the applier asks for a replay of its family, which delivers it again,
// and the prefix takes it.
func TestVPNGroup_PathLeftOutIsReplayedWhenRoomFrees(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	var asked [][]bgp.Family
	a.SetCapacityRetry(func(f []bgp.Family) { asked = append(asked, f) })
	fillPathBound(a, "10.0.0.0/24")
	late := vpnEvent("10.0.0.0/24", "65000:900", "fd00:1:1:f00::", "fd00::900", false)
	a.Apply(late)
	dk := vpnDestKey{family: bgp.FamilyVPNv4, prefix: "10.0.0.0/24"}
	lateKey := vpnPathKey{rd: "65000:900", source: late.Source}
	if _, ok := a.vpnGroups.dests[dk].paths[lateKey]; ok {
		t.Fatal("a path beyond the bound that comes last was kept")
	}
	if len(asked) != 0 {
		t.Fatalf("asked for %v before there was room", asked)
	}

	a.Apply(vpnEvent("10.0.0.0/24", "65000:0", "fd00:1:1:100::", "fd00::1", true))
	if len(asked) != 1 || !slices.Equal(asked[0], []bgp.Family{bgp.FamilyVPNv4}) {
		t.Fatalf("asked for %v after the withdraw made room, want a replay of vpnv4", asked)
	}
	a.Apply(late) // what the replay delivers again
	if _, ok := a.vpnGroups.dests[dk].paths[lateKey]; !ok {
		t.Fatal("the path delivered again by the replay was not taken")
	}
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:101::", "fd00::2", true))
	if len(asked) != 1 {
		t.Errorf("asked again (%v) although no path was left out since", asked)
	}
}

// A path pushed out at the bound by one that comes before it is left out like
// one refused: once a withdraw makes room the applier asks for a replay, which
// delivers it again.
func TestVPNGroup_PathPushedOutIsReplayedWhenRoomFrees(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	var asked [][]bgp.Family
	a.SetCapacityRetry(func(f []bgp.Family) { asked = append(asked, f) })
	fillPathBound(a, "10.0.0.0/24")
	last := maxPathsPerDest - 1
	pushedOut := vpnEvent("10.0.0.0/24", fmt.Sprintf("65000:%d", last), fmt.Sprintf("fd00:1:1:1%02x::", last), fmt.Sprintf("fd00::%x", last+1), false)
	a.Apply(vpnEvent("10.0.0.0/24", "65000:900", "fd00:1:1:0::", "fd00::900", false))
	dk := vpnDestKey{family: bgp.FamilyVPNv4, prefix: "10.0.0.0/24"}
	pushedKey := vpnPathKey{rd: fmt.Sprintf("65000:%d", last), source: pushedOut.Source}
	if _, ok := a.vpnGroups.dests[dk].paths[pushedKey]; ok {
		t.Fatal("the path that comes last was not pushed out")
	}
	if len(asked) != 0 {
		t.Fatalf("asked for %v before there was room", asked)
	}

	a.Apply(vpnEvent("10.0.0.0/24", "65000:0", "fd00:1:1:100::", "fd00::1", true))
	if len(asked) != 1 || !slices.Equal(asked[0], []bgp.Family{bgp.FamilyVPNv4}) {
		t.Fatalf("asked for %v after the withdraw made room, want a replay of vpnv4", asked)
	}
	a.Apply(pushedOut) // what the replay delivers again
	if _, ok := a.vpnGroups.dests[dk].paths[pushedKey]; !ok {
		t.Fatal("the path delivered again by the replay was not taken")
	}
}

// Room made inside a replay for a path the bound left out is handed to the
// capacity retry once the replay is over, as a replay of the family.
func TestVPNGroup_RoomMadeInsideAReplayAsksAfterIt(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	var asked [][]bgp.Family
	a.SetCapacityRetry(func(f []bgp.Family) { asked = append(asked, f) })
	fillPathBound(a, "10.0.0.0/24")
	err := a.ReplayAndReconcile(func(scope ReplayScope) error {
		return scope(func() error {
			a.Apply(vpnEvent("10.0.0.0/24", "65000:900", "fd00:1:1:f00::", "fd00::900", false))
			a.Apply(vpnEvent("10.0.0.0/24", "65000:0", "fd00:1:1:100::", "fd00::1", true))
			if len(asked) != 0 {
				t.Errorf("asked for %v inside the replay", asked)
			}
			return nil
		})
	})
	if err != nil {
		t.Fatalf("ReplayAndReconcile = %v", err)
	}
	if len(asked) != 1 || !slices.Equal(asked[0], []bgp.Family{bgp.FamilyVPNv4}) {
		t.Errorf("asked for %v after the replay, want a replay of vpnv4", asked)
	}
}

// Paths that share a SID are ordered by RD, peer and path id: at the bound the
// same paths stay whichever order they arrive in.
func TestVPNGroup_PathBoundOrdersPathsThatShareASID(t *testing.T) {
	const prefix = "10.0.0.0/24"
	dk := vpnDestKey{family: bgp.FamilyVPNv4, prefix: prefix}
	n := maxPathsPerDest + 1
	event := func(i int) bgp.RouteEvent {
		ev := vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false)
		ev.Source.PathID = uint32(i)
		return ev
	}
	for name, order := range map[string]func(int) int{
		"ascending":  func(i int) int { return i },
		"descending": func(i int) int { return n - 1 - i },
	} {
		t.Run(name, func(t *testing.T) {
			a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			for i := range n {
				a.Apply(event(order(i)))
			}
			d := a.vpnGroups.dests[dk]
			if len(d.paths) != maxPathsPerDest {
				t.Fatalf("%d paths kept, want %d", len(d.paths), maxPathsPerDest)
			}
			for k := range d.paths {
				if k.source.PathID == uint32(n-1) {
					t.Errorf("kept path id %d, which comes last", n-1)
				}
			}
		})
	}
}

// A prefix refused at maxTrackedVPNDests is not recorded. Once a prefix is
// retired the applier asks for a replay of the refused family, which
// delivers the prefix again, and it is written.
func TestVPNGroup_PrefixRefusedIsReplayedWhenRoomFrees(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	var asked [][]bgp.Family
	a.SetCapacityRetry(func(f []bgp.Family) { asked = append(asked, f) })
	for i := range maxTrackedVPNDests {
		a.Apply(vpnEvent(fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), "65000:1", "fd00:1:1:a::", "fd00::1", false))
	}
	refused := vpnEvent("11.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false)
	a.Apply(refused)
	if _, ok := fh.v4created["11.0.0.0/24"]; ok {
		t.Fatal("a prefix beyond the bound was written")
	}
	if len(asked) != 0 {
		t.Fatalf("asked for %v before any room freed, want nothing", asked)
	}

	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if len(asked) != 1 || !slices.Equal(asked[0], []bgp.Family{bgp.FamilyVPNv4}) {
		t.Fatalf("asked for %v after a prefix was retired, want a replay of vpnv4", asked)
	}
	a.Apply(refused) // what the replay delivers again
	if _, ok := fh.v4created["11.0.0.0/24"]; !ok {
		t.Fatal("the prefix delivered again by the replay was not written")
	}
}

// Removing a trigger that was written makes room in the trigger map even when
// the group removal after it fails, and a prefix whose trigger write failed
// waits for that room.
func TestVPNGroup_FreedTriggerAsksForTheWaitingWrite(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	asked := 0
	a.SetCapacityRetry(countTrackedOnly(t, &asked))
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	fh.createErr = errTrieFull("headend map")
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	fh.createErr = nil

	// A group delete refused for another owner removes nothing: the trigger
	// alone freed room.
	fh.delEcmpErr = bpf.ErrEntryOwnerMismatch
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if asked != 1 {
		t.Fatalf("capacity retry asked for %d times after a trigger was removed, want 1", asked)
	}
}

// A group delete that fails may have removed the group before it failed, so
// it asks for the pass for a prefix waiting for room, once: within the tracked
// pass, whose retry covers it, the same failure asks for nothing.
func TestVPNGroup_FailedGroupDeleteAsksForTheWaitingWrite(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	asked := 0
	a.SetCapacityRetry(countTrackedOnly(t, &asked))
	fh.createErr = errTrieFull("headend map") // the group alone is written
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	fh.createErr = nil
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	fh.putEcmpErr = nil

	fh.delEcmpErr = errors.New("delete ecmp_path_map[1,0]: busy")
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if asked != 1 {
		t.Fatalf("capacity retry asked for %d times after a failed group delete, want 1", asked)
	}
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	if err := a.ReconcileTracked(); err == nil {
		t.Fatal("ReconcileTracked succeeded although the group delete fails")
	}
	if asked != 1 {
		t.Errorf("capacity retry asked for %d times after a tracked pass, want still 1", asked)
	}
	fh.putEcmpErr = nil
	if err := a.ReconcileTracked(); err == nil {
		t.Fatal("ReconcileTracked succeeded although the group delete fails")
	}
	if _, ok := fh.v4created["10.1.0.0/24"]; !ok {
		t.Error("the tracked pass did not write the waiting prefix")
	}
}

// A delete that keeps failing asks for the pass for a prefix waiting for room
// once: a later attempt at the same entry frees nothing the first one, and the
// pass it asked for, did not already use.
func TestVPNGroup_DeleteThatKeepsFailingAsksOnce(t *testing.T) {
	for name, fail := range map[string]func(*fakeHeadend){
		"trigger": func(fh *fakeHeadend) { fh.deleteErr = errors.New("headend map busy") },
		"group":   func(fh *fakeHeadend) { fh.delEcmpErr = errors.New("delete ecmp_path_map[1,0]: busy") },
	} {
		t.Run(name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			asked := 0
			a.SetCapacityRetry(countTrackedOnly(t, &asked))
			a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
			fh.putEcmpErr = errMapFull("ecmp_group_map")
			a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
			fail(fh)
			for range 5 {
				a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
			}
			if asked != 1 {
				t.Errorf("capacity retry asked for %d times while the delete kept failing, want 1", asked)
			}
		})
	}
}

// Retiring a prefix that never wrote its group or trigger frees no room, so
// it does not ask for a pass for another prefix that waits for room.
func TestVPNGroup_RetiringAnUnwrittenPrefixAsksForNothing(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	asked := 0
	a.SetCapacityRetry(countTrackedOnly(t, &asked))
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if asked != 0 {
		t.Errorf("capacity retry asked for %d times although nothing was in the data plane, want 0", asked)
	}
}

// Room freed before the retry is installed is handed to it when it is: the
// daemon starts BGP before the RPC server that installs it.
func TestVPNGroup_RoomFreedBeforeTheRetryIsSetIsHandedOver(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	fillPathBound(a, "10.0.0.0/24")
	a.Apply(vpnEvent("10.0.0.0/24", "65000:900", "fd00:1:1:f00::", "fd00::900", false))
	a.Apply(vpnEvent("10.0.0.0/24", "65000:0", "fd00:1:1:100::", "fd00::1", true))

	var asked [][]bgp.Family
	a.SetCapacityRetry(func(f []bgp.Family) { asked = append(asked, f) })
	if len(asked) != 1 || !slices.Equal(asked[0], []bgp.Family{bgp.FamilyVPNv4}) {
		t.Fatalf("asked for %v when the retry was set, want a replay of vpnv4", asked)
	}
}

// A path at the bound updated to a SID that comes after a path left out
// could break the member order: the applier asks for a replay, and the path
// left out pushes the updated one out.
func TestVPNGroup_PathMovedPastALeftOutOneAsksForReplay(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	var asked [][]bgp.Family
	a.SetCapacityRetry(func(f []bgp.Family) { asked = append(asked, f) })
	fillPathBound(a, "10.0.0.0/24")
	leftOut := vpnEvent("10.0.0.0/24", "65000:900", "fd00:1:1:1ff::", "fd00::900", false)
	a.Apply(leftOut)

	a.Apply(vpnEvent("10.0.0.0/24", "65000:0", "fd00:1:1:2ff::", "fd00::1", false))
	if len(asked) != 1 || !slices.Equal(asked[0], []bgp.Family{bgp.FamilyVPNv4}) {
		t.Fatalf("asked for %v after the update, want a replay of vpnv4", asked)
	}
	a.Apply(leftOut) // what the replay delivers again
	d := a.vpnGroups.dests[vpnDestKey{family: bgp.FamilyVPNv4, prefix: "10.0.0.0/24"}]
	if _, ok := d.paths[vpnPathKey{rd: "65000:900", source: leftOut.Source}]; !ok {
		t.Error("the path left out was not taken back")
	}
	moved := vpnPathKey{rd: "65000:0", source: bgp.PathSource{Peer: netip.MustParseAddr("fd00::1")}}
	if _, ok := d.paths[moved]; ok {
		t.Error("the updated path that comes last was kept")
	}
}

// Removing a group that was written makes room in ecmp_group_map even when
// the prefix's trigger was never written.
func TestVPNGroup_FreedGroupAloneAsksForTheWaitingWrite(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	asked := 0
	a.SetCapacityRetry(countTrackedOnly(t, &asked))
	fh.createErr = errTrieFull("headend map")
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	fh.createErr = nil
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	fh.putEcmpErr = nil
	if asked != 0 {
		t.Fatalf("capacity retry asked for %d times before anything was removed", asked)
	}
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if asked != 1 {
		t.Errorf("capacity retry asked for %d times after the group was removed, want 1", asked)
	}
}

// A steered path pushed out at the bound releases its SR Policy reference,
// and a replay that delivers it again while it still comes last leaves it out.
func TestVPNGroup_EvictedPathReleasesItsPolicy(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	for i := range maxPathsPerDest - 1 {
		a.Apply(vpnEvent("10.0.0.0/24", fmt.Sprintf("65000:%d", i), fmt.Sprintf("fd00:1:1:1%02x::", i),
			fmt.Sprintf("fd00::%x", i+1), false))
	}
	steered := vpnEvent("10.0.0.0/24", "65000:800", "fd00:1:1:f00::", "fd00::800", false)
	steered.VPN.Color = 100
	a.Apply(steered)
	key := policyKey{color: 100, endpoint: netip.MustParseAddr("fd00::800")}
	if st := a.srPolicy.byKey[key]; st == nil || st.refs != 1 {
		t.Fatalf("policy state before the eviction = %+v, want one reference", st)
	}
	a.Apply(vpnEvent("10.0.0.0/24", "65000:900", "fd00:1:1:0::", "fd00::900", false))
	if st := a.srPolicy.byKey[key]; st != nil && st.refs != 0 {
		t.Errorf("the pushed-out path still holds %d references", st.refs)
	}
	a.Apply(steered) // a replay delivers it again
	d := a.vpnGroups.dests[vpnDestKey{family: bgp.FamilyVPNv4, prefix: "10.0.0.0/24"}]
	if _, ok := d.paths[vpnPathKey{rd: "65000:800", source: steered.Source}]; ok {
		t.Error("the path that still comes last was taken back")
	}
	if st := a.srPolicy.byKey[key]; st != nil && st.refs != 0 {
		t.Errorf("the path left out again holds %d references", st.refs)
	}
}

// A path that leaves a prefix gives up its SR Policy only once the group is
// written without it. While that write fails the data plane still names the
// policy's id, and an id released meanwhile would go to the next policy, whose
// transport the path's traffic would then take.
func TestVPNGroup_PolicyIDIsHeldUntilTheGroupIsWrittenWithoutIt(t *testing.T) {
	const prefix = "10.0.0.0/24"
	steered := vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", false)
	steered.VPN.Color = 100
	uncolored := vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", false)
	for name, tc := range map[string]struct {
		others int
		leave  bgp.RouteEvent
	}{
		"withdraw": {1, vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", true)},
		"update":   {1, uncolored},
		// The others share one SID, so the steered path that comes last is
		// a member although the prefix is at its path bound.
		"eviction":        {maxPathsPerDest - 1, vpnEvent(prefix, "65000:900", "fd00:1:1:0::", "fd00::900", false)},
		"last withdraw":   {0, vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", true)},
		"update, no peer": {0, uncolored},
	} {
		t.Run(name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			for i := range tc.others {
				a.Apply(vpnEvent(prefix, fmt.Sprintf("65000:%d", i), "fd00:1:1:100::", fmt.Sprintf("fd00::%x", i+1), false))
			}
			a.Apply(steered)
			a.Apply(steered) // advertised again unchanged: nothing is written
			key := policyKey{color: 100, endpoint: netip.MustParseAddr("fd00::800")}
			id := a.srPolicy.idOf(key.color, key.endpoint)
			members := fh.ecmpGroups[fh.v4created[prefix].GroupId]
			if id == 0 || members[len(members)-1].Entry.PolicyId != id {
				t.Fatalf("policy id %d is not stamped on the last member", id)
			}

			fh.putEcmpErr = errors.New("map busy")
			fh.delEcmpErr = errors.New("map busy")
			a.Apply(tc.leave)
			if got := a.srPolicy.idOf(key.color, key.endpoint); got != id {
				t.Fatalf("policy id %d was released while the group still names it", id)
			}
			other := a.srPolicy.reserveID(200, key.endpoint)
			if other == id {
				t.Fatalf("policy id %d was given to another policy while the group still names it", id)
			}

			fh.putEcmpErr, fh.delEcmpErr = nil, nil
			if err := a.ReconcileTracked(); err != nil {
				t.Fatalf("ReconcileTracked = %v", err)
			}
			if got := a.srPolicy.idOf(key.color, key.endpoint); got != 0 {
				t.Errorf("policy id %d is still held after the group was written without it", got)
			}
		})
	}
}

// A withdrawn path whose removal failed stays recorded so that another
// withdraw retries it. Once the prefix is written without it, the record goes.
func TestVPNGroup_FailedRemovalIsForgottenOnceWritten(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent("10.0.0.0/24", "65000:2", "fd00:1:1:b::", "fd00::2", false))
	fh.putEcmpErr = errors.New("map busy")
	a.Apply(vpnEvent("10.0.0.0/24", "65000:2", "fd00:1:1:b::", "fd00::2", true))
	if len(a.vpnGroups.placed) != 2 || len(a.vpnGroups.stuck) != 1 {
		t.Fatalf("after the failed removal: %d placed, %d stuck; want 2 and 1", len(a.vpnGroups.placed), len(a.vpnGroups.stuck))
	}
	fh.putEcmpErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	if len(a.vpnGroups.placed) != 1 || len(a.vpnGroups.stuck) != 0 {
		t.Errorf("after the tracked pass: %d placed, %d stuck; want 1 and 0", len(a.vpnGroups.placed), len(a.vpnGroups.stuck))
	}
}

// The trigger names the first member's policy too, so a group written without
// the path does not release the policy while the trigger write still fails.
func TestVPNGroup_PolicyIDIsHeldUntilTheTriggerIsWrittenWithoutIt(t *testing.T) {
	const prefix = "10.0.0.0/24"
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	steered := vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false)
	steered.VPN.Color = 100
	a.Apply(steered)
	a.Apply(vpnEvent(prefix, "65000:2", "fd00:1:1:b::", "fd00::2", false))
	endpoint := netip.MustParseAddr("fd00::1")
	id := a.srPolicy.idOf(100, endpoint)
	if id == 0 || fh.v4created[prefix].PolicyId != id {
		t.Fatalf("policy id %d is not stamped on the trigger", id)
	}

	fh.createErr = errors.New("trigger map busy")
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if sids := groupSIDs(t, fh, fh.v4created[prefix].GroupId); len(sids) != 1 {
		t.Fatalf("members = %v, want the group written without the withdrawn path", sids)
	}
	if got := a.srPolicy.idOf(100, endpoint); got != id {
		t.Fatalf("policy id %d was released while the trigger still names it", id)
	}

	fh.createErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	if got := a.srPolicy.idOf(100, endpoint); got != 0 {
		t.Errorf("policy id %d is still held after the trigger was written without it", got)
	}
	if got := fh.v4created[prefix].PolicyId; got != 0 {
		t.Errorf("trigger still names policy id %d", got)
	}
}

// Policies the data plane cannot name are not held: a path that keeps changing
// its color while its prefix cannot be written holds only the current one, and
// so does one that never was a member of the group.
func TestVPNGroup_PolicyTheDataPlaneCannotNameIsNotHeld(t *testing.T) {
	const prefix = "10.0.0.0/24"
	recolor := func(a *Applier) {
		for color := range 50 {
			ev := vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", false)
			ev.VPN.Color = uint32(color + 1)
			a.Apply(ev)
		}
	}
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	recolor(a)
	if n := len(a.srPolicy.byKey); n != 1 {
		t.Errorf("policies held for a prefix never written = %d, want 1", n)
	}

	fh = newFakeHeadend()
	a = NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	for i := range maxPathsPerDest - 1 { // more than the group takes, all before the recolored one
		a.Apply(vpnEvent(prefix, fmt.Sprintf("65000:%d", i), fmt.Sprintf("fd00:1:1:1%02x::", i), fmt.Sprintf("fd00::%x", i+1), false))
	}
	fh.putEcmpErr = errors.New("map busy")
	a.Apply(vpnEvent(prefix, "65000:0", "fd00:1:1:100::", "fd00::1", true))
	recolor(a)
	if n := len(a.srPolicy.byKey); n != 1 {
		t.Errorf("policies held for a path that never was a member = %d, want 1", n)
	}
}

// A path withdrawn from a prefix never written, whose retirement then failed,
// stays recorded to retry the retirement, but the data plane holds nothing of
// it: advertised again, it holds only its current policy as it changes color.
func TestVPNGroup_ReadvertisedUnwrittenPathHoldsNoPolicy(t *testing.T) {
	const prefix = "10.0.0.0/24"
	for name, unwritable := range map[string]func(*fakeHeadend) *Applier{
		"map full": func(fh *fakeHeadend) *Applier {
			fh.putEcmpErr = errMapFull("ecmp_group_map")
			return NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
		},
		"no source locator": func(fh *fakeHeadend) *Applier {
			return NewApplier(fh, locator.NewManager(), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
		},
	} {
		t.Run(name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := unwritable(fh)
			ev := vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", false)
			ev.VPN.Color = 1
			a.Apply(ev)
			fh.deleteErr = errors.New("map busy")
			a.Apply(vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", true))
			if len(a.vpnGroups.stuck) != 1 {
				t.Fatalf("%d stuck records, want the withdrawn path's", len(a.vpnGroups.stuck))
			}
			for color := range 50 {
				ev := vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", false)
				ev.VPN.Color = uint32(color + 2)
				a.Apply(ev)
			}
			if n := len(a.srPolicy.byKey); n != 1 {
				t.Errorf("policies held for a prefix never written = %d, want 1", n)
			}
		})
	}
}

// A path advertised again to a prefix never written, whose retirement waits,
// is not in the data plane: withdrawn again while another path stays, it
// leaves no record.
func TestVPNGroup_ReadvertisedUnwrittenPathLeavesNoRecord(t *testing.T) {
	const prefix = "10.0.0.0/24"
	dk := vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	rkA := vpnRouteKey{family: bgp.FamilyVPNv4, prefix: prefix, path: vpnPathKey{rd: "65000:1", source: bgp.PathSource{Peer: netip.MustParseAddr("fd00::1")}}}
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false))
	fh.deleteErr = errors.New("headend map busy")
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", true))
	fh.deleteErr = nil
	if !a.vpnGroups.isStuck(dk, rkA) {
		t.Fatal("the failed retirement left no record to retry")
	}
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent(prefix, "65000:2", "fd00:1:1:b::", "fd00::2", false))
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if a.vpnGroups.isStuck(dk, rkA) || len(a.vpnGroups.placed[rkA]) != 0 {
		t.Errorf("A is recorded (stuck %v, placed %v), although no write ever held it",
			a.vpnGroups.stuck[dk], a.vpnGroups.placed[rkA])
	}
}

// An UPDATE of a path pushed out at the bound while the group could not be
// written without it retries that write too, also when the bound refuses the
// new version.
func TestVPNGroup_RefusedUpdateOfAnEvictedPathRetriesTheWrite(t *testing.T) {
	const prefix = "10.0.0.0/24"
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	for i := range maxPathsPerDest - 1 {
		a.Apply(vpnEvent(prefix, fmt.Sprintf("65000:%d", i), "fd00:1:1:100::", fmt.Sprintf("fd00::%x", i+1), false))
	}
	a.Apply(vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", false))
	fh.putEcmpErr = errors.New("map busy")
	a.Apply(vpnEvent(prefix, "65000:900", "fd00:1:1:0::", "fd00::900", false))
	groupID := fh.v4created[prefix].GroupId
	if sids := groupSIDs(t, fh, groupID); !slices.Contains(sids, "fd00:1:1:f00::") {
		t.Fatalf("members = %v, want the failed write to leave the pushed-out path", sids)
	}
	fh.putEcmpErr = nil
	// A new version that still comes last.
	a.Apply(vpnEvent(prefix, "65000:800", "fd00:1:1:f01::", "fd00::800", false))
	if sids := groupSIDs(t, fh, groupID); slices.Contains(sids, "fd00:1:1:f00::") {
		t.Errorf("members = %v, want the pushed-out path gone", sids)
	}
	if len(a.vpnGroups.stuck) != 0 || len(a.vpnGroups.placed) != maxPathsPerDest {
		t.Errorf("%d stuck and %d placed records, want 0 and %d", len(a.vpnGroups.stuck), len(a.vpnGroups.placed), maxPathsPerDest)
	}
}

// A path withdrawn last from a prefix never written stays recorded only to
// retry the failed retirement. Once another path brings the prefix back there
// is no retirement to retry, so the records go and do not pile up.
func TestVPNGroup_RetirementRecordGoesWhenThePrefixComesBack(t *testing.T) {
	const prefix = "10.0.0.0/24"
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	fh.deleteErr = errors.New("headend map busy")
	for i := range 20 {
		rd := fmt.Sprintf("65000:%d", i)
		a.Apply(vpnEvent(prefix, rd, "fd00:1:1:a::", "fd00::1", false))
		a.Apply(vpnEvent(prefix, rd, "fd00:1:1:a::", "fd00::1", true))
	}
	dk := vpnDestKey{family: bgp.FamilyVPNv4, prefix: prefix}
	if len(a.vpnGroups.stuck[dk]) != 1 || len(a.vpnGroups.placed) != 1 {
		t.Fatalf("%d stuck and %d placed records with the retirement failing, want 1 and 1",
			len(a.vpnGroups.stuck[dk]), len(a.vpnGroups.placed))
	}
	a.Apply(vpnEvent(prefix, "65000:100", "fd00:1:1:a::", "fd00::1", false))
	if len(a.vpnGroups.stuck) != 0 || len(a.vpnGroups.placed) != 1 {
		t.Errorf("%d stuck and %d placed records after the prefix came back, want 0 and 1",
			len(a.vpnGroups.stuck), len(a.vpnGroups.placed))
	}
}

// A path pushed out at the bound stays a member while the group cannot be
// written without it, so its withdraw retries that write.
func TestVPNGroup_WithdrawOfAnEvictedPathRetriesTheWrite(t *testing.T) {
	const prefix = "10.0.0.0/24"
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	for i := range maxPathsPerDest - 1 {
		a.Apply(vpnEvent(prefix, fmt.Sprintf("65000:%d", i), "fd00:1:1:100::", fmt.Sprintf("fd00::%x", i+1), false))
	}
	a.Apply(vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", false))
	fh.putEcmpErr = errors.New("map busy")
	a.Apply(vpnEvent(prefix, "65000:900", "fd00:1:1:0::", "fd00::900", false))
	// Advertised again, it still comes last and is refused.
	a.Apply(vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", false))
	fh.putEcmpErr = nil
	a.Apply(vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", true))
	if sids := groupSIDs(t, fh, fh.v4created[prefix].GroupId); slices.Contains(sids, "fd00:1:1:f00::") {
		t.Errorf("members = %v, want the withdrawn path gone", sids)
	}
	if len(a.vpnGroups.stuck) != 0 || len(a.vpnGroups.placed) != maxPathsPerDest {
		t.Errorf("%d stuck and %d placed records, want 0 and %d", len(a.vpnGroups.stuck), len(a.vpnGroups.placed), maxPathsPerDest)
	}
}

// Paths pushed out of a prefix that was never written leave no record: there
// is nothing of them in the data plane to remove.
func TestVPNGroup_EvictionsOfAnUnwrittenPrefixLeaveNoRecord(t *testing.T) {
	const prefix = "10.0.0.0/24"
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	for i := range 4 * maxPathsPerDest { // each comes before the ones already there
		a.Apply(vpnEvent(prefix, fmt.Sprintf("65000:%d", i), fmt.Sprintf("fd00:1:1:%x::", 0xfff-i), fmt.Sprintf("fd00::%x", i+1), false))
	}
	if len(a.vpnGroups.placed) != maxPathsPerDest || len(a.vpnGroups.stuck) != 0 {
		t.Errorf("%d placed and %d stuck records, want %d and 0", len(a.vpnGroups.placed), len(a.vpnGroups.stuck), maxPathsPerDest)
	}
	// The paths kept are the ones that come first: the last ones to arrive.
	d := a.vpnGroups.dests[vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}]
	for i := range 4 * maxPathsPerDest {
		key := vpnPathKey{rd: fmt.Sprintf("65000:%d", i), source: bgp.PathSource{Peer: netip.MustParseAddr(fmt.Sprintf("fd00::%x", i+1))}}
		if _, kept := d.paths[key]; kept != (i >= 3*maxPathsPerDest) {
			t.Errorf("path %d kept = %t, want only the last %d to arrive", i, kept, maxPathsPerDest)
		}
	}
}

// While the trigger cannot be written, a group written without a path holds
// nothing of it: only the path the trigger in place mirrors keeps a record and
// a policy reference when it leaves. Paths that keep coming before the others
// leave no records behind.
func TestVPNGroup_FailingTriggerKeepsOnlyItsOwnPathsRecord(t *testing.T) {
	const prefix = "10.0.0.0/24"
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	steered := func(rd, sid, peer string) bgp.RouteEvent {
		ev := vpnEvent(prefix, rd, sid, peer, false)
		ev.VPN.Color = 100
		return ev
	}
	a.Apply(steered("65000:9999", "fd00:1:1:ffff::", "fd00::ffff"))
	triggerPolicy := a.srPolicy.idOf(100, netip.MustParseAddr("fd00::ffff"))
	if triggerPolicy == 0 || fh.v4created[prefix].PolicyId != triggerPolicy {
		t.Fatalf("policy id %d is not stamped on the trigger", triggerPolicy)
	}
	fh.createErr = errors.New("trigger map busy")
	for i := range 4 * maxPathsPerDest { // each comes before the ones already there
		a.Apply(steered(fmt.Sprintf("65000:%d", i), fmt.Sprintf("fd00:1:1:%x::", 0xfff-i), fmt.Sprintf("fd00::%x", i+1)))
	}
	d := a.vpnGroups.dests[vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}]
	if d == nil || len(d.paths) != maxPathsPerDest {
		t.Fatalf("destination does not hold %d paths", maxPathsPerDest)
	}
	// The paths held, and the trigger's own one, which it still names.
	if n := len(a.vpnGroups.placed); n != maxPathsPerDest+1 {
		t.Errorf("%d placed records, want %d", n, maxPathsPerDest+1)
	}
	if n := len(a.vpnGroups.stuck[vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}]); n != 1 {
		t.Errorf("%d stuck records, want the trigger's path alone", n)
	}
	if n := len(d.heldPolicies); n != 1 {
		t.Errorf("%d held policies, want the trigger's alone", n)
	}
	if got := a.srPolicy.idOf(100, netip.MustParseAddr("fd00::ffff")); got != triggerPolicy {
		t.Errorf("policy id of the trigger = %d, want %d held", got, triggerPolicy)
	}
	if n := len(a.srPolicy.byKey); n != maxPathsPerDest+1 {
		t.Errorf("%d policies referenced, want %d", n, maxPathsPerDest+1)
	}

	fh.createErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	if len(a.vpnGroups.placed) != maxPathsPerDest || len(a.vpnGroups.stuck) != 0 || len(d.heldPolicies) != 0 {
		t.Errorf("%d placed, %d stuck records and %d held policies after the trigger was written, want %d, 0 and 0",
			len(a.vpnGroups.placed), len(a.vpnGroups.stuck), len(d.heldPolicies), maxPathsPerDest)
	}
}

// A path updated while the group cannot be written may still be in the group
// as the version it replaced. Pushed out at the bound, its route keeps the
// record that lets its withdraw rewrite the group without it.
func TestVPNGroup_EvictedUpdateOfAWrittenPathKeepsItsRecord(t *testing.T) {
	const prefix = "10.0.0.0/24"
	dk := vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}
	rk0 := vpnRouteKey{family: bgp.FamilyVPNv4, prefix: prefix, path: vpnPathKey{rd: "65000:0", source: bgp.PathSource{Peer: netip.MustParseAddr("fd00::1")}}}
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	fillPathBound(a, prefix) // 65000:0 is the first member, fd00:1:1:100::
	groupID := fh.v4created[prefix].GroupId
	fh.putEcmpErr = errors.New("map busy")
	// Updated to a SID that comes last, then pushed out by one that comes first.
	a.Apply(vpnEvent(prefix, "65000:0", "fd00:1:1:fff::", "fd00::1", false))
	a.Apply(vpnEvent(prefix, "65000:900", "fd00:1:1:0::", "fd00::900", false))
	if sids := groupSIDs(t, fh, groupID); !slices.Contains(sids, "fd00:1:1:100::") {
		t.Fatalf("members = %v, want the failed writes to leave the old version", sids)
	}
	if hold := a.vpnGroups.stuck[dk][rk0]; hold != holdsGroup {
		t.Errorf("the pushed-out path's record holds %v, want holdsGroup: the group still has its old version", hold)
	}
	fh.putEcmpErr = nil
	a.Apply(vpnEvent(prefix, "65000:0", "fd00:1:1:fff::", "fd00::1", true))
	if sids := groupSIDs(t, fh, groupID); slices.Contains(sids, "fd00:1:1:100::") || slices.Contains(sids, "fd00:1:1:fff::") {
		t.Errorf("members after the withdraw = %v, want no version of the withdrawn path", sids)
	}
	if len(a.vpnGroups.stuck) != 0 || len(a.vpnGroups.placed) != maxPathsPerDest {
		t.Errorf("%d stuck and %d placed records, want 0 and %d", len(a.vpnGroups.stuck), len(a.vpnGroups.placed), maxPathsPerDest)
	}
}

// A path withdrawn while the group cannot be written stays in the group. Its
// route advertised again and pushed out at the bound keeps the record that
// lets its withdraw rewrite the group without the old version.
func TestVPNGroup_EvictedReadvertisementOfAStuckPathKeepsItsRecord(t *testing.T) {
	const prefix = "10.0.0.0/24"
	dk := vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}
	rk0 := vpnRouteKey{family: bgp.FamilyVPNv4, prefix: prefix, path: vpnPathKey{rd: "65000:0", source: bgp.PathSource{Peer: netip.MustParseAddr("fd00::1")}}}
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	fillPathBound(a, prefix) // 65000:0 is the first member, fd00:1:1:100::
	groupID := fh.v4created[prefix].GroupId
	fh.putEcmpErr = errors.New("map busy")
	a.Apply(vpnEvent(prefix, "65000:0", "fd00:1:1:100::", "fd00::1", true))
	// Advertised again with a SID that comes last, then pushed out by one that
	// comes first.
	a.Apply(vpnEvent(prefix, "65000:0", "fd00:1:1:fff::", "fd00::1", false))
	a.Apply(vpnEvent(prefix, "65000:900", "fd00:1:1:0::", "fd00::900", false))
	if sids := groupSIDs(t, fh, groupID); !slices.Contains(sids, "fd00:1:1:100::") {
		t.Fatalf("members = %v, want the failed writes to leave the old version", sids)
	}
	if hold := a.vpnGroups.stuck[dk][rk0]; hold != holdsGroup {
		t.Errorf("the pushed-out path's record holds %v, want holdsGroup: the group still has its old version", hold)
	}
	fh.putEcmpErr = nil
	a.Apply(vpnEvent(prefix, "65000:0", "fd00:1:1:fff::", "fd00::1", true))
	if sids := groupSIDs(t, fh, groupID); slices.Contains(sids, "fd00:1:1:100::") {
		t.Errorf("members after the withdraw = %v, want no version of the withdrawn path", sids)
	}
	if len(a.vpnGroups.stuck) != 0 {
		t.Errorf("%d stuck records, want 0", len(a.vpnGroups.stuck))
	}
}

// A path withdrawn from a prefix whose group was never written leaves no
// record: there is nothing of it in the data plane to remove.
func TestVPNGroup_WithdrawFromAnUnwrittenPrefixLeavesNoRecord(t *testing.T) {
	const prefix = "10.0.0.0/24"
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	fillPathBound(a, prefix)
	for i := range 4 {
		rd := fmt.Sprintf("65000:%d", 900+i)
		a.Apply(vpnEvent(prefix, rd, "fd00:1:1:0::", "fd00::900", false))
		a.Apply(vpnEvent(prefix, rd, "fd00:1:1:0::", "fd00::900", true))
	}
	// The first pushed out the path that came last; the others found room.
	if len(a.vpnGroups.stuck) != 0 || len(a.vpnGroups.placed) != maxPathsPerDest-1 {
		t.Errorf("%d stuck and %d placed records, want 0 and %d", len(a.vpnGroups.stuck), len(a.vpnGroups.placed), maxPathsPerDest-1)
	}
}

// Once the group is written without the paths whose removal failed, their
// records go, although the trigger write that follows fails: only the path
// the trigger in place mirrors keeps its record.
func TestVPNGroup_FailedRemovalIsForgottenOnceTheGroupIsWritten(t *testing.T) {
	const prefix = "10.0.0.0/24"
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	for i := range 4 { // 65000:0 comes first, and the trigger mirrors it
		a.Apply(vpnEvent(prefix, fmt.Sprintf("65000:%d", i), fmt.Sprintf("fd00:1:1:1%02x::", i), fmt.Sprintf("fd00::%x", i+1), false))
	}
	fh.putEcmpErr = errors.New("map busy")
	a.Apply(vpnEvent(prefix, "65000:0", "fd00:1:1:100::", "fd00::1", true))
	a.Apply(vpnEvent(prefix, "65000:2", "fd00:1:1:102::", "fd00::3", true))
	if n := len(a.vpnGroups.stuck[vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}]); n != 2 {
		t.Fatalf("%d stuck records, want 2", n)
	}
	fh.putEcmpErr = nil
	fh.createErr = errors.New("trigger map busy")
	if err := a.ReconcileTracked(); err == nil {
		t.Fatal("ReconcileTracked succeeded although the trigger write fails")
	}
	stuck := a.vpnGroups.stuck[vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}]
	if _, trigger := stuck[vpnRouteKey{family: bgp.FamilyVPNv4, prefix: prefix, path: vpnPathKey{rd: "65000:0", source: bgp.PathSource{Peer: netip.MustParseAddr("fd00::1")}}}]; len(stuck) != 1 || !trigger {
		t.Errorf("stuck records = %v, want the trigger's path alone", stuck)
	}
	if n := len(a.vpnGroups.placed); n != 3 {
		t.Errorf("%d placed records, want the 2 paths held and the trigger's", n)
	}
}

// While the trigger cannot be written, a member that leaves (withdrawn, or
// pushed out at the bound) is gone from the data plane once the group is
// written without it, so it keeps no record.
func TestVPNGroup_MemberLeavingWhileTheTriggerFailsKeepsNoRecord(t *testing.T) {
	const prefix = "10.0.0.0/24"
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	fh.createErr = errors.New("trigger map busy")
	// Paths sharing one SID are one member: the one that comes last is the
	// second member.
	for i := range maxPathsPerDest - 1 {
		a.Apply(vpnEvent(prefix, fmt.Sprintf("65000:%d", i), "fd00:1:1:100::", fmt.Sprintf("fd00::%x", i+1), false))
	}
	a.Apply(vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", false))
	groupID := a.vpnGroups.dests[vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}].groupID
	if sids := groupSIDs(t, fh, groupID); !slices.Contains(sids, "fd00:1:1:f00::") {
		t.Fatalf("members = %v, want the last path among them", sids)
	}
	a.Apply(vpnEvent(prefix, "65000:900", "fd00:1:1:200::", "fd00::900", false)) // pushes it out
	if sids := groupSIDs(t, fh, groupID); slices.Contains(sids, "fd00:1:1:f00::") {
		t.Fatalf("members = %v, want the group written without the path pushed out", sids)
	}
	if len(a.vpnGroups.stuck) != 0 || len(a.vpnGroups.placed) != maxPathsPerDest {
		t.Fatalf("%d stuck and %d placed records after the eviction, want 0 and %d", len(a.vpnGroups.stuck), len(a.vpnGroups.placed), maxPathsPerDest)
	}
	a.Apply(vpnEvent(prefix, "65000:900", "fd00:1:1:200::", "fd00::900", true))
	if sids := groupSIDs(t, fh, groupID); len(sids) != 1 {
		t.Fatalf("members = %v, want the group written without the paths that left", sids)
	}
	if len(a.vpnGroups.stuck) != 0 || len(a.vpnGroups.placed) != maxPathsPerDest-1 {
		t.Errorf("%d stuck and %d placed records, want 0 and %d", len(a.vpnGroups.stuck), len(a.vpnGroups.placed), maxPathsPerDest-1)
	}
}

// A path that was a member until paths before it took its place is not in the
// group as last written, so its policy is not held when it leaves.
func TestVPNGroup_PolicyOfAFormerMemberIsNotHeld(t *testing.T) {
	const prefix = "10.0.0.0/24"
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	steered := vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", false)
	steered.VPN.Color = 100
	a.Apply(steered)
	for i := range bpf.EcmpMaxPaths {
		a.Apply(vpnEvent(prefix, fmt.Sprintf("65000:%d", i), fmt.Sprintf("fd00:1:1:1%02x::", i), fmt.Sprintf("fd00::%x", i+1), false))
	}
	fh.putEcmpErr = errors.New("map busy")
	a.Apply(vpnEvent(prefix, "65000:900", "fd00:1:1:0::", "fd00::900", false))
	a.Apply(vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", true))
	if id := a.srPolicy.idOf(100, netip.MustParseAddr("fd00::800")); id != 0 {
		t.Errorf("policy id %d is held although the group does not name it", id)
	}
}

// A replace of the group that failed may have written some of its members, so
// the policy of a path that only that replace had is held when the path leaves.
func TestVPNGroup_PolicyOfAFailedReplaceIsHeld(t *testing.T) {
	const prefix = "10.0.0.0/24"
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false))
	fh.putEcmpErr = errMapFull("ecmp_path_map")
	steered := vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", false)
	steered.VPN.Color = 100
	a.Apply(steered)
	a.Apply(vpnEvent(prefix, "65000:800", "fd00:1:1:f00::", "fd00::800", true))
	endpoint := netip.MustParseAddr("fd00::800")
	if a.srPolicy.idOf(100, endpoint) == 0 {
		t.Error("the policy was released although the failed replace may have written its id")
	}
	fh.putEcmpErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	if id := a.srPolicy.idOf(100, endpoint); id != 0 {
		t.Errorf("policy id %d is still held after the group was written without it", id)
	}
}

// A path that left while only the trigger still mirrored it (the group was
// written without it, the trigger write failed) keeps its record only as long
// as that trigger: once the retirement removes the trigger, the data plane
// holds nothing of it, also while the group delete keeps failing. The path
// advertised again starts unstamped, so the SR Policies it moves through are
// not held for a group that never had it.
func TestVPNGroup_RecordOfATriggerOnlyPathGoesWithTheTrigger(t *testing.T) {
	const prefix = "10.0.0.0/24"
	dk := vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	steeredA := func(color uint32, withdraw bool) bgp.RouteEvent {
		ev := vpnEvent(prefix, "65000:1", "fd00:1:1:f00::", "fd00::1", withdraw)
		ev.VPN.Color = color
		return ev
	}
	a.Apply(steeredA(100, false))
	a.Apply(vpnEvent(prefix, "65000:2", "fd00:1:1:f01::", "fd00::2", false))
	rkA := vpnRouteKey{family: bgp.FamilyVPNv4, prefix: prefix, path: vpnPathKey{rd: "65000:1", source: bgp.PathSource{Peer: netip.MustParseAddr("fd00::1")}}}

	fh.createErr = errors.New("headend map busy")
	a.Apply(steeredA(0, true)) // the group is written with B alone, the trigger still mirrors A
	fh.createErr = nil
	if !a.vpnGroups.isStuck(dk, rkA) {
		t.Fatal("A's removal is not recorded while the trigger mirrors it")
	}
	fh.delEcmpErr = errors.New("delete ecmp_path_map[1,0]: busy")
	a.Apply(vpnEvent(prefix, "65000:2", "fd00:1:1:f01::", "fd00::2", true))
	if _, ok := fh.v4created[prefix]; ok {
		t.Fatal("the retirement did not remove the trigger")
	}
	if a.vpnGroups.isStuck(dk, rkA) || slices.Contains(a.vpnGroups.placed[rkA], 0) {
		t.Fatal("A's record outlived the trigger, the last thing that held it")
	}

	fh.putEcmpErr = errMapFull("ecmp_group_map")
	for i := range bpf.EcmpMaxPaths { // the members, all ahead of A
		a.Apply(vpnEvent(prefix, fmt.Sprintf("65000:%d", 10+i), fmt.Sprintf("fd00:1:1:1%02x::", i), fmt.Sprintf("fd00::%x", 10+i), false))
	}
	for color := uint32(101); color <= 104; color++ {
		a.Apply(steeredA(color, false))
	}
	if n := len(a.vpnGroups.dests[dk].heldPolicies); n > 1 {
		t.Errorf("%d SR Policies held for A, which no write since the trigger's removal had", n)
	}
}

// A path that only the trigger mirrors, the group having been written without
// it, is held by the trigger alone also when it leaves while the group write
// fails: the group never had it. So the retirement that removes the trigger
// leaves nothing of it, also while the group delete keeps failing.
func TestVPNGroup_PathTheTriggerAloneHoldsLeavingWhileTheGroupFails(t *testing.T) {
	const prefix = "10.0.0.0/24"
	dk := vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false))
	rkA := vpnRouteKey{family: bgp.FamilyVPNv4, prefix: prefix, path: vpnPathKey{rd: "65000:1", source: bgp.PathSource{Peer: netip.MustParseAddr("fd00::1")}}}

	fh.createErr = errors.New("headend map busy")
	// The same SID under an RD that comes first: the group holds B alone.
	a.Apply(vpnEvent(prefix, "65000:0", "fd00:1:1:a::", "fd00::2", false))
	fh.createErr = nil
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", true))
	fh.putEcmpErr = nil
	if hold := a.vpnGroups.stuck[dk][rkA]; hold != holdsTrigger || !slices.Contains(a.vpnGroups.placed[rkA], 0) {
		t.Fatalf("A's record holds %v (placed %v), want holdsTrigger while the trigger mirrors A", hold, a.vpnGroups.placed[rkA])
	}
	fh.delEcmpErr = errors.New("delete ecmp_path_map[1,0]: busy")
	a.Apply(vpnEvent(prefix, "65000:0", "fd00:1:1:a::", "fd00::2", true))
	if _, ok := fh.v4created[prefix]; ok {
		t.Fatal("the retirement did not remove the trigger")
	}
	if a.vpnGroups.isStuck(dk, rkA) || slices.Contains(a.vpnGroups.placed[rkA], 0) {
		t.Error("A's record outlived the trigger, the only entry that held A")
	}
}

// A path only the trigger mirrors names in the data plane only the policy the
// trigger was written with. A new version of it steered onto another policy,
// leaving while the group write fails, holds no reference to that policy:
// neither the group nor the trigger ever named it.
func TestVPNGroup_TriggerOnlyPathHoldsOnlyThePolicyTheTriggerNames(t *testing.T) {
	const prefix = "10.0.0.0/24"
	dk := vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	pathA := func(color uint32, withdraw bool) bgp.RouteEvent {
		ev := vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", withdraw)
		ev.VPN.Color = color
		return ev
	}
	a.Apply(pathA(0, false))
	fh.createErr = errors.New("headend map busy")
	// The same SID under an RD that comes first: the group holds B alone, the
	// trigger still mirrors A as first written, steered onto no policy.
	a.Apply(vpnEvent(prefix, "65000:0", "fd00:1:1:a::", "fd00::2", false))
	a.Apply(pathA(42, false))
	if d := a.vpnGroups.dests[dk]; d.triggerSteer != nil {
		t.Fatalf("the trigger names policy %v, want none: its writes failed", *d.triggerSteer)
	}
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	a.Apply(pathA(42, true))
	if held := a.vpnGroups.dests[dk].heldPolicies; len(held) != 0 {
		t.Errorf("held policies %v, want none: no entry was written with A's policy", held)
	}
}

// A withdraw of a path whose record the retirement it runs drops (the trigger
// that alone held the path is removed) is done: it does not record the path
// again.
func TestVPNGroup_WithdrawAgainLeavesNoRecordTheRetirementDropped(t *testing.T) {
	const prefix = "10.0.0.0/24"
	dk := vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent(prefix, "65000:2", "fd00:1:1:b::", "fd00::2", false))
	rkA := vpnRouteKey{family: bgp.FamilyVPNv4, prefix: prefix, path: vpnPathKey{rd: "65000:1", source: bgp.PathSource{Peer: netip.MustParseAddr("fd00::1")}}}

	fh.createErr = errors.New("headend map busy")
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", true)) // the trigger still mirrors A
	fh.createErr = nil
	fh.deleteErr = errors.New("headend map busy")
	a.Apply(vpnEvent(prefix, "65000:2", "fd00:1:1:b::", "fd00::2", true))
	fh.deleteErr = nil
	fh.delEcmpErr = errors.New("delete ecmp_path_map[1,0]: busy")
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if _, ok := fh.v4created[prefix]; ok {
		t.Fatal("the retirement did not remove the trigger")
	}
	if a.vpnGroups.isStuck(dk, rkA) || len(a.vpnGroups.placed[rkA]) != 0 {
		t.Errorf("A is recorded again (stuck %v, placed %v) after the trigger that held it went",
			a.vpnGroups.stuck[dk], a.vpnGroups.placed[rkA])
	}
	if n := len(a.vpnGroups.stuck[dk]); n != 1 {
		t.Errorf("%d records, want B's alone, kept to retry the retirement", n)
	}
}

// A path that left while the group write failed may be in the group. Once the
// group is written without it, only the trigger that still mirrors it holds it,
// so the retirement that removes the trigger leaves nothing of it.
func TestVPNGroup_GroupWrittenWithoutAPathLeavesItToTheTrigger(t *testing.T) {
	const prefix = "10.0.0.0/24"
	dk := vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: prefix}
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent(prefix, "65000:2", "fd00:1:1:b::", "fd00::2", false))
	rkA := vpnRouteKey{family: bgp.FamilyVPNv4, prefix: prefix, path: vpnPathKey{rd: "65000:1", source: bgp.PathSource{Peer: netip.MustParseAddr("fd00::1")}}}

	fh.putEcmpErr = errMapFull("ecmp_group_map")
	a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", true))
	fh.putEcmpErr = nil
	fh.createErr = errors.New("headend map busy")
	if err := a.ReconcileTracked(); err == nil {
		t.Fatal("ReconcileTracked succeeded although the trigger write fails")
	}
	fh.createErr = nil
	if !a.vpnGroups.isStuck(dk, rkA) {
		t.Fatal("A's removal is not recorded while the trigger mirrors it")
	}
	fh.delEcmpErr = errors.New("delete ecmp_path_map[1,0]: busy")
	a.Apply(vpnEvent(prefix, "65000:2", "fd00:1:1:b::", "fd00::2", true))
	if _, ok := fh.v4created[prefix]; ok {
		t.Fatal("the retirement did not remove the trigger")
	}
	if a.vpnGroups.isStuck(dk, rkA) {
		t.Error("A's record outlived the trigger, the only entry that held A")
	}
}

// Room a tracked pass frees while a prefix still waits asks for another pass
// once the pass is over.
func TestVPNGroup_RoomTheTrackedPassFreesAsksForAnother(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	asked := 0
	a.SetCapacityRetry(countTrackedOnly(t, &asked))
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	fh.putEcmpErr = errMapFull("ecmp_group_map")
	a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	fh.delEcmpErr = errors.New("delete ecmp_path_map[1,0]: busy")
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	fh.delEcmpErr = nil
	before := asked
	if err := a.ReconcileTracked(); err == nil {
		t.Fatal("ReconcileTracked succeeded although 10.1.0.0/24 still fails")
	}
	if _, ok := fh.ecmpGroups[1]; ok {
		t.Fatal("the tracked pass did not remove the retired group")
	}
	if asked != before+1 {
		t.Errorf("capacity retry asked for %d times after the pass freed a group, want 1", asked-before)
	}
}

// A delete refused for another owner removed nothing, so it asks for nothing.
func TestVPNGroup_DeleteRefusedForAnotherOwnerAsksForNothing(t *testing.T) {
	for name, takeOver := range map[string]func(*fakeHeadend){
		"trigger": func(fh *fakeHeadend) { fh.v4owners["10.0.0.0/24"] = bpf.OwnerRPC },
		"group":   func(fh *fakeHeadend) { fh.ecmpOwners[1] = bpf.OwnerRPC },
	} {
		t.Run(name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			asked := 0
			a.SetCapacityRetry(countTrackedOnly(t, &asked))
			fh.createErr = errors.New("headend map busy") // the group alone is written
			a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
			fh.createErr = nil
			if name == "trigger" {
				a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false)) // written in full
			}
			fh.putEcmpErr = errMapFull("ecmp_group_map")
			a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
			takeOver(fh)
			a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
			if asked != 0 {
				t.Errorf("capacity retry asked for %d times after a delete another owner refused, want 0", asked)
			}
		})
	}
}

// A failed delete counts as freed room once per write of the entry: written
// again, the entry's next failed delete asks again.
func TestVPNGroup_DeleteAfterTheEntryIsWrittenAgainAsksAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		fail    func(*fakeHeadend)
		rewrite func(*fakeHeadend) // what fails while the prefix is written again
	}{
		"trigger": {func(fh *fakeHeadend) { fh.deleteErr = errors.New("headend map busy") }, func(*fakeHeadend) {}},
		// The trigger write fails, so its removal frees nothing and only the
		// group delete can ask.
		"group": {func(fh *fakeHeadend) { fh.delEcmpErr = errors.New("delete ecmp_path_map[1,0]: busy") },
			func(fh *fakeHeadend) { fh.createErr = errors.New("headend map busy") }},
	} {
		t.Run(name, func(t *testing.T) {
			fh := newFakeHeadend()
			a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
			asked := 0
			a.SetCapacityRetry(countTrackedOnly(t, &asked))
			a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
			fh.putEcmpErr = errMapFull("ecmp_group_map")
			a.Apply(vpnEvent("10.1.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false)) // waits for room
			fh.putEcmpErr = nil
			tc.fail(fh)
			a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
			if asked != 1 {
				t.Fatalf("capacity retry asked for %d times after the first failed delete, want 1", asked)
			}
			fh.deleteErr, fh.delEcmpErr = nil, nil
			tc.rewrite(fh)
			a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
			fh.createErr = nil
			tc.fail(fh)
			a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
			if asked != 2 {
				t.Errorf("capacity retry asked for %d times after a failed delete of the entry written again, want 2", asked)
			}
		})
	}
}

// Past maxTrackedVPNDests, a retirement replays the refused family only once
// there is room for the refused prefixes or for a batch of them, so a table
// held at its limit does not read the loc-rib at every retirement. The
// refusals log one line per replay, not one per prefix.
func TestVPNGroup_RefusedPrefixesReplayedInBatches(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core))
	var asked [][]bgp.Family
	a.SetCapacityRetry(func(f []bgp.Family) { asked = append(asked, f) })
	prefix := func(i int) string { return fmt.Sprintf("10.%d.%d.0/24", i/256, i%256) }
	for i := range maxTrackedVPNDests {
		a.Apply(vpnEvent(prefix(i), "65000:1", "fd00:1:1:a::", "fd00::1", false))
	}
	refuse := func() {
		for i := range 2 * refusedReplayBatch {
			a.Apply(vpnEvent(fmt.Sprintf("11.0.%d.0/24", i), "65000:1", "fd00:1:1:a::", "fd00::1", false))
		}
	}
	refuse()
	if n := logs.FilterMessageSnippet("destination table full").Len(); n != 1 {
		t.Fatalf("%d warnings for %d refused prefixes, want 1", n, 2*refusedReplayBatch)
	}
	for i := range refusedReplayBatch - 1 {
		a.Apply(vpnEvent(prefix(i), "65000:1", "fd00:1:1:a::", "fd00::1", true))
	}
	if len(asked) != 0 {
		t.Fatalf("asked for %d replays with %d slots free and more refused, want none yet", len(asked), refusedReplayBatch-1)
	}
	a.Apply(vpnEvent(prefix(refusedReplayBatch-1), "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if len(asked) != 1 || !slices.Equal(asked[0], []bgp.Family{bgp.FamilyVPNv4}) {
		t.Fatalf("asked for %v with a batch of slots free, want one replay of vpnv4", asked)
	}
	if n := logs.FilterMessageSnippet("dropped for want of a destination").Len(); n != 1 {
		t.Fatalf("%d summary lines, want 1", n)
	}
	refuse() // what the replay delivers again: a batch fits, the rest is refused
	if n := logs.FilterMessageSnippet("destination table full").Len(); n != 2 {
		t.Fatalf("%d warnings after the replay refused prefixes again, want 2 in all", n)
	}
}

// Routes refused a destination do not wait for a batch of room for longer
// than refusedReplayDelay after a retirement: a network that withdraws a few
// prefixes and then nothing has them replayed while a slot is free. Without a
// retirement nothing is armed, so a replay that refuses again does not repeat.
func TestVPNGroup_RefusedPrefixesReplayedAfterADelay(t *testing.T) {
	old := refusedReplayDelay
	refusedReplayDelay = 300 * time.Millisecond
	t.Cleanup(func() { refusedReplayDelay = old })
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	asked := make(chan []bgp.Family, 8)
	a.SetCapacityRetry(func(f []bgp.Family) { asked <- f })
	prefix := func(i int) string { return fmt.Sprintf("10.%d.%d.0/24", i/256, i%256) }
	for i := range maxTrackedVPNDests {
		a.Apply(vpnEvent(prefix(i), "65000:1", "fd00:1:1:a::", "fd00::1", false))
	}
	refuse := func() {
		for i := range refusedReplayBatch {
			a.Apply(vpnEvent(fmt.Sprintf("11.0.%d.0/24", i), "65000:1", "fd00:1:1:a::", "fd00::1", false))
		}
	}
	refuse()
	for i := range 3 {
		a.Apply(vpnEvent(prefix(i), "65000:1", "fd00:1:1:a::", "fd00::1", true))
	}
	select {
	case f := <-asked:
		t.Fatalf("asked for %v at once with 3 slots free for %d refused prefixes, want a wait", f, refusedReplayBatch)
	default:
	}
	select {
	case f := <-asked:
		if !slices.Equal(f, []bgp.Family{bgp.FamilyVPNv4}) {
			t.Fatalf("asked for %v, want a replay of vpnv4", f)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("refused prefixes still wait with free slots after the delay")
	}
	refuse() // what the replay delivers again: 3 fit, the rest is refused
	time.Sleep(3 * refusedReplayDelay)
	select {
	case f := <-asked:
		t.Fatalf("asked for %v again without a retirement, want nothing", f)
	default:
	}
}

// The wait counts refused destinations, not refused paths: a prefix refused
// over two PEs, and delivered again while the table is full, still needs one
// free slot, and a refused prefix written since needs none.
func TestVPNGroup_RefusedPrefixCountsOnce(t *testing.T) {
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	var asked [][]bgp.Family
	a.SetCapacityRetry(func(f []bgp.Family) { asked = append(asked, f) })
	for i := range maxTrackedVPNDests {
		a.Apply(vpnEvent(fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), "65000:1", "fd00:1:1:a::", "fd00::1", false))
	}
	for range 3 {
		a.Apply(vpnEvent("11.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
		a.Apply(vpnEvent("11.0.0.0/24", "65000:2", "fd00:2:2:a::", "fd00::2", false))
	}
	// Another refused prefix takes a slot an UPDATE finds free: it needs
	// none any more.
	a.Apply(vpnEvent("11.0.1.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if len(asked) != 0 {
		t.Fatalf("asked for %v with one slot free for two refused prefixes, want nothing yet", asked)
	}
	a.Apply(vpnEvent("11.0.1.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", false))
	a.Apply(vpnEvent("10.0.1.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if len(asked) != 1 {
		t.Fatalf("asked for %v with one slot free for the one refused prefix, want one replay", asked)
	}
}

// A retirement that waits for a batch of room replays the refused families
// when the delay ends even when the table has filled up again meanwhile: the
// UPDATE that took the free slot wrote a prefix one of whose PEs was refused
// too, and that PE's path needs no slot. Nothing else asks for it again, as no
// other prefix is withdrawn.
func TestVPNGroup_RefusedPathReplayedAfterTheTableFillsAgain(t *testing.T) {
	old := refusedReplayDelay
	refusedReplayDelay = 300 * time.Millisecond
	t.Cleanup(func() { refusedReplayDelay = old })
	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	defer a.Close()
	asked := make(chan []bgp.Family, 8)
	a.SetCapacityRetry(func(f []bgp.Family) { asked <- f })
	for i := range maxTrackedVPNDests {
		a.Apply(vpnEvent(fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), "65000:1", "fd00:1:1:a::", "fd00::1", false))
	}
	const p = "11.0.0.0/24"
	first := vpnEvent(p, "65000:1", "fd00:1:1:a::", "fd00::1", false)
	second := vpnEvent(p, "65000:2", "fd00:1:1:b::", "fd00::2", false)
	other := vpnEvent("11.0.1.0/24", "65000:1", "fd00:1:1:c::", "fd00::1", false)
	a.Apply(first)
	a.Apply(second)
	a.Apply(other)
	a.Apply(vpnEvent("10.0.0.0/24", "65000:1", "fd00:1:1:a::", "fd00::1", true))
	// The first PE updates the prefix and takes the one free slot.
	first = vpnEvent(p, "65000:1", "fd00:1:1:d::", "fd00::1", false)
	a.Apply(first)
	select {
	case f := <-asked:
		if !slices.Equal(f, []bgp.Family{bgp.FamilyVPNv4}) {
			t.Fatalf("asked for %v, want a replay of vpnv4", f)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no replay after the delay with the table full again, want one")
	}
	// What the replay delivers again.
	a.Apply(first)
	a.Apply(second)
	a.Apply(other)
	sids := groupSIDs(t, fh, fh.v4created[p].GroupId)
	if len(sids) != 2 {
		t.Fatalf("group of %s holds %v after the replay, want the paths of both PEs", p, sids)
	}
	time.Sleep(3 * refusedReplayDelay)
	select {
	case f := <-asked:
		t.Fatalf("asked for %v again without a retirement, want nothing", f)
	default:
	}
}

// Close stops an armed refused-destination replay timer under vpnMu so no
// replay callback runs after Close returns.
func TestVPNGroup_CloseStopsRefusedReplayTimer(t *testing.T) {
	old := refusedReplayDelay
	refusedReplayDelay = 150 * time.Millisecond
	t.Cleanup(func() { refusedReplayDelay = old })

	fh := newFakeHeadend()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	asked := make(chan []bgp.Family, 4)
	a.SetCapacityRetry(func(f []bgp.Family) { asked <- f })

	prefix := func(i int) string { return fmt.Sprintf("10.%d.%d.0/24", i/256, i%256) }
	for i := range maxTrackedVPNDests {
		a.Apply(vpnEvent(prefix(i), "65000:1", "fd00:1:1:a::", "fd00::1", false))
	}
	for i := range refusedReplayBatch {
		a.Apply(vpnEvent(fmt.Sprintf("11.0.%d.0/24", i), "65000:1", "fd00:1:1:a::", "fd00::1", false))
	}
	// Freeing fewer than refusedReplayBatch slots arms refusedTimer.
	a.Apply(vpnEvent(prefix(0), "65000:1", "fd00:1:1:a::", "fd00::1", true))

	a.vpnMu.Lock()
	armed := a.vpnGroups.refusedTimer != nil
	a.vpnMu.Unlock()
	if !armed {
		t.Fatal("refusedTimer was not armed after partial retirement")
	}

	a.Close()
	a.Close() // idempotent

	a.vpnMu.Lock()
	cleared := a.vpnGroups.refusedTimer == nil
	a.vpnMu.Unlock()
	if !cleared {
		t.Fatal("refusedTimer was not cleared by Close")
	}

	time.Sleep(3 * refusedReplayDelay)
	select {
	case f := <-asked:
		t.Fatalf("refusedTimer fired after Close and asked for %v, want nothing", f)
	default:
	}

	// Racing expiration at Close: even if AfterFunc fires as Close acquires
	// vpnMu, no callback may run after Close returns.
	refusedReplayDelay = 2 * time.Millisecond
	for range 5 {
		a2 := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
		var closed, afterClose atomic.Bool
		a2.SetCapacityRetry(func([]bgp.Family) {
			if closed.Load() {
				afterClose.Store(true)
			}
		})
		for i := range maxTrackedVPNDests {
			a2.Apply(vpnEvent(prefix(i), "65000:1", "fd00:1:1:a::", "fd00::1", false))
		}
		for i := range 2 {
			a2.Apply(vpnEvent(fmt.Sprintf("11.0.%d.0/24", i), "65000:1", "fd00:1:1:a::", "fd00::1", false))
		}
		a2.Apply(vpnEvent(prefix(0), "65000:1", "fd00:1:1:a::", "fd00::1", true))
		time.Sleep(refusedReplayDelay)
		a2.Close()
		closed.Store(true)
		time.Sleep(5 * refusedReplayDelay)
		if afterClose.Load() {
			t.Fatal("refusedTimer callback ran after Close returned")
		}
	}
}
