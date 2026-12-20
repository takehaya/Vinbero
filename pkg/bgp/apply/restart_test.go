package apply

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// restartHeadend is fakeHeadend with the owner inventory the graceful
// restart reads at boot, and a log of the order removals happen in.
type restartHeadend struct {
	*fakeHeadend
	removals []string
	// failDelete fails the removal of the triggers it names (fake keys).
	failDelete map[string]bool
}

// parseFakeKey turns a fakeHeadendKey back into a HeadendID.
func parseFakeKey(k string) bpf.HeadendID {
	rest, ok := strings.CutPrefix(k, "vrf ")
	if !ok {
		return bpf.HeadendID{Prefix: k}
	}
	idStr, prefix, _ := strings.Cut(rest, " ")
	id, err := strconv.ParseUint(idStr, 10, 32)
	if err != nil {
		panic("fake headend key " + k)
	}
	return bpf.HeadendID{VRF: uint32(id), Prefix: prefix}
}

func (r *restartHeadend) inventory(owners map[string]bpf.OwnerTag) map[bpf.HeadendID]bpf.OwnerTag {
	out := map[bpf.HeadendID]bpf.OwnerTag{}
	for k, o := range owners {
		out[parseFakeKey(k)] = o
	}
	return out
}

func (r *restartHeadend) ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	return r.inventory(r.v4owners), nil
}

func (r *restartHeadend) ListHeadendV6OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	return r.inventory(r.v6owners), nil
}

func (r *restartHeadend) entries(created map[string]*bpf.HeadendEntry) map[bpf.HeadendID]*bpf.HeadendEntry {
	out := map[bpf.HeadendID]*bpf.HeadendEntry{}
	for k, e := range created {
		out[parseFakeKey(k)] = e
	}
	return out
}

func (r *restartHeadend) ListHeadendV4IDs() (map[bpf.HeadendID]*bpf.HeadendEntry, error) {
	return r.entries(r.v4created), nil
}

func (r *restartHeadend) ListHeadendV6IDs() (map[bpf.HeadendID]*bpf.HeadendEntry, error) {
	return r.entries(r.v6created), nil
}

func (r *restartHeadend) DeleteHeadendV4In(v uint32, p string, requester bpf.OwnerTag) error {
	if r.failDelete[fakeHeadendKey(v, p)] {
		return errors.New("map busy")
	}
	if err := r.fakeHeadend.DeleteHeadendV4In(v, p, requester); err != nil {
		return err
	}
	r.removals = append(r.removals, "trigger "+fakeHeadendKey(v, p))
	return nil
}

func (r *restartHeadend) DeleteEcmpGroup(id uint32, requester bpf.OwnerTag) error {
	if err := r.fakeHeadend.DeleteEcmpGroup(id, requester); err != nil {
		return err
	}
	r.removals = append(r.removals, "group "+strconv.FormatUint(uint64(id), 10))
	return nil
}

// earlierRun seeds what a previous run's applier of asn 65000 left pinned:
// two VPN triggers with their groups, an operator entry, and a group of
// another owner.
func earlierRun() *restartHeadend {
	fh := newFakeHeadend()
	vpn := bpf.OwnerBGPVPN(65000, "")
	group := bpf.OwnerBGPVPNGroup(65000)
	for p, id := range map[string]uint32{"10.0.0.0/24": 3, "10.9.0.0/24": 7} {
		fh.v4owners[p] = vpn
		fh.v4created[p] = &bpf.HeadendEntry{GroupId: id}
		fh.ecmpGroups[id] = []bpf.EcmpPath{{Weight: 1}}
		fh.ecmpOwners[id] = group
	}
	fh.v4owners["10.5.0.0/24"] = bpf.OwnerRPC
	fh.v4created["10.5.0.0/24"] = &bpf.HeadendEntry{}
	fh.ecmpGroups[9] = []bpf.EcmpPath{{Weight: 1}}
	fh.ecmpOwners[9] = bpf.OwnerRPC
	return &restartHeadend{fakeHeadend: fh}
}

func vpnRoute(prefix, sid string) bgp.RouteEvent {
	return bgp.RouteEvent{
		Family: bgp.FamilyVPNv4,
		Source: bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::1")},
		VPN:    &bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: prefix, RD: "65000:1", SRv6SID: sid},
	}
}

// Under graceful restart the earlier run's triggers and groups stay until the
// sweep; a route delivered again keeps its trigger (rewritten over a new
// group), and the sweep removes only what no route wrote again, triggers
// before groups. Entries of other owners are never touched.
func TestGracefulRestart_KeepsEarlierRunUntilSweep(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	if len(fh.ecmpDeletes) != 0 || len(fh.v4deleted) != 0 {
		t.Fatalf("construction removed groups %v triggers %v, want nothing", fh.ecmpDeletes, fh.v4deleted)
	}

	a.Apply(vpnRoute("10.0.0.0/24", "fd00:2:2:a::"))
	trigger := fh.v4created["10.0.0.0/24"]
	if trigger == nil || trigger.GroupId <= 9 {
		t.Fatalf("delivered route's trigger = %+v, want one over a group above the earlier ids", trigger)
	}
	if fh.v4owners["10.9.0.0/24"] == "" {
		t.Fatal("trigger the new run has not received yet was removed before the sweep")
	}

	got, err := a.SweepRetained()
	if err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if got.Triggers != 1 || got.Groups != 2 || got.Failed != 0 {
		t.Errorf("sweep = %+v, want 1 trigger and 2 groups removed", got)
	}
	want := []string{"trigger 10.9.0.0/24"}
	if len(fh.removals) != 3 || fh.removals[0] != want[0] {
		t.Fatalf("removals = %v, want the trigger first, then groups 3 and 7", fh.removals)
	}
	groups := slices.Sorted(slices.Values(fh.removals[1:]))
	if !slices.Equal(groups, []string{"group 3", "group 7"}) {
		t.Errorf("groups removed = %v, want 3 and 7", groups)
	}
	if fh.v4created["10.0.0.0/24"] != trigger || fh.v4owners["10.5.0.0/24"] != bpf.OwnerRPC {
		t.Error("the sweep touched a delivered trigger or an operator entry")
	}
	if _, ok := fh.ecmpGroups[9]; !ok {
		t.Error("the sweep removed another owner's group")
	}
	if _, ok := fh.ecmpGroups[trigger.GroupId]; !ok {
		t.Error("the sweep removed the delivered route's group")
	}

	fh.removals = nil
	if again, err := a.SweepRetained(); err != nil || again != (RetainedSweep{}) || len(fh.removals) != 0 {
		t.Errorf("second sweep = %+v, %v, removals %v; want a no-op", again, err, fh.removals)
	}
}

// Without the option the applier keeps today's boot: the earlier run's groups
// go at construction, and SweepRetained has nothing to do.
func TestGracefulRestart_DisabledKeepsBootSweep(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	deleted := slices.Sorted(slices.Values(fh.ecmpDeletes))
	if !slices.Equal(deleted, []uint32{3, 7}) {
		t.Fatalf("construction removed groups %v, want 3 and 7", deleted)
	}
	fh.removals = nil
	if got, err := a.SweepRetained(); err != nil || got != (RetainedSweep{}) || len(fh.removals) != 0 {
		t.Errorf("SweepRetained without graceful restart = %+v, %v, removals %v", got, err, fh.removals)
	}
}

// A trigger the sweep cannot remove keeps the earlier run's groups: it may
// still forward over one of them.
func TestGracefulRestart_FailedTriggerKeepsGroups(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	fh.deleteErr = errors.New("map busy")
	got, err := a.SweepRetained()
	if err == nil || got.Triggers != 0 || got.Groups != 0 {
		t.Fatalf("sweep = %+v, %v; want an error and nothing removed", got, err)
	}
	for _, id := range []uint32{3, 7} {
		if _, ok := fh.ecmpGroups[id]; !ok {
			t.Errorf("group %d removed although its trigger stayed", id)
		}
	}
}

// The kernel routes the earlier run installed stay until the sweep, which
// removes those no unicast route installed again (and not the withdrawn one
// twice).
func TestGracefulRestart_UnicastRoutes(t *testing.T) {
	kept, dropped := netip.MustParsePrefix("2001:db8:1::/48"), netip.MustParsePrefix("2001:db8:2::/48")
	ff := &fakeFib{added: []fib.Route{{Prefix: kept}, {Prefix: dropped}}}
	a := NewApplier(earlierRun(), testLocatorManager(t), vrfbgp.NewManager(), ff, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	a.Apply(bgp.RouteEvent{
		Family:  bgp.FamilyIPv6Unicast,
		Source:  bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::1")},
		Unicast: &bgp.UnicastRoute{Prefix: kept.String(), NextHop: "2001:db8::1"},
	})
	if len(ff.deleted) != 0 {
		t.Fatalf("routes removed before the sweep: %v", ff.deleted)
	}
	got, err := a.SweepRetained()
	if err != nil || got.Unicast != 1 {
		t.Fatalf("sweep = %+v, %v; want one route removed", got, err)
	}
	if !slices.Equal(ff.deleted, []netip.Prefix{dropped}) {
		t.Errorf("removed %v, want only %s", ff.deleted, dropped)
	}
}

// Under graceful restart the boot keeps the VPN triggers and still removes
// the MUP entries, which are not kept across a restart.
func TestPurgeBuiltinMUPHeadends(t *testing.T) {
	const asn = 65000
	vpn := bpf.OwnerBGPVPN(asn, "")
	mup := bpf.OwnerBGPMUP(asn, "65000:7")
	m := &purgeMaps{
		v4: map[bpf.HeadendID]bpf.OwnerTag{
			{Prefix: "10.0.0.0/24"}:  vpn,
			{Prefix: "10.2.0.1/32"}:  mup,
			{Prefix: "192.0.2.1/32"}: bpf.OwnerBGPMUPGate(asn),
		},
		v6:      map[bpf.HeadendID]bpf.OwnerTag{{VRF: 9, Prefix: "2001:db8::/64"}: vpn},
		uplinks: map[bpf.MupUplinkV4Key]bpf.OwnerTag{recoveryKey4(0, "192.0.2.1", 7, 32): mup},
	}
	n, err := PurgeBuiltinMUPHeadends(m, asn)
	if err != nil || n != 2 {
		t.Fatalf("removed %d, err %v; want the MUP downlink and uplink", n, err)
	}
	if len(m.uplinks) != 0 || m.v4[bpf.HeadendID{Prefix: "10.2.0.1/32"}] != "" {
		t.Errorf("MUP entries left: uplinks %v v4 %v", m.uplinks, m.v4)
	}
	if m.v4[bpf.HeadendID{Prefix: "10.0.0.0/24"}] != vpn || m.v6[bpf.HeadendID{VRF: 9, Prefix: "2001:db8::/64"}] != vpn {
		t.Error("a VPN trigger was removed")
	}
	if m.v4[bpf.HeadendID{Prefix: "192.0.2.1/32"}] == "" {
		t.Error("the MUP gate was removed")
	}
}

// What the sweep could not remove stays recorded, a tracked pass is asked
// for, and that pass removes it: the trigger first, then the earlier run's
// groups it kept. Until then the trigger forwarded over its group.
func TestGracefulRestart_TrackedPassRetriesWhatTheSweepLeft(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	asked := 0
	a.SetTrackedRetry(func() { asked++ })
	fh.deleteErr = errors.New("map busy")
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("sweep reported no error although no trigger could be removed")
	}
	if asked != 1 {
		t.Fatalf("tracked pass asked for %d times after the sweep left entries, want 1", asked)
	}

	err := a.ReconcileTracked()
	var tw *TrackedWriteError
	if !errors.As(err, &tw) || tw.VPN == 0 {
		t.Fatalf("tracked pass while the triggers still resist = %v, want a VPN failure counted", err)
	}

	fh.deleteErr = nil
	fh.removals = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass = %v, want the leftovers removed", err)
	}
	for _, p := range []string{"10.0.0.0/24", "10.9.0.0/24"} {
		if _, ok := fh.v4owners[p]; ok {
			t.Errorf("trigger %s of the earlier run is still in place", p)
		}
	}
	for _, id := range []uint32{3, 7} {
		if _, ok := fh.ecmpGroups[id]; ok {
			t.Errorf("group %d of the earlier run is still in place", id)
		}
	}
	if len(fh.removals) != 4 || !strings.HasPrefix(fh.removals[0], "trigger ") || !strings.HasPrefix(fh.removals[1], "trigger ") {
		t.Errorf("removals = %v, want the two triggers, then the two groups", fh.removals)
	}
	if fh.v4owners["10.5.0.0/24"] != bpf.OwnerRPC {
		t.Error("the retry touched an operator entry")
	}
	if _, ok := fh.ecmpGroups[9]; !ok {
		t.Error("the retry removed another owner's group")
	}

	fh.removals = nil
	if err := a.ReconcileTracked(); err != nil || len(fh.removals) != 0 {
		t.Errorf("tracked pass after the leftovers went = %v, removals %v; want nothing to do", err, fh.removals)
	}
}

// A trigger that a route wrote again after the sweep failed to remove it is
// this run's: the retry leaves it in place and removes the earlier groups.
func TestGracefulRestart_RetryKeepsATriggerWrittenAgain(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	fh.deleteErr = errors.New("map busy")
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("sweep reported no error although no trigger could be removed")
	}
	fh.deleteErr = nil
	a.Apply(vpnRoute("10.9.0.0/24", "fd00:2:2:a::"))
	if _, ok := a.retained.triggers[vpnDestKey{vrf: 0, family: bgp.FamilyVPNv4, prefix: "10.9.0.0/24"}]; ok {
		t.Error("the earlier trigger is still recorded after this run wrote it")
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass = %v", err)
	}
	trigger := fh.v4created["10.9.0.0/24"]
	if trigger == nil || trigger.GroupId <= 9 {
		t.Fatalf("trigger written again = %+v, want it kept over this run's group", trigger)
	}
	if _, ok := fh.ecmpGroups[trigger.GroupId]; !ok {
		t.Error("the retry removed this run's group")
	}
	if _, ok := fh.v4owners["10.0.0.0/24"]; ok {
		t.Error("the earlier run's trigger no route wrote again is still in place")
	}
	for _, id := range []uint32{3, 7} {
		if _, ok := fh.ecmpGroups[id]; ok {
			t.Errorf("group %d of the earlier run is still in place", id)
		}
	}
}

// A prefix delivered again whose new group could not be written keeps the
// earlier run's trigger. Withdrawn while that trigger still resists removal,
// the trigger is not this run's: the retry keeps the earlier groups while it
// stays, and removes both once it can.
func TestGracefulRestart_RetryKeepsGroupsOfAWithdrawnPrefixTrigger(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	a.Apply(vpnRoute("10.9.0.0/24", "fd00:2:2:a::"))
	fh.deleteErr = errors.New("map busy")
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("sweep reported no error although the trigger could not be removed")
	}
	fh.putEcmpErr = errors.New("ecmp_group_map full")
	a.Apply(vpnRoute("10.0.0.0/24", "fd00:2:2:b::"))
	withdraw := vpnRoute("10.0.0.0/24", "")
	withdraw.IsWithdraw = true
	a.Apply(withdraw)
	fh.putEcmpErr = nil

	if err := a.ReconcileTracked(); err == nil {
		t.Fatal("tracked pass reported no error although the trigger still resists removal")
	}
	if fh.v4owners["10.0.0.0/24"] == "" {
		t.Fatal("the earlier run's trigger went although its removal failed")
	}
	for _, id := range []uint32{3, 7} {
		if _, ok := fh.ecmpGroups[id]; !ok {
			t.Errorf("group %d removed while the earlier run's trigger may still name it", id)
		}
	}

	fh.deleteErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass = %v, want the trigger and the groups removed", err)
	}
	if fh.v4owners["10.0.0.0/24"] != "" {
		t.Error("the earlier run's trigger is still in place")
	}
	for _, id := range []uint32{3, 7} {
		if _, ok := fh.ecmpGroups[id]; ok {
			t.Errorf("group %d of the earlier run is still in place", id)
		}
	}
}

// A trigger the sweep could not remove that another owner holds by now is
// not the earlier run's: the retry leaves it, stops retrying it, and removes
// the earlier groups.
func TestGracefulRestart_RetryLeavesATriggerAnotherOwnerHolds(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	fh.deleteErr = errors.New("map busy")
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("sweep reported no error although no trigger could be removed")
	}
	fh.deleteErr = nil
	fh.v4owners["10.0.0.0/24"] = bpf.OwnerRPC

	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass = %v, want the entry of another owner left alone without a failure", err)
	}
	if fh.v4owners["10.0.0.0/24"] != bpf.OwnerRPC {
		t.Error("the retry touched the entry another owner holds")
	}
	for _, id := range []uint32{3, 7} {
		if _, ok := fh.ecmpGroups[id]; ok {
			t.Errorf("group %d of the earlier run is still in place", id)
		}
	}
}

// After a graceful restart the earlier run's groups can take the room a
// delivered prefix's new group needs. The sweep removes them, and so asks
// for the tracked pass at once: the prefix's trigger otherwise forwards over
// its own fallback segments until something else runs the pass.
func TestGracefulRestart_SweepAsksForTheWaitingWrite(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	asked := 0
	a.SetCapacityRetry(countTrackedOnly(t, &asked))
	// Delivered again, so the sweep removes no trigger: only the groups
	// it removes make the room.
	a.Apply(vpnRoute("10.9.0.0/24", "fd00:2:2:b::"))
	fh.putEcmpErr = errors.New("ecmp_group_map full")
	a.Apply(vpnRoute("10.0.0.0/24", "fd00:2:2:a::"))
	fh.putEcmpErr = nil

	if _, err := a.SweepRetained(); err != nil {
		t.Fatalf("SweepRetained = %v", err)
	}
	if asked != 1 {
		t.Fatalf("capacity retry asked for %d times after the sweep freed groups, want 1", asked)
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	trigger := fh.v4created["10.0.0.0/24"]
	if trigger == nil || trigger.GroupId <= 9 {
		t.Fatalf("trigger after the tracked pass = %+v, want it over this run's group", trigger)
	}
	if _, ok := fh.ecmpGroups[trigger.GroupId]; !ok {
		t.Error("the delivered prefix's group was not written")
	}
}

// A prefix delivered again whose new group could not be written keeps the
// earlier run's trigger. When it is withdrawn and that trigger resists
// removal, the earlier groups stay while it does, even once every trigger the
// sweep itself removes is gone.
func TestGracefulRestart_RetryKeepsGroupsWhileAnUnwrittenPrefixTriggerStays(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	fh.putEcmpErr = errors.New("ecmp_group_map full")
	a.Apply(vpnRoute("10.0.0.0/24", "fd00:2:2:a::"))
	fh.putEcmpErr = nil
	fh.failDelete = map[string]bool{"10.9.0.0/24": true}
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("sweep reported no error although a trigger could not be removed")
	}

	fh.failDelete = map[string]bool{"10.0.0.0/24": true}
	withdraw := vpnRoute("10.0.0.0/24", "")
	withdraw.IsWithdraw = true
	a.Apply(withdraw)
	_ = a.ReconcileTracked()
	if fh.v4owners["10.9.0.0/24"] != "" {
		t.Fatal("the trigger no route wrote again was not removed")
	}
	for _, id := range []uint32{3, 7} {
		if _, ok := fh.ecmpGroups[id]; !ok {
			t.Errorf("group %d removed while the withdrawn prefix's earlier trigger stays", id)
		}
	}

	fh.failDelete = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass = %v", err)
	}
	for _, id := range []uint32{3, 7} {
		if _, ok := fh.ecmpGroups[id]; ok {
			t.Errorf("group %d of the earlier run is still in place", id)
		}
	}
}

// Removing the earlier run's trigger of a prefix withdrawn before the sweep
// makes room like removing one this run wrote, and the sweep does not count
// it again.
func TestGracefulRestart_RemovingAnEarlierTriggerAsksForTheWaitingWrite(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	asked := 0
	a.SetCapacityRetry(countTrackedOnly(t, &asked))
	fh.putEcmpErr = errors.New("ecmp_group_map full")
	a.Apply(vpnRoute("10.0.0.0/24", "fd00:2:2:a::"))
	a.Apply(vpnRoute("10.7.0.0/24", "fd00:2:2:a::"))
	fh.putEcmpErr = nil
	withdraw := vpnRoute("10.0.0.0/24", "")
	withdraw.IsWithdraw = true
	a.Apply(withdraw)
	if asked != 1 {
		t.Fatalf("capacity retry asked for %d times after the earlier trigger was removed, want 1", asked)
	}
	got, err := a.SweepRetained()
	if err != nil || got.Triggers != 1 {
		t.Errorf("sweep = %+v, %v; want only the trigger of 10.9.0.0/24 counted", got, err)
	}
}

// A removal of the earlier run's trigger that fails may have removed the
// entry before it failed, so it asks for the pass for a write that waits for
// room, as one of a trigger this run wrote does.
func TestGracefulRestart_FailedRemovalOfAnEarlierTriggerAsksForTheWaitingWrite(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	asked := 0
	a.SetCapacityRetry(countTrackedOnly(t, &asked))
	fh.putEcmpErr = errors.New("ecmp_group_map full")
	a.Apply(vpnRoute("10.0.0.0/24", "fd00:2:2:a::"))
	a.Apply(vpnRoute("10.7.0.0/24", "fd00:2:2:a::"))
	fh.putEcmpErr = nil
	fh.failDelete = map[string]bool{"10.0.0.0/24": true}
	withdraw := vpnRoute("10.0.0.0/24", "")
	withdraw.IsWithdraw = true
	a.Apply(withdraw)
	if asked != 1 {
		t.Errorf("capacity retry asked for %d times after the earlier trigger's removal failed, want 1", asked)
	}
}

// A group of the earlier run that could not be removed stays recorded, and
// the tracked pass removes it.
func TestGracefulRestart_TrackedPassRetriesAGroupTheSweepLeft(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	fh.delEcmpErr = errors.New("map busy")
	got, err := a.SweepRetained()
	if err == nil || got.Triggers != 2 || got.Groups != 0 {
		t.Fatalf("sweep = %+v, %v; want both triggers removed and the groups failing", got, err)
	}
	fh.delEcmpErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("tracked pass = %v", err)
	}
	for _, id := range []uint32{3, 7} {
		if _, ok := fh.ecmpGroups[id]; ok {
			t.Errorf("group %d of the earlier run is still in place", id)
		}
	}
}

// An earlier trigger that another owner took over while its prefix retires
// is not the earlier run's any more, and no retirement removes it: it holds
// the earlier groups back no longer.
func TestGracefulRestart_RetiringTriggerOfAnotherOwnerHoldsNothing(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	fh.failDelete = map[string]bool{"10.0.0.0/24": true, "10.9.0.0/24": true}
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("sweep reported no error although no trigger could be removed")
	}
	fh.failDelete = nil
	fh.v4owners["10.0.0.0/24"] = bpf.OwnerRPC
	a.Apply(vpnRoute("10.0.0.0/24", "fd00:2:2:a::"))
	withdraw := vpnRoute("10.0.0.0/24", "")
	withdraw.IsWithdraw = true
	a.Apply(withdraw)

	_ = a.ReconcileTracked()
	for _, id := range []uint32{3, 7} {
		if _, ok := fh.ecmpGroups[id]; ok {
			t.Errorf("group %d of the earlier run is held back by a trigger another owner holds", id)
		}
	}
	if fh.v4owners["10.0.0.0/24"] != bpf.OwnerRPC {
		t.Error("the entry another owner holds was touched")
	}
}

// When a retirement removes the last earlier trigger the sweep waited for,
// the tracked pass is asked for and removes the earlier groups, and the
// retained state goes with them.
func TestGracefulRestart_RetirementOfTheLastEarlierTriggerAsksForThePass(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	asked := 0
	a.SetTrackedRetry(func() { asked++ })
	fh.putEcmpErr = errors.New("ecmp_group_map full")
	a.Apply(vpnRoute("10.0.0.0/24", "fd00:2:2:a::"))
	fh.putEcmpErr = nil
	fh.failDelete = map[string]bool{"10.0.0.0/24": true}
	withdraw := vpnRoute("10.0.0.0/24", "")
	withdraw.IsWithdraw = true
	a.Apply(withdraw)
	if _, err := a.SweepRetained(); err != nil {
		t.Fatalf("SweepRetained = %v", err)
	}
	if _, ok := fh.ecmpGroups[3]; !ok {
		t.Fatal("the earlier groups went while the withdrawn prefix's trigger stays")
	}

	fh.failDelete = nil
	asked = 0
	a.Apply(withdraw) // the next withdraw retries the removal
	if fh.v4owners["10.0.0.0/24"] != "" {
		t.Fatal("the retirement did not remove the trigger")
	}
	if asked == 0 {
		t.Fatal("no tracked pass asked for although the earlier groups wait for one")
	}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	for _, id := range []uint32{3, 7} {
		if _, ok := fh.ecmpGroups[id]; ok {
			t.Errorf("group %d of the earlier run is still in place", id)
		}
	}
	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	if a.retained != nil {
		t.Error("the retained state outlived the last entry")
	}
}

// The sweep can leave an earlier trigger naming a group it removed: the
// prefix was delivered again, but its write still fails. A restart at that
// point must not give the group's id to another prefix, whose segments the
// trigger would then forward over.
func TestGracefulRestart_IDOfARemovedGroupATriggerNamesIsNotReused(t *testing.T) {
	fh := earlierRun()
	delete(fh.ecmpGroups, 9) // no other group holds the ids up
	delete(fh.ecmpOwners, 9)
	restart := func() *Applier {
		return NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	}
	a := restart()
	fh.putEcmpErr = errors.New("ecmp_group_map full")
	a.Apply(vpnRoute("10.0.0.0/24", "fd00:2:2:a::"))
	fh.putEcmpErr = nil
	if _, err := a.SweepRetained(); err != nil {
		t.Fatalf("SweepRetained = %v", err)
	}
	waiting := fh.v4created["10.0.0.0/24"].GroupId
	if len(fh.ecmpGroups[waiting]) != 0 {
		t.Fatalf("group %d is still in place; the scenario needs it gone", waiting)
	}

	a = restart()
	for _, p := range []string{"10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24", "10.4.0.0/24"} {
		a.Apply(vpnRoute(p, "fd00:2:2:b::"))
		if got := fh.v4created[p].GroupId; got == waiting {
			t.Fatalf("%s was given group id %d, which the trigger of 10.0.0.0/24 still names", p, got)
		}
	}
}

// The data plane resolves a trigger's group by its id alone, so the id stays
// taken whoever owns the trigger, and without graceful restart too.
func TestNewGroupAvoidsAnIDAnyTriggerNames(t *testing.T) {
	for name, opts := range map[string][]Option{"graceful restart": {WithGracefulRestart()}, "plain": nil} {
		for _, owner := range []bpf.OwnerTag{"", bpf.OwnerBGPVPN(65001, "")} {
			t.Run(name+" "+string(owner), func(t *testing.T) {
				fh := &restartHeadend{fakeHeadend: newFakeHeadend()}
				// The groups are gone; the triggers of both families name them.
				fh.v4created["10.0.0.0/24"] = &bpf.HeadendEntry{GroupId: 1}
				fh.v6created["2001:db8::/64"] = &bpf.HeadendEntry{GroupId: 2}
				if owner != "" {
					fh.v4owners["10.0.0.0/24"] = owner
					fh.v6owners["2001:db8::/64"] = owner
				}
				a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), opts...)
				a.Apply(vpnRoute("10.1.0.0/24", "fd00:2:2:b::"))
				if id := fh.v4created["10.1.0.0/24"].GroupId; id <= 2 {
					t.Errorf("new group has id %d, which a trigger left in place names", id)
				}
			})
		}
	}
}

// A trigger left in place may name an id in the EVPN segment groups' range
// too, so the segment group allocator also starts above it.
func TestNewSegmentGroupAvoidsAnIDAnyTriggerNames(t *testing.T) {
	fh := &restartHeadend{fakeHeadend: newFakeHeadend()}
	fh.v4created["10.0.0.0/24"] = &bpf.HeadendEntry{GroupId: esGroupIDBase + 1} // the group is gone
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	for range 3 {
		id, err := a.evpn.allocESGroupID()
		if err != nil {
			t.Fatalf("allocESGroupID: %v", err)
		}
		if id <= esGroupIDBase+1 {
			t.Fatalf("new segment group has id %#x, at or below the id %#x the trigger left in place names", id, esGroupIDBase+1)
		}
	}
}

// A trigger the sweep could not remove that another owner holds by now is
// dropped from the record also while this run has paths for its prefix.
func TestGracefulRestart_TriggerOfAnotherOwnerIsForgottenWhileThePrefixHasPaths(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	fh.v4owners["10.0.0.0/24"] = bpf.OwnerRPC
	a.Apply(vpnRoute("10.0.0.0/24", "fd00:2:2:a::"))
	if _, err := a.SweepRetained(); err != nil {
		t.Fatalf("SweepRetained = %v", err)
	}
	a.vpnMu.Lock()
	defer a.vpnMu.Unlock()
	if a.retained != nil {
		t.Errorf("retained triggers = %v, want none: another owner holds the entry", a.retained.triggers)
	}
}

// A removal of an earlier trigger that keeps failing asks for the pass for a
// write that waits for room once, whether the sweep or the retirement of a
// prefix delivered again after the sweep makes the attempt.
func TestGracefulRestart_EarlierTriggerThatKeepsFailingAsksOnce(t *testing.T) {
	fh := earlierRun()
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	asked := 0
	a.SetCapacityRetry(countTrackedOnly(t, &asked))
	fh.putEcmpErr = errors.New("ecmp_group_map full")
	a.Apply(vpnRoute("10.7.0.0/24", "fd00:2:2:a::")) // waits for room
	// Both fail, so no removal that succeeds asks for the pass.
	fh.failDelete = map[string]bool{"10.0.0.0/24": true, "10.9.0.0/24": true}
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("SweepRetained succeeded although an earlier trigger stays")
	}
	if asked != 1 {
		t.Fatalf("capacity retry asked for %d times after the sweep failed to remove the trigger, want 1", asked)
	}
	a.Apply(vpnRoute("10.9.0.0/24", "fd00:2:2:b::")) // its group write fails too
	withdraw := vpnRoute("10.9.0.0/24", "")
	withdraw.IsWithdraw = true
	a.Apply(withdraw)
	if asked != 1 {
		t.Errorf("capacity retry asked for %d times after the retirement failed to remove the same trigger, want 1", asked)
	}
}

// A group delete the tracked pass retries for the earlier run, and that keeps
// failing, is left to the pass's own retry: asking for another pass for it
// would run pass after pass.
func TestGracefulRestart_TrackedPassAsksForNothingForAGroupItFailsToRemove(t *testing.T) {
	fh := earlierRun()
	// No earlier trigger, whose removal would ask for the pass itself.
	for _, p := range []string{"10.0.0.0/24", "10.9.0.0/24"} {
		delete(fh.v4owners, p)
		delete(fh.v4created, p)
	}
	a := NewApplier(fh, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	asked := 0
	a.SetCapacityRetry(countTrackedOnly(t, &asked))
	fh.putEcmpErr = errors.New("ecmp_group_map full")
	a.Apply(vpnRoute("10.7.0.0/24", "fd00:2:2:a::")) // waits for room
	fh.delEcmpErr = errors.New("delete ecmp_path_map[3,0]: busy")
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("SweepRetained succeeded although the earlier groups stay")
	}
	if asked != 1 {
		t.Fatalf("capacity retry asked for %d times after the sweep failed to remove the groups, want 1", asked)
	}
	for range 3 {
		if err := a.ReconcileTracked(); err == nil {
			t.Fatal("ReconcileTracked succeeded although the earlier groups stay")
		}
	}
	if asked != 1 {
		t.Errorf("capacity retry asked for %d times after tracked passes that failed to remove the groups, want 1", asked)
	}
}
