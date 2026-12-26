package export

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// inventorySidOps is fakeSidOps with the sid_function_map an earlier run
// left: each SID's entry, owner and aux.
type inventorySidOps struct {
	*fakeSidOps
	entries map[string]*bpf.SidFunctionEntry
	owners  map[string]bpf.OwnerTag
	aux     map[uint32]*bpf.SidAuxEntry
}

func (f *inventorySidOps) ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error) {
	return f.entries, nil
}

func (f *inventorySidOps) GetSidFunctionOwner(p string) (bpf.OwnerTag, bool, error) {
	o, ok := f.owners[p]
	return o, ok, nil
}

func (f *inventorySidOps) GetSidAux(i uint32) (*bpf.SidAuxEntry, error) {
	a, ok := f.aux[i]
	if !ok {
		return nil, errors.New("no aux")
	}
	return a, nil
}

func (f *inventorySidOps) add(sid string, action uint8, ifindex uint32, owner bpf.OwnerTag) {
	idx := uint32(len(f.aux) + 1)
	f.entries[sid] = &bpf.SidFunctionEntry{Action: action, AuxIndex: uint16(idx)}
	f.owners[sid] = owner
	f.aux[idx] = bpf.NewSidAuxL3Vrf(ifindex)
}

// earlierRunSIDs replaces the exporter's SID ops with an inventory holding
// what an earlier run left in LOC1 (fd00:1:1::/48, functions from 0x10):
// the vrf1 (ifindex 10) End.DT4 and End.DT6, the End.DT4 of a VRF that is
// gone (ifindex 99), an operator's End.DT4 and a non-service End SID.
func earlierRunSIDs(e *Exporter, base *fakeSidOps) *inventorySidOps {
	inv := &inventorySidOps{fakeSidOps: base, entries: map[string]*bpf.SidFunctionEntry{},
		owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
	inv.add("fd00:1:1:10::/128", endpointActionDT4, 10, bpf.OwnerBuiltin)
	inv.add("fd00:1:1:11::/128", endpointActionDT6, 10, bpf.OwnerBuiltin)
	inv.add("fd00:1:1:12::/128", endpointActionDT4, 99, bpf.OwnerBuiltin)
	inv.add("fd00:1:1:13::/128", endpointActionDT4, 10, bpf.OwnerRPC)
	inv.add("fd00:1:1:14::/128", 1 /* End */, 0, bpf.OwnerBuiltin)
	e.sidOps = inv
	return inv
}

// A graceful restart hands each VRF the SIDs the earlier run installed for
// it, mints nothing, keeps the earlier SIDs from being allocated to anything
// else meanwhile, and the sweep removes the one no VRF took.
func TestRetainSIDsAdoptsServiceSIDs(t *testing.T) {
	e, adv, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	r := retainEarlierRun(e, inv)
	if len(r.kept) != 3 {
		t.Fatalf("RetainSIDs kept %d SIDs, want 3", len(r.kept))
	}
	e.SetRetainedSIDs(r)
	// Auto allocation starts at 0x10: the reservation must keep the earlier
	// run's functions away from anyone else.
	other, _, err := e.locators.AllocateSID("LOC1", nil)
	if err != nil {
		t.Fatalf("AllocateSID: %v", err)
	}
	if b := other.As16(); b[6] == 0 && b[7] >= 0x10 && b[7] <= 0x12 {
		t.Fatalf("allocation got an earlier run's SID %s", other)
	}

	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if len(inv.created) != 0 {
		t.Errorf("EnableVRF minted %v, want the earlier SIDs taken back", inv.created)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	e.OnRoute(testTable, netip.MustParsePrefix("2001:db8::/64"), true)
	sids := []string{}
	for _, r := range adv.advertised {
		sids = append(sids, r.SRv6SID)
	}
	slices.Sort(sids)
	if !slices.Equal(sids, []string{"fd00:1:1:10::", "fd00:1:1:11::"}) {
		t.Errorf("advertised SIDs %v, want the earlier run's fd00:1:1:10:: and fd00:1:1:11::", sids)
	}

	if n := r.Sweep(); n != 1 {
		t.Fatalf("Sweep removed %d, want 1", n)
	}
	if !slices.Equal(inv.deleted, []string{"fd00:1:1:12::/128"}) {
		t.Errorf("deleted %v, want only the gone VRF's SID", inv.deleted)
	}
	fn := uint32(0x12)
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err != nil {
		t.Errorf("the swept SID's function was not released: %v", err)
	}
	if n := r.Sweep(); n != 0 {
		t.Errorf("second sweep removed %d", n)
	}
}

// A SID whose locator is gone cannot be taken back, but it is still swept:
// left in place it would decap into its old VRF device for good.
func TestRetainSIDsSweepsUnreservable(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	inv.add("fd00:9:9:10::/128", endpointActionDT4, 10, bpf.OwnerBuiltin) // no locator
	r := retainEarlierRun(e, inv)
	if len(r.orphans) != 1 {
		t.Fatalf("orphans = %v, want the SID outside every locator", r.orphans)
	}
	r.Sweep()
	if !slices.Contains(inv.deleted, "fd00:9:9:10::/128") {
		t.Errorf("deleted %v, want the unreservable SID among them", inv.deleted)
	}
}

// An enable that fails after taking an earlier SID gives it back rather than
// removing it; the sweep then removes it.
func TestRetainSIDsRollbackGivesBack(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	delete(inv.entries, "fd00:1:1:11::/128") // no earlier End.DT6: EnableVRF mints one
	r := retainEarlierRun(e, inv)
	e.SetRetainedSIDs(r)
	base.failOnCall = 1 // the End.DT6 install fails
	if _, err := e.EnableVRF(testBinding()); err == nil {
		t.Fatal("EnableVRF succeeded although the End.DT6 install failed")
	}
	if len(inv.deleted) != 0 {
		t.Fatalf("the rollback removed %v, want the earlier End.DT4 kept", inv.deleted)
	}
	if _, ok := r.kept[netip.MustParseAddr("fd00:1:1:10::")]; !ok {
		t.Errorf("the earlier End.DT4 is not kept again after the rollback: %v", r.kept)
	}
}

// A start that fails under a graceful restart withdraws nothing and removes
// no SID: the earlier run's routes are still held by the peers.
func TestUnwindUnderGracefulRestartKeepsRoutes(t *testing.T) {
	e, adv, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	e.SetRetainedSIDs(retainEarlierRun(e, inv))
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	e.unwind([]string{"vrf1"})
	if len(adv.withdrawn) != 0 || len(inv.deleted) != 0 {
		t.Errorf("unwind withdrew %v and removed %v, want nothing", adv.withdrawn, inv.deleted)
	}
	if len(e.vrfs) != 0 {
		t.Errorf("unwind kept VRF state %v", e.vrfs)
	}
}

// Without retained SIDs the exporter mints its SIDs, as it always has.
func TestEnableVRFWithoutRetainMints(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if len(inv.created) != 2 {
		t.Errorf("EnableVRF installed %v, want two new SIDs", inv.created)
	}
}

// Detach leaves the routes and SIDs in place; Stop withdraws and removes
// them, as before.
func TestDetachKeepsRoutesAndSIDs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		stop     func(*Exporter)
		withdraw bool
	}{
		{"detach", (*Exporter).Detach, false},
		{"stop", (*Exporter).Stop, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, adv, sid := newTestExporter(t)
			if _, err := e.EnableVRF(testBinding()); err != nil {
				t.Fatalf("EnableVRF: %v", err)
			}
			e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
			tc.stop(e)
			if got := len(adv.withdrawn) > 0; got != tc.withdraw {
				t.Errorf("withdrawn %v, want withdraw=%v", adv.withdrawn, tc.withdraw)
			}
			if got := len(sid.deleted) > 0; got != tc.withdraw {
				t.Errorf("SIDs deleted %v, want deletion=%v", sid.deleted, tc.withdraw)
			}
		})
	}
}

// Disabling a VRF that took an earlier SID before the sweep hands the SID
// back: it is neither removed nor released, so another VRF cannot mint it,
// and the sweep removes it.
func TestDisableVRFBeforeSweepGivesSIDsBack(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	r := retainEarlierRun(e, inv)
	e.SetRetainedSIDs(r)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.DisableVRF("vrf1")
	if len(inv.deleted) != 0 {
		t.Fatalf("DisableVRF removed %v before the sweep", inv.deleted)
	}
	fn := uint32(0x10)
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err == nil {
		t.Fatal("the given-back SID's function was released")
	}
	r.Sweep()
	for _, sid := range []string{"fd00:1:1:10::/128", "fd00:1:1:11::/128"} {
		if !slices.Contains(inv.deleted, sid) {
			t.Errorf("the sweep did not remove %s (deleted %v)", sid, inv.deleted)
		}
	}
}

// An unreservable SID that was allocated again since (its locator came back)
// belongs to its new holder: the sweep leaves it.
func TestRetainSIDsSweepSkipsAReallocatedOrphan(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	inv.add("fd00:9:9:10::/128", endpointActionDT4, 10, bpf.OwnerBuiltin)
	r := retainEarlierRun(e, inv)
	if err := e.locators.Add(&locator.Locator{
		Name: "LOC9", Prefix: netip.MustParsePrefix("fd00:9:9::/48"), BlockLen: 32, NodeLen: 16,
		FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic,
		FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatal(err)
	}
	if sid, _, err := e.locators.AllocateSID("LOC9", nil); err != nil || sid != netip.MustParseAddr("fd00:9:9:10::") {
		t.Fatalf("AllocateSID = %v, %v", sid, err)
	}
	r.Sweep()
	if slices.Contains(inv.deleted, "fd00:9:9:10::/128") {
		t.Error("the sweep removed a SID allocated again since")
	}
}

// A kept SID whose entry another VRF holds by the sweep (its locator was
// force-deleted and added again, and the function allocated anew) is that
// VRF's now: the sweep neither removes it nor frees its function.
func TestRetainSIDsSweepSkipsAKeptSIDRewritten(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	r := retainEarlierRun(e, inv)
	loc, ok := e.locators.Get("LOC1")
	if !ok {
		t.Fatal("no LOC1")
	}
	if err := e.locators.Delete("LOC1", true); err != nil {
		t.Fatal(err)
	}
	if err := e.locators.Add(&loc); err != nil {
		t.Fatal(err)
	}
	fn := uint32(0x12)
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err != nil {
		t.Fatalf("AllocateSID: %v", err)
	}
	inv.add("fd00:1:1:12::/128", endpointActionDT4, 20, bpf.OwnerBuiltin) // another VRF's now
	r.Sweep()
	if slices.Contains(inv.deleted, "fd00:1:1:12::/128") {
		t.Error("the sweep removed a SID another VRF holds")
	}
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err == nil {
		t.Error("the sweep freed the function another VRF holds")
	}
	// The entries the earlier run left unchanged are removed as before.
	if !slices.Contains(inv.deleted, "fd00:1:1:10::/128") {
		t.Errorf("deleted %v, want the unchanged earlier SIDs among them", inv.deleted)
	}
}

// A kept SID the sweep cannot read again is removed, as when the whole map
// cannot be read: left in place it would decap into its old VRF for good.
func TestRetainSIDsSweepRemovesWhatItCannotReadAgain(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	r := retainEarlierRun(e, inv)
	clear(inv.aux) // every aux read fails from now on
	if n := r.Sweep(); n != 3 {
		t.Errorf("Sweep removed %d, want the 3 kept SIDs", n)
	}
	if !slices.Contains(inv.deleted, "fd00:1:1:12::/128") {
		t.Errorf("deleted %v, want the gone VRF's SID among them", inv.deleted)
	}
}

// The restart sweep removes a retained SID no VRF took back, but keeps its
// function in use while another entry (a shorter prefix at the same
// address) is still installed there.
func TestRetainedSweepKeepsASharedFunction(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	inv.entries["fd00:1:1:12::/64"] = &bpf.SidFunctionEntry{Action: endpointActionDT4}
	inv.owners["fd00:1:1:12::/64"] = bpf.OwnerRPC
	r := retainEarlierRun(e, inv)
	MarkInstalledSIDs(inv, e.locators, e.logger)
	if n := r.Sweep(); n != 3 {
		t.Fatalf("Sweep removed %d, want the 3 earlier SIDs no VRF took back", n)
	}
	fn := uint32(0x12)
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err == nil {
		t.Fatal("the swept SID's function was released while fd00:1:1:12::/64 is still installed")
	}
	delete(inv.entries, "fd00:1:1:12::/64")
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err != nil {
		t.Errorf("the function is still in use after the last entry's delete: %v", err)
	}
}

// recreateLOC1 deletes LOC1 with force and creates it again with prefix,
// as an operator can before the sweep of a graceful restart.
func recreateLOC1(t *testing.T, locs *locator.Manager, prefix string) {
	t.Helper()
	loc, ok := locs.Get("LOC1")
	if !ok {
		t.Fatal("no LOC1")
	}
	if err := locs.Delete("LOC1", true); err != nil {
		t.Fatal(err)
	}
	loc.Prefix = netip.MustParsePrefix(prefix)
	if err := locs.Add(&loc); err != nil {
		t.Fatal(err)
	}
}

// A VRF disabled before the sweep gives its earlier SIDs back; if LOC1 is
// then deleted with force and created again with another prefix, enabling
// the VRF again must not take back SIDs of the earlier prefix, which are
// not SIDs of LOC1 any more: it mints new ones in the new prefix, and the
// sweep removes the earlier ones. A LOC1 created again with the same prefix
// takes the installed SIDs in again (AddLocatorAndClaim), and the VRF takes
// them back.
func TestRetainSIDsAdoptOnlyFromTheLocatorThatBindsThem(t *testing.T) {
	for _, tc := range []struct {
		name, prefix string
		claim, adopt bool
	}{
		{"another prefix", "fd00:2:2::/48", false, false},
		{"same prefix, taken in again", "fd00:1:1::/48", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, adv, base := newTestExporter(t)
			inv := earlierRunSIDs(e, base)
			r := retainEarlierRun(e, inv)
			e.SetRetainedSIDs(r)
			if _, err := e.EnableVRF(testBinding()); err != nil {
				t.Fatalf("EnableVRF: %v", err)
			}
			e.DisableVRF("vrf1")
			recreateLOC1(t, e.locators, tc.prefix)
			if tc.claim {
				for _, fn := range []uint32{0x10, 0x11, 0x12} {
					if _, _, err := e.locators.AllocateSID("LOC1", &fn); err != nil {
						t.Fatalf("take in %#x: %v", fn, err)
					}
				}
			}
			adv.advertised = nil
			if _, err := e.EnableVRF(testBinding()); err != nil {
				t.Fatalf("EnableVRF again: %v", err)
			}
			e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
			e.OnRoute(testTable, netip.MustParsePrefix("2001:db8::/64"), true)
			loc, _ := e.locators.Get("LOC1")
			if len(adv.advertised) != 2 {
				t.Fatalf("advertised %d routes, want 2", len(adv.advertised))
			}
			for _, a := range adv.advertised {
				sid := netip.MustParseAddr(a.SRv6SID)
				if !loc.Prefix.Contains(sid) {
					t.Errorf("advertised SID %s is outside LOC1 %s", sid, loc.Prefix)
				}
			}
			if got := len(inv.created) == 0; got != tc.adopt {
				t.Fatalf("took back the earlier SIDs = %v (minted %v), want %v", got, inv.created, tc.adopt)
			}
			r.Sweep()
			for _, sid := range []string{"fd00:1:1:10::/128", "fd00:1:1:11::/128"} {
				if got := slices.Contains(inv.deleted, sid); got == tc.adopt {
					t.Errorf("sweep removed %s = %v, want %v", sid, got, !tc.adopt)
				}
			}
		})
	}
}

func (f *inventorySidOps) DeleteSidFunction(prefix string, owner bpf.OwnerTag) error {
	if err := f.fakeSidOps.DeleteSidFunction(prefix, owner); err != nil {
		return err
	}
	delete(f.entries, prefix)
	delete(f.owners, prefix)
	return nil
}

func (f *inventorySidOps) SIDAtAddress(sid netip.Addr) (bool, bool, bool, error) {
	for prefix := range f.entries {
		if p, err := netip.ParsePrefix(prefix); err == nil && p.Masked().Addr() == sid {
			return true, false, false, nil
		}
	}
	return false, false, false, nil
}
