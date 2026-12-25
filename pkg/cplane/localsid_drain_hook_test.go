package cplane

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// hookSeen is one change hook call and what DecapSID answered for
// tenant-a while it ran.
type hookSeen struct {
	vrf     string
	tenantA netip.Addr
}

// recordHooks records every change hook call of f's set; fail makes a call
// for that VRF fail while it returns true.
func recordHooks(f *handoverFixture, fail func(vrf string) bool) *[]hookSeen {
	var seen []hookSeen
	f.set.SetChangeHook(func(vrf string, _ []uint16) error {
		sid, _, _ := f.set.DecapSID(ownerA, "tenant-a")
		seen = append(seen, hookSeen{vrf: vrf, tenantA: sid})
		if fail != nil && fail(vrf) {
			return errors.New("withdrawal failed")
		}
		return nil
	})
	return &seen
}

func hookedVRFs(seen []hookSeen) []string {
	var out []string
	for _, h := range seen {
		out = append(out, h.vrf)
	}
	return out
}

// strandedMoveToTenantB moves self from tenant-a to tenant-b and leaves the
// new SID's install stranded, so the old SID stays held and answers
// tenant-a.
func strandedMoveToTenantB(t *testing.T, f *handoverFixture) (before AllocatedSID, moved LocalSID) {
	t.Helper()
	before = f.apply([]LocalSID{decapSelf("main", 33)})[0]
	moved = decapSelf("second", 33)
	moved.DecapVRF = "tenant-b"
	f.grants.putErr = errors.New("grant write failed")
	f.maps.delFailOn = "fd00:1:2:1::/128"
	if _, err := f.tryApply(moved); !errors.Is(err, errInstallEntryStranded) {
		t.Fatalf("stranded install: %v", err)
	}
	f.grants.putErr, f.maps.delFailOn = nil, ""
	if sid, _, ok := f.set.DecapSID(ownerA, "tenant-a"); !ok || sid != before.SID {
		t.Fatalf("DecapSID(tenant-a) = %s %v, want the held SID %s", sid, ok, before.SID)
	}
	return before, moved
}

// The retry that installs the name's SID settles the held drain, so
// DecapSID stops answering tenant-a: the hook runs for tenant-a too, after
// the drain stopped answering.
func TestSettlingAHeldDrainRunsItsVRFHook(t *testing.T) {
	f := newHandoverFixture(t)
	_, moved := strandedMoveToTenantB(t, f)
	seen := recordHooks(f, nil)
	f.apply([]LocalSID{moved})
	if _, _, ok := f.set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("DecapSID(tenant-a) still answers the settled drain")
	}
	i := slices.IndexFunc(*seen, func(h hookSeen) bool { return h.vrf == "tenant-a" })
	if i < 0 {
		t.Fatalf("hooks %v, want one for tenant-a", hookedVRFs(*seen))
	}
	if (*seen)[i].tenantA.IsValid() {
		t.Fatalf("the tenant-a hook ran while DecapSID still answered %s", (*seen)[i].tenantA)
	}
	if !slices.Contains(hookedVRFs(*seen), "tenant-b") {
		t.Fatalf("hooks %v, want one for tenant-b", hookedVRFs(*seen))
	}
}

// A held drain restored after a restart answers DecapSID again once it is
// adopted: the hook runs for its VRF then, not at the next unrelated change.
func TestAdoptingARestoredHeldDrainRunsItsVRFHook(t *testing.T) {
	f := newHandoverFixture(t)
	before, _ := strandedMoveToTenantB(t, f)
	f.restart()
	if _, _, ok := f.set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("a restored drain answers before it is adopted")
	}
	seen := recordHooks(f, nil)
	if failed, err := f.set.adoptRestoredDrains(ownerA); err != nil || failed != nil {
		t.Fatal(failed, err)
	}
	if got := *seen; len(got) != 1 || got[0].vrf != "tenant-a" || got[0].tenantA != before.SID {
		t.Fatalf("hooks %+v, want one for tenant-a answering %s", got, before.SID)
	}
}

// A hook that fails when a held drain settles is run again by the drain
// loop until it succeeds.
func TestAFailedHookForASettledDrainRunsAgain(t *testing.T) {
	f := newHandoverFixture(t)
	_, moved := strandedMoveToTenantB(t, f)
	failing := true
	seen := recordHooks(f, func(vrf string) bool { return failing && vrf == "tenant-a" })
	f.apply([]LocalSID{moved})
	if !slices.Contains(hookedVRFs(*seen), "tenant-a") {
		t.Fatalf("hooks %v, want one for tenant-a", hookedVRFs(*seen))
	}
	failing = false
	*seen = nil
	f.step()
	if !slices.Contains(hookedVRFs(*seen), "tenant-a") {
		t.Fatalf("drain step hooks %v, want tenant-a run again", hookedVRFs(*seen))
	}
	*seen = nil
	f.step()
	if slices.Contains(hookedVRFs(*seen), "tenant-a") {
		t.Fatalf("drain step hooks %v: tenant-a ran again after it succeeded", hookedVRFs(*seen))
	}
}

// A held drain whose name the plugin gives up settles without an install:
// the hook runs for its VRF.
func TestReleasingAHeldNameRunsItsVRFHook(t *testing.T) {
	f := newHandoverFixture(t)
	strandedMoveToTenantB(t, f)
	seen := recordHooks(f, nil)
	if err := f.set.SettleReleased(ownerA, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := f.set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("DecapSID(tenant-a) still answers the released drain")
	}
	if got := hookedVRFs(*seen); !slices.Equal(got, []string{"tenant-a"}) {
		t.Fatalf("hooks %v, want [tenant-a]", got)
	}
}

// A drain deadline read back from the inventory is never further away than
// a new drain's: one written while the clock ran years ahead ends a drain
// deadline from the restart, not years later.
func TestARestoredDrainDeadlineIsBounded(t *testing.T) {
	f := newHandoverFixture(t)
	setAt := f.clock
	f.clock = setAt.Add(5 * 365 * 24 * time.Hour)
	before := f.apply([]LocalSID{selfDecl("main", 33, 0)})[0]
	f.apply([]LocalSID{selfDecl("second", 33, 0)})
	if got := time.Unix(f.records().Records[0].DrainDeadline, 0); !got.Equal(f.clock.Add(drainDeadline)) {
		t.Fatalf("stored deadline %s, want %s", got, f.clock.Add(drainDeadline))
	}

	f.clock = setAt
	f.restart()
	if d := f.set.drainsOf(ownerA)[0].drain; d.phase != drainDraining || !d.deadline.Equal(setAt.Add(drainDeadline)) {
		t.Fatalf("restored drain %+v, want draining until %s", d, setAt.Add(drainDeadline))
	}
	// Its plugin is not restored: only the deadline ends the drain.
	for _, at := range []time.Duration{drainDeadline, drainDeadline + drainGrace} {
		if err := f.set.DrainWithoutRoutes(ownerA, setAt.Add(at)); err != nil {
			t.Fatal(err)
		}
	}
	if f.set.OwnsSID(ownerA, before.SID) {
		t.Fatal("the restored drain outlived a new drain's deadline")
	}

	// A deadline the clock has not run past is kept as stored.
	g := newHandoverFixture(t)
	g.apply([]LocalSID{selfDecl("main", 33, 0)})
	g.apply([]LocalSID{selfDecl("second", 33, 0)})
	stored := g.records().Records[0].DrainDeadline
	g.clock = g.clock.Add(time.Minute)
	g.restart()
	if d := g.set.drainsOf(ownerA)[0].drain; d.deadline.Unix() != stored {
		t.Fatalf("restored deadline %s, want the stored %s", d.deadline, time.Unix(stored, 0))
	}
}
