package cplane

import (
	"errors"
	"net/netip"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestAdvertiseGrantTransition(t *testing.T) {
	old, set, b := advertiseOps(t, NewLeases())
	locs := testLocators()
	sc := narrowScope(t)
	sc.Locators = []string{"main", "second"}
	old.guard = NewGuard(sc, locs, b)
	const key = "fd00:2::7/128"
	route := &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: key, NextHop: "2001:db8::1"}
	if e := declareAdvertise(t, old, route); e != nil {
		t.Fatal(e)
	}
	if set.LiveCount(ownerA) != 1 {
		t.Fatal("no initial path")
	}
	delete(locs.byName, "second")
	set.adv.(*fakeAdvertiser).failWithdraw = key
	if _, err := old.ReconcileAdvertised(t.Context()); err == nil || set.LiveCount(ownerA) != 1 {
		t.Fatalf("wanted failed locator withdrawal, got %v", err)
	}
	m := Manager{unrestored: map[string]UnrestoredPlugin{}, advertise: set, locatorInfo: locs, localSIDs: &LocalSIDSet{}}
	p := netip.MustParsePrefix("fd00:2::/64")
	if err := m.checkGrantsExclusive("other", Scope{AdvertisePrefixes: []string{p.String()}}); !errors.Is(err, ErrGrantHeld) {
		t.Errorf("covering grant accepted before re-registration despite failed withdrawal: %v", err)
	}
	sc.Locators = []string{"main"}
	sc.AdvertisePrefixes = []string{key}
	if err := m.checkGrantsExclusive("a", sc); err != nil {
		t.Fatal(err)
	}
	succ := successorOps(t, old, NewGuard(sc, locs, b))
	takeOver(t, succ, old)
	if err := succ.Publish(); err != nil {
		t.Fatal(err)
	}
	if err := declareAdvertise(t, succ, route); err != nil {
		t.Fatal(err)
	}
	if set.LiveCount(ownerA) != 1 {
		t.Fatal("lost route")
	}
	if r := set.LiveRoutes(ownerA)[0]; r.locatorGrant != "" || len(set.adv.(*fakeAdvertiser).unicast) != 1 {
		t.Fatalf("expected one advertisement held by the explicit grant, got %+v", r)
	}
	sc.AdvertisePrefixes = nil
	last := successorOps(t, succ, NewGuard(sc, locs, b))
	if _, err := last.pruneOutOfScope(t.Context(), false, nil); err == nil || set.LiveCount(ownerA) != 1 {
		t.Fatalf("wanted failed narrowing, got %v", err)
	}
	m.recordUnrestoredWith(Registration{Name: "a", Scope: sc}, errors.New("failed narrowing"), headendSlotsRead{})

	if e := m.checkGrantsExclusive("other", Scope{AdvertisePrefixes: []string{p.String()}}); !errors.Is(e, ErrGrantHeld) {
		t.Errorf("another plugin allowed overlapping prefix while /128 still live: %v", e)
	}
	if e := m.WithLocator(p, func() error { return nil }); !errors.Is(e, ErrGrantHeld) {
		t.Errorf("allowed overlapping locator while /128 still live: %v", e)
	}
	set.adv.(*fakeAdvertiser).failWithdraw = ""
	if err := set.WithdrawOwner(t.Context(), ownerA); err != nil {
		t.Fatal(err)
	}
	if err := m.checkGrantsExclusive("other", Scope{AdvertisePrefixes: []string{p.String()}}); err != nil {
		t.Fatal(err)
	}
	if err := m.WithLocator(p, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
}
