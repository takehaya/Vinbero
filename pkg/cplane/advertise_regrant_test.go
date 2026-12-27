package cplane

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"go.uber.org/zap"
	"google.golang.org/protobuf/proto"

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

type blockedUnicast struct {
	*fakeAdvertiser
	started, resume chan struct{}
}

func (b *blockedUnicast) AdvertiseUnicast(ctx context.Context, r bgp.UnicastRoute) error {
	close(b.started)
	<-b.resume
	return b.fakeAdvertiser.AdvertiseUnicast(ctx, r)
}

func TestAdvertiseLocatorRemovalDuringOrigin(t *testing.T) {
	ops, set, bindings := advertiseOps(t, NewLeases())
	locs := testLocators()
	scope := narrowScope(t)
	scope.Locators = []string{"main", "second"}
	ops.guard = NewGuard(scope, locs, bindings)
	const key = "fd00:2::7/128"
	speaker := &blockedUnicast{&fakeAdvertiser{failWithdraw: key}, make(chan struct{}), make(chan struct{})}
	set.adv = speaker
	m := &Manager{logger: zap.NewNop(), localSIDs: &LocalSIDSet{}, advertise: set, locatorInfo: locs, plugins: map[string]*plugin{"a": {name: "a", ops: ops, reg: Registration{Name: "a", Scope: scope}}}}
	route := &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: key, NextHop: "2001:db8::1"}
	gen, err := ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE))
	if err != nil {
		t.Fatal(err)
	}
	data, err := proto.Marshal(&v1.PluginApplyChunk{AdvertisedRoutes: []*v1.PluginAdvertisedRoute{route}})
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.ApplyPut(gen, data); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- ops.ApplyCommit(gen) }()
	select {
	case <-speaker.started:
	case err := <-done:
		t.Fatalf("did not originate: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("did not reach speaker")
	}
	overlap := Scope{AdvertisePrefixes: []string{"fd00:2::/64"}}
	remove := func() error {
		delete(locs.byName, "second")
		// Registration must wait until reconciliation sees the first send.
		if m.registerMu.TryLock() {
			if err := m.checkGrantsExclusive("other", overlap); !errors.Is(err, ErrGrantHeld) {
				t.Errorf("concurrent grant accepted: %v", err)
			}
			m.registerMu.Unlock()
		}
		close(speaker.resume)
		m.ReconcileLocator(t.Context(), "second")
		return nil
	}
	if err := m.WithLocatorRemoval(remove); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := m.checkGrantsExclusive("other", overlap); !errors.Is(err, ErrGrantHeld) {
		t.Errorf("grant accepted after failed withdrawal: %v", err)
	}
}

func TestAdvertiseNestedLocator(t *testing.T) {
	ops, set, bindings := advertiseOps(t, NewLeases())
	locs := testLocators()
	ops.guard = NewGuard(Scope{Locators: []string{"main", "child"}}, locs, bindings)
	route := &v1.PluginAdvertisedRoute{Family: string(bgp.FamilyIPv6Unicast), Prefix: "fd00:1::/48", NextHop: "2001:db8::1"}
	if err := declareAdvertise(t, ops, route); err != nil || set.LiveCount(ownerA) != 1 {
		t.Fatalf("advertise parent: %v", err)
	}
	m := Manager{advertise: set, locatorInfo: locs, localSIDs: ops.localSIDs}
	add := func() error {
		return m.WithLocator(netip.MustParsePrefix("fd00:1:0:1::/64"), func() error { return nil })
	}
	if err := add(); err != nil {
		t.Fatalf("parent still registered: %v", err)
	}
	delete(locs.byName, "main")
	if err := add(); !errors.Is(err, ErrGrantHeld) {
		t.Fatalf("orphaned route should reserve its prefix: %v", err)
	}
}
