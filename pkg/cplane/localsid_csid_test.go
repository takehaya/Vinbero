package cplane

import (
	"context"
	"net/netip"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/locator"
)

func TestLocalSIDNextLayout(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		format locator.CSIDFormat
		suffix string
	}{
		{"fc00:1:2::/48", locator.CSIDFormatF3216, "/64"},
		{"fc00:1:2:3::/64", locator.CSIDFormatF4816, "/80"},
		{"fc00:1:2:3::/64", locator.CSIDFormatF3232, "/96"},
	} {
		t.Run(tc.format.Name, func(t *testing.T) {
			f := tc.format
			loc := locator.Locator{Name: "usid", Prefix: netip.MustParsePrefix(tc.prefix), BlockLen: f.BlockLen, NodeLen: f.NodeLen, FunctionLen: f.FunctionLen, Behavior: f.Behavior, FunctionAutoStart: 1, FunctionAutoEnd: 16}
			mgr := locator.NewManager()
			if err := mgr.Add(&loc); err != nil {
				t.Fatal(err)
			}
			ops := newFakeSIDOps()
			set := NewLocalSIDSet(mgr, ops, nil, nil)
			var base netip.Addr
			for _, next := range []bool{false, true, false} {
				want := LocalSID{Name: "svc", Slot: 33, Locator: "usid"}
				suffix := "/128"
				if next {
					want.CSIDFlavor = CSIDFlavorNext
					suffix = tc.suffix
				}
				got, _, err := set.Apply(ownerA, []LocalSID{want}, unlimited)
				if err != nil {
					t.Fatal(err)
				}
				if !base.IsValid() {
					base = got[0].SID
				}
				if entry := ops.entries[base.String()+suffix]; len(ops.entries) != 1 || entry == nil || entry.Action != 33 {
					t.Fatalf("dispatch entries %v, want %s%s", ops.entries, base, suffix)
				}
				if got[0].Structure != (bgp.SIDStructure{LocatorBlockLen: f.BlockLen, LocatorNodeLen: f.NodeLen, FunctionLen: f.FunctionLen}) || set.LiveSIDs(ownerA)[0].CSIDFlavor != want.CSIDFlavor {
					t.Fatalf("wrong layout: %+v", got)
				}
			}
		})
	}
}

func TestLocalSIDNextValidation(t *testing.T) {
	ops := newFakeSIDOps()
	set := NewLocalSIDSet(argumentTestLocators(t), ops, nil, nil)
	for _, bad := range []LocalSID{
		{Name: "classic", Locator: "main", Slot: 33, CSIDFlavor: CSIDFlavorNext},
		{Name: "argument", Locator: "usid", Slot: 33, CSIDFlavor: CSIDFlavorNext, ArgumentLen: 1},
		{Name: "unknown", Locator: "usid", Slot: 33, CSIDFlavor: 2},
	} {
		if _, _, err := set.Apply(ownerA, []LocalSID{bad}, unlimited); err == nil {
			t.Fatalf("accepted %+v", bad)
		}
	}
	if ops.installs != 0 {
		t.Fatal("installed invalid SID")
	}
	if _, err := DecodeLocalSID(&v1.PluginLocalSid{Name: "bad", Slot: 33, Locator: "usid", CsidFlavor: 257}); err == nil {
		t.Fatal("truncated unknown flavor")
	}
}

func TestLocalSIDNextRestartAndHandover(t *testing.T) {
	store, ops := newTestStore(t), newFakeSIDOps()
	set := persistentSet(t, store, argumentTestLocators(t), ops, nil, nil)
	want := LocalSID{Name: "svc", Slot: 33, Locator: "usid", CSIDFlavor: CSIDFlavorNext}
	apply := func() netip.Addr {
		t.Helper()
		got, _, err := set.Apply(ownerA, []LocalSID{want}, unlimited)
		if err != nil {
			t.Fatal(err)
		}
		return got[0].SID
	}
	sid := apply()
	set = persistentSet(t, reopenInventory(t, store), argumentTestLocators(t), ops, nil, nil)
	if err := set.sweepLeftovers(ownerA); err != nil {
		t.Fatal(err)
	}
	if ops.entries[sid.String()+"/64"] == nil || apply() != sid || set.LiveSIDs(ownerA)[0].CSIDFlavor != CSIDFlavorNext {
		t.Fatal("lost NEXT across restart")
	}
	want.CSIDFlavor = 0
	newSID := apply()
	if newSID == sid || ops.entries[sid.String()+"/64"] == nil || ops.entries[newSID.String()+"/128"] == nil {
		t.Fatalf("handover entries: %v", ops.entries)
	}
	if _, flavor, ok := set.sidLayout(ownerA, sid); !ok || flavor != CSIDFlavorNext {
		t.Fatal("lost flavor while draining")
	}
}

func TestLocalSIDNextAdvertisement(t *testing.T) {
	set := NewLocalSIDSet(argumentTestLocators(t), newFakeSIDOps(), nil, nil)
	got, _, err := set.Apply(ownerA, []LocalSID{{Name: "svc", Slot: 33, Locator: "usid", CSIDFlavor: CSIDFlavorNext}}, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	p := &PluginOps{owner: ownerA, caps: testCaps(), routeIntent: &routeIntent{}, localSIDs: set, behaviors: []uint16{0x8001, 0x002b}}
	r := AdvertisedRoute{Family: bgp.FamilyVPNv4, SRv6SID: got[0].SID.String(), EndpointBehavior: 0x8001}
	p.guard = NewGuard(Scope{Locators: []string{"usid"}, VRFs: []string{"vpn-a"}}, argumentTestLocators(t), testBindings())
	r.VRF = "vpn-a"
	owned := p.sidSnapshot()
	if _, state, _ := p.routeEligibilityLocked(r, owned, nil, true); state != routeDenied {
		t.Fatal("accepted raw NEXT without SID Structure")
	}
	bound, state, err := p.routeEligibilityLocked(r, owned, nil, false)
	if state != routeReady || bound.SIDStructure != got[0].Structure || bound.EndpointBehavior != 0x8001 {
		t.Fatalf("bound %+v: %v", bound, err)
	}
	if _, state, err := p.routeEligibilityLocked(bound, owned, nil, true); state != routeReady {
		t.Fatal(err)
	}
	bound.SIDStructure.ArgumentLen++
	if _, state, _ := p.routeEligibilityLocked(bound, owned, nil, false); state != routeDenied {
		t.Fatal("accepted a new route with a mismatched layout")
	}
	if _, state, _ := p.routeEligibilityLocked(bound, owned, p.guard, false); state != routeWaiting {
		t.Fatal("an accepted route must wait after a layout change")
	}
	for _, code := range []uint16{0, bgp.BehaviorEndDT4, 0x002b} {
		r.EndpointBehavior = code
		if _, state, _ := p.routeEligibilityLocked(r, owned, nil, false); state != routeDenied {
			t.Errorf("accepted NEXT declaration with behavior %#x", code)
		}
	}
}

func TestExamplePluginNextLocalSID(t *testing.T) {
	locs, ops, adv := argumentTestLocators(t), newFakeSIDOps(), &fakeAdvertiser{}
	mgr, err := NewManager(exampleManagerConfig(ManagerConfig{
		Source: newFakeSource(), Claims: newFakeClaims(), Headend: newFakeHeadendOps(), Advertiser: adv, Locators: locs, SIDFunctions: ops,
		EncapSource: testEncapSource, LocatorInfo: locs, VRFBindings: testBindings(),
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close(context.Background())
	caps, err := wasm.ParseCapabilities([]string{"headend", "advertise", "local_sid"})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ParseScope(ScopeSpec{Locators: []string{"usid"}, VRFs: []string{"vpn-a"}, EndpointSlots: []uint32{33}, HeadendPrefixes: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	err = mgr.Register(context.Background(), exampleRegistration(Registration{
		Name: "next", Module: examplePlugin(t), Behaviors: []uint16{0x8001}, Capabilities: caps, Scope: scope,
		Config: []byte(`{"schema_version":1,"next_csid_format":"F3216","routing":{"prefix":"10.77.0.0/24","next_hop":"2001:db8::1"}}`),
	}))
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "NEXT advertisement", func() bool { n, _ := adv.counts(); return n > 0 })
	adv.mu.Lock()
	r := adv.advertise[0]
	adv.mu.Unlock()
	if r.EndpointBehavior != 0x8001 || r.SIDStructure != (bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}) {
		t.Fatalf("advertised %+v", r)
	}
	entry, ok, err := ops.GetSidFunctionExact(r.SRv6SID + "/64")
	if err != nil || !ok || entry.Action != 33 || entry.AuxIndex == 0 {
		t.Fatalf("dispatch entry %+v: %v", entry, err)
	}
}

func TestLocalSIDNextVRFBinding(t *testing.T) {
	ops, grants := newFakeSIDOps(), newFakeGrantOps()
	ops.grants = grants
	set := NewLocalSIDSet(argumentTestLocators(t), ops, grants, byIfindex(decapResolver))
	got, _, err := set.Apply(ownerA, []LocalSID{{Name: "svc", Slot: 33, Locator: "usid", CSIDFlavor: CSIDFlavorNext, DecapVRF: "tenant-a"}}, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := set.decapSIDChecked(ownerA, "tenant-a", 0x002b); ok || err != nil {
		t.Fatalf("standard behavior: ok=%t, err=%v", ok, err)
	}
	if sid, st, ok, err := set.decapSIDChecked(ownerA, "tenant-a", 0x8001); !ok || err != nil || sid != got[0].SID || st != got[0].Structure {
		t.Fatalf("private behavior: %s %+v, ok=%t, err=%v", sid, st, ok, err)
	}
}

func TestLocalSIDNextFormatMismatch(t *testing.T) {
	ops := newFakeSIDOps()
	set := NewLocalSIDSet(argumentTestLocators(t), ops, nil, nil)
	msg := &v1.PluginLocalSid{Name: "svc", Slot: 33, Locator: "usid", CsidFlavor: CSIDFlavorNext, ExpectedCsidFormat: "F4816"}
	apply := func() error {
		sid, err := DecodeLocalSID(msg)
		if err != nil {
			return err
		}
		_, _, err = set.Apply(ownerA, []LocalSID{sid}, unlimited)
		return err
	}
	if err := apply(); err == nil || ops.installs != 0 {
		t.Fatal("installed an F4816 endpoint on an F3216 locator")
	}
	msg.ExpectedCsidFormat = "F3216"
	if err := apply(); err != nil {
		t.Fatal(err)
	}
	msg.ExpectedCsidFormat = "F3232"
	if err := apply(); err == nil || ops.installs != 1 {
		t.Fatal("ignored a mismatched format on redeclaration")
	}
}

// replacingNextAllocator changes the locator after validation, before the
// address is reserved. A non-forced delete is still possible at that point.
type replacingNextAllocator struct {
	*locator.Manager
}

func (a replacingNextAllocator) AllocateSID(name string, requested *uint32) (netip.Addr, locator.Binding, error) {
	if err := a.Delete(name, false); err != nil {
		return netip.Addr{}, locator.Binding{}, err
	}
	loc := locator.Locator{Name: name, Prefix: netip.MustParsePrefix("fc00:2:3:4::/64"),
		BlockLen: 48, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorUSID, FunctionAutoStart: 1, FunctionAutoEnd: 16}
	if err := a.Add(&loc); err != nil {
		return netip.Addr{}, locator.Binding{}, err
	}
	return a.Manager.AllocateSID(name, requested)
}

func TestLocalSIDNextLocatorReplacedDuringAllocation(t *testing.T) {
	for _, expected := range []string{"F3216", ""} {
		a := replacingNextAllocator{argumentTestLocators(t)}
		ops := newFakeSIDOps()
		set := NewLocalSIDSet(a, ops, nil, nil)
		got, _, err := set.Apply(ownerA, []LocalSID{{Name: "svc", Slot: 33, Locator: "usid", CSIDFlavor: CSIDFlavorNext, ExpectedCSIDFormat: expected}}, unlimited)
		if expected != "" {
			if err == nil || ops.installs != 0 {
				t.Fatal("installed despite changed geometry")
			}
			if err := a.Delete("usid", false); err != nil {
				t.Fatalf("allocation leaked: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if got[0].Structure.LocatorBlockLen != 48 || ops.entries[got[0].SID.String()+"/80"] == nil {
			t.Fatalf("used layout from before allocation: %+v", got)
		}
	}
}

func TestLocalSIDNextLocatorReplacedBeforeRedeclaration(t *testing.T) {
	mgr, ops := argumentTestLocators(t), newFakeSIDOps()
	set := NewLocalSIDSet(mgr, ops, nil, nil)
	want := LocalSID{Name: "svc", Slot: 33, Locator: "usid", CSIDFlavor: CSIDFlavorNext, ExpectedCSIDFormat: "F3216", AuxRaw: []byte{1}}
	got, _, err := set.Apply(ownerA, []LocalSID{want}, unlimited)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Delete("usid", true); err != nil {
		t.Fatal(err)
	}
	loc := locator.Locator{Name: "usid", Prefix: netip.MustParsePrefix("fc00:2:3:4::/64"),
		BlockLen: 48, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorUSID, FunctionAutoStart: 1, FunctionAutoEnd: 16}
	if err := mgr.Add(&loc); err != nil {
		t.Fatal(err)
	}
	want.ExpectedCSIDFormat = "F4816"
	for _, aux := range []byte{1, 2} {
		want.AuxRaw = []byte{aux}
		if _, _, err := set.Apply(ownerA, []LocalSID{want}, unlimited); err == nil {
			t.Errorf("reused stale SID with aux %d", aux)
		}
	}
	if ops.installs != 1 || ops.entries[got[0].SID.String()+"/64"] == nil {
		t.Fatal("replaced old dispatch entry")
	}
}
