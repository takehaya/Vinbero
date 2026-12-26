package cplane

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/locator"
)

func decapResolver(name string) (uint32, error) {
	switch name {
	case "tenant-a":
		return 42, nil
	case "tenant-b":
		return 43, nil
	}
	return 0, fmt.Errorf("unknown vrf %q", name)
}

func decapSet() (*LocalSIDSet, *fakeSIDOps) {
	sids, grants := newFakeSIDOps(), newFakeGrantOps()
	sids.grants = grants
	return NewLocalSIDSet(&fakeAllocator{}, sids, grants, byIfindex(decapResolver)), sids
}

// DecapSID answers with the one installed, argument-less SID an owner holds
// for a VRF, and with nothing in every other case.
func TestDecapSID(t *testing.T) {
	owner := bpf.OwnerTag("plugin:demo")
	for _, tc := range []struct {
		name     string
		declared []LocalSID
		vrf      string
		want     bool
	}{
		{"nothing declared", nil, "tenant-a", false},
		{"one SID for the VRF", []LocalSID{{Name: "a", Locator: "main", Slot: 32, DecapVRF: "tenant-a"}}, "tenant-a", true},
		{"a SID for another VRF", []LocalSID{{Name: "a", Locator: "main", Slot: 32, DecapVRF: "tenant-b"}}, "tenant-a", false},
		{"a SID with no decap VRF", []LocalSID{{Name: "a", Locator: "main", Slot: 32}}, "tenant-a", false},
		{"no VRF asked for", []LocalSID{{Name: "a", Locator: "main", Slot: 32}}, "", false},
		{"two candidates", []LocalSID{
			{Name: "a", Locator: "main", Slot: 32, DecapVRF: "tenant-a"},
			{Name: "b", Locator: "main", Slot: 33, DecapVRF: "tenant-a"},
		}, "tenant-a", false},
		{"the other SID serves another VRF", []LocalSID{
			{Name: "a", Locator: "main", Slot: 32, DecapVRF: "tenant-a"},
			{Name: "b", Locator: "main", Slot: 33, DecapVRF: "tenant-b"},
		}, "tenant-a", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set, _ := decapSet()
			out, _, err := set.Apply(owner, tc.declared, unlimited)
			if err != nil {
				t.Fatalf("apply: %v", err)
			}
			sid, _, ok := set.DecapSID(owner, tc.vrf)
			if ok != tc.want {
				t.Fatalf("DecapSID ok = %v, want %v", ok, tc.want)
			}
			if !ok {
				if sid.IsValid() {
					t.Fatalf("a refused answer carries a SID: %s", sid)
				}
				return
			}
			var want netip.Addr
			for _, got := range out {
				if got.Name == "a" {
					want = got.SID
				}
			}
			if sid != want {
				t.Fatalf("DecapSID = %s, want the SID declared for the VRF %s", sid, want)
			}
			if _, _, other := set.DecapSID(bpf.OwnerTag("plugin:other"), tc.vrf); other {
				t.Fatal("another owner was answered with this owner's SID")
			}
		})
	}
}

// A SID that no peer can send to is never the answer: the route encoder
// refuses it on every attempt, so the exporter would fail and retry instead
// of waiting for the plugin's SID to change. It does not make a usable SID
// of the same VRF ambiguous either.
func TestDecapSIDRefusesASIDNoPeerCanUse(t *testing.T) {
	owner := bpf.OwnerTag("plugin:demo")
	for _, base := range []string{"fe80:1:1::", "ff0e:1:1::", "::"} {
		t.Run(base, func(t *testing.T) {
			sids, grants := newFakeSIDOps(), newFakeGrantOps()
			sids.grants = grants
			set := NewLocalSIDSet(&fakeAllocator{base: base}, sids, grants, byIfindex(decapResolver))
			out, _, err := set.Apply(owner, []LocalSID{{Name: "a", Locator: "main", Slot: 32, DecapVRF: "tenant-a"}}, unlimited)
			if err != nil {
				t.Fatalf("apply: %v", err)
			}
			if sid, _, ok, err := set.DecapSIDChecked(owner, "tenant-a"); ok || err != nil {
				t.Fatalf("DecapSIDChecked = %s, %v, %v; allocated as %s, want a clean no", sid, ok, err, out[0].SID)
			}
		})
	}

	sids, grants := newFakeSIDOps(), newFakeGrantOps()
	sids.grants = grants
	alloc := &fakeAllocator{base: "fe80:1:1::"}
	set := NewLocalSIDSet(alloc, sids, grants, byIfindex(decapResolver))
	if _, _, err := set.Apply(owner, []LocalSID{{Name: "a", Locator: "main", Slot: 32, DecapVRF: "tenant-a"}}, unlimited); err != nil {
		t.Fatalf("apply: %v", err)
	}
	alloc.mu.Lock()
	alloc.base = ""
	alloc.mu.Unlock()
	out, _, err := set.Apply(owner, []LocalSID{
		{Name: "a", Locator: "main", Slot: 32, DecapVRF: "tenant-a"},
		{Name: "b", Locator: "main", Slot: 33, DecapVRF: "tenant-a"},
	}, unlimited)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	var want netip.Addr
	for _, got := range out {
		if got.Name == "b" {
			want = got.SID
		}
	}
	if sid, _, ok, err := set.DecapSIDChecked(owner, "tenant-a"); !ok || err != nil || sid != want {
		t.Fatalf("DecapSIDChecked = %s, %v, %v; want the usable SID %s", sid, ok, err, want)
	}
}

// A held drain of a SID no peer can send to does not answer either, and does
// not make a usable SID of the same VRF ambiguous.
func TestDecapSIDRefusesAHeldSIDNoPeerCanUse(t *testing.T) {
	usable := LocalSID{Name: "usable", Locator: "main", Slot: 34, DecapVRF: "tenant-a"}
	for _, tc := range []struct {
		name   string
		others []LocalSID
	}{
		{name: "alone"},
		{name: "next to a usable SID", others: []LocalSID{usable}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newHandoverFixture(t)
			linkLocal := locator.Locator{Name: "link-local", Prefix: netip.MustParsePrefix("fe80:1:3::/48"),
				BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64, Behavior: locator.BehaviorClassic,
				FunctionAutoStart: 1, FunctionAutoEnd: 16,
			}
			if err := f.allocator().Add(&linkLocal); err != nil {
				t.Fatal(err)
			}
			var held AllocatedSID
			for _, got := range f.apply(append([]LocalSID{decapSelf("link-local", 33)}, tc.others...)) {
				if got.Name == "self" {
					held = got
				}
			}
			f.store.sids.write = scriptedInventoryWrites("fail")
			if _, err := f.tryApply(append([]LocalSID{decapSelf("main", 33)}, tc.others...)...); err == nil {
				t.Fatal("write failure hidden")
			}
			f.store.sids.write = writeFileAtomic
			if d := f.set.drainsOf(ownerA); len(d) != 1 || d[0].SID != held.SID || !d[0].drain.phase.answers() {
				t.Fatalf("drains %+v, want %s held", d, held.SID)
			}
			f.set.mu.Lock()
			want, live := f.set.live[ownerA][usable.Name]
			f.set.mu.Unlock()
			sid, _, ok, err := f.set.DecapSIDChecked(ownerA, "tenant-a")
			if err != nil || ok != live || (live && sid != want.SID) {
				t.Fatalf("DecapSIDChecked = %s, %v, %v next to the held %s; usable SID %s (%v)", sid, ok, err, held.SID, want.SID, live)
			}
		})
	}
}

// A SID that takes an argument is not a complete address, so it never
// answers; the structure of one that does answer is the one it was installed
// with.
func TestDecapSIDArgumentAndStructure(t *testing.T) {
	sids := newFakeSIDOps()
	grants := newFakeGrantOps()
	sids.grants = grants
	set := NewLocalSIDSet(inventoryAllocator(t), sids, grants, byIfindex(decapResolver))
	if _, _, err := set.Apply(ownerA, []LocalSID{
		{Name: "arg", Locator: "main", Slot: 32, DecapVRF: "tenant-a", ArgumentLen: 16},
	}, unlimited); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if _, _, ok := set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("a SID with an argument answered")
	}
	out, _, err := set.Apply(ownerA, []LocalSID{
		{Name: "arg", Locator: "main", Slot: 32, DecapVRF: "tenant-a", ArgumentLen: 16},
		{Name: "plain", Locator: "main", Slot: 33, DecapVRF: "tenant-a"},
	}, unlimited)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	sid, structure, ok := set.DecapSID(ownerA, "tenant-a")
	if !ok {
		t.Fatal("the argument-less SID did not answer")
	}
	want := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	if structure != want {
		t.Fatalf("structure = %+v, want %+v", structure, want)
	}
	for _, got := range out {
		if got.Name == "plain" && got.SID != sid {
			t.Fatalf("DecapSID = %s, want %s", sid, got.SID)
		}
	}
}

// hookProbe records, at each change hook call, what DecapSID answered and
// whether the answered-or-previous SID still had its dispatch entry.
type hookProbe struct {
	set   *LocalSIDSet
	sids  *fakeSIDOps
	owner bpf.OwnerTag
	vrf   string
	last  netip.Addr
	calls []hookCall
}

type hookCall struct {
	answered bool
	// installed is whether the dispatch entry of the SID in question (the
	// one answered, or the one answered last) was in the map at the call.
	installed bool
}

func (p *hookProbe) hook(_ string, _ []uint16) error {
	sid, _, ok := p.set.DecapSID(p.owner, p.vrf)
	if ok {
		p.last = sid
	}
	_, installed := p.sids.entryFor(p.last.String() + "/128")
	p.calls = append(p.calls, hookCall{answered: ok, installed: installed})
	return nil
}

func checkHookOrder(t *testing.T, set *LocalSIDSet, sids *fakeSIDOps) {
	t.Helper()
	probe := &hookProbe{set: set, sids: sids, owner: ownerA, vrf: "tenant-a"}
	set.SetChangeHook(probe.hook)
	sid := LocalSID{Name: "self", Locator: "main", Slot: 32, DecapVRF: "tenant-a"}

	if _, _, err := set.Apply(ownerA, []LocalSID{sid}, unlimited); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if n := len(probe.calls); n == 0 || !probe.calls[n-1].answered || !probe.calls[n-1].installed {
		t.Fatalf("after the install the hook must see an answered, installed SID: %+v", probe.calls)
	}

	// An unchanged redeclaration changes nothing and says nothing.
	before := len(probe.calls)
	if _, _, err := set.Apply(ownerA, []LocalSID{sid}, unlimited); err != nil {
		t.Fatalf("redeclare: %v", err)
	}
	if len(probe.calls) != before {
		t.Fatalf("an unchanged redeclaration ran the hook: %+v", probe.calls[before:])
	}

	// Removal: the hook runs while the entry is still there, and the answer
	// is already no -- so a route naming the SID is withdrawn first.
	if err := set.ReleaseOwner(ownerA); err != nil {
		t.Fatalf("release: %v", err)
	}
	removal := probe.calls[before:]
	if len(removal) == 0 {
		t.Fatal("the removal did not run the hook")
	}
	if removal[0].answered || !removal[0].installed {
		t.Fatalf("the removal hook must run before the dispatch entry goes, with no SID answered: %+v", removal[0])
	}
	if sids.count() != 0 {
		t.Fatalf("%d dispatch entries left after the release", sids.count())
	}
}

func TestLocalSIDChangeHookOrder(t *testing.T) {
	t.Run("in memory", func(t *testing.T) {
		set, sids := decapSet()
		checkHookOrder(t, set, sids)
	})
	t.Run("with an inventory", func(t *testing.T) {
		sids, grants := newFakeSIDOps(), newFakeGrantOps()
		set := persistentSet(t, newTestStore(t), inventoryAllocator(t), sids, grants, decapResolver)
		checkHookOrder(t, set, sids)
	})
}

// A SID replaced in place (same address, other aux bytes) is not installed
// between the removal of its old entry and the new one: the hook reports
// both ends.
func TestLocalSIDChangeHookOnInPlaceUpdate(t *testing.T) {
	set, sids := decapSet()
	probe := &hookProbe{set: set, sids: sids, owner: ownerA, vrf: "tenant-a"}
	set.SetChangeHook(probe.hook)
	sid := LocalSID{Name: "self", Locator: "main", Slot: 32, DecapVRF: "tenant-a"}
	if _, _, err := set.Apply(ownerA, []LocalSID{sid}, unlimited); err != nil {
		t.Fatalf("apply: %v", err)
	}
	before := len(probe.calls)
	sid.AuxRaw = []byte{1}
	if _, _, err := set.Apply(ownerA, []LocalSID{sid}, unlimited); err != nil {
		t.Fatalf("update: %v", err)
	}
	update := probe.calls[before:]
	if len(update) != 2 || update[0].answered || !update[1].answered || !update[1].installed {
		t.Fatalf("an in-place update must report the SID going and coming back: %+v", update)
	}
}

// A SID an earlier run recorded is not installed until the plugin declares
// it again, so it does not answer before that.
func TestDecapSIDIgnoresUnconfirmedInventory(t *testing.T) {
	store := newTestStore(t)
	alloc := inventoryAllocator(t)
	sids, grants := newFakeSIDOps(), newFakeGrantOps()
	set := persistentSet(t, store, alloc, sids, grants, decapResolver)
	sid := LocalSID{Name: "self", Locator: "main", Slot: 32, DecapVRF: "tenant-a"}
	out, _, err := set.Apply(ownerA, []LocalSID{sid}, unlimited)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}

	restarted := persistentSet(t, reopenInventory(t, store), inventoryAllocator(t), sids, grants, decapResolver)
	if _, _, ok := restarted.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("a SID from the inventory answered before the plugin declared it again")
	}
	if _, _, err := restarted.Apply(ownerA, []LocalSID{sid}, unlimited); err != nil {
		t.Fatalf("redeclare: %v", err)
	}
	got, _, ok := restarted.DecapSID(ownerA, "tenant-a")
	if !ok || got != out[0].SID {
		t.Fatalf("after the redeclaration DecapSID = (%s, %v), want the same address %s", got, ok, out[0].SID)
	}
}

// claimedSIDChanges records what ResolveClaimedVRFSID answered at each
// OnClaimedSIDChange call.
type claimedSIDChanges struct {
	m        *Manager
	vrf      string
	behavior uint16
	// mu guards answers: the hook also runs on plugin worker goroutines.
	mu      sync.Mutex
	answers []bool
}

func (c *claimedSIDChanges) hook(_ string, _ []uint16) error {
	if c.m == nil {
		return nil
	}
	_, _, ok := c.m.ResolveClaimedVRFSID(c.vrf, c.behavior)
	c.mu.Lock()
	c.answers = append(c.answers, ok)
	c.mu.Unlock()
	return nil
}

func (c *claimedSIDChanges) last() (bool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.answers) == 0 {
		return false, false
	}
	return c.answers[len(c.answers)-1], true
}

// The registration a node gives the example controller to serve a tenant VRF
// under its own behavior: it claims 0x8001 and holds a SID whose decap VRF is
// the tenant's. The manager then answers for exactly that VRF and behavior,
// tells the daemon when the answer appears, and again -- with no -- when the
// plugin is unregistered.
func TestResolveClaimedVRFSIDFollowsThePlugin(t *testing.T) {
	ctx := context.Background()
	sids, grants := newFakeSIDOps(), newFakeGrantOps()
	sids.grants = grants
	changes := &claimedSIDChanges{vrf: testVRF, behavior: 0x8001}
	m, err := NewManager(exampleManagerConfig(ManagerConfig{
		Source: newFakeSource(), Claims: demux.NewClaimRegistry(nil), Headend: newFakeHeadendOps(),
		Locators: &fakeAllocator{}, SIDFunctions: sids, EndtVRFGrants: grants,
		ResolveVRF:  byIfindex(func(string) (uint32, error) { return 7, nil }),
		EncapSource: testEncapSource, LocatorInfo: testLocators(), VRFBindings: testBindings(),
		OnClaimedSIDChange: changes.hook,
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(ctx)
	changes.m = m

	if _, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8001); ok {
		t.Fatal("answered before any plugin was registered")
	}

	caps, err := wasm.ParseCapabilities([]string{string(wasm.CapLocalSID)})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ParseScope(ScopeSpec{Locators: []string{"main"}, VRFs: []string{testVRF}, EndpointSlots: []uint32{32}})
	if err != nil {
		t.Fatal(err)
	}
	config := fmt.Sprintf(`{"schema_version":1,"routing":{"decap_vrf":%q}}`, testVRF)
	if err := m.Register(ctx, exampleRegistration(Registration{
		Name: "custom-behavior", Module: examplePlugin(t), Config: []byte(config),
		Behaviors: []uint16{0x8001}, Capabilities: caps, Scope: scope,
	})); err != nil {
		t.Fatalf("register: %v", err)
	}
	waitDelivered(t, m, "custom-behavior")

	sid, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8001)
	if !ok {
		t.Fatal("no answer for the VRF and behavior the plugin serves")
	}
	if _, installed := sids.entryFor(sid.String() + "/128"); !installed {
		t.Fatalf("answered %s, which has no dispatch entry", sid)
	}
	if answered, called := changes.last(); !called || !answered {
		t.Fatalf("the daemon was not told the SID appeared: %v", changes.answers)
	}
	for _, tc := range []struct {
		vrf      string
		behavior uint16
	}{{testVRF, 0x8002}, {"vpn-b", 0x8001}, {testVRF, 0}, {"", 0x8001}} {
		if _, _, ok := m.ResolveClaimedVRFSID(tc.vrf, tc.behavior); ok {
			t.Errorf("answered for vrf %q behavior %#x, which the plugin does not serve", tc.vrf, tc.behavior)
		}
	}

	if err := m.Unregister(ctx, "custom-behavior"); err != nil {
		t.Fatalf("unregister: %v", err)
	}
	if _, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8001); ok {
		t.Fatal("still answered after the plugin was unregistered")
	}
	if answered, _ := changes.last(); answered {
		t.Fatalf("the daemon was not told the SID went: %v", changes.answers)
	}
}

// A claim that moves is a change of the answer too: the SID stays installed,
// but its holder no longer claims the behavior the VRF is bound to.
func TestNotifyingClaimsReportsClaimChanges(t *testing.T) {
	registry := demux.NewClaimRegistry(nil)
	calls := 0
	claims := notifyingClaims{BehaviorClaims: registry, changed: func(string, []uint16) error { calls++; return nil }}

	if err := claims.Replace("a", []uint16{0x8001}); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if calls != 1 {
		t.Fatalf("a claim did not report a change (calls=%d)", calls)
	}
	if holder, ok := claims.HolderOf(0x8001); !ok || holder != "a" {
		t.Fatalf("HolderOf through the wrapper = (%q, %v)", holder, ok)
	}
	if err := claims.Replace("b", []uint16{0x8001}); err == nil {
		t.Fatal("a held behavior was claimed twice")
	}
	if calls != 1 {
		t.Fatalf("a refused claim reported a change (calls=%d)", calls)
	}
	claims.Release("a")
	if calls != 2 {
		t.Fatalf("a release did not report a change (calls=%d)", calls)
	}
	if _, ok := claims.HolderOf(0x8001); ok {
		t.Fatal("the released behavior still has a holder")
	}

	// A registry that cannot name holders answers nobody.
	bare := notifyingClaims{BehaviorClaims: newFakeClaims(), changed: func(string, []uint16) error { return nil }}
	if _, ok := bare.HolderOf(0x8001); ok {
		t.Fatal("a registry without HolderOf named a holder")
	}
}

// Dropping a claimed behavior while BGP withdrawal fails must roll the claims
// back to the previous set and re-run the change hook to restore routes.
func TestNotifyingClaimsReplaceRollsBackOnWithdrawError(t *testing.T) {
	registry := demux.NewClaimRegistry(nil)
	var seenDrops [][]uint16
	failDrop := true
	claims := notifyingClaims{
		BehaviorClaims: registry,
		changed: func(_ string, behaviors []uint16) error {
			seenDrops = append(seenDrops, append([]uint16(nil), behaviors...))
			if len(behaviors) > 0 && failDrop {
				return fmt.Errorf("withdraw failed for %v", behaviors)
			}
			return nil
		},
	}
	if err := claims.Replace("a", []uint16{0x8001}); err != nil {
		t.Fatalf("initial replace: %v", err)
	}
	if err := claims.Replace("a", nil); err == nil {
		t.Fatal("dropping 0x8001 succeeded despite hook error")
	}
	if holder, ok := claims.HolderOf(0x8001); !ok || holder != "a" {
		t.Fatalf("claim 0x8001 was not rolled back after failed withdraw: holder=(%q, %v)", holder, ok)
	}
	// Expect: initial add (nil), failed drop ([0x8001]), rollback restore (nil).
	if len(seenDrops) != 3 || len(seenDrops[1]) != 1 || seenDrops[1][0] != 0x8001 || len(seenDrops[2]) != 0 {
		t.Fatalf("unexpected change hook sequence: %v", seenDrops)
	}
	failDrop = false
	if err := claims.Replace("a", nil); err != nil {
		t.Fatalf("retry drop: %v", err)
	}
	if _, ok := claims.HolderOf(0x8001); ok {
		t.Fatal("0x8001 still claimed after successful drop")
	}
}

// A failed pre-removal hook (route withdrawal failed) must leave the dispatch
// entry live and the SID confirmed so a retry can withdraw and remove it.
func TestLocalSIDRemovalAbortsWhenPreRemovalHookFails(t *testing.T) {
	check := func(t *testing.T, set *LocalSIDSet, sids *fakeSIDOps) {
		t.Helper()
		failRemoval := false
		set.SetChangeHook(func(string, []uint16) error {
			if failRemoval {
				return fmt.Errorf("bgp withdraw failed")
			}
			return nil
		})
		sid := LocalSID{Name: "self", Locator: "main", Slot: 32, DecapVRF: "tenant-a"}
		out, _, err := set.Apply(ownerA, []LocalSID{sid}, unlimited)
		if err != nil {
			t.Fatalf("apply: %v", err)
		}
		prefix := out[0].SID.String() + "/128"

		failRemoval = true
		if err := set.ReleaseOwner(ownerA); err == nil {
			t.Fatal("ReleaseOwner succeeded despite pre-removal hook error")
		}
		if _, installed := sids.entryFor(prefix); !installed {
			t.Fatal("dispatch entry was removed despite failed route withdrawal")
		}
		if got, _, ok := set.DecapSID(ownerA, "tenant-a"); !ok || got != out[0].SID {
			t.Fatalf("SID must stay confirmed after aborted removal: got (%s, %v)", got, ok)
		}

		// Once withdrawal succeeds, retrying removal deletes the entry cleanly.
		failRemoval = false
		if err := set.ReleaseOwner(ownerA); err != nil {
			t.Fatalf("retry ReleaseOwner: %v", err)
		}
		if sids.count() != 0 {
			t.Fatalf("%d dispatch entries left after retry", sids.count())
		}
		if _, _, ok := set.DecapSID(ownerA, "tenant-a"); ok {
			t.Fatal("SID still answered after successful removal")
		}
	}

	t.Run("in memory", func(t *testing.T) {
		set, sids := decapSet()
		check(t, set, sids)
	})
	t.Run("with an inventory", func(t *testing.T) {
		sids, grants := newFakeSIDOps(), newFakeGrantOps()
		set := persistentSet(t, newTestStore(t), inventoryAllocator(t), sids, grants, decapResolver)
		check(t, set, sids)
	})
}

// Without a claim registry that names holders the manager answers no.
func TestResolveClaimedVRFSIDWithoutHolders(t *testing.T) {
	m, err := NewManager(ManagerConfig{Headend: newFakeHeadendOps(), Claims: newFakeClaims()})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(context.Background())
	if _, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8001); ok {
		t.Fatal("answered without knowing who holds the behavior")
	}
	none, err := NewManager(ManagerConfig{Headend: newFakeHeadendOps()})
	if err != nil {
		t.Fatal(err)
	}
	defer none.Close(context.Background())
	if _, _, ok := none.ResolveClaimedVRFSID(testVRF, 0x8001); ok {
		t.Fatal("answered without a claim registry")
	}
}

// A registry that only records claims cannot say whose SID serves a VRF, and
// the tentative view of a registration in flight does not stand in for it.
func TestResolveClaimedVRFSIDWithoutHoldersDuringRegistration(t *testing.T) {
	sids, grants := newFakeSIDOps(), newFakeGrantOps()
	sids.grants = grants
	m, err := NewManager(ManagerConfig{
		Headend: newFakeHeadendOps(), Claims: newFakeClaims(),
		Locators: &fakeAllocator{}, SIDFunctions: sids, EndtVRFGrants: grants, ResolveVRF: byIfindex(decapResolver),
		OnClaimedSIDChange: func(string, []uint16) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(context.Background())
	m.mu.Lock()
	m.plugins["demo"] = &plugin{name: "demo"}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.plugins, "demo")
		m.mu.Unlock()
	}()
	if _, _, err := m.localSIDs.Apply(bpf.OwnerPluginBundle("demo"),
		[]LocalSID{{Name: "self", Locator: "main", Slot: 32, DecapVRF: "tenant-a"}}, unlimited); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	m.setTentativeClaims("demo", []uint16{0x8001})
	if _, _, ok := m.ResolveClaimedVRFSID("tenant-a", 0x8001); ok {
		t.Fatal("a registration in flight answered for a registry that names no holder")
	}
	m.clearTentativeClaims()
	if _, _, ok := m.ResolveClaimedVRFSID("tenant-a", 0x8001); ok {
		t.Fatal("answered without knowing who holds the behavior")
	}
}

// lockProbeClaims counts HolderOf calls made while the manager's lock was
// free.
type lockProbeClaims struct {
	*demux.ClaimRegistry
	mgr      atomic.Pointer[Manager]
	unlocked atomic.Int32
}

func (c *lockProbeClaims) HolderOf(codepoint uint16) (string, bool) {
	if m := c.mgr.Load(); m != nil && m.mu.TryLock() {
		m.mu.Unlock()
		c.unlocked.Add(1)
	}
	return c.ClaimRegistry.HolderOf(codepoint)
}

// The resolver reads the claim registry under the manager's lock, the lock a
// registration drops its tentative view under. Read outside it, an answer
// could combine the registry from before an upgrade dropped a claim with the
// view from after it, and advertise the dropped claim again with nothing
// left to withdraw it.
func TestResolveClaimedVRFSIDReadsHolderUnderManagerLock(t *testing.T) {
	claims := &lockProbeClaims{ClaimRegistry: demux.NewClaimRegistry(nil)}
	m, err := NewManager(ManagerConfig{
		Headend: newFakeHeadendOps(), Claims: claims,
		OnClaimedSIDChange: func(string, []uint16) error { return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(context.Background())
	claims.mgr.Store(m)
	if err := claims.Replace("demo", []uint16{0x8001}); err != nil {
		t.Fatal(err)
	}
	m.setTentativeClaims("demo", nil)
	_, _, _ = m.ResolveClaimedVRFSID("tenant-a", 0x8001)
	m.clearTentativeClaims()
	_, _, _ = m.ResolveClaimedVRFSID("tenant-a", 0x8001)
	if n := claims.unlocked.Load(); n != 0 {
		t.Fatalf("%d registry reads ran without the manager's lock", n)
	}
}

type interceptReplaceClaims struct {
	*demux.ClaimRegistry
	onReplace func(plugin string, codepoints []uint16)
}

func (c *interceptReplaceClaims) Replace(plugin string, codepoints []uint16) error {
	if err := c.ClaimRegistry.Replace(plugin, codepoints); err != nil {
		return err
	}
	if c.onReplace != nil {
		c.onReplace(plugin, codepoints)
	}
	return nil
}

// A failed upgrade that tentatively reserved a new behavior (0x8002) must
// never expose 0x8002 through ResolveClaimedVRFSID (even concurrently right
// after raw.Replace before build runs) and must leave the running plugin's
// 0x8001 intact.
func TestUpgradeBuildFailureDoesNotAdvertiseNewClaim(t *testing.T) {
	ctx := context.Background()
	sids, grants := newFakeSIDOps(), newFakeGrantOps()
	sids.grants = grants
	var m *Manager
	sawUnion := false
	sawNewClaim := false
	sawConcurrentNewClaim := false
	sawOldClaimDuringUnion := false
	claims := &interceptReplaceClaims{
		ClaimRegistry: demux.NewClaimRegistry(nil),
	}
	claims.onReplace = func(_ string, codepoints []uint16) {
		if m != nil && slices.Contains(codepoints, 0x8002) {
			if slices.Contains(codepoints, 0x8001) {
				sawUnion = true
			}
			if _, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8002); ok {
				sawConcurrentNewClaim = true
			}
			if _, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8001); ok {
				sawOldClaimDuringUnion = true
			}
		}
	}
	hook := func(_ string, _ []uint16) error {
		if m != nil {
			if _, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8002); ok {
				sawNewClaim = true
			}
		}
		return nil
	}
	var err error
	m, err = NewManager(exampleManagerConfig(ManagerConfig{
		Source: newFakeSource(), Claims: claims, Headend: newFakeHeadendOps(),
		Locators: &fakeAllocator{}, SIDFunctions: sids, EndtVRFGrants: grants,
		ResolveVRF:         byIfindex(func(string) (uint32, error) { return 7, nil }),
		EncapSource:        testEncapSource,
		LocatorInfo:        testLocators(),
		VRFBindings:        testBindings(),
		OnClaimedSIDChange: hook,
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(ctx)

	caps, err := wasm.ParseCapabilities([]string{string(wasm.CapLocalSID)})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ParseScope(ScopeSpec{Locators: []string{"main"}, VRFs: []string{testVRF}, EndpointSlots: []uint32{32}})
	if err != nil {
		t.Fatal(err)
	}
	cfgJSON := fmt.Sprintf(`{"schema_version":1,"routing":{"decap_vrf":%q}}`, testVRF)
	baseReg := exampleRegistration(Registration{
		Name: "custom-behavior", Module: examplePlugin(t), Config: []byte(cfgJSON),
		Behaviors: []uint16{0x8001}, Capabilities: caps, Scope: scope,
	})
	if err := m.Register(ctx, baseReg); err != nil {
		t.Fatalf("initial register: %v", err)
	}
	waitDelivered(t, m, "custom-behavior")
	sid, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8001)
	if !ok {
		t.Fatal("initial 0x8001 SID not resolved")
	}

	// Upgrade claiming 0x8002 instead of 0x8001 whose build fails after
	// the claims are taken: the module compiles, before them, and its
	// configure refuses the config.
	badUpgrade := Registration{
		Name: "custom-behavior", Module: examplePlugin(t), Config: []byte(`{"schema_version":`),
		Behaviors: []uint16{0x8002}, Capabilities: caps, Scope: scope,
	}
	if err := m.Register(ctx, badUpgrade); err == nil {
		t.Fatal("broken upgrade unexpectedly succeeded")
	}
	if !sawUnion {
		t.Fatal("pre-build raw.Replace did not observe union [0x8001, 0x8002]")
	}
	if !sawOldClaimDuringUnion {
		t.Fatal("0x8001 was hidden during pre-build union reservation")
	}
	if sawConcurrentNewClaim {
		t.Fatal("concurrent ResolveClaimedVRFSID observed 0x8002 immediately after raw.Replace")
	}
	if sawNewClaim {
		t.Fatal("0x8002 was exposed to ResolveClaimedVRFSID before build succeeded")
	}
	if _, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8002); ok {
		t.Fatal("0x8002 answered after failed upgrade")
	}
	if got, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8001); !ok || got != sid {
		t.Fatalf("0x8001 lost after failed upgrade: (%s, %v), want %s", got, ok, sid)
	}
}

// An upgrade that drops a claimed behavior (0x8001 -> 0x8002) must withdraw
// 0x8001 before tearing down the running plugin and before exposing 0x8002.
// If withdrawal fails, the upgrade aborts cleanly with 0x8001 restored and
// 0x8002 never advertised.
func TestUpgradeDroppedClaimWithdrawFailureKeepsOldPlugin(t *testing.T) {
	ctx := context.Background()
	sids, grants := newFakeSIDOps(), newFakeGrantOps()
	sids.grants = grants
	var m *Manager
	failDrop := true
	saw0x8002DuringDrop := false
	hook := func(_ string, behaviors []uint16) error {
		if m != nil && len(behaviors) > 0 {
			if _, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8002); ok {
				saw0x8002DuringDrop = true
			}
			if failDrop {
				return fmt.Errorf("withdraw failed for %v", behaviors)
			}
		}
		return nil
	}
	var err error
	m, err = NewManager(exampleManagerConfig(ManagerConfig{
		Source: newFakeSource(), Claims: demux.NewClaimRegistry(nil), Headend: newFakeHeadendOps(),
		Locators: &fakeAllocator{}, SIDFunctions: sids, EndtVRFGrants: grants,
		ResolveVRF:         byIfindex(func(string) (uint32, error) { return 7, nil }),
		EncapSource:        testEncapSource,
		LocatorInfo:        testLocators(),
		VRFBindings:        testBindings(),
		OnClaimedSIDChange: hook,
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(ctx)

	caps, err := wasm.ParseCapabilities([]string{string(wasm.CapLocalSID)})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ParseScope(ScopeSpec{Locators: []string{"main"}, VRFs: []string{testVRF}, EndpointSlots: []uint32{32}})
	if err != nil {
		t.Fatal(err)
	}
	cfgJSON := fmt.Sprintf(`{"schema_version":1,"routing":{"decap_vrf":%q}}`, testVRF)
	reg := exampleRegistration(Registration{
		Name: "custom-behavior", Module: examplePlugin(t), Config: []byte(cfgJSON),
		Behaviors: []uint16{0x8001}, Capabilities: caps, Scope: scope,
	})
	if err := m.Register(ctx, reg); err != nil {
		t.Fatalf("initial register: %v", err)
	}
	waitDelivered(t, m, "custom-behavior")
	sid, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8001)
	if !ok {
		t.Fatal("initial 0x8001 SID not resolved")
	}

	upgrade := reg
	upgrade.Behaviors = []uint16{0x8002}
	if err := m.Register(ctx, upgrade); err == nil {
		t.Fatal("upgrade succeeded despite failed drop withdrawal")
	}
	if saw0x8002DuringDrop {
		t.Fatal("0x8002 was exposed while withdrawing dropped 0x8001")
	}
	if got, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8001); !ok || got != sid {
		t.Fatalf("0x8001 not restored after failed drop: (%s, %v)", got, ok)
	}
	if _, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8002); ok {
		t.Fatal("0x8002 answered after aborted upgrade")
	}

	failDrop = false
	if err := m.Register(ctx, upgrade); err != nil {
		t.Fatalf("retry upgrade: %v", err)
	}
	waitDelivered(t, m, "custom-behavior")
	if _, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8001); ok {
		t.Fatal("0x8001 still answered after successful upgrade")
	}
	if _, _, ok := m.ResolveClaimedVRFSID(testVRF, 0x8002); !ok {
		t.Fatal("0x8002 did not answer after successful upgrade")
	}
}

// DecapSID must withhold a DecapVRF SID until the backing endpoint PROG_ARRAY
// slot holds a loaded XDP program, and hide it again when the slot is cleared.
func TestDecapSIDGatedByEndpointSlotReadiness(t *testing.T) {
	set, _ := decapSet()
	var slotReady atomic.Bool
	set.SetEndpointSlotChecker(func(slot uint32) bool {
		return slot == 32 && slotReady.Load()
	})
	out, _, err := set.Apply(ownerA, []LocalSID{{Name: "self", Locator: "main", Slot: 32, DecapVRF: "tenant-a"}}, unlimited)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, _, ok := set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("DecapSID returned ok=true while endpoint slot 32 had no XDP program")
	}
	slotReady.Store(true)
	if sid, _, ok := set.DecapSID(ownerA, "tenant-a"); !ok || sid != out[0].SID {
		t.Fatalf("DecapSID after slot ready = (%s, %v), want (%s, true)", sid, ok, out[0].SID)
	}
	slotReady.Store(false)
	if _, _, ok := set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("DecapSID returned ok=true after endpoint slot 32 became unready")
	}
}

// Ambiguity is decided among serving SIDs only: a second decap SID for the
// VRF whose endpoint slot has no program yet does not hide the one that
// serves. Once both serve the answer is no, and an unreadable second slot
// fails closed with the read error.
func TestDecapSIDChoosesAmongServingCandidates(t *testing.T) {
	set, sids := decapSet()
	errRead := errors.New("prog array read failed")
	var slot33Ready, slot33Fails atomic.Bool
	set.SetCheckedEndpointSlotChecker(func(slot uint32) (bool, error) {
		switch slot {
		case 32:
			return true, nil
		case 33:
			if slot33Fails.Load() {
				return false, errRead
			}
			return slot33Ready.Load(), nil
		}
		return false, nil
	})
	out, _, err := set.Apply(ownerA, []LocalSID{
		{Name: "a", Locator: "main", Slot: 32, DecapVRF: "tenant-a"},
		{Name: "b", Locator: "main", Slot: 33, DecapVRF: "tenant-a"},
	}, unlimited)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if sids.count() != 2 {
		t.Fatalf("%d dispatch entries installed, want both", sids.count())
	}
	served := out[0].SID
	if out[0].Name != "a" {
		served = out[1].SID
	}

	if sid, _, ok, err := set.DecapSIDChecked(ownerA, "tenant-a"); err != nil || !ok || sid != served {
		t.Fatalf("with only slot 32 loaded = (%s, %v, %v), want (%s, true, nil)", sid, ok, err, served)
	}
	slot33Ready.Store(true)
	if sid, _, ok, err := set.DecapSIDChecked(ownerA, "tenant-a"); err != nil || ok {
		t.Fatalf("with both slots loaded = (%s, %v, %v), want no answer and no error", sid, ok, err)
	}
	slot33Fails.Store(true)
	if _, _, ok, err := set.DecapSIDChecked(ownerA, "tenant-a"); ok || !errors.Is(err, errRead) {
		t.Fatalf("with slot 33 unreadable = (ok=%v, err=%v), want the read error", ok, err)
	}
}

// delHookSIDOps runs onDelete before each delete. A running plugin's worker
// may delete at any time, so the hook is set and read atomically.
type delHookSIDOps struct {
	*fakeSIDOps
	onDelete atomic.Pointer[func(prefix string)]
}

func (d *delHookSIDOps) DeleteSidFunction(prefix string, owner bpf.OwnerTag) error {
	if fn := d.onDelete.Load(); fn != nil {
		(*fn)(prefix)
	}
	return d.fakeSIDOps.DeleteSidFunction(prefix, owner)
}

// Terminal plugin death must notify the claimed-SID hook outside m.mu so a
// quiet VRF withdraws its routes, and reviving a dead plugin must keep even
// kept behavior claims hidden until PruneOutOfScope succeeds.
func TestPluginDeathNotifiesAndRevivalHidesKeptClaimsUntilPrune(t *testing.T) {
	claims := demux.NewClaimRegistry(nil)
	sids := &delHookSIDOps{fakeSIDOps: newFakeSIDOps()}
	grants := newFakeGrantOps()
	sids.grants = grants
	var (
		notifyMu          sync.Mutex
		notifiedBehaviors [][]uint16
		// resolvedAfterPrune records, for each hook call after the revival's
		// prune deleted a SID, the SID the kept claim resolved to, when it
		// resolved: what the exporter would advertise at that call.
		resolvedAfterPrune []netip.Addr
		pruned             atomic.Bool
		mgrRef             atomic.Pointer[Manager]
	)
	var mgr *Manager
	var err error
	mgr, err = NewManager(ManagerConfig{
		AllowNative:   true,
		Source:        newFakeSource(),
		Headend:       newFakeHeadendOps(),
		Claims:        claims,
		Locators:      &fakeAllocator{},
		SIDFunctions:  sids,
		EndtVRFGrants: grants,
		ResolveVRF:    byIfindex(decapResolver),
		EncapSource:   testEncapSource,
		LocatorInfo:   testLocators(),
		VRFBindings:   testBindings(),
		OnClaimedSIDChange: func(_ string, behaviors []uint16) error {
			var sid netip.Addr
			ok := false
			if m := mgrRef.Load(); m != nil {
				sid, _, ok = m.ResolveClaimedVRFSID("tenant-a", 0x8001)
			}
			notifyMu.Lock()
			notifiedBehaviors = append(notifiedBehaviors, slices.Clone(behaviors))
			if ok && pruned.Load() {
				resolvedAfterPrune = append(resolvedAfterPrune, sid)
			}
			notifyMu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgrRef.Store(mgr)
	t.Cleanup(func() { mgr.Close(context.Background()) })

	caps, err := wasm.ParseCapabilities([]string{string(wasm.CapLocalSID)})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ParseScope(ScopeSpec{
		Locators:      []string{"main"},
		EndpointSlots: []uint32{32, 33},
		VRFs:          []string{"tenant-a"},
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := Registration{
		Backend:      BackendNative,
		NativeID:     "custom-behavior",
		Name:         "revive-test",
		Config:       []byte(`{"schema_version":1}`),
		Behaviors:    []uint16{0x8001},
		Capabilities: caps,
		Scope:        scope,
	}
	if err := mgr.Register(context.Background(), reg); err != nil {
		t.Fatalf("initial Register: %v", err)
	}
	// The plugin's first publication applies its own declarations; let it
	// finish before the test adds SIDs under the same owner.
	waitDelivered(t, mgr, "revive-test")
	owner := bpf.OwnerPluginBundle("revive-test")
	initial, _, err := mgr.localSIDs.Apply(owner, []LocalSID{
		{Name: "keep", Locator: "main", Slot: 32, DecapVRF: "tenant-a"},
		{Name: "drop", Locator: "main", Slot: 33},
	}, unlimited)
	if err != nil {
		t.Fatalf("Apply initial SIDs: %v", err)
	}
	keepSID := initial[0].SID
	if initial[0].Name != "keep" {
		keepSID = initial[1].SID
	}
	if _, _, ok := mgr.ResolveClaimedVRFSID("tenant-a", 0x8001); !ok {
		t.Fatal("ResolveClaimedVRFSID = false before death, want true")
	}

	// Mark plugin dead via markPluginDead -> must notify for 0x8001 and hide SID.
	notifyMu.Lock()
	notifiedBehaviors = nil
	notifyMu.Unlock()
	mgr.mu.Lock()
	p := mgr.plugins["revive-test"]
	mgr.mu.Unlock()
	mgr.markPluginDead(p)
	if _, _, ok := mgr.ResolveClaimedVRFSID("tenant-a", 0x8001); ok {
		t.Fatal("ResolveClaimedVRFSID = true after markPluginDead, want false")
	}
	foundNotify := false
	notifyMu.Lock()
	for _, b := range notifiedBehaviors {
		if slices.Contains(b, 0x8001) {
			foundNotify = true
		}
	}
	notifyMu.Unlock()
	if !foundNotify {
		t.Fatalf("markPluginDead did not notify claimed-SID hook for 0x8001: %v", notifiedBehaviors)
	}

	// Revive plugin with narrowed scope (dropping slot 33 so PruneOutOfScope
	// deletes "drop"). During PruneOutOfScope, kept claim 0x8001 MUST stay hidden.
	var observedDuringPrune, visibleDuringPrune atomic.Bool
	onDelete := func(string) {
		observedDuringPrune.Store(true)
		pruned.Store(true)
		if _, _, ok := mgr.ResolveClaimedVRFSID("tenant-a", 0x8001); ok {
			visibleDuringPrune.Store(true)
		}
	}
	sids.onDelete.Store(&onDelete)
	revived := reg
	narrowScope, err := ParseScope(ScopeSpec{
		Locators:      []string{"main"},
		EndpointSlots: []uint32{32},
		VRFs:          []string{"tenant-a"},
	})
	if err != nil {
		t.Fatal(err)
	}
	revived.Scope = narrowScope
	if err := mgr.Register(context.Background(), revived); err != nil {
		t.Fatalf("revival Register: %v", err)
	}
	if !observedDuringPrune.Load() {
		t.Fatal("PruneOutOfScope did not run during revival")
	}
	if visibleDuringPrune.Load() {
		t.Fatal("reviving dead plugin exposed kept behavior claim 0x8001 before PruneOutOfScope finished")
	}
	// After the prune, the revival's notification saw the claim resolve to
	// the kept SID: the prune removed "drop" only. The plugin's own first
	// publication runs after Register returns and replaces the SIDs this
	// test added, so it can only make the claim stop resolving, never record
	// the kept SID.
	notifyMu.Lock()
	got := slices.Clone(resolvedAfterPrune)
	notifyMu.Unlock()
	if !slices.Contains(got, keepSID) {
		t.Fatalf("no hook call after the revival's prune resolved the kept SID %s; resolved %v", keepSID, got)
	}
	if name, ok := claimVisible(mgr, 0x8001); !ok || name != "revive-test" {
		t.Fatalf("after revival the kept claim resolves to (%q, %v), want the revived plugin", name, ok)
	}
}

// DecapVRFsForSlot names the VRFs whose decap SIDs dispatch to a slot, so an
// endpoint slot change reconciles only those VRFs.
func TestDecapVRFsForSlot(t *testing.T) {
	set, _ := decapSet()
	if _, _, err := set.Apply(ownerA, []LocalSID{{Name: "a", Locator: "main", Slot: 32, DecapVRF: "tenant-a"}}, unlimited); err != nil {
		t.Fatalf("Apply ownerA: %v", err)
	}
	if _, _, err := set.Apply(ownerB, []LocalSID{
		{Name: "b", Locator: "main", Slot: 33, DecapVRF: "tenant-b"},
		{Name: "b2", Locator: "main", Slot: 33, DecapVRF: "tenant-a"},
		{Name: "plain", Locator: "main", Slot: 33},
	}, unlimited); err != nil {
		t.Fatalf("Apply ownerB: %v", err)
	}
	if got := set.DecapVRFsForSlot(32); !slices.Equal(got, []string{"tenant-a"}) {
		t.Fatalf("DecapVRFsForSlot(32) = %v, want [tenant-a]", got)
	}
	if got := set.DecapVRFsForSlot(33); !slices.Equal(got, []string{"tenant-a", "tenant-b"}) {
		t.Fatalf("DecapVRFsForSlot(33) = %v, want [tenant-a tenant-b]", got)
	}
	if got := set.DecapVRFsForSlot(34); len(got) != 0 {
		t.Fatalf("DecapVRFsForSlot(34) = %v, want empty", got)
	}
}

// claimVisible reports whose SIDs the resolver would look up for behavior:
// the running holder of the claim, unless a registration in flight hides it.
// Tests that add SIDs under a registered plugin's owner check this after a
// registration rather than a resolved SID: the plugin's first publication,
// which runs after the registration returns, replaces those SIDs with its
// own declarations (none here).
func claimVisible(m *Manager, behavior uint16) (string, bool) {
	holders, ok := m.claims.(BehaviorHolders)
	if !ok {
		return "", false
	}
	return m.claimedHolderOf(holders, behavior)
}

// setDelFailOn sets the prefix whose delete fails, under the fake's lock: a
// running plugin's worker may be deleting through the fake at the same time.
func (f *fakeSIDOps) setDelFailOn(prefix string) {
	f.mu.Lock()
	f.delFailOn = prefix
	f.mu.Unlock()
}

// Recovering from failPrune (where the plugin is absent from m.plugins while
// raw still holds its previous claims) must notify OnClaimedSIDChange once
// re-registration completes so a quiet VRF re-advertises unchanged SIDs.
func TestFailPruneRecoveryNotifiesQuietVRF(t *testing.T) {
	claims := demux.NewClaimRegistry(nil)
	sids := newFakeSIDOps()
	grants := newFakeGrantOps()
	sids.grants = grants
	// What the exporter would see: each hook call records whether the kept
	// SID resolves at that moment.
	var (
		mgrRef         atomic.Pointer[Manager]
		resolvedInHook atomic.Bool
	)
	mgr, err := NewManager(ManagerConfig{
		AllowNative:   true,
		Source:        newFakeSource(),
		Headend:       newFakeHeadendOps(),
		Claims:        claims,
		Locators:      &fakeAllocator{},
		SIDFunctions:  sids,
		EndtVRFGrants: grants,
		ResolveVRF:    byIfindex(decapResolver),
		EncapSource:   testEncapSource,
		LocatorInfo:   testLocators(),
		VRFBindings:   testBindings(),
		OnClaimedSIDChange: func(string, []uint16) error {
			if m := mgrRef.Load(); m != nil {
				if _, _, ok := m.ResolveClaimedVRFSID("tenant-a", 0x8001); ok {
					resolvedInHook.Store(true)
				}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mgrRef.Store(mgr)
	t.Cleanup(func() { mgr.Close(context.Background()) })

	caps, err := wasm.ParseCapabilities([]string{string(wasm.CapLocalSID)})
	if err != nil {
		t.Fatal(err)
	}
	wideScope, err := ParseScope(ScopeSpec{Locators: []string{"main"}, EndpointSlots: []uint32{32, 33}, VRFs: []string{"tenant-a"}})
	if err != nil {
		t.Fatal(err)
	}
	reg := Registration{
		Backend:      BackendNative,
		NativeID:     "custom-behavior",
		Name:         "fp-recover",
		Config:       []byte(`{"schema_version":1}`),
		Behaviors:    []uint16{0x8001},
		Capabilities: caps,
		Scope:        wideScope,
	}
	if err := mgr.Register(context.Background(), reg); err != nil {
		t.Fatalf("initial Register: %v", err)
	}
	// The plugin's first publication applies its own declarations; let it
	// finish before the test adds SIDs under the same owner.
	waitDelivered(t, mgr, "fp-recover")
	owner := bpf.OwnerPluginBundle("fp-recover")
	out, _, err := mgr.localSIDs.Apply(owner, []LocalSID{
		{Name: "keep", Locator: "main", Slot: 32, DecapVRF: "tenant-a"},
		{Name: "drop", Locator: "main", Slot: 33},
	}, unlimited)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	dropPrefix := out[0].SID.String() + "/128"
	if out[0].Name != "drop" {
		dropPrefix = out[1].SID.String() + "/128"
	}

	// Trigger failPrune by narrowing scope while deleting "drop" fails.
	sids.setDelFailOn(dropPrefix)
	narrowScope, err := ParseScope(ScopeSpec{Locators: []string{"main"}, EndpointSlots: []uint32{32}, VRFs: []string{"tenant-a"}})
	if err != nil {
		t.Fatal(err)
	}
	narrowReg := reg
	narrowReg.Scope = narrowScope
	if err := mgr.Register(context.Background(), narrowReg); err == nil {
		t.Fatal("expected failPrune error when deleting out-of-scope SID fails")
	}
	if _, _, ok := mgr.ResolveClaimedVRFSID("tenant-a", 0x8001); ok {
		t.Fatal("ResolveClaimedVRFSID remained true after failPrune")
	}

	// Clear delete failure and re-register with the same behaviors: plugin was
	// absent (from failPrune) while raw still held 0x8001, so exposeCommittedClaims
	// MUST notify for the quiet VRF!
	sids.setDelFailOn("")
	resolvedInHook.Store(false)
	if err := mgr.Register(context.Background(), narrowReg); err != nil {
		t.Fatalf("recovery Register: %v", err)
	}
	if !resolvedInHook.Load() {
		t.Fatal("no OnClaimedSIDChange call after the recovery could resolve the kept SID; a quiet VRF stays unadvertised")
	}
	if name, ok := claimVisible(mgr, 0x8001); !ok || name != "fp-recover" {
		t.Fatalf("after the recovery the kept claim resolves to (%q, %v), want the plugin", name, ok)
	}
}

// DecapSID checks the dispatch entry each time it answers: an entry removed
// behind the tracker's back (any path that deletes from sid_function_map
// without going through it) stops the answer at the next lookup, so the
// exporter withdraws at its next reconcile of the VRF.
func TestDecapSIDRequiresLiveDispatch(t *testing.T) {
	set, sids := decapSet()
	out, _, err := set.Apply(ownerA, []LocalSID{{Name: "self", Locator: "main", Slot: 32, DecapVRF: "tenant-a"}}, unlimited)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, _, ok := set.DecapSID(ownerA, "tenant-a"); !ok {
		t.Fatal("DecapSID did not answer after Apply")
	}
	if err := sids.DeleteSidFunction(out[0].SID.String()+"/128", ownerA); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("DecapSID answered with a SID whose dispatch entry is gone")
	}
}

// A failed read of the endpoint slot says nothing about whether a program is
// loaded there. DecapSIDChecked must report it as an error so the caller
// retries, not as a SID that is not installed.
func TestDecapSIDCheckedReportsEndpointSlotReadError(t *testing.T) {
	set, _ := decapSet()
	errRead := errors.New("prog array read failed")
	var failRead atomic.Bool
	set.SetCheckedEndpointSlotChecker(func(slot uint32) (bool, error) {
		if failRead.Load() {
			return false, errRead
		}
		return slot == 32, nil
	})
	out, _, err := set.Apply(ownerA, []LocalSID{{Name: "self", Locator: "main", Slot: 32, DecapVRF: "tenant-a"}}, unlimited)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if sid, _, ok, err := set.DecapSIDChecked(ownerA, "tenant-a"); err != nil || !ok || sid != out[0].SID {
		t.Fatalf("DecapSIDChecked with a readable slot = (%s, %v, %v), want (%s, true, nil)", sid, ok, err, out[0].SID)
	}
	failRead.Store(true)
	if _, _, ok, err := set.DecapSIDChecked(ownerA, "tenant-a"); ok || !errors.Is(err, errRead) {
		t.Fatalf("DecapSIDChecked with an unreadable slot = (ok=%v, err=%v), want the read error", ok, err)
	}
	if _, _, ok := set.DecapSID(ownerA, "tenant-a"); ok {
		t.Fatal("DecapSID answered ok while the endpoint slot could not be read")
	}
}

// The manager hands its error-returning slot checker to the local-SID tracker,
// so ResolveClaimedVRFSIDChecked reports an unreadable slot as an error.
func TestResolveClaimedVRFSIDCheckedReportsEndpointSlotReadError(t *testing.T) {
	ctx := context.Background()
	sids, grants := newFakeSIDOps(), newFakeGrantOps()
	sids.grants = grants
	claims := demux.NewClaimRegistry(nil)
	errRead := errors.New("prog array read failed")
	var failRead atomic.Bool
	mgr, err := NewManager(ManagerConfig{
		Source: newFakeSource(), Claims: claims, Headend: newFakeHeadendOps(),
		Locators: inventoryAllocator(t), SIDFunctions: sids, EndtVRFGrants: grants,
		ResolveVRF:  byIfindex(func(string) (uint32, error) { return 7, nil }),
		EncapSource: testEncapSource,
		LocatorInfo: testLocators(),
		VRFBindings: testBindings(),
		// The plain checker must lose to the error-returning one.
		EndpointSlotReady: func(uint32) bool { return true },
		EndpointSlotReadyChecked: func(slot uint32) (bool, error) {
			if failRead.Load() {
				return false, errRead
			}
			return slot == 32, nil
		},
	})
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	defer mgr.Close(ctx)

	// Stand in for a running plugin that claims 0x8001 and declared one SID.
	const name = "holder"
	if err := claims.Replace(name, []uint16{0x8001}); err != nil {
		t.Fatalf("claim: %v", err)
	}
	mgr.mu.Lock()
	mgr.plugins[name] = &plugin{name: name}
	mgr.mu.Unlock()
	defer func() {
		mgr.mu.Lock()
		delete(mgr.plugins, name)
		mgr.mu.Unlock()
	}()
	out, _, err := mgr.localSIDs.Apply(bpf.OwnerPluginBundle(name), []LocalSID{{Name: "self", Locator: "main", Slot: 32, DecapVRF: testVRF}}, unlimited)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if sid, _, ok, err := mgr.ResolveClaimedVRFSIDChecked(testVRF, 0x8001); err != nil || !ok || sid != out[0].SID {
		t.Fatalf("resolve with a readable slot = (%s, %v, %v), want (%s, true, nil)", sid, ok, err, out[0].SID)
	}
	failRead.Store(true)
	if _, _, ok, err := mgr.ResolveClaimedVRFSIDChecked(testVRF, 0x8001); ok || !errors.Is(err, errRead) {
		t.Fatalf("resolve with an unreadable slot = (ok=%v, err=%v), want the read error", ok, err)
	}
	if _, _, ok := mgr.ResolveClaimedVRFSID(testVRF, 0x8001); ok {
		t.Fatal("ResolveClaimedVRFSID answered ok while the endpoint slot could not be read")
	}
}
