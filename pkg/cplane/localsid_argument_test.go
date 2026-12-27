package cplane

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/locator"
)

func argumentTestLocators(t *testing.T) *locator.Manager {
	t.Helper()
	mgr := locator.NewManager()
	classic := locator.Locator{
		Name: "main", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 1, FunctionAutoEnd: 16,
	}
	if err := mgr.Add(&classic); err != nil {
		t.Fatalf("add classic locator: %v", err)
	}
	usid := locator.Locator{
		Name: "usid", Prefix: netip.MustParsePrefix("fd00:2:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
		Behavior: locator.BehaviorUSID, FunctionAutoStart: 1, FunctionAutoEnd: 16,
	}
	if err := mgr.Add(&usid); err != nil {
		t.Fatalf("add usid locator: %v", err)
	}
	return mgr
}

func TestLocalSIDArgumentLayoutAndTransitions(t *testing.T) {
	locMgr := argumentTestLocators(t)
	ops := newFakeSIDOps()
	set := NewLocalSIDSet(locMgr, ops, nil, nil)

	// Default L0 (ArgumentLen == 0) installs /128 with AL=0.
	allocs, _, err := set.Apply(ownerA, []LocalSID{{Name: "svc", Locator: "main", Slot: 33}}, unlimited)
	if err != nil {
		t.Fatalf("apply L0: %v", err)
	}
	if len(allocs) != 1 {
		t.Fatalf("got %d allocs, want 1", len(allocs))
	}
	baseSID := allocs[0].SID
	wantL0 := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 0}
	if allocs[0].Structure != wantL0 {
		t.Fatalf("L0 structure = %+v, want %+v", allocs[0].Structure, wantL0)
	}
	if _, ok := ops.entries[baseSID.String()+"/128"]; !ok {
		t.Fatalf("expected /128 BPF entry for %s, got keys %v", baseSID, ops.entries)
	}

	// Live transition 0 -> 32 removes /128 and installs /64 (LBL+LNL+FL) with AL=32.
	allocs, _, err = set.Apply(ownerA, []LocalSID{{Name: "svc", Locator: "main", Slot: 33, ArgumentLen: 32}}, unlimited)
	if err != nil {
		t.Fatalf("apply AL=32: %v", err)
	}
	if allocs[0].SID != baseSID {
		t.Fatalf("SID changed across argument_len update: %s -> %s", baseSID, allocs[0].SID)
	}
	want32 := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32}
	if allocs[0].Structure != want32 {
		t.Fatalf("AL=32 structure = %+v, want %+v", allocs[0].Structure, want32)
	}
	if _, ok := ops.entries[baseSID.String()+"/128"]; ok {
		t.Fatalf("stale /128 entry survived transition to /64")
	}
	if _, ok := ops.entries[baseSID.String()+"/64"]; !ok {
		t.Fatalf("expected /64 BPF entry for %s, got keys %v", baseSID, ops.entries)
	}

	// Live transition 32 -> 16 -> 64 keeps /64 prefix and updates Structure.ArgumentLen.
	for _, argLen := range []uint32{16, 64} {
		allocs, _, err = set.Apply(ownerA, []LocalSID{{Name: "svc", Locator: "main", Slot: 33, ArgumentLen: argLen}}, unlimited)
		if err != nil {
			t.Fatalf("apply AL=%d: %v", argLen, err)
		}
		if allocs[0].Structure.ArgumentLen != uint8(argLen) {
			t.Fatalf("AL=%d structure.ArgumentLen = %d", argLen, allocs[0].Structure.ArgumentLen)
		}
		if _, ok := ops.entries[baseSID.String()+"/64"]; !ok {
			t.Fatalf("expected /64 BPF entry for AL=%d", argLen)
		}
	}

	// Foreign-owner collision on target prefix (/128) refuses transition without dropping live /64.
	ops.mu.Lock()
	ops.owners[baseSID.String()+"/128"] = ownerB
	ops.entries[baseSID.String()+"/128"] = &bpf.SidFunctionEntry{Action: 34}
	ops.mu.Unlock()
	if _, _, err := set.Apply(ownerA, []LocalSID{{Name: "svc", Locator: "main", Slot: 33, ArgumentLen: 0}}, unlimited); err == nil {
		t.Fatal("expected foreign owner collision error when downgrading to occupied /128")
	}
	if _, ok := ops.entries[baseSID.String()+"/64"]; !ok {
		t.Fatal("existing /64 entry was removed despite target /128 collision")
	}
	ops.mu.Lock()
	delete(ops.owners, baseSID.String()+"/128")
	delete(ops.entries, baseSID.String()+"/128")
	ops.mu.Unlock()

	// Downgrade 64 -> 0 restores /128 and removes /64.
	allocs, _, err = set.Apply(ownerA, []LocalSID{{Name: "svc", Locator: "main", Slot: 33, ArgumentLen: 0}}, unlimited)
	if err != nil {
		t.Fatalf("downgrade to AL=0: %v", err)
	}
	if allocs[0].Structure != wantL0 {
		t.Fatalf("downgraded structure = %+v, want %+v", allocs[0].Structure, wantL0)
	}
	if _, ok := ops.entries[baseSID.String()+"/64"]; ok {
		t.Fatalf("stale /64 entry survived downgrade to /128")
	}
	if _, ok := ops.entries[baseSID.String()+"/128"]; !ok {
		t.Fatalf("expected /128 entry after downgrade")
	}

	// Refusals: ArgumentLen > locator.ArgumentLen (65 on classic, 8 on uSID AL=0).
	if _, _, err := set.Apply(ownerA, []LocalSID{{Name: "too-wide", Locator: "main", Slot: 33, ArgumentLen: 65}}, unlimited); err == nil {
		t.Fatal("expected error for ArgumentLen=65 on 64-bit locator")
	}
	if _, _, err := set.Apply(ownerA, []LocalSID{{Name: "usid-arg", Locator: "usid", Slot: 33, ArgumentLen: 8}}, unlimited); err == nil {
		t.Fatal("expected error for ArgumentLen=8 on uSID locator with AL=0")
	}
}

func TestLocalSIDArgumentPersistenceAndCorruptReject(t *testing.T) {
	store := newTestStore(t)
	ops := newFakeSIDOps()
	set := persistentSet(t, store, inventoryAllocator(t), ops, nil, nil)

	allocs, _, err := set.Apply(ownerA, []LocalSID{{Name: "arg", Locator: "main", Slot: 33, ArgumentLen: 32}}, unlimited)
	if err != nil {
		t.Fatalf("apply persistent AL=32: %v", err)
	}
	prefix64 := allocs[0].SID.String() + "/64"
	if _, ok := ops.entries[prefix64]; !ok {
		t.Fatalf("missing %s after persistent apply", prefix64)
	}

	// Simulate restart: reopen store, restore set, sweep leftovers — /64 must survive,
	// while OwnsSID stays false until the plugin redeclares (unconfirmed inventory).
	reopened := reopenInventory(t, store)
	nextSet := persistentSet(t, reopened, inventoryAllocator(t), ops, nil, nil)
	if err := nextSet.sweepLeftovers(ownerA); err != nil {
		t.Fatalf("sweepLeftovers: %v", err)
	}
	if _, ok := ops.entries[prefix64]; !ok {
		t.Fatalf("sweepLeftovers erroneously deleted persisted %s", prefix64)
	}
	if nextSet.OwnsSID(ownerA, allocs[0].SID) {
		t.Fatal("unconfirmed inventory should not report OwnsSID before redeclaration")
	}
	restored, _, err := nextSet.Apply(ownerA, []LocalSID{{Name: "arg", Locator: "main", Slot: 33, ArgumentLen: 32}}, unlimited)
	if err != nil {
		t.Fatalf("redeclare after restart: %v", err)
	}
	if len(restored) != 1 || restored[0].SID != allocs[0].SID {
		t.Fatalf("redeclared SID = %+v, want %s", restored, allocs[0].SID)
	}
	st, ok := nextSet.SIDStructure(ownerA, allocs[0].SID)
	want32 := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32}
	if !ok || st != want32 {
		t.Fatalf("restored SIDStructure = (%+v, %v), want (%+v, true)", st, ok, want32)
	}

	// Corrupt inventory file with argument_len > locator.argument_len must fail on load.
	corruptDir := t.TempDir()
	corruptStore, err := NewStore(corruptDir)
	if err != nil {
		t.Fatal(err)
	}
	invPath := filepath.Join(corruptDir, "local-sids", "state.json")
	badPayload, err := json.Marshal(sidInventory{
		Version: sidInventoryVersion,
		Records: []sidRecord{{
			Plugin: "bad-plugin", Name: "bad", SID: netip.MustParseAddr("fd00:1:1:1::"),
			Locator: inventoryLocator(), Function: 1, Slot: 33, ArgumentLen: 96,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(invPath, badPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := corruptStore.sids.load(); err == nil {
		t.Fatal("expected corrupt inventory with argument_len=96 > 64 to fail load")
	}
}

// A record whose locator is IPv4-mapped, which an earlier version accepted,
// still loads: the daemon would otherwise not start, even without BGP.
func TestSIDInventoryLoadsAnIPv4MappedLocator(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	loc := locator.Locator{
		Name: "mapped", Prefix: netip.MustParsePrefix("::ffff:10.0.0.0/112"),
		BlockLen: 96, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorClassic,
		FunctionAutoStart: 1, FunctionAutoEnd: 9,
	}
	payload, err := json.Marshal(sidInventory{
		Version: sidInventoryVersion,
		Records: []sidRecord{{Plugin: "old", Name: "s", SID: netip.MustParseAddr("::ffff:10.0.0.5"), Locator: loc, Function: 5, Slot: 33}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.sids.path, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ReserveStoredLocalSIDs(store, locator.NewManager()); err != nil {
		t.Errorf("stored SID of an IPv4-mapped locator: %v", err)
	}
}

func TestLocalSIDArgumentAdvertisementCoBinding(t *testing.T) {
	locMgr := argumentTestLocators(t)
	sidOps := newFakeSIDOps()
	localSIDs := NewLocalSIDSet(locMgr, sidOps, nil, nil)
	adv := &fakeAdvertiser{}
	advSet := NewAdvertiseSet(adv, NewLeases())
	scope, err := ParseScope(ScopeSpec{
		Locators:        []string{"main"},
		VRFs:            []string{"vpn-a"},
		EndpointSlots:   []uint32{33},
		HeadendPrefixes: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	caps, err := wasm.ParseCapabilities([]string{"local_sid", "advertise", "headend"})
	if err != nil {
		t.Fatal(err)
	}
	owner := bpf.OwnerPluginBundle("arg-bind")
	var delivered []*v1.PluginLocalSidAllocated

	ops, err := NewPluginOps(PluginOpsConfig{
		Owner:        owner,
		Headend:      newFakeHeadendOps(),
		LocalSIDs:    localSIDs,
		Advertise:    advSet,
		Capabilities: caps,
		Guard:        NewGuard(scope, locMgr, testBindings()),
		Behaviors:    []uint16{0x8001},
		OnLocalSIDs: func(allocs []AllocatedSID) bool {
			for _, a := range allocs {
				delivered = append(delivered, &v1.PluginLocalSidAllocated{
					Name: a.Name, Sid: a.SID.String(), Locator: a.Locator,
					SidStructure: encodeSIDStructure(a.Structure),
				})
			}
			return true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.Publish(); err != nil {
		t.Fatal(err)
	}

	commitChunk := func(kind v1.PluginApplyKind, chunk *v1.PluginApplyChunk) error {
		gen, err := ops.ApplyBegin(uint32(kind))
		if err != nil {
			return err
		}
		raw, err := proto.Marshal(chunk)
		if err != nil {
			t.Fatal(err)
		}
		if err := ops.ApplyPut(gen, raw); err != nil {
			ops.ApplyAbort(gen)
			return err
		}
		return ops.ApplyCommit(gen)
	}

	// 1. Allocate AL=32 LocalSID.
	if err := commitChunk(v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID, &v1.PluginApplyChunk{
		LocalSids: []*v1.PluginLocalSid{{Name: "self", Locator: "main", Slot: 33, ArgumentLen: 32}},
	}); err != nil {
		t.Fatalf("commit local SID: %v", err)
	}
	if len(delivered) != 1 || delivered[0].GetSidStructure().GetArgumentLen() != 32 {
		t.Fatalf("delivered = %+v, want 1 notification with AL=32", delivered)
	}
	sidStr := delivered[0].GetSid()

	// 2. PLUGIN_APPLY_KIND_ADVERTISE without explicit SIDStructure auto-stamps 32/16/16/32.
	if err := commitChunk(v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, &v1.PluginApplyChunk{
		AdvertisedRoutes: []*v1.PluginAdvertisedRoute{{
			Family: "vpnv4", Prefix: "10.1.0.0/24", Srv6Sid: sidStr,
			EndpointBehavior: 0x8001, NextHop: "2001:db8::1", Vrf: "vpn-a",
		}},
	}); err != nil {
		t.Fatalf("advertise with auto-stamped SIDStructure: %v", err)
	}
	wantSt := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32}
	if len(adv.advertise) != 1 || adv.advertise[0].SIDStructure != wantSt {
		t.Fatalf("advertised routes = %+v, want SIDStructure %+v", adv.advertise, wantSt)
	}

	// 3. Updating LocalSID ArgumentLen 32 -> 0 re-notifies EventLocalSID with AL=0 and
	// re-stamps / updates advertisement cleanly.
	if err := commitChunk(v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID, &v1.PluginApplyChunk{
		LocalSids: []*v1.PluginLocalSid{{Name: "self", Locator: "main", Slot: 33, ArgumentLen: 0}},
	}); err != nil {
		t.Fatalf("update local SID to AL=0: %v", err)
	}
	if len(delivered) != 2 || delivered[1].GetSidStructure().GetArgumentLen() != 0 {
		t.Fatalf("expected re-notification on argument_len change, got %+v", delivered)
	}
	// A route on an unowned SID is not advertised: it waits for the
	// plugin's next local SID apply, and the commit says why.
	if err := commitChunk(v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, &v1.PluginApplyChunk{
		AdvertisedRoutes: []*v1.PluginAdvertisedRoute{{
			Family: "vpnv4", Prefix: "10.1.0.0/24", Srv6Sid: "fd00:1:1:ff::",
			EndpointBehavior: 0x8001, NextHop: "2001:db8::1", Vrf: "vpn-a",
		}},
	}); err == nil || !strings.Contains(err.Error(), "not one this plugin was allocated") {
		t.Fatalf("unowned SID error = %v, want the route to wait for the SID", err)
	}

	// 4. Composition mode (raw BGP packet): requires matching SIDStructure when AL > 0.
	svcFake := newServiceFake()
	reconciler, err := headend.NewReconciler(svcFake, nil)
	if err != nil {
		t.Fatal(err)
	}
	compMaps, err := newCompositionMaps(svcFake, reconciler)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := parseInputPolicy(&v1.CplaneInputPolicy{
		Version: 1,
		Contexts: []*v1.CplaneInputContext{{
			Name: "vpn", Grants: []*v1.CplaneInputGrant{{Families: []string{"vpnv4"}, RouteTargets: []string{"65000:1"}}},
		}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	compCaps, err := wasm.ParseCapabilities([]string{"local_sid", "advertise", "headend"})
	if err != nil {
		t.Fatal(err)
	}
	compOwner := bpf.OwnerPluginBundle("comp-arg")
	compAdv := &fakeAdvertiser{}
	var compSIDAddr netip.Addr
	compOps, err := NewPluginOps(PluginOpsConfig{
		Owner:             compOwner,
		HeadendReconciler: reconciler,
		Services:          compMaps,
		Policy:            policy,
		StrictInputs:      true,
		LocalSIDs:         localSIDs,
		Advertise:         NewAdvertiseSet(compAdv, NewLeases()),
		Capabilities:      compCaps,
		Guard:             NewGuard(scope, locMgr, testBindings()),
		Behaviors:         []uint16{0x8001},
		OnLocalSIDs: func(allocs []AllocatedSID) bool {
			if len(allocs) > 0 {
				compSIDAddr = allocs[0].SID
			}
			return true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := compOps.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := compOps.Publish(); err != nil {
		t.Fatal(err)
	}
	// Allocate AL=32 LocalSID for compOwner.
	compGen, err := compOps.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID))
	if err != nil {
		t.Fatal(err)
	}
	rawSID, err := proto.Marshal(&v1.PluginApplyChunk{
		LocalSids: []*v1.PluginLocalSid{{Name: "comp-sid", Locator: "main", Slot: 33, ArgumentLen: 32}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := compOps.ApplyPut(compGen, rawSID); err != nil {
		t.Fatal(err)
	}
	if err := compOps.ApplyCommit(compGen); err != nil {
		t.Fatalf("commit comp local SID: %v", err)
	}
	if !compSIDAddr.IsValid() {
		t.Fatal("compOwner did not receive allocated LocalSID")
	}

	buildCompChunk := func(rev uint64, st *gp.SRv6SIDStructureSubSubTLV) *v1.PluginApplyChunk {
		t.Helper()
		n, err := gp.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.2.0.0/24"), *gp.NewMPLSLabelStack(0), gp.NewRouteDistinguisherTwoOctetAS(0, 0))
		if err != nil {
			t.Fatal(err)
		}
		mp, err := gp.NewPathAttributeMpReachNLRI(gp.RF_IPv4_VPN, []gp.PathNLRI{{NLRI: n}}, netip.MustParseAddr("2001:db8::1"))
		if err != nil {
			t.Fatal(err)
		}
		var subSubs []gp.PrefixSIDTLVInterface
		if st != nil {
			subSubs = append(subSubs, st)
		}
		attr := gp.NewPathAttributePrefixSID(gp.NewSRv6ServiceTLV(gp.TLVTypeSRv6L3Service, gp.NewSRv6InformationSubTLV(compSIDAddr, gp.SRBehavior(0x8001), subSubs...)))
		a := rawAdvertisement(t, gp.RF_IPv4_VPN, n, gp.NewPathAttributeOrigin(0), mp, attr)
		a.Context = "vpn"
		a.Vrf = "vpn-a"
		return &v1.PluginApplyChunk{DesiredRevision: rev, BgpAdvertisements: []*v1.PluginBgpAdvertisement{a}}
	}

	// Matching SIDStructure (32/16/16/32) succeeds and exports SIDStructure.
	if err := putComposition(compOps, buildCompChunk(1, gp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 32, 0, 0))); err != nil {
		t.Fatalf("composition advertisement with matching SIDStructure failed: %v", err)
	}
	if len(compAdv.advertise) != 1 || compAdv.advertise[0].SIDStructure != wantSt {
		t.Fatalf("comp advertised = %+v, want SIDStructure %+v", compAdv.advertise, wantSt)
	}

	// Omitted SIDStructure in composition BGP advertisement must be refused.
	if err := putComposition(compOps, buildCompChunk(2, nil)); err == nil || acceptedWaiting(err) || !strings.Contains(err.Error(), "must carry SID Structure 32/16/16/32") {
		t.Fatalf("omitted SIDStructure error = %v, want SID Structure requirement refusal", err)
	}

	// Mismatched SIDStructure (AL=16 vs owned AL=32) must be refused.
	if err := putComposition(compOps, buildCompChunk(3, gp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 16, 0, 0))); err == nil || acceptedWaiting(err) || !strings.Contains(err.Error(), "does not match local SID") {
		t.Fatalf("mismatched SIDStructure error = %v, want layout mismatch refusal", err)
	}

	compOps.RetryPending()
	if compOps.advertise.LiveCount(compOwner) != 1 || len(compAdv.withdrawn) != 0 {
		t.Fatal("a malformed replacement withdrew the working route")
	}
}

func TestExamplePluginParameterizedLocalSID2PE(t *testing.T) {
	// PE-A: sender plugin allocates AL=32 LocalSID from Classic 32/16/16/64 locator and
	// advertises VPNv4 0x8001 route carrying SIDStructure 32/16/16/32.
	locMgr := argumentTestLocators(t)
	sidOpsA := newFakeSIDOps()
	advA := &fakeAdvertiser{}
	mgrA, err := NewManager(exampleManagerConfig(ManagerConfig{
		Source:       newFakeSource(),
		Claims:       newFakeClaims(),
		Headend:      newFakeHeadendOps(),
		Advertiser:   advA,
		Locators:     locMgr,
		SIDFunctions: sidOpsA,
		EncapSource:  testEncapSource,
		LocatorInfo:  locMgr,
		VRFBindings:  testBindings(),
	}))
	if err != nil {
		t.Fatalf("manager A: %v", err)
	}
	defer mgrA.Close(context.Background())

	cfgA, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"routing": map[string]any{
			"prefix":       "10.77.0.0/24",
			"next_hop":     "2001:db8::1",
			"argument_len": 32,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	capsA, err := wasm.ParseCapabilities([]string{"headend", "advertise", "local_sid"})
	if err != nil {
		t.Fatal(err)
	}
	scopeA, err := ParseScope(ScopeSpec{
		Locators:        []string{"main"},
		VRFs:            []string{"vpn-a"},
		EndpointSlots:   []uint32{33},
		HeadendPrefixes: []string{"10.0.0.0/8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrA.Register(context.Background(), exampleRegistration(Registration{
		Name:         "pe-a",
		Module:       examplePlugin(t),
		Config:       cfgA,
		Behaviors:    []uint16{0x8001},
		Capabilities: capsA,
		Scope:        scopeA,
	})); err != nil {
		t.Fatalf("register PE-A: %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		advA.mu.Lock()
		n := len(advA.advertise)
		advA.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("PE-A did not advertise VPNv4 route within timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
	advA.mu.Lock()
	exported := advA.advertise[0]
	advA.mu.Unlock()

	wantSt := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32}
	if exported.SIDStructure != wantSt {
		t.Fatalf("PE-A exported SIDStructure = %+v, want %+v", exported.SIDStructure, wantSt)
	}
	if _, ok := sidOpsA.entries[exported.SRv6SID+"/64"]; !ok {
		t.Fatalf("PE-A did not install /64 BPF entry for %s; entries = %v", exported.SRv6SID, sidOpsA.entries)
	}

	// PE-B: receiver plugin embeds 32-bit headend_argument 0x12345678 into the received SID.
	srcB := newFakeSource()
	headendB := newFakeHeadendOps()
	mgrB, err := NewManager(exampleManagerConfig(ManagerConfig{
		Source:      srcB,
		Claims:      newFakeClaims(),
		Headend:     headendB,
		EncapSource: testEncapSource,
		LocatorInfo: testLocators(),
		VRFBindings: testBindings(),
	}))
	if err != nil {
		t.Fatalf("manager B: %v", err)
	}
	defer mgrB.Close(context.Background())

	cfgB, err := json.Marshal(map[string]any{
		"schema_version": 1,
		"routing": map[string]any{
			"headend_prefixes":     []string{"10.0.0.0/8"},
			"headend_argument_len": 32,
			"headend_argument":     uint64(0x12345678),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	capsB, err := wasm.ParseCapabilities([]string{"headend"})
	if err != nil {
		t.Fatal(err)
	}
	scopeB, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgrB.Register(context.Background(), exampleRegistration(Registration{
		Name:         "pe-b",
		Module:       examplePlugin(t),
		Config:       cfgB,
		Behaviors:    []uint16{0x8001},
		Capabilities: capsB,
		Scope:        scopeB,
	})); err != nil {
		t.Fatalf("register PE-B: %v", err)
	}

	// Feed PE-A's exported route to PE-B.
	srcB.emit("pe-b", bgp.RouteEvent{
		Family:           bgp.FamilyVPNv4,
		Source:           bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
		EndpointBehavior: 0x8001,
		VPN: &bgp.VPNRoute{
			RD:           exported.RD,
			Prefix:       exported.Prefix,
			SRv6SID:      exported.SRv6SID,
			SIDStructure: exported.SIDStructure,
		},
	})
	waitDelivered(t, mgrB, "pe-b")

	entry, ok := headendB.getV4("10.77.0.0/24")
	if !ok {
		t.Fatalf("PE-B did not install headend entry for 10.77.0.0/24; got %v", sortedV4(headendB))
	}
	wantSeg := netip.MustParseAddr("fd00:1:1:1:1234:5678::")
	if got := netip.AddrFrom16(entry.Segments[0]); got != wantSeg {
		t.Fatalf("PE-B headend segment = %s, want %s", got, wantSeg)
	}

	// Fail-closed negative checks: missing SIDStructure or AL=16 (< 32) must NOT install headends.
	srcB.emit("pe-b", bgp.RouteEvent{
		Family:           bgp.FamilyVPNv4,
		Source:           bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.2")},
		EndpointBehavior: 0x8001,
		VPN:              &bgp.VPNRoute{RD: "65000:2", Prefix: "10.88.0.0/24", SRv6SID: "fd00:1:1:2::"},
	})
	srcB.emit("pe-b", bgp.RouteEvent{
		Family:           bgp.FamilyVPNv4,
		Source:           bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.3")},
		EndpointBehavior: 0x8001,
		VPN: &bgp.VPNRoute{
			RD: "65000:3", Prefix: "10.89.0.0/24", SRv6SID: "fd00:1:1:3::",
			SIDStructure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 16},
		},
	})
	waitDelivered(t, mgrB, "pe-b")
	if _, ok := headendB.getV4("10.88.0.0/24"); ok {
		t.Fatal("PE-B installed headend for route missing SIDStructure")
	}
	if _, ok := headendB.getV4("10.89.0.0/24"); ok {
		t.Fatal("PE-B installed headend for route with AL=16 < required 32")
	}
}
