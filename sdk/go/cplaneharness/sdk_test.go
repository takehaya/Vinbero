package cplaneharness_test

import (
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplaneharness"
)

// The example takes its behavior, receive prefixes, locator, VRF and slot
// from the registration, so the configuration carries only what the
// registration cannot: here, the prefix to advertise and its next hop.
func TestSDKPluginConfiguresFromGrants(t *testing.T) {
	opts := cplaneharness.Options{
		Behaviors: []uint16{0x8002},
		Scope: cplane.ScopeSpec{Locators: []string{"main"}, VRFs: []string{"vpn-a"},
			HeadendPrefixes: []string{"10.2.0.0/16"}, EndpointSlots: []uint32{33}},
	}
	receiver := cplaneharness.New(t, exampleModule(t), opts)
	route := func(prefix string, behavior uint32) *v1.PluginRoute {
		r := advertise(prefix, "fd00:2::1")
		r.EndpointBehavior = behavior
		return r
	}
	for _, r := range []*v1.PluginRoute{route("10.2.1.0/24", 0x8002), route("10.3.0.0/24", 0x8002), route("10.2.2.0/24", 0x8001)} {
		if _, err := receiver.Route(r); err != nil {
			t.Fatal(err)
		}
	}
	decl, ok := receiver.LastDeclaration()
	if !ok || len(decl.Entries) != 1 || decl.Entries[0].TriggerPrefix != "10.2.1.0/24" {
		t.Fatalf("receiver did not follow its grants: %+v", decl)
	}
	for _, d := range receiver.Declarations() {
		if len(d.LocalSIDs) != 0 || len(d.Routes) != 0 {
			t.Fatalf("receiver declared sender state: %+v", d)
		}
	}

	opts.Config = []byte(`{"schema_version":1,"routing":{"prefix":"10.7.0.0/24","next_hop":"2001:db8::1"}}`)
	sender := cplaneharness.New(t, exampleModule(t), opts)
	var sid *v1.PluginLocalSid
	for _, d := range sender.Declarations() {
		if len(d.LocalSIDs) == 1 {
			sid = d.LocalSIDs[0]
		}
	}
	if sid == nil || sid.Locator != "main" || sid.Slot != 33 {
		t.Fatalf("sender did not allocate from its granted locator and slot: %+v", sender.Declarations())
	}
}

// Given a scope, the harness holds an advertisement to the registration's
// claims as the daemon does, and the example's claimed behavior passes. An
// unclaimed one cannot come from the example -- it refuses such a sender at
// configure -- so the refusal is tested on the recorder directly.
func TestHarnessAcceptsTheClaimedAdvertisedBehavior(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Capabilities: []string{"advertise", "local_sid"},
		Behaviors:    []uint16{0x8001},
		Scope:        cplane.ScopeSpec{Locators: []string{"main"}, VRFs: []string{"vpn-a"}, EndpointSlots: []uint32{33}},
		Config:       []byte(`{"schema_version":1,"routing":{"prefix":"10.7.0.0/24","next_hop":"2001:db8::1"}}`),
	})
	decl, ok := h.LastDeclaration()
	if !ok || len(decl.Routes) != 1 || decl.Routes[0].GetEndpointBehavior() != 0x8001 {
		t.Fatalf("expected the claimed behavior advertised: %+v", h.Declarations())
	}
}

func replayMarker(kind v1.PluginEventKind, source string) *v1.PluginEvent {
	return &v1.PluginEvent{Kind: kind, ReplaySource: source}
}

func TestSDKPluginDefersHeadendAcrossReplayBatchesAndTicks(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{})
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:1::1")); err != nil {
		t.Fatal(err)
	}
	before := len(h.Declarations())
	if _, err := h.Deliver(replayMarker(v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY, "bgp")); err != nil {
		t.Fatal(err)
	}
	for i, prefix := range []string{"10.1.0.0/24", "10.2.0.0/24"} {
		if _, err := h.Route(advertise(prefix, "fd00:2::1")); err != nil {
			t.Fatal(err)
		}
		if err := h.Tick(time.Duration(i+1) * time.Second); err != nil {
			t.Fatal(err)
		}
		if got := len(h.Declarations()); got != before {
			t.Fatalf("partial replay was applied: %d declarations, want %d", got, before)
		}
	}
	// An unrelated source cannot finish the BGP replay.
	if _, err := h.Deliver(replayMarker(v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY, "mac")); err != nil {
		t.Fatal(err)
	}
	if len(h.Declarations()) != before {
		t.Fatal("MAC replay released incomplete BGP state")
	}
	if _, err := h.Deliver(replayMarker(v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY, "bgp")); err != nil {
		t.Fatal(err)
	}
	decl, ok := h.LastDeclaration()
	if !ok || len(decl.Entries) != 2 || decl.Entries[0].TriggerPrefix != "10.1.0.0/24" || decl.Entries[1].TriggerPrefix != "10.2.0.0/24" {
		t.Fatalf("completed replay: %+v", decl)
	}
	// Empty replay removes every stale entry, even if no route event arrives.
	before = len(h.Declarations())
	if _, err := h.Deliver(replayMarker(v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY, "bgp")); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Deliver(replayMarker(v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY, "bgp")); err != nil {
		t.Fatal(err)
	}
	decl, _ = h.LastDeclaration()
	if len(h.Declarations()) != before+1 || len(decl.Entries) != 0 {
		t.Fatal("empty replay did not prune stale headend")
	}
}

func TestSDKPluginKeepsPathsWithDifferentRDs(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{})
	first := advertise("10.0.0.7/24", "fd00:1::1")
	second := advertise("10.0.0.0/24", "fd00:2::1")
	second.Rd = "65000:2"
	if _, err := h.Route(first); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Route(second); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Route(withdraw("10.0.0.0/24")); err != nil {
		t.Fatal(err)
	}
	decl, _ := h.LastDeclaration()
	if len(decl.Entries) != 1 || decl.Entries[0].Segments[0] != "fd00:2::1" {
		t.Fatalf("withdrawing one RD lost its alternative: %+v", decl)
	}
}

func TestSDKPluginRemovesPathWhoseBehaviorChanges(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{})
	route := advertise("10.0.0.0/24", "fd00:1::1")
	if _, err := h.Route(route); err != nil {
		t.Fatal(err)
	}
	route.EndpointBehavior = 0x13
	if _, err := h.Route(route); err != nil {
		t.Fatal(err)
	}
	decl, _ := h.LastDeclaration()
	if len(decl.Entries) != 0 {
		t.Fatal("path retained its old behavior after update")
	}
}

func TestSDKPluginRetriesLatestHeadendWithoutNewRouteEvent(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{DenyCommits: true})
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:1::1")); err != nil {
		t.Fatal(err)
	}
	// The route changes while commits are refused. Retry must use its latest SID.
	if _, err := h.Route(advertise("10.0.0.0/24", "fd00:2::1")); err != nil {
		t.Fatal(err)
	}
	if len(h.Declarations()) != 0 {
		t.Fatal("refused declaration counted as applied")
	}
	h.SetDenyCommits(false)
	if err := h.Tick(time.Second); err != nil {
		t.Fatal(err)
	}
	decl, _ := h.LastDeclaration()
	if len(decl.Entries) != 1 || decl.Entries[0].Segments[0] != "fd00:2::1" {
		t.Fatalf("retry did not apply latest state: %+v", decl)
	}
	before := len(h.Declarations())
	if err := h.Tick(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	if len(h.Declarations()) != before {
		t.Fatal("successful apply stayed pending")
	}
}

func TestSDKPluginRetriesLocalSIDBeforeAdvertising(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Config:      exampleConfig(0x8001, "main", "10.7.0.0/24", "vpn-a", 33, "2001:db8::1"),
		Behaviors:   []uint16{0x8001},
		DenyCommits: true,
	})
	if len(h.Declarations()) != 0 {
		t.Fatal("refused allocation was applied")
	}
	h.SetDenyCommits(false)
	if err := h.Tick(time.Second); err != nil {
		t.Fatal(err)
	}
	decls := h.Declarations()
	if len(decls) != 2 || decls[0].Kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID || decls[1].Kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE {
		t.Fatalf("retry must allocate before advertising: %+v", decls)
	}
	if decls[1].Routes[0].Srv6Sid == "" {
		t.Fatal("advertisement has no allocated SID")
	}
}

func TestSDKPluginRetriesCleanupAfterSendingIsDisabled(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Config:    exampleConfig(0x8001, "main", "10.7.0.0/24", "vpn-a", 33, "2001:db8::1"),
		Behaviors: []uint16{0x8001},
	})
	before := len(h.Declarations())
	h.SetDenyCommits(true)
	h.Reconfigure(nil)
	if len(h.Declarations()) != before {
		t.Fatal("refused cleanup was counted as applied")
	}
	h.SetDenyCommits(false)
	if err := h.Tick(time.Second); err != nil {
		t.Fatal(err)
	}
	cleared := h.Declarations()[before:]
	if len(cleared) != 2 || cleared[0].Kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE || len(cleared[0].Routes) != 0 || cleared[1].Kind != v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID || len(cleared[1].LocalSIDs) != 0 {
		t.Fatalf("retry did not withdraw advertisements and release SIDs: %+v", cleared)
	}
	if err := h.Tick(2 * time.Second); err != nil {
		t.Fatal(err)
	}
	if len(h.Declarations()) != before+2 {
		t.Fatal("successful cleanup stayed pending")
	}
}

func TestSDKPluginReallocatesWhenLocatorChanges(t *testing.T) {
	config := func(locator string) []byte {
		return exampleConfig(0x8001, locator, "10.7.0.0/24", "vpn-a", 33, "2001:db8::1")
	}
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{Config: config("main"), Behaviors: []uint16{0x8001}})
	advertisedSID := func() string {
		t.Helper()
		decl, ok := h.LastDeclaration()
		if !ok || len(decl.Routes) != 1 {
			t.Fatalf("expected advertisement after allocation: %+v", decl)
		}
		return decl.Routes[0].Srv6Sid
	}
	first := advertisedSID()
	h.Reconfigure(config("second"))
	second := advertisedSID()
	if second == "" || second == first {
		t.Fatal("locator change retained the old SID")
	}
	h.Restart()
	if got := advertisedSID(); got != second {
		t.Fatalf("unchanged locator reallocated %s to %s", second, got)
	}
}

func TestSDKSenderDoesNotRetryAnUnavailableHeadendKind(t *testing.T) {
	h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Capabilities: []string{"advertise", "local_sid"},
		Config:       exampleConfig(0x8001, "main", "10.7.0.0/24", "vpn-a", 33, "2001:db8::1"),
		Behaviors:    []uint16{0x8001},
	})
	if _, err := h.Deliver(replayMarker(v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY, "bgp")); err != nil {
		t.Fatal(err)
	}
	before := len(h.Logs())
	for i := 1; i <= 3; i++ {
		if err := h.Tick(time.Duration(i) * time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(h.Logs()); got != before {
		t.Fatalf("unavailable headend retried on ticks: %v", h.Logs()[before:])
	}
	if _, err := h.Route(advertise("10.0.0.0/24", "fc00::1")); err != nil {
		t.Fatal(err)
	}
	before = len(h.Logs())
	if err := h.Tick(4 * time.Second); err != nil {
		t.Fatal(err)
	}
	if len(h.Logs()) != before {
		t.Fatal("a new route re-enabled the unavailable headend kind")
	}
}

func TestSDKSenderDoesNotRetryUnavailableSenderKinds(t *testing.T) {
	for _, tt := range []struct {
		name string
		caps []string
	}{
		{"local SID", []string{"headend", "advertise"}},
		{"advertise", []string{"headend", "local_sid"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
				Capabilities: tt.caps,
				Config:       exampleConfig(0x8001, "main", "10.7.0.0/24", "vpn-a", 33, "2001:db8::1"),
				Behaviors:    []uint16{0x8001},
			})
			before := len(h.Logs())
			for i := 1; i <= 3; i++ {
				if err := h.Tick(time.Duration(i) * time.Second); err != nil {
					t.Fatal(err)
				}
			}
			// A replayed allocation must not re-enable an unavailable kind.
			if _, err := h.Deliver(&v1.PluginEvent{
				Kind:     v1.PluginEventKind_PLUGIN_EVENT_KIND_LOCAL_SID,
				LocalSid: &v1.PluginLocalSidAllocated{Name: "self", Sid: "fd00:1::1"},
			}); err != nil {
				t.Fatal(err)
			}
			if err := h.Tick(4 * time.Second); err != nil {
				t.Fatal(err)
			}
			if got := len(h.Logs()); got != before {
				t.Fatalf("unavailable %s retried: %v", tt.name, h.Logs()[before:])
			}
		})
	}
}

func TestSDKPluginParameterizedLocalSIDAndHeadendArgument(t *testing.T) {
	sender := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Capabilities: []string{"advertise", "local_sid"},
		Behaviors:    []uint16{0x8001},
		Scope:        cplane.ScopeSpec{Locators: []string{"main"}, VRFs: []string{"vpn-a"}, EndpointSlots: []uint32{33}},
		Config:       []byte(`{"schema_version":1,"routing":{"prefix":"10.77.0.0/24","next_hop":"2001:db8::1","argument_len":32}}`),
	})
	var sidDecl *v1.PluginLocalSid
	var advRoute *v1.PluginAdvertisedRoute
	for _, d := range sender.Declarations() {
		if len(d.LocalSIDs) == 1 {
			sidDecl = d.LocalSIDs[0]
		}
		if len(d.Routes) == 1 {
			advRoute = d.Routes[0]
		}
	}
	if sidDecl == nil || sidDecl.GetArgumentLen() != 32 {
		t.Fatalf("sender local SID declaration = %+v, want argument_len=32", sidDecl)
	}
	if advRoute == nil || advRoute.GetSrv6Sid() != "fd00:bb:0:1::" {
		t.Fatalf("sender advertised route = %+v, want srv6_sid=fd00:bb:0:1::", advRoute)
	}

	// Surviving Restart() preserves the allocated SID and argument_len.
	sender.Restart()
	last, ok := sender.LastDeclaration()
	if !ok || len(last.Routes) != 1 || last.Routes[0].GetSrv6Sid() != "fd00:bb:0:1::" {
		t.Fatalf("after restart last declaration = %+v, want re-advertised fd00:bb:0:1::", last)
	}

	// Receiver embeds 0x12345678 into the received SID using its SID Structure.
	receiver := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Capabilities: []string{"headend"},
		Behaviors:    []uint16{0x8001},
		Scope:        cplane.ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8"}},
		Config:       []byte(`{"schema_version":1,"routing":{"headend_argument_len":32,"headend_argument":305419896}}`),
	})
	route := advertise(advRoute.GetPrefix(), advRoute.GetSrv6Sid())
	route.EndpointBehavior = 0x8001
	route.SidStructure = &v1.PluginSidStructure{
		LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32,
	}
	if _, err := receiver.Route(route); err != nil {
		t.Fatalf("receiver Route: %v", err)
	}
	decl, ok := receiver.LastDeclaration()
	if !ok || len(decl.Entries) != 1 || len(decl.Entries[0].Segments) != 1 || decl.Entries[0].Segments[0] != "fd00:bb:0:1:1234:5678::" {
		t.Fatalf("receiver headend declaration = %+v, want segment fd00:bb:0:1:1234:5678::", decl)
	}
}

func TestSDKPluginScopedBGPMetadataAndMatchFilters(t *testing.T) {
	sender := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Capabilities: []string{"advertise", "local_sid"},
		Behaviors:    []uint16{0x8001},
		Scope: cplane.ScopeSpec{
			Locators:             []string{"main"},
			VRFs:                 []string{"vpn-a"},
			EndpointSlots:        []uint32{33},
			PrefixSIDSubSubTLVs:  []uint32{252},
			LargeCommunityAdmins: []uint32{65000},
		},
		Config: []byte(`{"schema_version":1,"routing":{"prefix":"10.88.0.0/24","next_hop":"2001:db8::1","prefix_sid_sub_sub_tlvs":[{"type":252,"value_hex":"deadbeef"}],"large_communities":["65000:100:200"]}}`),
	})
	last, ok := sender.LastDeclaration()
	if !ok || len(last.Routes) != 1 {
		t.Fatalf("sender last declaration = %+v, want 1 advertised route", last)
	}
	r := last.Routes[0]
	if len(r.GetPrefixSidSubSubTlvs()) != 1 || r.GetPrefixSidSubSubTlvs()[0].GetType() != 252 {
		t.Fatalf("sender Sub-Sub-TLVs = %+v, want type 252", r.GetPrefixSidSubSubTlvs())
	}
	if len(r.GetLargeCommunities()) != 1 || r.GetLargeCommunities()[0].GetGlobalAdmin() != 65000 {
		t.Fatalf("sender LargeCommunities = %+v, want admin 65000", r.GetLargeCommunities())
	}

	receiver := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Capabilities: []string{"headend"},
		Behaviors:    []uint16{0x8001},
		Scope:        cplane.ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8"}},
		Config:       []byte(`{"schema_version":1,"routing":{"match_sub_sub_tlv_type":252,"match_large_community":"65000:100:200"}}`),
	})
	nonMatching := advertise("10.88.1.0/24", "fd00:bb::1")
	nonMatching.EndpointBehavior = 0x8001
	nonMatching.LargeCommunities = []*v1.PluginLargeCommunity{{GlobalAdmin: 65000, LocalData1: 100, LocalData2: 999}}
	if _, err := receiver.Route(nonMatching); err != nil {
		t.Fatalf("receiver non-matching route: %v", err)
	}
	if decl, ok := receiver.LastDeclaration(); ok && len(decl.Entries) > 0 {
		t.Fatalf("receiver steered non-matching route: %+v", decl)
	}

	matching := advertise("10.88.0.0/24", "fd00:bb::1")
	matching.EndpointBehavior = 0x8001
	matching.PrefixSidSubSubTlvs = []*v1.PluginPrefixSidSubSubTlv{{Type: 252, Value: []byte{0xde, 0xad, 0xbe, 0xef}}}
	matching.LargeCommunities = []*v1.PluginLargeCommunity{{GlobalAdmin: 65000, LocalData1: 100, LocalData2: 200}}
	if _, err := receiver.Route(matching); err != nil {
		t.Fatalf("receiver matching route: %v", err)
	}
	decl, ok := receiver.LastDeclaration()
	if !ok || len(decl.Entries) != 1 || decl.Entries[0].TriggerPrefix != "10.88.0.0/24" {
		t.Fatalf("receiver headend declaration = %+v, want 10.88.0.0/24", decl)
	}
}

func TestSDKPluginOpaqueFamilyScopeEnforcement(t *testing.T) {
	spec := bgp.OpaqueFamilySpec{
		Name:            bgp.Family("slice_session_v4"),
		AFI:             1,
		SAFI:            220,
		HeaderBeforeLen: 1,
		LengthFieldLen:  1,
		KeyBytes:        15,
		HasRD:           true,
		RDOffset:        2,
	}
	if err := bgp.RegisterOpaqueFamily(spec); err != nil {
		t.Fatalf("RegisterOpaqueFamily: %v", err)
	}
	t.Cleanup(func() { bgp.UnregisterOpaqueFamily(spec.Name) })

	sc, err := cplane.ParseScope(cplane.ScopeSpec{
		VRFs:           []string{"vpn-a"},
		OpaqueFamilies: []string{"slice_session_v4"},
	})
	if err != nil {
		t.Fatalf("ParseScope: %v", err)
	}
	nlri := make([]byte, 20)
	nlri[0] = 1
	nlri[1] = 18
	nlri[10] = 24
	nlri[11], nlri[12], nlri[13] = 10, 200, 1
	chunk := &v1.PluginApplyChunk{
		AdvertisedRoutes: []*v1.PluginAdvertisedRoute{{
			Family:     "slice_session_v4",
			Vrf:        "vpn-a",
			NextHop:    "fd00:1::1",
			OpaqueNlri: nlri,
		}},
	}
	if err := cplane.ValidateChunkInScope(v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, chunk, sc); err != nil {
		t.Fatalf("ValidateChunkInScope authorized opaque route: %v", err)
	}
	ungranted, err := cplane.ParseScope(cplane.ScopeSpec{VRFs: []string{"vpn-a"}})
	if err != nil {
		t.Fatalf("ParseScope ungranted: %v", err)
	}
	if err := cplane.ValidateChunkInScope(v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE, chunk, ungranted); err == nil {
		t.Fatal("expected ValidateChunkInScope to reject ungranted opaque family")
	}
}

func TestSDKPluginNextLocalSID(t *testing.T) {
	sender := cplaneharness.New(t, exampleModule(t), cplaneharness.Options{
		Capabilities: []string{"advertise", "local_sid"},
		Behaviors:    []uint16{0x8001},
		Scope:        cplane.ScopeSpec{Locators: []string{"usid"}, VRFs: []string{"vpn-a"}, EndpointSlots: []uint32{33}},
		Config:       []byte(`{"schema_version":1,"next_csid_format":"F3216","routing":{"prefix":"10.77.0.0/24","next_hop":"2001:db8::1"}}`),
	})
	var sid *v1.PluginLocalSid
	var adv *v1.PluginAdvertisedRoute
	for _, d := range sender.Declarations() {
		if len(d.LocalSIDs) == 1 {
			sid = d.LocalSIDs[0]
		}
		if len(d.Routes) == 1 {
			adv = d.Routes[0]
		}
	}
	if sid.GetCsidFlavor() != cplane.CSIDFlavorNext || sid.GetExpectedCsidFormat() != "F3216" || len(sid.AuxRaw) != 1 || sid.AuxRaw[0] != 1 || sid.ArgumentLen != 0 {
		t.Fatalf("SID declaration: %v", sid)
	}
	if adv.GetSrv6Sid() != "fd00:bb:0:1::" || adv.GetEndpointBehavior() != 0x8001 {
		t.Fatalf("advertisement: %v", adv)
	}
}
