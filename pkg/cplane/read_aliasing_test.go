package cplane

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// scribble changes every value reachable from v through exported fields,
// pointers, slices and maps, as a caller that edits what it was handed could.
func scribble(v reflect.Value) {
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			scribble(v.Elem())
		}
	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			scribble(v.Index(i))
		}
	case reflect.Map:
		v.Clear()
	case reflect.Struct:
		exported := false
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				exported = true
				scribble(v.Field(i))
			}
		}
		if !exported && v.CanSet() {
			v.SetZero()
		}
	case reflect.String:
		v.SetString(v.String() + "-edited")
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(v.Int() ^ 1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(v.Uint() ^ 1)
	}
}

// requireFilled fails on an empty list reachable from v: editing one shows
// nothing about whether it is shared.
func requireFilled(t *testing.T, path string, v reflect.Value) {
	t.Helper()
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			t.Fatalf("%s is nil", path)
		}
		requireFilled(t, path, v.Elem())
	case reflect.Slice:
		if v.Len() == 0 {
			t.Fatalf("%s is empty", path)
		}
		for i := range v.Len() {
			requireFilled(t, path, v.Index(i))
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if f := v.Type().Field(i); f.IsExported() {
				requireFilled(t, path+"."+f.Name, v.Field(i))
			}
		}
	}
}

// requireReports fails unless st shows what reg was granted.
func requireReports(t *testing.T, st PluginStats, reg Registration) {
	t.Helper()
	families := make([]string, 0, len(reg.Families))
	for _, f := range reg.Families {
		families = append(families, string(f))
	}
	slices.Sort(families)
	if st.Name != reg.Name || !proto.Equal(st.Input, reg.Input) || !reflect.DeepEqual(st.Scope, reg.Scope) ||
		!slices.Equal(st.Behaviors, reg.Behaviors) || !slices.Equal(st.Families, families) ||
		!slices.Equal(st.Capabilities, reg.Capabilities.Names()) {
		t.Fatalf("stats %+v do not show the registration %+v", st, reg)
	}
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// delegationRecorder keeps the matcher the manager withholds routes from the
// built-in appliers with.
type delegationRecorder struct {
	*compositionSource
	mu        sync.Mutex
	delegated func(bgp.RouteEvent) bool
}

func (s *delegationRecorder) SetDelegation(_ string, match func(bgp.RouteEvent) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delegated = match
}

func (s *delegationRecorder) delegates(ev bgp.RouteEvent) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.delegated != nil && s.delegated(ev)
}

// The reader fills every list in stats. The forwarding test needs the MUP
// controller, which does not subscribe to publication topics.
func statsAliasManager(t *testing.T, reader bool) (*Manager, *delegationRecorder, *serviceFake, Registration) {
	t.Helper()
	src := &delegationRecorder{compositionSource: &compositionSource{newFakeSource()}}
	f := newServiceFake()
	registry := &testMaps{tables: map[string]*testMap{}}
	registry.tables[backends] = &testMap{testMaps: registry, name: backends, live: rows{}}
	m, err := NewManager(ManagerConfig{
		Maps:        registry,
		AllowNative: true, Source: src, Headend: f, ForwardingMaps: f, Claims: newFakeClaims(),
		HostFeed:           NewHostFeed(nil),
		ResolveMUPInstance: func(string) (uint32, error) { return 7, nil },
		ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return "tenant", 0, true },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(context.Background()) })
	reg := handoffRegistration(t, BackendNative)
	reg.Input.Contexts[0].MupVrf = "tenant"
	reg.Input.Contexts[0].Grants[0].Peers = []string{"0.0.0.0/0", "::/0"}
	reg.Input.Contexts[0].Grants[0].Prefixes = []string{"0.0.0.0/0"}
	reg.Families = []bgp.Family{bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6, bgp.FamilyEVPN}
	reg.Behaviors = []uint16{0x8002, 0x8001}
	reg.Scope.Locators = []string{"main"}
	reg.Scope.VRFs = []string{"tenant"}
	reg.Scope.HeadendV4Slots = []uint32{16}
	reg.Scope.Maps = []string{backends}
	reg.Capabilities[wasm.CapMap] = struct{}{}
	reg.Scope.HeadendV6Slots = []uint32{17}
	reg.Scope.EndpointSlots = []uint32{32}
	reg.Scope.PrefixSIDSubSubTLVs = []uint32{200}
	reg.Scope.LargeCommunityAdmins = []uint32{65000}
	reg.Scope.OpaqueFamilies = []string{"custom"}
	reg.Scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
	reg.Scope.AdvertisePrefixes = []string{anycastPrefix}
	reg.Scope.SRPolicyColors = []string{"128-130"}
	reg.Scope.SRPolicyEndpoints = []string{"2001:db8::/64"}
	reg.Scope.SRPolicyMaxPreference = 120
	if reader {
		reg.NativeID = "custom-behavior"
		reg.Config = []byte(`{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","behavior":32769}}`)
		reg.Scope.Observe = []string{"link:svc0", "plugin:edge"}
	}
	if err := m.Register(context.Background(), reg); err != nil {
		t.Fatal(err)
	}
	handoffIdle(t, m)
	return m, src, f, reg
}

// What the stats and the list return is the caller's: editing any of it
// leaves the running registration, what it is delegated and the comparison a
// later registration goes through as they were.
func TestEditingStatsLeavesTheRunningPluginAlone(t *testing.T) {
	reads := map[string]func(*testing.T, *Manager) PluginStats{
		"StatsFor": func(t *testing.T, m *Manager) PluginStats {
			st, ok := m.StatsFor("handoff")
			if !ok {
				t.Fatal("the plugin is not running")
			}
			return st
		},
		"Stats": func(t *testing.T, m *Manager) PluginStats {
			all := m.Stats()
			if len(all) != 1 {
				t.Fatalf("stats of %d plugins, want 1", len(all))
			}
			return all[0]
		},
	}
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			m, src, _, reg := statsAliasManager(t, true)
			running := func() string {
				m.mu.Lock()
				defer m.mu.Unlock()
				return asJSON(t, m.plugins[reg.Name].reg)
			}
			route := mupFixture(t)[0]
			route.MUP.Type = bgp.MUPRouteTypeT1ST // as its NLRI says
			if !src.delegates(route) {
				t.Fatal("the fixture's route is not delegated")
			}
			// Taken before the first read, which must not change it either.
			wantRunning := running()
			first := read(t, m)
			requireReports(t, first, reg)
			requireFilled(t, "stats", reflect.ValueOf(first))
			wantStats := asJSON(t, first)

			edited := read(t, m)
			scribble(reflect.ValueOf(&edited))
			if proto.Equal(edited.Input, reg.Input) {
				t.Fatal("the edit did not change the returned input policy")
			}
			names := m.List()
			scribble(reflect.ValueOf(&names))

			if got := running(); got != wantRunning {
				t.Errorf("the running registration changed:\n got %s\nwant %s", got, wantRunning)
			}
			if got := asJSON(t, read(t, m)); got != wantStats {
				t.Errorf("the stats changed:\n got %s\nwant %s", got, wantStats)
			}
			if got := m.List(); len(got) != 1 || got[0] != reg.Name {
				t.Errorf("List() = %v, want the running plugin", got)
			}
			if !src.delegates(route) {
				t.Error("a delegated route is no longer withheld from the built-in appliers")
			}

			other := reg
			other.Input = proto.Clone(reg.Input).(*v1.CplaneInputPolicy)
			other.Input.Contexts[0].Grants[0].Peers = []string{"192.0.2.9"}
			if err := m.Register(context.Background(), other); !errors.Is(err, ErrInputPolicyHeld) {
				t.Errorf("registering another input policy: %v, want ErrInputPolicyHeld", err)
			}
			if err := m.Register(context.Background(), reg); err != nil {
				t.Errorf("registering the same input policy again: %v", err)
			}
			handoffIdle(t, m)
		})
	}
}

// Two readers may each edit what they were handed while the plugin is
// delivered routes and reports on them. The race detector is the check.
func TestStatsReadersMayEditConcurrently(t *testing.T) {
	m, src, f, reg := statsAliasManager(t, false)
	routes := mupFixture(t)
	routes[0].MUP.Type = bgp.MUPRouteTypeT1ST // as its NLRI says
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 25 {
				st, _ := m.StatsFor(reg.Name)
				scribble(reflect.ValueOf(&st))
				all := m.Stats()
				scribble(reflect.ValueOf(&all))
			}
		})
	}
	for _, ev := range routes {
		if !src.emit(reg.Name, ev) {
			t.Error("the plugin has no handler")
		}
		if !src.delegates(routes[0]) {
			t.Error("a delegated route is no longer withheld from the built-in appliers")
		}
	}
	wg.Wait()
	if !m.WaitIdle(reg.Name, 5*time.Second) {
		t.Fatal("the plugin did not drain")
	}
	if _, ok := f.getV4("10.0.0.1/32"); !ok {
		t.Error("the plugin did not install the entry of the delivered routes")
	}
	st, _ := m.StatsFor(reg.Name)
	requireReports(t, st, reg)
}

// The unrestored listing is a copy as well: the manager keeps reporting the
// behaviors it holds, and keeps the input policy and the scope it compares a
// later registration with.
func TestEditingTheUnrestoredListLeavesTheHeldRecordAlone(t *testing.T) {
	d := newDrainManager(t)
	if st, ok := d.m.StatsFor("hp"); !ok || st.Input != nil {
		t.Fatalf("running %t with input policy %v, want a plugin without one", ok, st.Input)
	}
	d.adv.mu.Lock()
	d.adv.failWithdraw = d.routeOn
	d.adv.mu.Unlock()
	narrow := d.reg
	scope, err := ParseScope(ScopeSpec{Locators: []string{"second"}, VRFs: []string{testVRF}, EndpointSlots: []uint32{32, 33}})
	if err != nil {
		t.Fatal(err)
	}
	narrow.Scope = scope
	if err := d.m.Register(context.Background(), narrow); err == nil {
		t.Fatal("a prune whose withdrawal failed reported success")
	}
	// A held input policy, which a plugin without one does not have.
	d.m.unrestoredMu.Lock()
	held := d.m.unrestored["hp"]
	held.input = compositionPolicy()
	d.m.unrestored["hp"] = held
	d.m.unrestoredMu.Unlock()
	want := asJSON(t, []any{held, held.input, held.scope})
	wantListed := asJSON(t, d.m.Unrestored())

	listed := d.m.Unrestored()
	if len(listed) != 1 || len(listed[0].Behaviors) != 1 || len(listed[0].Waiting) != 1 {
		t.Fatalf("unrestored %+v, want one plugin with a behavior and a drain", listed)
	}
	if listed[0].Name != "hp" || listed[0].Behaviors[0] != 0x8001 || !strings.Contains(listed[0].Reason, "simulated withdraw failure") {
		t.Errorf("unrestored %+v, want the plugin with its behavior and the failure", listed[0])
	}
	if listed[0].input != nil || !reflect.DeepEqual(listed[0].scope, Scope{}) {
		t.Errorf("the listing carries the held input policy or scope: %+v", listed[0])
	}
	scribble(reflect.ValueOf(&listed))
	drains := d.m.WaitingDrains("hp")
	scribble(reflect.ValueOf(&drains))

	d.m.unrestoredMu.Lock()
	held = d.m.unrestored["hp"]
	d.m.unrestoredMu.Unlock()
	if got := asJSON(t, []any{held, held.input, held.scope}); got != want {
		t.Errorf("the held record changed:\n got %s\nwant %s", got, want)
	}
	if got := asJSON(t, d.m.Unrestored()); got != wantListed {
		t.Errorf("the listing changed:\n got %s\nwant %s", got, wantListed)
	}
}
