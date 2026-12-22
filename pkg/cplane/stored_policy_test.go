package cplane

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
)

// A stored plugin whose input policy no longer parses does not start, and the
// routes it was delegated stay away from the built-in appliers before and
// after the failed restore, until it is unregistered or forgotten: its forwarding state may
// still be installed. The reason is in stats, and the log says the delegation
// is kept. A route outside the delegation still reaches the built-ins when the
// part of the policy that excludes it can be read.
func TestStoredPolicyThatNoLongerParsesKeepsItsDelegation(t *testing.T) {
	addGrant := func(p *v1.CplaneInputPolicy) {
		p.Contexts[0].Grants = append(p.Contexts[0].Grants, &v1.CplaneInputGrant{
			Families: []string{"left_family"}, Peers: []string{"192.0.2.1"},
		})
	}
	for _, tc := range []struct {
		name   string
		change func(*Registration)
		reason string
		// widened is a policy whose route targets cannot be read, so the
		// delegation is bounded by the target VRF alone.
		widened bool
	}{
		{name: "another grant names a family that left the configuration",
			change: func(r *Registration) { addGrant(r.Input) }, reason: `input "mobile": unknown`},
		{name: "the delegating grant names a family that left the configuration",
			change: func(r *Registration) {
				g := r.Input.Contexts[0].Grants[0]
				g.Families = append([]string{"left_family"}, g.Families...)
			}, reason: `input "mobile": unknown`},
		{name: "the subscription names it too, so the manifest does not load",
			change: func(r *Registration) {
				r.Families = []bgp.Family{bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6, bgp.FamilyEVPN, "left_family"}
				addGrant(r.Input)
			}, reason: "left_family"},
		{name: "no route targets",
			change: func(r *Registration) { r.Input.Contexts[0].Grants[0].RouteTargets = nil },
			reason: "needs route targets", widened: true},
		{name: "a route target that cannot be read",
			change: func(r *Registration) {
				r.Input.Contexts[0].Grants[0].RouteTargets = []string{"65000:8", "nonsense"}
			}, reason: `route target "nonsense"`, widened: true},
		{name: "a peer that cannot be read",
			change: func(r *Registration) {
				r.Input.Contexts[0].Grants[0].Peers = []string{"198.51.100.1", "nonsense"}
			}, reason: "input \"mobile\""},
		{name: "a prefix that cannot be read",
			change: func(r *Registration) {
				r.Input.Contexts[0].Grants[0].Prefixes = []string{"203.0.113.0/24", "nonsense"}
			}, reason: `invalid prefix "nonsense"`},
		{name: "no grant",
			change: func(r *Registration) { r.Input.Contexts[0].Grants = nil }, reason: "grant count", widened: true},
		{name: "an empty family list",
			change: func(r *Registration) { r.Input.Contexts[0].Grants[0].Families = nil },
			reason: "invalid grant bounds"},
		{name: "one of two grants is missing",
			change: func(r *Registration) {
				g := r.Input.Contexts[0].Grants[0]
				g.RouteTargets = []string{"65000:8"}
				r.Input.Contexts[0].Grants = []*v1.CplaneInputGrant{g, nil}
			}, reason: "invalid grant bounds", widened: true},
		{name: "one of two grants lost its families",
			change: func(r *Registration) {
				g := r.Input.Contexts[0].Grants[0]
				lost := &v1.CplaneInputGrant{RouteTargets: g.RouteTargets}
				g.RouteTargets = []string{"65000:8"}
				r.Input.Contexts[0].Grants = []*v1.CplaneInputGrant{g, lost}
			}, reason: "invalid grant bounds"},
		{name: "one of two grants has an empty family name",
			change: func(r *Registration) {
				g := r.Input.Contexts[0].Grants[0]
				lost := &v1.CplaneInputGrant{Families: []string{""}, RouteTargets: g.RouteTargets}
				g.RouteTargets = []string{"65000:8"}
				r.Input.Contexts[0].Grants = []*v1.CplaneInputGrant{g, lost}
			}, reason: `input "mobile"`},
		{name: "a limit that is now too high",
			change: func(r *Registration) { r.Input.MaxPaths = 1 << 30 }, reason: "max_paths exceeds"},
		{name: "a version this daemon does not know",
			change: func(r *Registration) { r.Input.Version = 2 }, reason: "version 1"},
	} {
		for how, release := range map[string]func(*Manager, string) error{
			"unregister": func(m *Manager, name string) error { return m.Unregister(context.Background(), name) },
			"forget":     (*Manager).Forget,
		} {
			t.Run(tc.name+"/"+how, func(t *testing.T) {
				ctx := context.Background()
				store := newTestStore(t)
				caps, err := wasm.ParseCapabilities([]string{"headend", "mup", "evpn"})
				if err != nil {
					t.Fatal(err)
				}
				reg := storedRegistration(t)
				reg.Families, reg.Behaviors, reg.Capabilities, reg.Input = nil, nil, caps, compositionPolicy()
				tc.change(&reg)
				if err := store.Save(reg); err != nil {
					t.Fatal(err)
				}

				feed := &rollbackRouteFeed{}
				d := demux.New(feed, nil, nil)
				t.Cleanup(d.Stop)
				installed := map[bgp.Family]int{}
				if _, err := d.RegisterBuiltin("builtin", []bgp.Family{bgp.FamilyMUPIPv4, bgp.FamilyEVPN}, func(ev bgp.RouteEvent) {
					if !ev.IsWithdraw {
						installed[ev.Family]++
					}
				}); err != nil {
					t.Fatal(err)
				}
				// deliver gives the built-in a MUP and an EVPN route and checks
				// whether it received both or neither.
				deliver := func(when, rt string, want int) {
					t.Helper()
					clear(installed)
					feed.emit(mupWithRouteTarget(t, rt))
					feed.emit(evpnPolicyPath(t, false, rt, 7, "02:00:00:00:00:01", "2001:db8::1", "fd00:2::1"))
					if installed[bgp.FamilyMUPIPv4] != want || installed[bgp.FamilyEVPN] != want {
						t.Fatalf("%s: a built-in received %v, want %d of each family", when, installed, want)
					}
				}
				vrf, bd := "", uint16(100)
				core, logs := observer.New(zap.WarnLevel)
				m, err := NewManager(ManagerConfig{
					Source: d, Store: store, Headend: newFakeHeadendOps(), Logger: zap.New(core),
					ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return vrf, bd, true },
				})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { m.Close(ctx) })
				if err := d.Start(); err != nil {
					t.Fatal(err)
				}
				deliver("before the restore", "65000:7", 0)
				_ = m.Restore(ctx) // a manifest that does not load is also an error of the listing
				if un := m.Unrestored(); len(un) != 1 || !strings.Contains(un[0].Reason, tc.reason) {
					t.Fatalf("unrestored = %+v, want the reason %q", un, tc.reason)
				}
				if n := logs.FilterMessageSnippet("keeping the MUP and EVPN routes delegated").Len(); n != 1 {
					t.Errorf("the kept delegation was logged %d times, want once", n)
				}
				deliver("after the failed restore", "65000:7", 0)
				deliver("another route target", "65000:9", map[bool]int{false: 1, true: 0}[tc.widened])
				vrf, bd = "other", 200
				deliver("another VRF and bridge domain", "65000:7", 1)
				vrf, bd = "", 100
				if err := release(m, reg.Name); err != nil {
					t.Fatal(err)
				}
				deliver("after the plugin is released", "65000:7", 1)
			})
		}
	}
}

// mupWithRouteTarget is an ST2 route, whose attributes are the fixture's except
// for the route target.
func mupWithRouteTarget(t *testing.T, rt string) bgp.RouteEvent {
	t.Helper()
	ev := mupFixture(t)[2]
	for i, attr := range ev.BGPPath.Attributes {
		ev.BGPPath.Attributes[i] = bytes.Replace(attr, routeTarget(t, "65000:7"), routeTarget(t, rt), 1)
	}
	return ev
}

func routeTarget(t *testing.T, rt string) []byte {
	t.Helper()
	set, err := inputRouteTargets([]string{rt})
	if err != nil {
		t.Fatal(err)
	}
	for raw := range set {
		return []byte(raw)
	}
	return nil
}

// What a policy delegates is the same whether it is read to run the plugin or
// to keep its delegation. st1, st2 and evpn say whether it delegates the
// fixture's session routes and an EVPN route; a discovery route is never
// delegated.
func TestStoredDelegationMatchesTheParsedPolicy(t *testing.T) {
	events := append(mupFixture(t), evpnPolicyPath(t, false, "65000:7", 7, "02:00:00:00:00:01", "2001:db8::1", "fd00:2::1"))
	for name, tc := range map[string]struct {
		change         func(*v1.CplaneInputContext)
		st1, st2, evpn bool
	}{
		"as is":                {func(*v1.CplaneInputContext) {}, true, true, true},
		"another route target": {func(c *v1.CplaneInputContext) { c.Grants[0].RouteTargets = []string{"65000:8"} }, false, false, false},
		"another peer":         {func(c *v1.CplaneInputContext) { c.Grants[0].Peers = []string{"198.51.100.1"} }, false, false, false},
		"every peer":           {func(c *v1.CplaneInputContext) { c.Grants[0].Peers = []string{"0.0.0.0/0", "::/0"} }, true, true, true},
		"another prefix":       {func(c *v1.CplaneInputContext) { c.Grants[0].Prefixes = []string{"203.0.113.0/24"} }, false, false, false},
		"one prefix":           {func(c *v1.CplaneInputContext) { c.Grants[0].Prefixes = []string{"10.0.0.0/8"} }, true, false, false},
		"another family":       {func(c *v1.CplaneInputContext) { c.Grants[0].Families = []string{"mup_ipv6", "evpn"} }, false, false, true},
		"one type":             {func(c *v1.CplaneInputContext) { c.DelegateMupTypes = []uint32{4} }, false, true, true},
		"another VRF":          {func(c *v1.CplaneInputContext) { c.MupVrf = "red" }, false, false, true},
		"none":                 {func(c *v1.CplaneInputContext) { c.DelegateMupTypes, c.DelegateEvpn = nil, false }, false, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			raw := compositionPolicy()
			tc.change(raw.Contexts[0])
			parsed, err := parseInputPolicy(raw, nil)
			if err != nil {
				t.Fatal(err)
			}
			stored := storedDelegation(raw)
			if stored.hasDelegation() != parsed.hasDelegation() {
				t.Fatalf("hasDelegation = %v, want %v", stored.hasDelegation(), parsed.hasDelegation())
			}
			target := func(bgp.RouteEvent) (string, uint16, bool) { return "", 100, true }
			for i, ev := range events {
				want := tc.evpn
				if ev.MUP != nil {
					want = map[bgp.MUPRouteType]bool{bgp.MUPRouteTypeT1ST: tc.st1, bgp.MUPRouteTypeT2ST: tc.st2}[ev.MUP.Type]
				}
				if got, running := stored.delegates(ev, target), parsed.delegates(ev, target); got != want || running != want {
					t.Errorf("route %d: delegated %v when stored and %v when running, want %v", i, got, running, want)
				}
			}
		})
	}
}

// A stored policy that also names discovery types, which no policy may
// delegate, keeps only the session routes from the built-ins: they resolve
// the sessions of other VRFs with the discovery routes.
func TestStoredDelegationLeavesDiscoveryRoutes(t *testing.T) {
	raw := compositionPolicy()
	raw.Contexts[0].DelegateMupTypes = []uint32{1, 2, 4}
	stored := storedDelegation(raw)
	for _, ev := range mupFixture(t) {
		got := stored.delegates(ev, func(bgp.RouteEvent) (string, uint16, bool) { return "", 100, true })
		if want := ev.MUP.Type == bgp.MUPRouteTypeT2ST; got != want {
			t.Errorf("%s: delegated %v, want %v", ev.MUP.Type, got, want)
		}
	}
	if !slices.Equal(raw.Contexts[0].DelegateMupTypes, []uint32{1, 2, 4}) {
		t.Error("the stored policy was changed")
	}
}

// A stored policy with EVPN delegation on an invalid bridge domain (0 or
// above 65535) delegates nothing: EVPN RT5 routes resolve with bridge domain 0,
// so treating 0 as a valid bridge domain would withhold L3 EVPN routes from
// the built-in applier. Forgetting a stored policy whose only delegation fields
// are non-delegable also leaves the built-in appliers alone (no refresh).
func TestStoredDelegationIgnoresInvalidTargetsAndForgetLeavesBuiltinsAlone(t *testing.T) {
	evpnRT5Target := func(bgp.RouteEvent) (string, uint16, bool) { return "tenant-vrf", 0, true }
	evpnRoute := evpnPolicyPath(t, false, "65000:7", 7, "02:00:00:00:00:01", "2001:db8::1", "fd00:2::1")

	for _, tc := range []struct {
		name   string
		change func(*v1.CplaneInputContext)
		reason string
	}{
		{
			name: "evpn bridge domain zero",
			change: func(c *v1.CplaneInputContext) {
				c.DelegateMupTypes, c.DelegateEvpn, c.BridgeDomain = nil, true, 0
			},
			reason: "needs a bridge domain",
		},
		{
			name: "evpn bridge domain out of range",
			change: func(c *v1.CplaneInputContext) {
				c.DelegateMupTypes, c.DelegateEvpn, c.BridgeDomain = nil, true, 65536
			},
			reason: "needs a bridge domain",
		},
		{
			name: "only discovery MUP types",
			change: func(c *v1.CplaneInputContext) {
				c.DelegateMupTypes, c.DelegateEvpn, c.BridgeDomain = []uint32{1, 2}, false, 0
			},
			reason: "only MUP ST1/ST2",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := compositionPolicy()
			tc.change(raw.Contexts[0])
			stored := storedDelegation(raw)
			if stored.hasDelegation() {
				t.Fatalf("storedDelegation.hasDelegation() = true, want false")
			}
			if stored.delegates(evpnRoute, evpnRT5Target) {
				t.Fatalf("storedDelegation delegated an EVPN route resolved with bd=0")
			}

			store := newTestStore(t)
			reg := delegatingRegistration(t)
			tc.change(reg.Input.Contexts[0])
			if err := store.Save(reg); err != nil {
				t.Fatal(err)
			}
			r := startDelegationDaemon(t, store)
			if err := r.m.Restore(context.Background()); err != nil {
				t.Fatal(err)
			}
			if un := r.m.Unrestored(); len(un) != 1 || !strings.Contains(un[0].Reason, tc.reason) {
				t.Fatalf("unrestored = %+v, want reason containing %q", un, tc.reason)
			}
			r.feed.emit(mupFixture(t)[2])
			if r.installed != 1 {
				t.Fatalf("setup: built-in received route %d times, want 1", r.installed)
			}
			if err := r.m.Forget(reg.Name); err != nil {
				t.Fatal(err)
			}
			if r.installed != 1 {
				t.Fatalf("after forget: built-in received route %d times, want 1 (no refresh)", r.installed)
			}
		})
	}
}

// A manifest that could only be read after the manager was built has its
// delegation reserved by the restore. A damaged context in it is skipped, also
// when another plugin asks for a delegation.
func TestRestoreReservesADelegationFirstReadThen(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	feed := &rollbackRouteFeed{}
	d := demux.New(feed, nil, nil)
	t.Cleanup(d.Stop)
	received := 0
	if _, err := d.RegisterBuiltin("builtin", []bgp.Family{bgp.FamilyMUPIPv4}, func(ev bgp.RouteEvent) {
		if !ev.IsWithdraw {
			received++
		}
	}); err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(ManagerConfig{Source: d, Store: store, Headend: newFakeHeadendOps(),
		ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return "", 100, true }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(ctx) })
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	reg := storedRegistration(t)
	reg.Behaviors, reg.Input = nil, compositionPolicy()
	reg.Families = []bgp.Family{bgp.FamilyMUPIPv4, "left_family"}
	reg.Input.Contexts = append([]*v1.CplaneInputContext{nil}, reg.Input.Contexts...)
	if err := store.Save(reg); err != nil {
		t.Fatal(err)
	}
	if err := m.Restore(ctx); err == nil {
		t.Fatal("a manifest naming an unknown family was restored")
	}
	feed.emit(mupWithRouteTarget(t, "65000:7"))
	if received != 0 {
		t.Fatal("a built-in received a delegated route after the restore")
	}
	policy, err := parseInputPolicy(compositionPolicy(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.checkInputRegistration(Registration{Name: "other"}, policy); !errors.Is(err, ErrGrantHeld) {
		t.Fatalf("another plugin asking for the same delegation: %v, want ErrGrantHeld", err)
	}
}

// A manifest that was read when the manager was built and is damaged before the
// restore keeps the delegation that was read, and the log says so.
func TestDelegationIsReportedWhenTheManifestIsDamagedLater(t *testing.T) {
	store := newTestStore(t)
	reg := delegatingRegistration(t)
	if err := store.Save(reg); err != nil {
		t.Fatal(err)
	}
	r := startDelegationDaemon(t, store)
	core, logs := observer.New(zap.WarnLevel)
	r.m.logger = zap.New(core)
	if err := os.WriteFile(store.manifestPath(reg.Name), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.m.Restore(context.Background()); err == nil {
		t.Fatal("a damaged manifest was restored")
	}
	r.feed.emit(mupWithRouteTarget(t, "65000:7"))
	if n := logs.FilterMessageSnippet("keeping the MUP and EVPN routes delegated").Len(); r.installed != 0 || n != 1 {
		t.Fatalf("the built-in received the delegated route %d times and the kept delegation was logged %d times, want 0 and 1", r.installed, n)
	}
}

// blockingClaims runs block when a registration takes its claims, which is
// after the restore has read the manifest and before the plugin is saved.
type blockingClaims struct {
	*demux.ClaimRegistry
	block func()
}

func (c *blockingClaims) Replace(name string, behaviors []uint16) error {
	if c.block != nil {
		c.block()
		c.block = nil
	}
	return c.ClaimRegistry.Replace(name, behaviors)
}

// A restored plugin that runs but could not be saved again applies the routes
// it was delegated, so the log does not say that they are not updated. The
// store loses the manifest of one plugin here, and the module of the other.
func TestRestoredButUnsavedPluginIsNotReportedAsWithholding(t *testing.T) {
	native := delegatingRegistration(t)
	// A plugin with an input policy is always configured, and this fixture
	// accepts any configuration.
	echo, err := os.ReadFile(filepath.Join("wasm", "testdata", "echo.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	module := native
	module.Name, module.Backend, module.Module = "echo", BackendWASM, echo
	module.NativeID, module.NativeVersion, module.NativeIdentity, module.Config = "", "", "", nil
	t.Run("manifest", func(t *testing.T) {
		testRestoredButUnsaved(t, native, func(s *Store) { blockManifestRemoval(t, s, native.Name) })
	})
	t.Run("module", func(t *testing.T) {
		testRestoredButUnsaved(t, module, func(s *Store) {
			path := filepath.Join(s.dir, moduleFileName(module.Name, module.Module))
			if err := errors.Join(os.Remove(path), os.MkdirAll(filepath.Join(path, "blocker"), 0o700)); err != nil {
				t.Fatal(err)
			}
		})
	})
}

func testRestoredButUnsaved(t *testing.T, reg Registration, lose func(*Store)) {
	ctx := context.Background()
	store := newTestStore(t)
	if err := store.Save(reg); err != nil {
		t.Fatal(err)
	}
	claims := &blockingClaims{ClaimRegistry: demux.NewClaimRegistry(nil)}
	d := demux.New(&rollbackRouteFeed{}, nil, nil)
	d.SetClaimRegistry(claims.ClaimRegistry)
	t.Cleanup(d.Stop)
	maps := newServiceFake()
	core, logs := observer.New(zap.WarnLevel)
	m, err := NewManager(ManagerConfig{
		AllowNative: true, Source: d, Store: store, Claims: claims, Headend: maps, ForwardingMaps: maps, Logger: zap.New(core),
		ResolveMUPInstance: func(string) (uint32, error) { return 7, nil },
		ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return "", 0, true },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(ctx) })
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	claims.block = func() { lose(store) }
	if err := m.Restore(ctx); err != nil {
		t.Fatal(err)
	}
	if un := m.Unrestored(); len(m.List()) != 1 || len(un) != 1 {
		t.Fatalf("setup: running %v, unrestored %+v, log %+v", m.List(), un, logs.All())
	}
	if n := logs.FilterMessageSnippet("keeping the MUP and EVPN routes delegated").Len(); n != 0 {
		t.Errorf("the running plugin was reported as not updating its routes %d times", n)
	}
}

// What is wrong with the request is an InvalidRegistrationError; a policy or a
// delegation something else holds is not, since the same request succeeds once
// that is released.
func TestInputRegistrationRefusalsAreClassified(t *testing.T) {
	ctx := context.Background()
	src := &compositionSource{newFakeSource()}
	f := newServiceFake()
	m, err := NewManager(ManagerConfig{AllowNative: true, Source: src, Headend: f, ForwardingMaps: f,
		ResolveMUPInstance: func(string) (uint32, error) { return 7, nil },
		ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return "", 0, true }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(ctx) })
	caps, err := wasm.ParseCapabilities([]string{"headend", "mup", "evpn"})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8", "192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	running := compositionBackendRegistration(t, BackendNative)
	running.Name, running.Input, running.Capabilities, running.Scope = "holder", compositionPolicy(), caps, scope
	running.Config = []byte(`{"context":"mobile","source":"fd00:feed::1","args_offset":7}`)
	if err := m.Register(ctx, running); err != nil {
		t.Fatal(err)
	}
	held := compositionPolicy()
	held.Contexts[0].MupVrf, held.Contexts[0].BridgeDomain = "", 200
	m.recordUnrestored(Registration{Name: "lost", Input: held}, errors.New("test"))

	for _, tc := range []struct {
		name   string
		change func(*Registration)
		want   error // nil: the request is wrong
	}{
		{"no route targets", func(r *Registration) { r.Input.Contexts[0].Grants[0].RouteTargets = nil }, nil},
		{"unknown family", func(r *Registration) { r.Input.Contexts[0].Grants[0].Families = []string{"nonsense"} }, nil},
		{"stale beyond the SID hold", func(r *Registration) { r.Input.StaleSeconds = 20 }, nil},
		{"MUP delegation without the capability", func(r *Registration) { r.Capabilities, _ = wasm.ParseCapabilities([]string{"headend", "evpn"}) }, nil},
		{"EVPN delegation without the capability", func(r *Registration) { r.Capabilities, _ = wasm.ParseCapabilities([]string{"headend", "mup"}) }, nil},
		{"delegated VRF outside the scope", func(r *Registration) { r.Input.Contexts[0].MupVrf = "red" }, nil},
		{"ST2 delegation without endpoints", func(r *Registration) { r.Input.Contexts[0].EndpointPrefixes = nil }, nil},
		{"plugin name", func(r *Registration) { r.Name = "a/b" }, nil},
		{"policy of the running plugin", func(r *Registration) { r.Name, r.Input.MaxPaths = "holder", 7 }, ErrInputPolicyHeld},
		{"policy of the unrestored plugin", func(r *Registration) { r.Name = "lost" }, ErrInputPolicyHeld},
		{"MUP routes of the running plugin", func(r *Registration) {
			m.clearUnrestored("lost")
			r.Input.Contexts[0].DelegateEvpn, r.Input.Contexts[0].BridgeDomain = false, 0
		}, ErrGrantHeld},
		{"bridge domain of the running plugin", func(r *Registration) {
			m.clearUnrestored("lost")
			r.Input.Contexts[0].DelegateMupTypes = nil
		}, ErrGrantHeld},
		{"bridge domain of the unrestored plugin", func(r *Registration) {
			r.Input.Contexts[0].DelegateMupTypes, r.Input.Contexts[0].BridgeDomain = nil, 200
		}, ErrGrantHeld},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m.recordUnrestored(Registration{Name: "lost", Input: held}, errors.New("test"))
			reg := running
			reg.Name, reg.Input = "new", proto.Clone(compositionPolicy()).(*v1.CplaneInputPolicy)
			tc.change(&reg)
			err := m.Register(ctx, reg)
			var invalid *InvalidRegistrationError
			if err == nil || errors.As(err, &invalid) != (tc.want == nil) || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("Register = %v (invalid request: %v), want %v", err, invalid != nil, tc.want)
			}
		})
	}
}
