package cplane

import (
	"bytes"
	"context"
	"errors"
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
// after the failed restore, until it is unregistered: its forwarding state may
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
		{name: "a limit that is now too high",
			change: func(r *Registration) { r.Input.MaxPaths = 1 << 30 }, reason: "max_paths exceeds"},
		{name: "a version this daemon does not know",
			change: func(r *Registration) { r.Input.Version = 2 }, reason: "version 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			installed := 0
			if _, err := d.RegisterBuiltin("builtin", []bgp.Family{bgp.FamilyMUPIPv4}, func(ev bgp.RouteEvent) {
				if !ev.IsWithdraw {
					installed++
				}
			}); err != nil {
				t.Fatal(err)
			}
			vrf := ""
			core, logs := observer.New(zap.WarnLevel)
			m, err := NewManager(ManagerConfig{
				Source: d, Store: store, Headend: newFakeHeadendOps(), Logger: zap.New(core),
				ResolveInputTarget: func(bgp.RouteEvent) (string, uint16, bool) { return vrf, 0, true },
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { m.Close(ctx) })
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			delegated := mupFixture(t)[3]
			feed.emit(delegated)
			if installed != 0 {
				t.Fatal("a built-in received a delegated route before the restore")
			}
			_ = m.Restore(ctx) // a manifest that does not load is also an error of the listing
			if un := m.Unrestored(); len(un) != 1 || !strings.Contains(un[0].Reason, tc.reason) {
				t.Fatalf("unrestored = %+v, want the reason %q", un, tc.reason)
			}
			if n := logs.FilterMessageSnippet("keeping the MUP and EVPN routes delegated").Len(); n != 1 {
				t.Errorf("the kept delegation was logged %d times, want once", n)
			}
			feed.emit(delegated)
			if installed != 0 {
				t.Fatal("a built-in received a delegated route after the failed restore")
			}

			// Another route target, and another VRF.
			other, path := delegated, *delegated.BGPPath
			path.Attributes = slices.Clone(path.Attributes)
			changed := false
			for i, attr := range path.Attributes {
				path.Attributes[i] = bytes.Replace(attr, routeTarget(t, "65000:7"), routeTarget(t, "65000:9"), 1)
				changed = changed || !bytes.Equal(path.Attributes[i], attr)
			}
			if !changed {
				t.Fatal("the route carries no route target 65000:7")
			}
			other.BGPPath = &path
			feed.emit(other)
			if want := map[bool]int{false: 1, true: 0}[tc.widened]; installed != want {
				t.Fatalf("a built-in received a route with another route target %d times, want %d", installed, want)
			}
			installed, vrf = 0, "other"
			feed.emit(delegated)
			if installed != 1 {
				t.Fatal("a route of another VRF was withheld from the built-ins")
			}

			installed, vrf = 0, ""
			if err := m.Unregister(ctx, reg.Name); err != nil {
				t.Fatal(err)
			}
			installed = 0
			feed.emit(delegated)
			if installed != 1 {
				t.Fatal("a built-in did not receive the route after the plugin was unregistered")
			}
		})
	}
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
// to keep its delegation.
func TestStoredDelegationMatchesTheParsedPolicy(t *testing.T) {
	events := mupFixture(t)
	for name, change := range map[string]func(*v1.CplaneInputContext){
		"as is":                func(*v1.CplaneInputContext) {},
		"another route target": func(c *v1.CplaneInputContext) { c.Grants[0].RouteTargets = []string{"65000:8"} },
		"another peer":         func(c *v1.CplaneInputContext) { c.Grants[0].Peers = []string{"198.51.100.1"} },
		"every peer":           func(c *v1.CplaneInputContext) { c.Grants[0].Peers = []string{"0.0.0.0/0", "::/0"} },
		"another prefix":       func(c *v1.CplaneInputContext) { c.Grants[0].Prefixes = []string{"203.0.113.0/24"} },
		"some prefixes":        func(c *v1.CplaneInputContext) { c.Grants[0].Prefixes = []string{"10.0.0.0/8"} },
		"another family": func(c *v1.CplaneInputContext) {
			c.Grants[0].Families = []string{"mup_ipv6", "evpn"}
		},
		"one type":    func(c *v1.CplaneInputContext) { c.DelegateMupTypes = []uint32{4} },
		"another VRF": func(c *v1.CplaneInputContext) { c.MupVrf = "red" },
		"none":        func(c *v1.CplaneInputContext) { c.DelegateMupTypes, c.DelegateEvpn = nil, false },
	} {
		t.Run(name, func(t *testing.T) {
			raw := compositionPolicy()
			change(raw.Contexts[0])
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
				if got, want := stored.delegates(ev, target), parsed.delegates(ev, target); got != want {
					t.Errorf("route %d: delegated %v, want %v", i, got, want)
				}
			}
		})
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
