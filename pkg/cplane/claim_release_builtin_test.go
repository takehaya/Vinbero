package cplane

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"sync"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/cplane/native"
)

// One VRF imports 10.0.0.0/24 from PE1 with a plugin's behavior and from
// PE2 with End.DT4. While the plugin claims the behavior, PE1's path keeps
// PE2's out of that VRF in the built-in applier. Once the claim is
// released -- unregister, forget, or an upgrade that drops the behavior --
// PE2's path reaches the applier, and PE1's, which carries a codepoint the
// applier does not implement, does not. Before, the VRF had no entry for the
// prefix until one of its paths changed.
func TestReleasedClaimHandsTheOtherPathsToTheBuiltins(t *testing.T) {
	for _, leave := range []string{"unregister", "upgrade", "forget"} {
		t.Run(leave, func(t *testing.T) {
			ctx := context.Background()
			feed := &rollbackRouteFeed{}
			claims := demux.NewClaimRegistry(nil)
			d := demux.New(feed, nil, nil)
			d.SetClaimRegistry(claims)
			d.SetVPNImportResolver(func(*bgp.VPNRoute) []uint32 { return []uint32{1} })
			t.Cleanup(d.Stop)
			var mu sync.Mutex
			installed := map[bgp.PathSource]bool{}
			if _, err := d.RegisterBuiltin("builtin", []bgp.Family{bgp.FamilyVPNv4}, func(ev bgp.RouteEvent) {
				mu.Lock()
				defer mu.Unlock()
				if ev.IsWithdraw {
					delete(installed, ev.Source)
				} else {
					installed[ev.Source] = true
				}
			}); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			m, err := NewManager(ManagerConfig{Source: d, Claims: claims, AllowNative: true, Headend: newFakeHeadendOps()})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { m.Close(ctx) })
			reg := Registration{
				Name: "observer", Backend: BackendNative, NativeID: native.BGPObserver,
				Families: []bgp.Family{bgp.FamilyEVPN}, Behaviors: []uint16{0x8001},
			}
			if leave == "forget" {
				// A plugin that would not start still holds its claim.
				if err := claims.Replace(reg.Name, reg.Behaviors); err != nil {
					t.Fatal(err)
				}
				m.recordUnrestored(reg, errors.New("injected restore failure"))
			} else if err := m.Register(ctx, reg); err != nil {
				t.Fatal(err)
			}
			pe1 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
			pe2 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.2")}
			feed.emit(bgp.RouteEvent{Family: bgp.FamilyVPNv4, Source: pe1, EndpointBehavior: 0x8001,
				VPN: &bgp.VPNRoute{RD: "65000:1", Prefix: "10.0.0.0/24"}})
			feed.emit(bgp.RouteEvent{Family: bgp.FamilyVPNv4, Source: pe2, EndpointBehavior: 0x0013,
				VPN: &bgp.VPNRoute{RD: "65000:2", Prefix: "10.0.0.0/24"}})
			mu.Lock()
			if len(installed) != 0 {
				t.Fatalf("while claimed the applier holds %v", installed)
			}
			mu.Unlock()

			switch leave {
			case "unregister":
				err = m.Unregister(ctx, reg.Name)
			case "upgrade":
				reg.Behaviors = nil
				err = m.Register(ctx, reg)
			case "forget":
				err = m.Forget(reg.Name)
			}
			if err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if want := map[bgp.PathSource]bool{pe2: true}; !maps.Equal(installed, want) {
				t.Fatalf("after the claim was released the applier holds %v, want only PE2's path", installed)
			}
		})
	}
}

// subscribeHookSource runs inSubscribe as a registration subscribes, after
// the registration switched the raw claims and before it commits them.
type subscribeHookSource struct {
	*demux.Demux
	inSubscribe func()
}

func (s *subscribeHookSource) RegisterQuiet(name string, families []bgp.Family, handler bgp.RouteHandler) (func(), error) {
	if s.inSubscribe != nil {
		s.inSubscribe()
	}
	return s.Demux.RegisterQuiet(name, families, handler)
}

// An upgrade drops behavior 0x8001, and the only path of 10.0.0.0/24, which
// carries it, is advertised again while the registration runs. The claim is
// gone by then, so the built-in applier is given the path; the release at
// the end of the registration leaves it there. It withdrew it before, and the
// VRF had no entry for the prefix until the path changed again.
func TestReleasedClaimKeepsAPathDeliveredDuringTheUpgrade(t *testing.T) {
	ctx := context.Background()
	feed := &rollbackRouteFeed{}
	claims := demux.NewClaimRegistry(nil)
	d := demux.New(feed, nil, nil)
	d.SetClaimRegistry(claims)
	d.SetVPNImportResolver(func(*bgp.VPNRoute) []uint32 { return []uint32{1} })
	t.Cleanup(d.Stop)
	var mu sync.Mutex
	installed := map[bgp.PathSource]bool{}
	var seen []bgp.RouteEvent
	if _, err := d.RegisterBuiltin("builtin", []bgp.Family{bgp.FamilyVPNv4}, func(ev bgp.RouteEvent) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, ev)
		if ev.IsWithdraw {
			delete(installed, ev.Source)
		} else {
			installed[ev.Source] = true
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	src := &subscribeHookSource{Demux: d}
	m, err := NewManager(ManagerConfig{Source: src, Claims: claims, AllowNative: true, Headend: newFakeHeadendOps()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(ctx) })
	reg := Registration{
		Name: "observer", Backend: BackendNative, NativeID: native.BGPObserver,
		Families: []bgp.Family{bgp.FamilyEVPN}, Behaviors: []uint16{0x8001},
	}
	if err := m.Register(ctx, reg); err != nil {
		t.Fatal(err)
	}
	pe1 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	path := bgp.RouteEvent{Family: bgp.FamilyVPNv4, Source: pe1, EndpointBehavior: 0x8001,
		VPN: &bgp.VPNRoute{RD: "65000:1", Prefix: "10.0.0.0/24"}}
	feed.emit(path)
	mu.Lock()
	if len(installed) != 0 {
		t.Fatalf("while claimed the applier holds %v", installed)
	}
	seen = nil
	mu.Unlock()

	src.inSubscribe = func() { feed.emit(path) }
	reg.Behaviors = nil
	if err := m.Register(ctx, reg); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("the path advertised during the upgrade did not reach the applier")
	}
	if !installed[pe1] {
		t.Fatalf("the path advertised during the upgrade is not installed; the applier saw %+v", seen)
	}
}
