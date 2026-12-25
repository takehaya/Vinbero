package demux

import (
	"reflect"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// plan decides every retained path of a group, whatever order it walks the
// map in: a path that takes a non-delivery branch must not stop the paths
// behind it from being planned. Each group is planned repeatedly so every
// path is seen at the front, in the middle and at the back of the walk.
func TestBuiltinDeliveryStatePlansEveryRetainedPath(t *testing.T) {
	placement := map[string][]uint32{
		"65000:1": {1},
		"65000:2": {9},
		"65000:3": {7},
		"65000:4": {7},
	}
	vrfs := func(ev bgp.RouteEvent) ([]uint32, bool) {
		if ev.VPN == nil {
			return nil, false
		}
		v, ok := placement[ev.VPN.RD]
		return v, ok
	}
	claimed := func(ev bgp.RouteEvent) bool { return ev.EndpointBehavior == 0x8001 }
	claim := func(rd string) bgp.RouteEvent {
		return vpnEventFrom("192.0.2.1", rd, "10.0.0.0/24", 0x8001)
	}
	ordinary := func(rd string) bgp.RouteEvent {
		return vpnEventFrom("192.0.2.2", rd, "10.0.0.0/24", 0x0013)
	}
	deliver := builtinDelivery{deliver: true}

	for _, tc := range []struct {
		name   string
		routes []bgp.RouteEvent
		// want is the decision for each retained path, keyed by RD.
		want  map[string]builtinDelivery
		whole bool
	}{
		{
			// The claimed path's placement is unknown, so the whole group is
			// withheld; the two ordinary paths are still decided.
			name:   "whole group withheld",
			routes: []bgp.RouteEvent{claim("65000:99"), ordinary("65000:1"), ordinary("65000:2")},
			want: map[string]builtinDelivery{
				"65000:99": {},
				"65000:1":  {},
				"65000:2":  {},
			},
			whole: true,
		},
		{
			// No claimed path, so no VRF is taken and all three are delivered.
			name:   "no VRFs taken",
			routes: []bgp.RouteEvent{ordinary("65000:1"), ordinary("65000:2"), ordinary("65000:3")},
			want: map[string]builtinDelivery{
				"65000:1": deliver,
				"65000:2": deliver,
				"65000:3": deliver,
			},
		},
		{
			// The claimed path takes VRF 7. One sibling's placement is
			// unknown and is withheld; the other is placed outside VRF 7 and
			// is still delivered.
			name:   "unclaimed sibling with unknown placement",
			routes: []bgp.RouteEvent{claim("65000:4"), ordinary("65000:99"), ordinary("65000:2")},
			want: map[string]builtinDelivery{
				"65000:4":  {},
				"65000:99": {},
				"65000:2":  deliver,
			},
		},
		{
			// Two claimed siblings around one deliverable ordinary path.
			name:   "claimed siblings around a deliverable path",
			routes: []bgp.RouteEvent{claim("65000:4"), ordinary("65000:2"), claim("65000:3")},
			want: map[string]builtinDelivery{
				"65000:4": {},
				"65000:2": deliver,
				"65000:3": {},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := newBuiltinDeliveryState(forwardingKey)
			state.vrfs = vrfs
			g := &builtinGroup{
				routes:    make(map[routePath]bgp.RouteEvent, len(tc.routes)),
				delivered: make(map[routePath]bgp.RouteEvent),
			}
			want := make(map[routePath]builtinDelivery, len(tc.routes))
			for _, ev := range tc.routes {
				path := routePath{nlriKey(ev), ev.Source}
				g.routes[path] = ev
				want[path] = tc.want[ev.VPN.RD]
			}
			for i := 0; i < 64; i++ {
				plan, whole, _ := state.plan(g, claimed)
				if whole != tc.whole {
					t.Fatalf("whole = %v, want %v", whole, tc.whole)
				}
				if len(plan) != len(g.routes) {
					t.Fatalf("plan decided %d of %d retained paths: %v", len(plan), len(g.routes), plan)
				}
				if !reflect.DeepEqual(plan, want) {
					t.Fatalf("plan = %v, want %v", plan, want)
				}
			}
		})
	}
}

// A path that was already delivered but is no longer in the plan has to be
// withdrawn, and the still-delivered paths behind it in sorted order must not
// stop the walk. The withheld path sits first, in the middle and last.
func TestBuiltinDeliveryStateWithdrawsLaterDeliveredPaths(t *testing.T) {
	for _, tc := range []struct {
		name     string
		withheld string
		around   []string
	}{
		{"withheld first", "65000:0", []string{"65000:1", "65000:2"}},
		{"withheld middle", "65000:1", []string{"65000:0", "65000:2"}},
		{"withheld last", "65000:2", []string{"65000:0", "65000:1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			placement := map[string][]uint32{
				"65000:4":   {7},
				tc.withheld: {7},
			}
			for _, rd := range tc.around {
				placement[rd] = []uint32{1}
			}
			state := newBuiltinDeliveryState(forwardingKey)
			state.vrfs = func(ev bgp.RouteEvent) ([]uint32, bool) {
				if ev.VPN == nil {
					return nil, false
				}
				v, ok := placement[ev.VPN.RD]
				return v, ok
			}
			claimed := func(ev bgp.RouteEvent) bool { return ev.EndpointBehavior == 0x8001 }

			for _, rd := range tc.around {
				ev := vpnEventFrom("192.0.2.2", rd, "10.0.0.0/24", 0x0013)
				if got := state.handle(ev, false, claimed); len(got) != 1 || got[0].IsWithdraw {
					t.Fatalf("installing %s: got %+v, want its advertise", rd, got)
				}
			}
			withheld := vpnEventFrom("192.0.2.3", tc.withheld, "10.0.0.0/24", 0x0013)
			if got := state.handle(withheld, false, claimed); len(got) != 1 || got[0].IsWithdraw {
				t.Fatalf("installing %s: got %+v, want its advertise", tc.withheld, got)
			}

			private := vpnEventFrom("192.0.2.1", "65000:4", "10.0.0.0/24", 0x8001)
			assertDeliveryActions(t, state.handle(private, false, claimed),
				withdrawal(withheld), withdrawal(private))
		})
	}
}
