package demux

import (
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// A view that held many routes must not keep their map once the last one is
// withdrawn. Writing to the old map shows whether the view still uses it.
func TestDrainedViewReleasesGroups(t *testing.T) {
	const large = 2048
	for _, tc := range []struct {
		name     string
		n        int
		delegate bool // plans every event in full instead of path by path
		replaced bool
	}{
		{name: "large", n: large, replaced: true},
		{name: "large with a delegation", n: large, delegate: true, replaced: true},
		{name: "small", n: 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{}
			d := New(src, src, nil)
			if tc.delegate {
				d.SetDelegation("operator", func(bgp.RouteEvent) bool { return false })
			}
			var got collector
			if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()
			routes := make([]bgp.RouteEvent, 0, 2*tc.n)
			for i := range tc.n {
				prefix := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), 32).String()
				uni := peerEvent(bgp.FamilyIPv4Unicast, "192.0.2.1")
				uni.Unicast = &bgp.UnicastRoute{Prefix: prefix}
				routes = append(routes, vpnEvent("65000:1", prefix, 0x0013), uni)
			}
			for _, ev := range routes {
				src.emit(ev)
			}
			views := map[string]*builtinView{"tracked": d.consumers[0].view, "unicast": d.consumers[0].unicast}
			old := map[string]map[string]*builtinGroup{}
			for name, v := range views {
				old[name] = v.state.groups
				if len(old[name]) != tc.n {
					t.Fatalf("%s view has %d groups, want %d", name, len(old[name]), tc.n)
				}
			}
			for i, ev := range routes {
				if i == len(routes)-2 {
					for name, v := range views {
						if len(v.state.groups) != 1 || len(old[name]) != 1 {
							t.Errorf("%s view replaced its map before the last route left", name)
						}
					}
				}
				src.emit(withdrawal(ev))
			}
			for name, v := range views {
				if len(v.state.groups) != 0 {
					t.Errorf("%s view keeps %d groups", name, len(v.state.groups))
				}
				old[name]["probe"] = nil
				if replaced := len(v.state.groups) == 0; replaced != tc.replaced {
					t.Errorf("%s view: map replaced %v, want %v", name, replaced, tc.replaced)
				}
				delete(old[name], "probe")
			}
			// The emptied views take routes and withdrawals as before, and
			// a few routes keep the map they are given.
			for _, ev := range routes[:2] {
				v := d.consumers[0].viewFor(ev.Family)
				kept := v.state.groups
				src.emit(ev)
				src.emit(withdrawal(ev))
				kept["probe"] = nil
				if len(v.state.groups) != 1 {
					t.Errorf("%s: view replaced its map after a single route", ev.Family)
				}
				delete(kept, "probe")
			}
			if want := 2*len(routes) + 4; got.len() != want {
				t.Errorf("applier got %d events, want %d", got.len(), want)
			}
		})
	}
}
