package apply

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// unicastFib records the kernel writes the unicast path makes and injects the
// failures a netlink call can return. A delete is recorded even when it fails,
// so a test can tell "attempted" from "skipped".
type unicastFib struct {
	listed    []fib.Route
	added     []fib.Route
	deleted   []netip.Prefix
	addErr    error
	deleteErr error
}

func (f *unicastFib) Add(r fib.Route) error {
	if f.addErr != nil {
		return f.addErr
	}
	f.added = append(f.added, r)
	return nil
}

func (f *unicastFib) Delete(p netip.Prefix) error {
	f.deleted = append(f.deleted, p)
	return f.deleteErr
}

func (f *unicastFib) List() ([]fib.Route, error) { return f.listed, nil }

// inventoryDP is a dataPlane that also exposes the VPN owner inventory, so an
// applier built with WithGracefulRestart reads the earlier run's state.
type inventoryDP struct{ *fakeHeadend }

func (d *inventoryDP) ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	return nil, nil
}

func (d *inventoryDP) ListHeadendV6OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	return nil, nil
}

// The unreceived pieces of applyUnicast are the decisions around the kernel
// write: a route the peer sent with an unusable prefix or next hop must not
// reach the FIB at all, and a route with no next hop is a connected route,
// not an error.
func TestApplyUnicast_Translation(t *testing.T) {
	const prefix = "2001:db8:9::/64"
	cases := []struct {
		name     string
		prefix   string
		nextHop  string
		wantAdds int
		wantGw   netip.Addr // zero when the route carries no next hop
	}{
		{
			name:     "a next hop becomes the route's gateway",
			prefix:   prefix,
			nextHop:  "fd00:1::2",
			wantAdds: 1,
			wantGw:   netip.MustParseAddr("fd00:1::2"),
		},
		{
			name:     "a route without a next hop is installed as connected",
			prefix:   prefix,
			wantAdds: 1,
		},
		{
			name:     "an unparseable prefix is not installed",
			prefix:   "2001:db8:9::/129",
			nextHop:  "fd00:1::2",
			wantAdds: 0,
		},
		{
			name:     "an unparseable next hop installs nothing",
			prefix:   prefix,
			nextHop:  "fd00:1::zz",
			wantAdds: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ff := &unicastFib{}
			a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), ff, "LOC1", 65000, zap.NewNop())
			a.Apply(bgp.RouteEvent{
				Family:  bgp.FamilyIPv6Unicast,
				Unicast: &bgp.UnicastRoute{Prefix: tc.prefix, NextHop: tc.nextHop},
			})
			if len(ff.added) != tc.wantAdds {
				t.Fatalf("fib.Add calls = %d, want %d (added %v)", len(ff.added), tc.wantAdds, ff.added)
			}
			if tc.wantAdds == 0 {
				return
			}
			got := ff.added[0]
			if want := netip.MustParsePrefix(prefix); got.Prefix != want {
				t.Errorf("installed prefix = %s, want %s", got.Prefix, want)
			}
			switch {
			case !tc.wantGw.IsValid():
				if len(got.NextHops) != 0 {
					t.Errorf("next hops = %v, want none for a connected route", got.NextHops)
				}
			case len(got.NextHops) != 1 || got.NextHops[0].Gw != tc.wantGw:
				t.Errorf("next hops = %v, want one via %s", got.NextHops, tc.wantGw)
			}
		})
	}
}

// A withdraw asks the kernel to remove the prefix exactly once, whether or not
// the removal succeeds: a failed removal is retried by the tracked pass, not
// by the withdraw.
func TestApplyUnicast_Withdraw(t *testing.T) {
	const prefix = "2001:db8:9::/64"
	cases := []struct {
		name      string
		deleteErr error
	}{
		{name: "a withdraw removes the route"},
		{name: "a failed delete is still attempted once", deleteErr: errors.New("netlink delete failed")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ff := &unicastFib{deleteErr: tc.deleteErr}
			a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), ff, "LOC1", 65000, zap.NewNop())
			a.Apply(bgp.RouteEvent{
				Family:     bgp.FamilyIPv6Unicast,
				IsWithdraw: true,
				Unicast:    &bgp.UnicastRoute{Prefix: prefix},
			})
			if want := []netip.Prefix{netip.MustParsePrefix(prefix)}; !slices.Equal(ff.deleted, want) {
				t.Fatalf("fib.Delete calls = %v, want %v", ff.deleted, want)
			}
		})
	}

	t.Run("an unparseable withdraw prefix is not passed to the kernel", func(t *testing.T) {
		ff := &unicastFib{}
		a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), ff, "LOC1", 65000, zap.NewNop())
		a.Apply(bgp.RouteEvent{
			Family:     bgp.FamilyIPv6Unicast,
			IsWithdraw: true,
			Unicast:    &bgp.UnicastRoute{Prefix: "not-a-prefix"},
		})
		if len(ff.deleted) != 0 {
			t.Fatalf("fib.Delete calls = %v, want none", ff.deleted)
		}
	})
}

// Under graceful restart a prefix this run installs is kept; one whose install
// failed is not, so the sweep removes the earlier run's route instead of
// leaving a stale kernel entry behind.
func TestApplyUnicast_GracefulRestartSweep(t *testing.T) {
	prefix := netip.MustParsePrefix("2001:db8:77::/64")
	cases := []struct {
		name        string
		addErr      error
		wantDeleted []netip.Prefix
	}{
		{name: "an installed prefix is kept by the sweep"},
		{
			name:        "a prefix whose install failed is swept",
			addErr:      errors.New("netlink add failed"),
			wantDeleted: []netip.Prefix{prefix},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ff := &unicastFib{listed: []fib.Route{{Prefix: prefix}}, addErr: tc.addErr}
			a := NewApplier(&inventoryDP{fakeHeadend: newFakeHeadend()}, testLocatorManager(t),
				vrfbgp.NewManager(), ff, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
			a.Apply(bgp.RouteEvent{
				Family:  bgp.FamilyIPv6Unicast,
				Unicast: &bgp.UnicastRoute{Prefix: prefix.String()},
			})
			swept, err := a.SweepRetained()
			if err != nil {
				t.Fatalf("SweepRetained: %v", err)
			}
			if !slices.Equal(ff.deleted, tc.wantDeleted) {
				t.Fatalf("swept prefixes = %v, want %v", ff.deleted, tc.wantDeleted)
			}
			if want := len(tc.wantDeleted); swept.Unicast != want {
				t.Errorf("sweep removed %d unicast routes, want %d", swept.Unicast, want)
			}
		})
	}
}
