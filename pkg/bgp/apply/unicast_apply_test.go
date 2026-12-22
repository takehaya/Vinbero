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
			if len(ff.deleted) != 0 {
				t.Fatalf("fib.Delete calls = %v, want none", ff.deleted)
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
// the removal succeeds: a failed removal is retried by the unicast pass, not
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

func TestApplyUnicast_IPv4AndZonedLinkLocal(t *testing.T) {
	ifaceUp := false
	resolve := func(name string) (int, error) {
		if name == "veth0" && ifaceUp {
			return 42, nil
		}
		return 0, errors.New("interface not present")
	}
	ff := &unicastFib{}
	retryAsked := 0
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), ff, "LOC1", 65000, zap.NewNop(),
		WithInterfaceResolver(resolve))
	a.SetUnicastRetry(func() { retryAsked++ })

	src := bgp.PathSource{Peer: netip.MustParseAddr("fe80::2%veth0")}
	ev := bgp.RouteEvent{
		Family:  bgp.FamilyIPv4Unicast,
		Source:  src,
		Unicast: &bgp.UnicastRoute{Prefix: "10.99.0.0/24", NextHop: "fe80::2%veth0"},
	}

	// Interface does not exist yet: route is marked pending for retry.
	a.Apply(ev)
	if len(ff.added) != 0 {
		t.Fatalf("expected 0 fib.Add calls while interface missing, got %+v", ff.added)
	}
	if retryAsked != 1 {
		t.Fatalf("retryAsked = %d, want 1", retryAsked)
	}

	// Interface appears: ReconcileUnicast installs the IPv4 route with zone-stripped Gw and Ifindex=42.
	ifaceUp = true
	if err := a.ReconcileUnicast(); err != nil {
		t.Fatalf("ReconcileUnicast after iface up: %v", err)
	}
	if len(ff.added) != 1 {
		t.Fatalf("fib.Add calls = %d, want 1", len(ff.added))
	}
	got := ff.added[0]
	if got.Prefix != netip.MustParsePrefix("10.99.0.0/24") || len(got.NextHops) != 1 {
		t.Fatalf("installed route = %+v", got)
	}
	if got.NextHops[0].Gw != netip.MustParseAddr("fe80::2") || got.NextHops[0].Ifindex != 42 {
		t.Fatalf("installed hop = %+v, want fe80::2 ifindex=42", got.NextHops[0])
	}

	// Withdraw removes the IPv4 prefix.
	ev.IsWithdraw = true
	a.Apply(ev)
	if !slices.Equal(ff.deleted, []netip.Prefix{netip.MustParsePrefix("10.99.0.0/24")}) {
		t.Fatalf("fib.Delete calls = %v, want [10.99.0.0/24]", ff.deleted)
	}

	// IPv4 169.254.0.0/16 next hop (e.g. cloud VPN BGP) must install without a zone.
	a.Apply(bgp.RouteEvent{
		Family:  bgp.FamilyIPv4Unicast,
		Source:  bgp.PathSource{Peer: netip.MustParseAddr("169.254.10.1")},
		Unicast: &bgp.UnicastRoute{Prefix: "10.100.0.0/24", NextHop: "169.254.10.1"},
	})
	if len(ff.added) != 2 {
		t.Fatalf("fib.Add calls = %d, want 2 (169.254.10.1 installed immediately)", len(ff.added))
	}
	v4ll := ff.added[1]
	if v4ll.Prefix != netip.MustParsePrefix("10.100.0.0/24") || len(v4ll.NextHops) != 1 || v4ll.NextHops[0].Gw != netip.MustParseAddr("169.254.10.1") {
		t.Fatalf("169.254.10.1 route = %+v", v4ll)
	}
}
