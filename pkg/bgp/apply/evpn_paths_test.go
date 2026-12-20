package apply

import (
	"fmt"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// Two route reflectors that send the same EVPN routes. The paths of
// evpnPeerA are preferred: its address is the lower one, though not in string
// order.
var (
	evpnPeerA = bgp.PathSource{Peer: netip.MustParseAddr("2001:db8:ee::9")}
	evpnPeerB = bgp.PathSource{Peer: netip.MustParseAddr("2001:db8:ee::10")}

	evpnTestESI = [bpf.ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
)

// evpnFrom is the advertisement of r by src.
func evpnFrom(src bgp.PathSource, r *bgp.EVPNRoute) bgp.RouteEvent {
	return bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: src, EVPN: r}
}

// evpnWithdrawFrom is src's withdrawal of r as the wire carries it: the NLRI
// fields and no attribute. The ESI is part of the RT1 and RT2 NLRI encoding.
func evpnWithdrawFrom(src bgp.PathSource, r *bgp.EVPNRoute) bgp.RouteEvent {
	return bgp.RouteEvent{Family: bgp.FamilyEVPN, Source: src, IsWithdraw: true, EVPN: &bgp.EVPNRoute{
		Type: r.Type, RD: r.RD, ESI: r.ESI, EthernetTag: r.EthernetTag, MAC: r.MAC, IPAddr: r.IPAddr,
	}}
}

// esGroupSize is the number of members of bd 100's aliasing group, 0 without
// one.
func esGroupSize(fh *fakeHeadend) int {
	for _, paths := range fh.ecmpGroups {
		return len(paths)
	}
	return 0
}

// Two sources announce one route. The withdrawal of either changes nothing,
// and the last one removes the route's state. GoBGP does not send the other
// path again, so the applier has to keep it.
func TestEVPNWithdrawKeepsTheOtherSourcesPath(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	perES := perESAD("fd00::2", evpnTestESI, false)
	perEVI := perEVIAD("65000:100:2", "fd00::2", "fd00:2:2:ad::", evpnTestESI)
	// withPE3 sets up the segment's other PE, and pe2, the RT1 of PE2 that
	// the case is not about.
	withPE3 := func(pe2 bgp.RouteEvent) func(*Applier) {
		return func(a *Applier) {
			a.Apply(perESAD("fd00::3", evpnTestESI, false))
			a.Apply(perEVIAD("65000:100:3", "fd00::3", "fd00:3:3:ad::", evpnTestESI))
			a.Apply(pe2)
		}
	}
	twoMembers := func(_ *testing.T, fh *fakeHeadend) bool { return esGroupSize(fh) == 2 }
	routes := []struct {
		name    string
		route   *bgp.EVPNRoute
		setup   func(*Applier)
		present func(*testing.T, *fakeHeadend) bool
	}{
		{"RT2", rt2IP("65000:100:2", mac, "10.0.0.5", "fd00:2:2:d2::", "fd00::2"), func(*Applier) {},
			func(t *testing.T, fh *fakeHeadend) bool { return macSID(t, fh, mac).IsValid() }},
		{"RT3", rt3From("65000:100:2", "fd00::2", "fd00:2:2:24::").EVPN, func(*Applier) {},
			func(_ *testing.T, fh *fakeHeadend) bool { return len(floodSIDs(fh)) == 1 }},
		{"per-ES RT1", perES.EVPN, withPE3(perEVI), twoMembers},
		{"per-EVI RT1", perEVI.EVPN, withPE3(perES), twoMembers},
	}
	// The last pair is one neighbor's two ADD-PATH paths.
	addPath := bgp.PathSource{Peer: evpnPeerA.Peer, PathID: 7}
	for _, r := range routes {
		for _, order := range [][2]bgp.PathSource{{evpnPeerA, evpnPeerB}, {evpnPeerB, evpnPeerA}, {evpnPeerA, addPath}} {
			t.Run(fmt.Sprintf("%s, %s then %s", r.name, order[0], order[1]), func(t *testing.T) {
				a, fh := evpnApplier(t)
				r.setup(a)
				a.Apply(evpnFrom(order[0], r.route))
				a.Apply(evpnFrom(order[1], r.route))
				if !r.present(t, fh) {
					t.Fatal("the route was not installed")
				}
				a.Apply(evpnWithdrawFrom(order[0], r.route))
				if !r.present(t, fh) {
					t.Fatalf("the withdrawal by %s removed the route %s still announces", order[0], order[1])
				}
				a.Apply(evpnWithdrawFrom(order[1], r.route))
				if r.present(t, fh) {
					t.Error("the state outlived the last withdrawal")
				}
			})
		}
	}
}

// Where two sources announce one NLRI with different attributes, the one with
// the lower address is used whatever order they arrive in, and the other takes
// over when it goes.
func TestEVPNPathChoiceDoesNotDependOnArrival(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	viaA := evpnFrom(evpnPeerA, rt2IP("65000:100", mac, "", "fd00:2:2:d2::", "fd00::2"))
	viaB := evpnFrom(evpnPeerB, rt2IP("65000:100", mac, "", "fd00:3:3:d2::", "fd00::3"))
	for name, order := range map[string][2]bgp.RouteEvent{"A first": {viaA, viaB}, "B first": {viaB, viaA}} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			a.Apply(order[0])
			a.Apply(order[1])
			if got := macSID(t, fh, mac).String(); got != "fd00:2:2:d2::" {
				t.Fatalf("MAC forwards to %s, want the path of the lower address", got)
			}
			a.Apply(evpnWithdrawFrom(evpnPeerA, viaA.EVPN))
			if got := macSID(t, fh, mac).String(); got != "fd00:3:3:d2::" {
				t.Fatalf("MAC forwards to %s after the preferred path went, want the other one", got)
			}
			if len(fh.bdPeers) != 1 {
				t.Errorf("peers = %v, want only the one in use", fh.bdPeers)
			}
			a.Apply(evpnWithdrawFrom(evpnPeerB, viaB.EVPN))
			if len(fh.fdb) != 0 || len(a.evpn.paths) != 0 {
				t.Errorf("left after the last withdrawal: fdb=%v paths=%v", fh.fdb, a.evpn.paths)
			}
		})
	}
}

// An UPDATE replaces what its neighbor sent before, so one that cannot be used
// ends the old path even when it names another next hop. The path of another
// neighbor stays.
func TestEVPNUnusableUpdateWithNewNextHopEndsTheOldPath(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	mutations := map[string]func(*bgp.EVPNRoute){
		"route targets match no binding": func(r *bgp.EVPNRoute) { r.RTs = []string{"65000:999"} },
		"no SID":                         func(r *bgp.EVPNRoute) { r.SRv6SID = "" },
	}
	routes := map[string]struct {
		build   func() *bgp.EVPNRoute
		present func(*testing.T, *fakeHeadend) bool
	}{
		"RT2": {func() *bgp.EVPNRoute { return rt2IP("65000:100", mac, "", "fd00:2:2:d2::", "fd00::2") },
			func(t *testing.T, fh *fakeHeadend) bool { return macSID(t, fh, mac).IsValid() }},
		"RT3": {func() *bgp.EVPNRoute { return rt3From("65000:100", "fd00::2", "fd00:2:2:24::").EVPN },
			func(_ *testing.T, fh *fakeHeadend) bool { return len(floodSIDs(fh)) == 1 }},
	}
	for rname, r := range routes {
		for mname, mutate := range mutations {
			bad := r.build()
			bad.NextHop = "fd00::7"
			mutate(bad)
			t.Run(rname+", "+mname+", only neighbor", func(t *testing.T) {
				a, fh := evpnApplier(t)
				a.Apply(evpnFrom(evpnPeerA, r.build()))
				a.Apply(evpnFrom(evpnPeerA, bad))
				if len(fh.fdb) != 0 || len(fh.bdPeers) != 0 {
					t.Errorf("the replaced route is still installed: fdb=%v peers=%v", fh.fdb, fh.bdPeers)
				}
			})
			t.Run(rname+", "+mname+", two neighbors", func(t *testing.T) {
				a, fh := evpnApplier(t)
				a.Apply(evpnFrom(evpnPeerA, r.build()))
				a.Apply(evpnFrom(evpnPeerB, r.build()))
				a.Apply(evpnFrom(evpnPeerA, bad))
				if !r.present(t, fh) {
					t.Error("the unusable route of one neighbor removed the other's")
				}
			})
		}
	}
}

// PE2 leaves the segment, and both reflectors withdraw its per-ES route before
// its RT2. The first per-ES withdrawal changes nothing. After the second the
// MAC is gone, and the withdrawal of one RT2 copy does not bring it back over
// the other.
func TestEVPNMassWithdrawThroughTwoReflectors(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	perES := perESAD("fd00::2", evpnTestESI, false).EVPN
	host := rt2From("65000:100:2", mac, "fd00:2:2:d2::", "fd00::2", evpnTestESI)
	both := func(a *Applier, ev func(bgp.PathSource, *bgp.EVPNRoute) bgp.RouteEvent, r *bgp.EVPNRoute) {
		a.Apply(ev(evpnPeerA, r))
		a.Apply(ev(evpnPeerB, r))
	}

	t.Run("no group covers the MAC", func(t *testing.T) {
		a, fh := evpnApplier(t)
		both(a, evpnFrom, perES)
		both(a, evpnFrom, host)
		a.Apply(evpnWithdrawFrom(evpnPeerA, perES))
		if !macSID(t, fh, mac).IsValid() {
			t.Fatal("one reflector's per-ES withdrawal was taken for PE2's")
		}
		a.Apply(evpnWithdrawFrom(evpnPeerB, perES))
		if macSID(t, fh, mac).IsValid() {
			t.Fatal("the mass withdraw left the MAC")
		}
		a.Apply(evpnWithdrawFrom(evpnPeerA, host))
		if got := macSID(t, fh, mac); got.IsValid() {
			t.Errorf("MAC installed again towards %v, which left the segment", got)
		}
	})

	t.Run("the group that covered it dissolves", func(t *testing.T) {
		a, fh := evpnApplier(t)
		pe3 := perEVIAD("65000:100:3", "fd00::3", "fd00:3:3:ad::", evpnTestESI)
		a.Apply(perESAD("fd00::3", evpnTestESI, false))
		a.Apply(pe3)
		both(a, evpnFrom, perES)
		both(a, evpnFrom, host)
		both(a, evpnWithdrawFrom, perES)
		if fh.fdb[fdbKey{100, mac}] == nil {
			t.Fatal("setup: PE3's group does not cover the MAC")
		}
		a.Apply(withdrawn(pe3))
		a.Apply(evpnWithdrawFrom(evpnPeerA, host))
		if got := macSID(t, fh, mac); got.IsValid() {
			t.Errorf("MAC installed again towards %v, which left the segment", got)
		}
	})

	t.Run("a path over another PE takes the MAC", func(t *testing.T) {
		a, fh := evpnApplier(t)
		a.Apply(evpnFrom(evpnPeerA, perES))
		a.Apply(evpnFrom(evpnPeerA, host))
		a.Apply(evpnFrom(evpnPeerB, rt2From(host.RD, mac, "fd00:4:4:d2::", "fd00::4", evpnTestESI)))
		a.Apply(evpnWithdrawFrom(evpnPeerA, perES))
		if got := macSID(t, fh, mac).String(); got != "fd00:4:4:d2::" {
			t.Errorf("MAC forwards to %s, want the path over the other PE", got)
		}
	})
}

// The bound on Ethernet A-D routes counts NLRIs: with the table full a new one
// is refused and not recorded, and another source's path of a known one is
// taken.
func TestEVPNEthernetADBoundCountsRoutesNotPaths(t *testing.T) {
	a, _ := evpnApplier(t)
	nth := func(n int) *bgp.EVPNRoute {
		r := perESAD("fd00::2", evpnTestESI, false).EVPN
		r.RD = fmt.Sprintf("65000:%d", n)
		return r
	}
	for n := range maxTrackedESADs + 1 {
		a.Apply(evpnFrom(evpnPeerA, nth(n)))
	}
	if n, p := len(a.evpn.esADByNLRI), len(a.evpn.paths); n != maxTrackedESADs || p != maxTrackedESADs {
		t.Fatalf("tracked %d routes and the paths of %d, want %d each", n, p, maxTrackedESADs)
	}
	a.Apply(evpnFrom(evpnPeerB, nth(0)))
	if n := len(a.evpn.paths[evpnRouteKeyOf(nth(0))]); n != 2 {
		t.Errorf("%d paths of a known route with the table full, want both sources'", n)
	}
}

// The demux delivers the withdrawal of one neighbor's path and does not
// deliver the other's again.
func TestDemuxEVPNWithdrawKeepsOtherNeighbor(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	src := &identityRouteSource{}
	d := demux.New(src, nil, nil)
	if _, err := d.RegisterBuiltin("applier", nil, a.Apply); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Stop)

	host := rt2IP("65000:100:2", mac, "", "fd00:2:2:d2::", "fd00::2")
	bum := rt3From("65000:100:2", "fd00::2", "fd00:2:2:24::").EVPN
	for _, r := range []*bgp.EVPNRoute{host, bum} {
		src.handler(evpnFrom(evpnPeerA, r))
		src.handler(evpnFrom(evpnPeerB, r))
		src.handler(evpnWithdrawFrom(evpnPeerA, r))
	}
	if !macSID(t, fh, mac).IsValid() || len(floodSIDs(fh)) != 1 {
		t.Fatalf("losing one neighbor removed what the other announces: fdb=%v flood=%v", fh.fdb, floodSIDs(fh))
	}
	src.handler(evpnWithdrawFrom(evpnPeerB, host))
	src.handler(evpnWithdrawFrom(evpnPeerB, bum))
	if len(fh.fdb) != 0 || len(fh.bdPeers) != 0 {
		t.Errorf("state left after the last withdrawals: fdb=%v peers=%v", fh.fdb, fh.bdPeers)
	}
}
