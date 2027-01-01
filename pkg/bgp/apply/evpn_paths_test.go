package apply

import (
	"errors"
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
	// groupOf is whether the group has two members; without PE2 it must keep
	// PE3, and not be gone.
	groupOf := func(t *testing.T, fh *fakeHeadend) bool {
		if n := esGroupSize(fh); n != 1 && n != 2 {
			t.Fatalf("the group has %d members, want PE3 and maybe PE2", n)
		}
		return esGroupSize(fh) == 2
	}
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
		{"per-ES RT1", perES.EVPN, withPE3(perEVI), groupOf},
		{"per-EVI RT1", perEVI.EVPN, withPE3(perES), groupOf},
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
// the lower address (or, for one neighbor, the lower path id) is used whatever
// order they arrive in, and the other takes over when it goes.
func TestEVPNPathChoiceDoesNotDependOnArrival(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	viaA := evpnFrom(evpnPeerA, rt2IP("65000:100", mac, "", "fd00:2:2:d2::", "fd00::2"))
	viaB := evpnFrom(evpnPeerB, rt2IP("65000:100", mac, "", "fd00:3:3:d2::", "fd00::3"))
	pathB := evpnFrom(bgp.PathSource{Peer: evpnPeerA.Peer, PathID: 7}, viaB.EVPN)
	for name, order := range map[string][2]bgp.RouteEvent{
		"A first": {viaA, viaB}, "B first": {viaB, viaA},
		"ADD-PATH, lower id first": {viaA, pathB}, "ADD-PATH, higher id first": {pathB, viaA},
	} {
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
			for _, ev := range order {
				a.Apply(evpnWithdrawFrom(ev.Source, ev.EVPN))
			}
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
				other := r.build()
				other.SRv6SID = "fd00:5:5::"
				a.Apply(evpnFrom(evpnPeerA, r.build()))
				a.Apply(evpnFrom(evpnPeerB, other))
				a.Apply(evpnFrom(evpnPeerA, bad))
				if !r.present(t, fh) || len(fh.bdPeers) != 1 {
					t.Fatalf("one neighbor's unusable route: peers=%v, want the other neighbor's", fh.bdPeers)
				}
				for _, e := range fh.bdPeers {
					if got := netip.AddrFrom16(e.Segments[0]); got != netip.MustParseAddr("fd00:5:5::") {
						t.Errorf("forwards to %v, want the other neighbor's SID", got)
					}
				}
				a.Apply(evpnWithdrawFrom(evpnPeerB, other))
				if len(fh.fdb) != 0 || len(fh.bdPeers) != 0 {
					t.Errorf("left after the last withdrawal: fdb=%v peers=%v", fh.fdb, fh.bdPeers)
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

// segPE is one PE of evpnTestESI: its per-ES and per-EVI routes and the RT2 of
// a host, all under the PE's own RD.
type segPE struct{ n int }

func (p segPE) addr() string { return fmt.Sprintf("fd00::%d", p.n) }
func (p segPE) sid() string  { return fmt.Sprintf("fd00:%d:%d:d2::", p.n, p.n) }
func (p segPE) rd() string   { return fmt.Sprintf("65000:100:%d", p.n) }
func (p segPE) perES() *bgp.EVPNRoute {
	return perESAD(p.addr(), evpnTestESI, false).EVPN
}
func (p segPE) perEVI() *bgp.EVPNRoute {
	return perEVIAD(p.rd(), p.addr(), fmt.Sprintf("fd00:%d:%d:ad::", p.n, p.n), evpnTestESI).EVPN
}
func (p segPE) host(rd, mac string) *bgp.EVPNRoute {
	return rt2From(rd, mac, p.sid(), p.addr(), evpnTestESI)
}

// A mass withdraw covers the paths that are not in use too: when the one in
// use goes later, none over the departed PE takes the MAC over. The PE's
// return brings the MAC back, since BGP does not send its RT2 again.
func TestEVPNMassWithdrawCoversUnusedPaths(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	pe2, pe3 := segPE{2}, segPE{3}
	a, fh := evpnApplier(t)
	a.Apply(evpnFrom(evpnPeerB, pe3.perES()))
	a.Apply(evpnFrom(evpnPeerB, pe3.host("65000:100", mac)))
	a.Apply(evpnFrom(evpnPeerA, pe2.host("65000:100", mac)))
	a.Apply(evpnWithdrawFrom(evpnPeerB, pe3.perES()))
	if got := macSID(t, fh, mac).String(); got != pe2.sid() {
		t.Fatalf("MAC forwards to %s, want the path in use over PE2", got)
	}
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe2.host("65000:100", mac)))
	if got := macSID(t, fh, mac); got.IsValid() {
		t.Fatalf("MAC moved to %v, which left the segment", got)
	}
	a.Apply(evpnFrom(evpnPeerB, pe3.perES()))
	if got := macSID(t, fh, mac).String(); got != pe3.sid() {
		t.Errorf("MAC forwards to %s after PE3 is back on the segment, want PE3", got)
	}
}

// PE4's group covers a MAC of PE2 with a second path over PE3, and another MAC
// of PE3. PE2 and PE3 leave the segment, then the group dissolves. Neither MAC
// may stay, whatever order the maps are walked in.
func TestEVPNDissolveDoesNotDependOnMapOrder(t *testing.T) {
	const shared, own = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02"
	pe2, pe3, pe4 := segPE{2}, segPE{3}, segPE{4}
	for range 200 {
		a, fh := evpnApplier(t)
		for _, p := range []segPE{pe2, pe3, pe4} {
			a.Apply(evpnFrom(evpnPeerA, p.perES()))
		}
		a.Apply(evpnFrom(evpnPeerA, pe4.perEVI()))
		a.Apply(evpnFrom(evpnPeerA, pe2.host("65000:100", shared)))
		a.Apply(evpnFrom(evpnPeerB, pe3.host("65000:100", shared)))
		a.Apply(evpnFrom(evpnPeerB, pe3.host(pe3.rd(), own)))
		a.Apply(evpnWithdrawFrom(evpnPeerA, pe2.perES()))
		a.Apply(evpnWithdrawFrom(evpnPeerA, pe3.perES()))
		if !fh.HasFdb(100, shared) || !fh.HasFdb(100, own) {
			t.Fatal("setup: PE4's group does not cover the MACs")
		}
		a.Apply(evpnWithdrawFrom(evpnPeerA, pe4.perEVI()))
		if len(fh.fdb) != 0 || len(fh.bdPeers) != 0 {
			t.Fatalf("left towards PEs that left the segment: fdb=%v peers=%v", fh.fdb, fh.bdPeers)
		}
	}
}

// PE2 left the segment while PE3's group covers its MAC, and the reflector
// whose copy was in use withdraws it. The other copy, with another SID, keeps
// the MAC on the group only as long as there is one.
func TestEVPNMassWithdrawOutlivesPathChange(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	pe2, pe3 := segPE{2}, segPE{3}
	a, fh := evpnApplier(t)
	copyB := pe2.host(pe2.rd(), mac)
	copyB.SRv6SID = "fd00:2:2:d3::"
	a.Apply(evpnFrom(evpnPeerA, pe3.perES()))
	a.Apply(evpnFrom(evpnPeerA, pe3.perEVI()))
	a.Apply(evpnFrom(evpnPeerA, pe2.perES()))
	a.Apply(evpnFrom(evpnPeerA, pe2.host(pe2.rd(), mac)))
	a.Apply(evpnFrom(evpnPeerB, copyB))
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe2.perES()))
	a.Apply(evpnWithdrawFrom(evpnPeerA, copyB))
	idx, _ := esPeerOf(t, fh)
	if e := fh.fdb[fdbKey{100, mac}]; e == nil || e.PeerIndex != idx {
		t.Fatalf("FDB entry = %+v, want it on the group while one copy of the RT2 is left", e)
	}
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe3.perEVI()))
	if got := macSID(t, fh, mac); got.IsValid() {
		t.Errorf("MAC fell back to %v, which left the segment", got)
	}
}

// The host moved from PE2 to PE3. PE2's RT2 changes from one reflector's copy
// to the other's, which says nothing new about the host.
func TestEVPNPathChangeDoesNotUndoAMacMove(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	old := rt2IP("65000:100:2", mac, "", "fd00:2:2:d2::", "fd00::2")
	a.Apply(evpnFrom(evpnPeerA, old))
	a.Apply(evpnFrom(evpnPeerB, rt2IP("65000:100:2", mac, "", "fd00:2:2:d3::", "fd00::2")))
	a.Apply(evpnFrom(evpnPeerA, rt2IP("65000:100:3", mac, "", "fd00:3:3:d2::", "fd00::3")))
	a.Apply(evpnWithdrawFrom(evpnPeerA, old))
	if got := macSID(t, fh, mac).String(); got != "fd00:3:3:d2::" {
		t.Errorf("MAC forwards to %s, want to stay with PE3", got)
	}
}

// A host moved between two aliased segments of one bridge domain. The old
// segment dissolving leaves its MAC entry on the new segment's group.
func TestEVPNDissolveLeavesMacOfAnotherSegment(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := aliasSegment(t, evpnTestESI)
	newIdx, _ := esPeerOf(t, fh)
	oldESI := [bpf.ESILen]byte{0, 9, 9}
	oldEVI := perEVIAD("65000:100:8", "fd00::8", "fd00:8:8:ad::", oldESI)
	a.Apply(perESAD("fd00::8", oldESI, false))
	a.Apply(oldEVI)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2From("65000:100:8", mac, "fd00:8:8:d2::", "fd00::8", oldESI)})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt2From("65000:100:2", mac, "fd00:2:2:d2::", "fd00::2", evpnTestESI)})
	a.Apply(withdrawn(oldEVI))
	if e := fh.fdb[fdbKey{100, mac}]; e == nil || e.PeerIndex != newIdx {
		t.Errorf("FDB entry = %+v, want it on the new segment's ES peer %d", e, newIdx)
	}
}

// A PE is attached while any per-ES path names it: the same NLRI through
// another reflector that names another PE, and a second NLRI under another RD,
// neither replace nor end its attachment.
func TestEVPNPerESAttachmentCountsEveryPath(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	pe2 := segPE{2}
	sameNLRI, otherRD := segPE{3}.perES(), pe2.perES()
	sameNLRI.RD = pe2.perES().RD
	otherRD.RD = "65000:200:2"
	for name, second := range map[string]bgp.RouteEvent{
		"the NLRI through another PE": evpnFrom(evpnPeerA, sameNLRI),
		"another RD":                  evpnFrom(evpnPeerB, otherRD),
	} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			a.Apply(evpnFrom(evpnPeerB, pe2.perES()))
			a.Apply(evpnFrom(evpnPeerB, pe2.host(pe2.rd(), mac)))
			a.Apply(second)
			a.Apply(evpnWithdrawFrom(second.Source, second.EVPN))
			if got := macSID(t, fh, mac).String(); got != pe2.sid() {
				t.Fatalf("MAC forwards to %s while PE2 is attached, want PE2", got)
			}
			a.Apply(evpnWithdrawFrom(evpnPeerB, pe2.perES()))
			if fh.HasFdb(100, mac) {
				t.Error("the last per-ES withdrawal left the MAC")
			}
		})
	}
}

// One of two per-ES routes of a PE says Single-Active: the segment is not
// aliased, not even over the other PE, until that route goes.
func TestEVPNPerESSingleActiveOnAnyPath(t *testing.T) {
	a, fh := aliasSegment(t, evpnTestESI)
	single := perESAD("fd00::2", evpnTestESI, true).EVPN
	a.Apply(evpnFrom(evpnPeerB, single))
	if n := esGroupSize(fh); n != 0 {
		t.Fatalf("group of %d with PE2 Single-Active on one path, want none", n)
	}
	a.Apply(evpnWithdrawFrom(evpnPeerB, single))
	if n := esGroupSize(fh); n != 2 {
		t.Errorf("group of %d after that path went, want both PEs", n)
	}
}

// A loc-rib replay delivers the RT2 of a PE that left the segment again. That
// is not news: the MAC stays away until the PE is back.
func TestEVPNReplayDoesNotUndoMassWithdraw(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	pe2 := segPE{2}
	host := evpnFrom(evpnPeerA, pe2.host(pe2.rd(), mac))
	a, fh := evpnApplier(t)
	a.Apply(evpnFrom(evpnPeerA, pe2.perES()))
	a.Apply(host)
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe2.perES()))
	if err := a.ReplayEVPN(func(h bgp.RouteHandler) error { h(host); return nil }); err != nil {
		t.Fatal(err)
	}
	if fh.HasFdb(100, mac) {
		t.Error("the replay installed a MAC over a PE that left the segment")
	}
	a.Apply(evpnFrom(evpnPeerA, pe2.perES()))
	if !fh.HasFdb(100, mac) {
		t.Error("the MAC did not come back with the PE")
	}
	a.Apply(evpnWithdrawFrom(evpnPeerA, host.EVPN))
	if len(fh.fdb) != 0 || len(a.evpn.rt2ByES) != 0 {
		t.Errorf("left after the withdrawal: fdb=%v index=%v", fh.fdb, a.evpn.rt2ByES)
	}
}

// PE2 and PE3 alias a segment and both announce one RT2, PE2's preferred. PE2
// leaves while every unicast peer index is taken, so PE3's own peer cannot be
// installed. The group still forwards for the MAC, and it must stay there.
func TestEVPNMassWithdrawKeepsCoveredMacWithoutFreeIndex(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	pe2, pe3 := segPE{2}, segPE{3}
	for _, p := range []segPE{pe2, pe3} {
		a.Apply(evpnFrom(evpnPeerA, p.perES()))
		a.Apply(evpnFrom(evpnPeerA, p.perEVI()))
	}
	a.Apply(evpnFrom(evpnPeerA, pe2.host("65000:100", mac)))
	a.Apply(evpnFrom(evpnPeerB, pe3.host("65000:100", mac)))
	for n := range bpf.MaxUnicastPeersPerBd {
		a.Apply(evpnFrom(evpnPeerA, rt2IP("65000:9", fmt.Sprintf("aa:bb:cc:00:01:%02x", n), "", fmt.Sprintf("fd00:9:%x:d2::", n), "fd00::9")))
	}
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe2.perES()))
	idx, _ := esPeerOf(t, fh)
	if e := fh.fdb[fdbKey{100, mac}]; e == nil || e.PeerIndex != idx {
		t.Errorf("FDB entry = %+v, want it on the group's ES peer %d", e, idx)
	}
}

// The group that covered a MAC of the departed PE2 dissolves and the MAC cannot
// be removed. It must not be pointed back at PE2 meanwhile.
func TestEVPNFailedDissolveDoesNotPointAtDepartedPE(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	pe2, pe3 := segPE{2}, segPE{3}
	for _, r := range []*bgp.EVPNRoute{pe3.perES(), pe3.perEVI(), pe2.perES(), pe2.host(pe2.rd(), mac)} {
		a.Apply(evpnFrom(evpnPeerA, r))
	}
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe2.perES()))
	idx, _ := esPeerOf(t, fh)
	fh.fdbDelErr = errors.New("busy")
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe3.perEVI()))
	if e := fh.fdb[fdbKey{100, mac}]; e == nil || e.PeerIndex != idx {
		t.Errorf("FDB entry = %+v, want it left on the ES peer %d", e, idx)
	}
	fh.fdbDelErr = nil
	reconcileTracked(t, a)
	if len(fh.fdb) != 0 || len(fh.bdPeers) != 0 || len(fh.ecmpGroups) != 0 {
		t.Errorf("after the tracked pass: fdb=%v peers=%v groups=%v, want none", fh.fdb, fh.bdPeers, fh.ecmpGroups)
	}
}

// Two sources send one per-EVI NLRI, for PE2 and for PE3, and both are
// attached. PE2 leaving must not hide PE3's path behind its own.
func TestEVPNPerEVIPathOfAttachedPECounts(t *testing.T) {
	a, fh := evpnApplier(t)
	pe2, pe3 := segPE{2}, segPE{3}
	same := pe3.perEVI()
	same.RD = pe2.rd()
	a.Apply(evpnFrom(evpnPeerA, pe2.perES()))
	a.Apply(evpnFrom(evpnPeerA, pe3.perES()))
	a.Apply(evpnFrom(evpnPeerA, pe2.perEVI()))
	a.Apply(evpnFrom(evpnPeerB, same))
	if n := esGroupSize(fh); n != 2 {
		t.Fatalf("group of %d with both attached, want 2", n)
	}
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe2.perES()))
	_, es := esPeerOf(t, fh)
	want := netip.MustParseAddr(same.SRv6SID).As16()
	if paths := fh.ecmpGroups[es.GroupId]; len(paths) != 1 || paths[0].Entry.Segments[0] != want {
		t.Errorf("group = %v after PE2 left, want PE3's SID only", paths)
	}
}

// A plugin claims the RT2 of a PE that left the segment and lets it go again:
// the demux withdraws the route and delivers it once more. The PE is not back.
func TestEVPNMassWithdrawOutlivesTheRT2(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	pe2 := segPE{2}
	host := evpnFrom(evpnPeerA, pe2.host(pe2.rd(), mac))
	a.Apply(evpnFrom(evpnPeerA, pe2.perES()))
	a.Apply(host)
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe2.perES()))
	a.Apply(withdrawn(host))
	a.Apply(host)
	if fh.HasFdb(100, mac) {
		t.Error("the MAC was installed over a PE that left the segment")
	}
	a.Apply(evpnFrom(evpnPeerA, pe2.perES()))
	if !fh.HasFdb(100, mac) {
		t.Error("the MAC did not come back with the PE")
	}
}

// Replaying a MAC or releasing a plugin claim must not give the MAC back
// to a departed PE while the attachment is marked.
func TestEVPNMassWithdrawHistory(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	a, fh := evpnApplier(t)
	depart := func(p segPE) {
		a.Apply(evpnFrom(evpnPeerA, p.perES()))
		a.Apply(evpnWithdrawFrom(evpnPeerA, p.perES()))
	}
	pe2, pe3, pe4 := segPE{2}, segPE{3}, segPE{4}
	host := evpnFrom(evpnPeerA, pe2.host(pe2.rd(), mac))
	for i := 2; i < maxTrackedESADs+2; i++ {
		depart(segPE{i})
	}
	// A synthetic withdrawal of an unknown route is temporary. Neither
	// it nor a repeated withdrawal should evict a real departure.
	a.Apply(withdrawn(perESAD("fd00::1", evpnTestESI, false)))
	a.Apply(withdrawn(perESAD(pe3.addr(), evpnTestESI, false)))
	if n := len(a.evpn.esWithdrawn); n != maxTrackedESADs {
		t.Fatalf("synthetic withdrawals left %d marks", n)
	}
	a.Apply(host) // delayed RT2 protects the oldest mark
	depart(segPE{9001})
	if fh.HasFdb(100, mac) || !a.evpn.departed(host.EVPN) || a.evpn.departed(pe3.host(pe3.rd(), mac)) {
		t.Fatal("delayed RT2 did not protect PE2 and leave PE3 first for eviction")
	}
	a.Apply(withdrawn(host)) // plugin takes the last path, PE2 goes to the tail
	depart(segPE{9002})
	if a.evpn.departed(pe4.host(pe4.rd(), mac)) || !a.evpn.departed(host.EVPN) {
		t.Fatal("lost the FIFO order after the last RT2 path left")
	}
	a.Apply(host) // plugin releases the route
	if fh.HasFdb(100, mac) {
		t.Fatal("plugin release restored forwarding through PE2")
	}
	if err := a.ReplayEVPN(func(h bgp.RouteHandler) error { h(host); return nil }); err != nil {
		t.Fatal(err)
	}
	if fh.HasFdb(100, mac) {
		t.Fatal("replay restored forwarding through PE2")
	}
	a.Apply(evpnFrom(evpnPeerA, pe2.perES()))
	if !fh.HasFdb(100, mac) || a.evpn.departed(host.EVPN) {
		t.Fatal("reattachment did not restore PE2's MAC")
	}
}

// Two reflectors send one NLRI. Replacing a path changes the protection
// of both attachments, but only at their first and last RT2 paths.
func TestEVPNMassWithdrawPathReplacement(t *testing.T) {
	a, fh := evpnApplier(t)
	pe2, pe3 := segPE{2}, segPE{3}
	for _, p := range []segPE{pe2, pe3} {
		a.Apply(evpnFrom(evpnPeerA, p.perES()))
		a.Apply(evpnWithdrawFrom(evpnPeerA, p.perES()))
	}
	const mac = "aa:bb:cc:00:00:01"
	first := pe2.host(pe2.rd(), mac)
	next := pe3.host(pe2.rd(), mac)
	check := func(n int, oldest segPE) {
		t.Helper()
		history := &a.evpn.esHistory
		if history.Len() != n || len(a.evpn.esBacked[evpnTestESI]) != 2-n || fh.HasFdb(100, mac) {
			t.Fatalf("want %d unbacked marks, got %d, backed %v, FDB %v", n, history.Len(), a.evpn.esBacked, fh.fdb)
		}
		if n > 0 && history.Front().Value != (esMemberKey{esi: evpnTestESI, pe: oldest.addr()}) {
			t.Fatalf("oldest mark = %v, want %s", history.Front().Value, oldest.addr())
		}
	}
	a.Apply(evpnFrom(evpnPeerA, first))
	a.Apply(evpnFrom(evpnPeerB, first))
	check(1, pe3)
	a.Apply(evpnFrom(evpnPeerA, next))
	check(0, segPE{})
	a.Apply(evpnFrom(evpnPeerB, next))
	check(1, pe2)
	a.Apply(evpnFrom(evpnPeerA, first))
	check(0, segPE{})
	a.Apply(evpnWithdrawFrom(evpnPeerB, next))
	check(1, pe3)
	a.Apply(evpnWithdrawFrom(evpnPeerA, first))
	check(2, pe3)
	a.Apply(evpnFrom(evpnPeerA, pe2.perES()))
	a.Apply(evpnFrom(evpnPeerA, pe3.perES()))
	if a.evpn.esHistory.Len() != 0 || len(a.evpn.esWithdrawn)+len(a.evpn.esBacked) != 0 {
		t.Fatal("reattachment leaked a mark or its index")
	}
}

func TestEVPNMassWithdrawAdoption(t *testing.T) {
	a, fh := evpnApplier(t)
	const mac = "aa:bb:cc:00:00:01"
	pe2, pe3 := segPE{2}, segPE{3}
	// These departures have the same PE address but different ESIs.
	for i := range 128 {
		esi := [bpf.ESILen]byte{0, 7, byte(i)}
		ad := perESAD(pe2.addr(), esi, false)
		a.Apply(ad)
		a.Apply(withdrawn(ad))
		host := pe2.host(fmt.Sprintf("65000:%d", i), mac)
		host.ESI = esi
		a.Apply(evpnFrom(evpnPeerA, host))
	}
	a.Apply(evpnFrom(evpnPeerA, pe2.perES()))
	host := pe2.host(pe2.rd(), mac)
	a.Apply(evpnFrom(evpnPeerA, host))
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe2.perES()))
	// A mark without an RT2 on this same segment also needs no visit.
	ad := perESAD("fd00::4", evpnTestESI, false)
	a.Apply(ad)
	a.Apply(withdrawn(ad))
	if len(a.evpn.esBacked) != 129 || fh.HasFdb(100, mac) {
		t.Fatalf("before aliasing: %d segments, FDB %v", len(a.evpn.esBacked), fh.fdb)
	}
	a.Apply(evpnFrom(evpnPeerA, pe3.perES()))
	a.Apply(evpnFrom(evpnPeerA, pe3.perEVI()))
	idx, _ := esPeerOf(t, fh)
	if e := fh.fdb[fdbKey{100, mac}]; e == nil || e.PeerIndex != idx {
		t.Fatalf("new group did not adopt the departed MAC: %v", e)
	}
	a.evpnMu.Lock()
	visits := a.adoptDepartedMacs(evpnTestESI)
	a.evpnMu.Unlock()
	if visits != 1 {
		t.Fatalf("adoption examined %d attachments, want only PE2 on this segment", visits)
	}
	a.Apply(evpnWithdrawFrom(evpnPeerA, pe3.perEVI()))
	if fh.HasFdb(100, mac) {
		t.Fatal("lost the departure when the group dissolved")
	}
}

// The FDB write that moves a MAC onto a forming group fails. Nothing more
// comes from BGP, so the tracked pass has to finish the move.
func TestEVPNFailedRepointIsRetried(t *testing.T) {
	const mac = "aa:bb:cc:00:00:01"
	pe2 := segPE{2}
	a, fh := evpnApplier(t)
	a.Apply(evpnFrom(evpnPeerA, pe2.perES()))
	a.Apply(evpnFrom(evpnPeerA, pe2.host(pe2.rd(), mac)))
	reconcileTracked(t, a) // settles the source, which would visit the segment too
	requests := 0
	a.SetTrackedRetry(func() { requests++ })
	fh.fdbErr = errors.New("busy")
	a.Apply(evpnFrom(evpnPeerA, pe2.perEVI()))
	fh.fdbErr = nil
	if requests != 1 {
		t.Errorf("retry requests after the failed repoint = %d, want 1", requests)
	}
	reconcileTracked(t, a)
	if idx, _ := esPeerOf(t, fh); fh.fdb[fdbKey{100, mac}].PeerIndex != idx {
		t.Errorf("the MAC points at index %d after the tracked pass, want the ES peer %d", fh.fdb[fdbKey{100, mac}].PeerIndex, idx)
	}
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
	if n, p := a.evpn.perESRoutes, len(a.evpn.paths); n != maxTrackedESADs || p != maxTrackedESADs {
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
