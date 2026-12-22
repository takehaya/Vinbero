package demux

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestRetractionClearsBuiltinStateWithoutDeliveryHistory(t *testing.T) {
	for _, observed := range []bool{false, true} {
		t.Run(map[bool]string{false: "independent-replay", true: "reserved-before-start"}[observed], func(t *testing.T) {
			route := vpnEvent("65000:1", "10.0.0.0/24", 0x8001)
			src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {route}}}
			d := claimedDemux(t, src)
			// The applier inherited this entry from another process or replay.
			installed := true
			if _, err := d.RegisterBuiltin("applier", nil, func(ev bgp.RouteEvent) { installed = !ev.IsWithdraw }); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()
			if observed {
				src.emit(route)
			}
			d.RetractClaimedFromBuiltins()
			if installed {
				t.Fatal("explicit retraction left inherited built-in state installed")
			}
		})
	}
}

func TestUnseenOrdinaryWithdrawReachesBuiltin(t *testing.T) {
	src := &fakeSource{}
	d := claimedDemux(t, src)
	var got collector
	if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	src.emit(vpnWithdraw("65000:1", "10.0.0.0/24"))
	if got.len() != 1 || !got.got[0].IsWithdraw {
		t.Fatal("unseen withdrawal was lost")
	}
}

func TestLedgerOnlyClaimedWithdrawDoesNotReachNewBuiltin(t *testing.T) {
	src := &fakeSource{}
	d := claimedDemux(t, src)
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	src.emit(vpnEvent("65000:1", "10.0.0.0/24", 0x8001))
	var got collector
	if _, err := d.RegisterBuiltin("late-applier", nil, got.handle); err != nil {
		t.Fatal(err)
	}
	src.emit(vpnWithdraw("65000:1", "10.0.0.0/24"))
	if got.len() != 0 {
		t.Fatal("ledger-only claimed withdrawal reached the late built-in")
	}
}

func TestClaimedUpdateRetractsBuiltinState(t *testing.T) {
	src := &fakeSource{}
	d := claimedDemux(t, src)
	var installed bool
	if _, err := d.RegisterBuiltin("applier", nil, func(ev bgp.RouteEvent) { installed = !ev.IsWithdraw }); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	src.emit(vpnEvent("65000:1", "10.0.0.0/24", 0x0013))
	if !installed {
		t.Fatal("ordinary route was not delivered")
	}
	src.emit(vpnEvent("65000:1", "10.0.0.0/24", 0x8001))
	if installed {
		t.Fatal("claimed UPDATE left built-in state installed")
	}
	src.emit(vpnWithdraw("65000:1", "10.0.0.0/24"))
	if installed {
		t.Fatal("withdraw left built-in state installed")
	}
}

func TestMixedPathsWithholdTheForwardingPrefix(t *testing.T) {
	for _, rd := range []string{"65000:1", "65000:2"} {
		t.Run(rd, func(t *testing.T) {
			src := &fakeSource{}
			d := claimedDemux(t, src)
			installed := make(map[routePath]bool)
			if _, err := d.RegisterBuiltin("applier", nil, func(ev bgp.RouteEvent) {
				path := routePath{nlriKey(ev), ev.Source}
				if ev.IsWithdraw {
					delete(installed, path)
				} else {
					installed[path] = true
				}
			}); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()
			src.emit(vpnEventFrom("192.0.2.1", "65000:1", "10.0.0.0/24", 0x0013))
			if len(installed) != 1 {
				t.Fatal("ordinary path was not installed")
			}
			src.emit(vpnEventFrom("192.0.2.2", rd, "10.0.0.0/24", 0x8001))
			if len(installed) != 0 {
				t.Fatal("ordinary path was not retracted")
			}
			// Refreshing the ordinary path cannot bypass the prefix claim.
			src.emit(vpnEventFrom("192.0.2.1", "65000:1", "10.0.0.0/24", 0x0013))
			if len(installed) != 0 {
				t.Fatal("ordinary UPDATE bypassed a claimed sibling")
			}
			src.emit(vpnWithdrawFrom("192.0.2.2", rd, "10.0.0.0/24"))
			if len(installed) != 1 {
				t.Fatal("surviving ordinary path was not replayed")
			}
			src.emit(vpnWithdrawFrom("192.0.2.1", "65000:1", "10.0.0.0/24"))
			if len(installed) != 0 {
				t.Fatal("last ordinary path was not withdrawn")
			}
		})
	}
}

func TestClaimedUpdateRetractsUntrackedState(t *testing.T) {
	src := &fakeSource{}
	d := claimedDemux(t, src)
	installed := false
	handler := func(ev bgp.RouteEvent) { installed = !ev.IsWithdraw }
	if _, err := d.RegisterBuiltin("applier", nil, handler); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	handler(vpnEvent("65000:1", "10.0.0.0/24", 0x0013))
	if !installed {
		t.Fatal("independent replay did not install the route")
	}
	src.emit(vpnEvent("65000:1", "10.0.0.0/24", 0x8001))
	if installed {
		t.Fatal("claimed UPDATE left the independently replayed route installed")
	}
}

func TestReplayBuiltinSharesSiblingPathsWithLiveDelivery(t *testing.T) {
	ordinary := vpnEvent("65000:1", "10.0.0.0/24", 0x0013)
	src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {ordinary}}}
	d := claimedDemux(t, src)
	installed := make(map[routePath]bool)
	if _, err := d.RegisterBuiltin("applier", nil, func(ev bgp.RouteEvent) {
		path := routePath{nlriKey(ev), ev.Source}
		if ev.IsWithdraw {
			delete(installed, path)
		} else {
			installed[path] = true
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	if err := d.ReplayBuiltin("applier", []bgp.Family{bgp.FamilyVPNv4}); err != nil {
		t.Fatal(err)
	}
	if len(installed) != 1 {
		t.Fatal("replay did not install the ordinary path")
	}
	src.emit(vpnEventFrom("192.0.2.2", "65000:2", "10.0.0.0/24", 0x8001))
	if len(installed) != 0 {
		t.Fatal("claimed sibling left the replayed ordinary path installed")
	}
	src.emit(vpnWithdrawFrom("192.0.2.2", "65000:2", "10.0.0.0/24"))
	if !installed[routePath{nlriKey(ordinary), ordinary.Source}] {
		t.Fatal("the replayed ordinary path was not restored")
	}
}

func TestBuiltinReplayOrdersLiveWithdrawAfterSnapshot(t *testing.T) {
	route := vpnEvent("65000:1", "10.0.0.0/24", 0x0013)
	src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {route}}}
	entered, release := make(chan struct{}), make(chan struct{})
	lister := &interleavedLister{fakeSource: src, duringList: func() { close(entered); <-release }}
	d := claimedDemux(t, src)
	d.lister = lister
	installed := false
	if _, err := d.RegisterBuiltin("applier", nil, func(ev bgp.RouteEvent) { installed = !ev.IsWithdraw }); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	done := make(chan error, 1)
	go func() { done <- d.ReplayBuiltin("applier", []bgp.Family{bgp.FamilyVPNv4}) }()
	<-entered
	liveDone := make(chan struct{})
	go func() {
		src.emit(vpnWithdraw("65000:1", "10.0.0.0/24"))
		close(liveDone)
	}()
	close(release)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("replay did not finish")
	}
	select {
	case <-liveDone:
	case <-time.After(time.Second):
		t.Fatal("live withdrawal did not finish")
	}
	if installed {
		t.Fatal("snapshot overtook the live withdrawal")
	}
}

type interleavedLister struct {
	*fakeSource
	duringList func()
}

func TestRetractionScanKeepsUnchangedClaimedSibling(t *testing.T) {
	claimed := vpnEvent("65000:1", "10.0.0.0/24", 0x8001)
	ordinary := vpnEventFrom("192.0.2.2", "65000:2", "10.0.0.0/24", 0x0013)
	src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {claimed}}}
	d := claimedDemux(t, src)
	d.lister = &interleavedLister{fakeSource: src, duringList: func() { src.emit(ordinary) }}
	installed := make(map[routePath]bool)
	if _, err := d.RegisterBuiltin("applier", nil, func(ev bgp.RouteEvent) {
		path := routePath{nlriKey(ev), ev.Source}
		if ev.IsWithdraw {
			delete(installed, path)
		} else {
			installed[path] = true
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	d.RetractClaimedFromBuiltins()
	if len(installed) != 0 {
		t.Fatal("ordinary sibling bypassed an unchanged claimed snapshot path")
	}
	src.emit(vpnWithdraw("65000:1", "10.0.0.0/24"))
	if !installed[routePath{nlriKey(ordinary), ordinary.Source}] {
		t.Fatal("ordinary sibling was not restored after the claimed path left")
	}
}

func (s *interleavedLister) ListRoutes(family bgp.Family, handler bgp.RouteHandler) error {
	if family == bgp.FamilyVPNv4 && s.duringList != nil {
		update := s.duringList
		s.duringList = nil
		update()
	}
	return s.fakeSource.ListRoutes(family, handler)
}

func TestRetractionScanCannotOverwriteLiveChanges(t *testing.T) {
	for _, withdraw := range []bool{false, true} {
		t.Run(map[bool]string{false: "update", true: "withdraw"}[withdraw], func(t *testing.T) {
			route := vpnEvent("65000:1", "10.0.0.0/24", 0x8001)
			src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {route}}}
			lister := &interleavedLister{fakeSource: src}
			d := claimedDemux(t, src)
			d.lister = lister
			installed := false
			if _, err := d.RegisterBuiltin("applier", nil, func(ev bgp.RouteEvent) { installed = !ev.IsWithdraw }); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()
			src.emit(route)
			lister.duringList = func() {
				current := route
				current.EndpointBehavior = 0x0013
				current.IsWithdraw = withdraw
				src.emit(current)
			}
			d.RetractClaimedFromBuiltins()
			if installed == withdraw {
				t.Fatal("retraction scan undid the live change")
			}
			// A stale claimed path must not suppress an ordinary sibling.
			src.emit(vpnEventFrom("192.0.2.2", "65000:2", "10.0.0.0/24", 0x0013))
			if !installed {
				t.Fatal("stale snapshot path suppressed the ordinary route")
			}
		})
	}
}

func TestEVPNRT5_ClaimExcludesOverlappingVRFAndNLRIKeyIgnoresESI(t *testing.T) {
	// RFC 9136 §3.1: RT5 route key excludes ESI.
	rt5A := bgp.RouteEvent{
		Family: bgp.FamilyEVPN,
		Source: bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")},
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:1", EthernetTag: 7,
			ESI: [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, Prefix: "10.0.0.0/24",
		},
	}
	rt5B := rt5A
	evCopy := *rt5A.EVPN
	evCopy.ESI = [10]byte{}
	rt5B.EVPN = &evCopy
	if nlriKey(rt5A) != nlriKey(rt5B) {
		t.Fatalf("RT5 nlriKey differed across ESI: %q vs %q", nlriKey(rt5A), nlriKey(rt5B))
	}

	// Claimed VPN route in VRF 10 excludes an EVPN RT5 for the same prefix from
	// VRF 10 while keeping VRF 20 installed.
	src := &fakeSource{}
	d := claimedDemux(t, src)
	d.SetVPNImportResolver(func(vr *bgp.VPNRoute) []uint32 {
		if vr.RD == "65000:10" {
			return []uint32{10}
		}
		return nil
	})
	d.SetEVPNL3ImportResolver(func(r *bgp.EVPNRoute) []uint32 {
		if r.RD == "65000:99" {
			return []uint32{10, 20}
		}
		return nil
	})
	var lastRT5 bgp.RouteEvent
	if _, err := d.RegisterBuiltin("applier", nil, func(ev bgp.RouteEvent) {
		if ev.EVPN != nil && ev.EVPN.Type == bgp.EVPNRouteTypeIPPrefix {
			lastRT5 = ev
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	rt5Ord := bgp.RouteEvent{
		Family:           bgp.FamilyEVPN,
		Source:           bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.2")},
		EndpointBehavior: 0x0013,
		EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeIPPrefix, RD: "65000:99", Prefix: "10.0.0.0/24",
		},
	}
	src.emit(rt5Ord)
	if lastRT5.IsWithdraw || len(lastRT5.ExcludedVRFs) != 0 {
		t.Fatalf("before claim: got withdraw=%v excluded=%v, want false/[]", lastRT5.IsWithdraw, lastRT5.ExcludedVRFs)
	}
	// Claimed VPN route for VRF 10 arrives on the same forwarding prefix.
	src.emit(vpnEvent("65000:10", "10.0.0.0/24", 0x8001))
	if lastRT5.IsWithdraw || !slices.Equal(lastRT5.ExcludedVRFs, []uint32{10}) {
		t.Fatalf("after claim on VRF 10: got withdraw=%v excluded=%v, want false/[10]", lastRT5.IsWithdraw, lastRT5.ExcludedVRFs)
	}
}
