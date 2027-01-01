package apply

import (
	"errors"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// heldDFDP is the fake data plane with esi_peer_map listed, as the pinned
// map of an earlier run.
type heldDFDP struct {
	*fakeHeadend
	listErr *error
}

func (d heldDFDP) ListEsiPeers() ([]bpf.EsiPeer, error) {
	if d.listErr != nil && *d.listErr != nil {
		return nil, *d.listErr
	}
	var out []bpf.EsiPeer
	for k := range d.esPeers {
		out = append(out, bpf.EsiPeer{Esi: k.esi, Source: k.source})
	}
	return out, nil
}

// restartedESApplier is the applier of a graceful restart (gr) or of any
// other start, over the maps an earlier run left: this PE fd00:9:9:: attaches
// testESI, whose DF that run elected is fd00:2:2::, the member of its RT4.
func restartedESApplier(t *testing.T, gr bool, listErr *error) (*Applier, *fakeHeadend) {
	t.Helper()
	fh := newFakeHeadend()
	seedLocalEsi(fh, testESI, "fd00:9:9::")
	fh.esis[testESI].DfPeSrcAddr = netip.MustParseAddr("fd00:2:2::").As16()
	fh.esPeers[esPeerKey{esi: testESI, source: netip.MustParseAddr("fd00:2:2::").As16()}] = struct{}{}
	vm := vrfbgp.NewManager()
	if _, err := vm.VRF().SetBridge("evi-100", vrf.Bridge{Name: "br100", BdID: 100, Ifindex: 5}); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	var opts []Option
	if gr {
		opts = append(opts, WithGracefulRestart())
	}
	a := NewApplier(heldDFDP{fakeHeadend: fh, listErr: listErr}, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(), opts...)
	a.KeepEarlierDF([][bpf.ESILen]byte{testESI})
	// The start elects the restored segments once the session is up.
	a.ElectRestoredDF(testESI)
	return a, fh
}

func hasESPeer(fh *fakeHeadend, pe string) bool {
	_, ok := fh.esPeers[esPeerKey{esi: testESI, source: netip.MustParseAddr(pe).As16()}]
	return ok
}

// A graceful restart keeps the DF and the members the earlier run left
// until the restart sweep: before the RT4s are back, this PE, which is not
// the DF, must not elect itself, nor forget the member split horizon
// filters by.
func TestKeepEarlierDF_KeepsDFAndMembersUntilSweep(t *testing.T) {
	a, fh := restartedESApplier(t, true, nil)
	if got := dfAddr(fh, testESI); got != "fd00:2:2::" {
		t.Fatalf("DF = %s before any RT4, want fd00:2:2:: as the earlier run elected it", got)
	}
	if !hasESPeer(fh, "fd00:2:2::") {
		t.Fatal("the earlier run's member fd00:2:2:: left esi_peer_map before any RT4")
	}

	// An RT4 of a higher PE does not make this PE the DF: a lower one's RT4
	// may still be on its way.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:a:a::")})
	if got := dfAddr(fh, testESI); got != "fd00:2:2::" {
		t.Errorf("DF = %s after the RT4 of a higher PE, want fd00:2:2:: kept", got)
	}
	if !hasESPeer(fh, "fd00:a:a::") || !hasESPeer(fh, "fd00:2:2::") {
		t.Errorf("members %v, want the new fd00:a:a:: beside the kept fd00:2:2::", fh.esPeers)
	}

	// The RT4 of a lower PE moves the DF away from this PE at once.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:1:1::")})
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Errorf("DF = %s after the RT4 of a lower PE, want fd00:1:1::", got)
	}

	res, err := a.SweepRetained()
	if err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if res.EVPNSegments != 1 {
		t.Errorf("EVPNSegments = %d, want 1", res.EVPNSegments)
	}
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Errorf("DF = %s after the sweep, want fd00:1:1:: (lowest of the RT4s and this PE)", got)
	}
	if hasESPeer(fh, "fd00:2:2::") {
		t.Error("the sweep left the member fd00:2:2::, which no RT4 brought back")
	}
	if !hasESPeer(fh, "fd00:a:a::") || !hasESPeer(fh, "fd00:1:1::") {
		t.Errorf("members %v after the sweep, want fd00:a:a:: and fd00:1:1::", fh.esPeers)
	}
}

// When the earlier DF's RT4 does not come back by the sweep, this PE takes
// the DF over then.
func TestKeepEarlierDF_SweepElectsWithoutTheEarlierDF(t *testing.T) {
	a, fh := restartedESApplier(t, true, nil)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:a:a::")})
	if _, err := a.SweepRetained(); err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Errorf("DF = %s after the sweep, want this PE fd00:9:9::", got)
	}
	if hasESPeer(fh, "fd00:2:2::") {
		t.Error("the sweep left the member fd00:2:2::")
	}
	// Once released, election runs as at any time.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2:2::")})
	if got := dfAddr(fh, testESI); got != "fd00:2:2::" {
		t.Errorf("DF = %s after the RT4 of fd00:2:2::, want it", got)
	}
}

// The operator's es create (or delete) of a held segment ends its hold.
func TestKeepEarlierDF_EsCreateEndsTheHold(t *testing.T) {
	a, fh := restartedESApplier(t, true, nil)
	a.ReelectDF(testESI)
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Errorf("DF = %s after es create, want this PE fd00:9:9:: (no RT4)", got)
	}
	if hasESPeer(fh, "fd00:2:2::") {
		t.Error("es create left the member no RT4 brought back")
	}
}

// Without graceful restart there is no sweep to end a hold, so nothing is
// held; and when esi_peer_map cannot be listed, nothing is held either (the
// end of the hold lists it again, TestKeepEarlierDF_ListsTheMembersAgainAtTheEnd).
func TestKeepEarlierDF_NoHold(t *testing.T) {
	for name, tc := range map[string]struct {
		gr      bool
		listErr error
	}{
		"without graceful restart": {gr: false},
		"esi_peer_map not listed":  {gr: true, listErr: errors.New("boom")},
	} {
		t.Run(name, func(t *testing.T) {
			a, fh := restartedESApplier(t, tc.gr, &tc.listErr)
			if len(a.evpn.esHeld) != 0 {
				t.Errorf("held %v, want none", a.evpn.esHeld)
			}
			if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
				t.Errorf("DF = %s, want this PE elected at once", got)
			}
		})
	}
}

// A member the earlier run left for a segment that is not held (its DF was
// not kept) is still taken as written, so the first sync removes it when
// no RT4 names it: it would otherwise stay in the pinned map for good.
func TestKeepEarlierDF_AdoptsMembersOfSegmentsNotHeld(t *testing.T) {
	fh := newFakeHeadend()
	seedLocalEsi(fh, testESI, "fd00:9:9::")
	fh.esPeers[esPeerKey{esi: testESI, source: netip.MustParseAddr("fd00:2:2::").As16()}] = struct{}{}
	vm := vrfbgp.NewManager()
	a := NewApplier(heldDFDP{fakeHeadend: fh}, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	a.KeepEarlierDF(nil)
	a.ElectRestoredDF(testESI)
	if hasESPeer(fh, "fd00:2:2::") {
		t.Error("the earlier run's member of a segment not held stays in esi_peer_map with no RT4 naming it")
	}
}

// The first End-of-RIB for EVPN ends the hold: that peer's RT4s are all
// back, so a DF whose RT4 is not among them is gone, and waiting for the
// sweep (End-of-RIB from every peer, or the restart time) would leave the
// segment with no PE forwarding BUM to it.
func TestKeepEarlierDF_EndOfRIBEndsTheHold(t *testing.T) {
	a, fh := restartedESApplier(t, true, nil)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:a:a::")})
	a.EVPNEndOfRIB()
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Errorf("DF = %s after the End-of-RIB, want this PE fd00:9:9:: (fd00:2:2:: sent no RT4)", got)
	}
	if hasESPeer(fh, "fd00:2:2::") {
		t.Error("the End-of-RIB left the member fd00:2:2::, which no RT4 brought back")
	}
	if res, err := a.SweepRetained(); err != nil || res.EVPNSegments != 0 {
		t.Errorf("sweep after the End-of-RIB: %+v %v, want no segment held any more", res, err)
	}
}

// The DF the earlier run elected withdrawing its last RT4 drops it from
// the candidates and from the members at once; the segment stays held.
func TestKeepEarlierDF_WithdrawnDFIsForgotten(t *testing.T) {
	a, fh := restartedESApplier(t, true, nil)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2:2::")})
	if got := dfAddr(fh, testESI); got != "fd00:2:2::" {
		t.Fatalf("DF = %s after the DF's RT4 came back, want fd00:2:2::", got)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fd00:2:2::")})
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Errorf("DF = %s after the DF withdrew its RT4, want this PE fd00:9:9::", got)
	}
	if hasESPeer(fh, "fd00:2:2::") {
		t.Error("the withdrawn DF is still a member")
	}
	if len(a.evpn.esHeld) != 1 {
		t.Errorf("held %v, want the segment still held", a.evpn.esHeld)
	}
}

// When the earlier run's DF withdraws, its other members still count and
// stay in split horizon: the next lowest of them becomes the DF, not this
// PE, before its RT4 is back.
func TestKeepEarlierDF_OtherEarlierMembersStayWhenTheDFWithdraws(t *testing.T) {
	a, fh := restartedESApplier(t, true, nil)
	m := esPeerKey{esi: testESI, source: netip.MustParseAddr("fd00:5:5::").As16()}
	fh.esPeers[m] = struct{}{}
	a.evpn.esMu.Lock()
	a.evpn.esApplied[m] = struct{}{}
	a.evpn.esHeld[testESI].cands[m.source] = struct{}{}
	a.evpn.esMu.Unlock()
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:2:2::")})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fd00:2:2::")})
	if got := dfAddr(fh, testESI); got != "fd00:5:5::" {
		t.Errorf("DF = %s after the earlier DF withdrew, want the earlier member fd00:5:5::", got)
	}
	if !hasESPeer(fh, "fd00:5:5::") {
		t.Error("the earlier member fd00:5:5:: left esi_peer_map while the segment is held")
	}
}

// When esi_peer_map could not be listed at start, the end of the hold lists
// it again, so the earlier run's members no RT4 brought back still go.
func TestKeepEarlierDF_ListsTheMembersAgainAtTheEnd(t *testing.T) {
	listErr := errors.New("boom")
	a, fh := restartedESApplier(t, true, &listErr)
	listErr = nil
	a.EVPNEndOfRIB()
	if hasESPeer(fh, "fd00:2:2::") {
		t.Error("the member of the earlier run stays in esi_peer_map after the map could be listed")
	}
}

// While a segment is held, the DF the earlier run elected stands over the
// DF the state file records for the operator: this PE, elected DF before
// the restart, keeps forwarding BUM to the segment until the hold ends,
// instead of handing the DF to the recorded PE before any RT4 is back. Once
// the hold ends, with no RT4 of another PE received since the start, the
// operator's DF holds again.
func TestKeepEarlierDF_HeldDFStandsOverTheOperatorDF(t *testing.T) {
	fh := newFakeHeadend()
	seedLocalEsi(fh, testESI, "fd00:9:9::")
	fh.esis[testESI].DfPeSrcAddr = netip.MustParseAddr("fd00:9:9::").As16()
	vm := vrfbgp.NewManager()
	a := NewApplier(heldDFDP{fakeHeadend: fh}, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	manual := netip.MustParseAddr("fd00:2:2::").As16()
	fh.esis[testESI].DfPeSrcAddr = manual
	book := useDFBook(t, a, fh, false)
	fh.esis[testESI].DfPeSrcAddr = fh.esis[testESI].LocalPeSrcAddr
	a.KeepEarlierDF([][bpf.ESILen]byte{testESI})
	a.ElectRestoredDF(testESI)
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Errorf("DF = %s while held, want this PE fd00:9:9:: as the earlier run elected it", got)
	}
	a.EVPNEndOfRIB()
	if got := dfAddr(fh, testESI); got != "fd00:2:2::" {
		t.Errorf("DF = %s after the hold with no RT4, want the operator's fd00:2:2::", got)
	}
	if got := displaced(book); got != ([16]byte{}) {
		t.Errorf("the manual DF is back in force but still marked replaced: %x", got)
	}
}

// The RT4 of a PE between the earlier run's DF and this PE leaves that DF
// in place, and its withdrawal does not end the hold: the earlier DF has
// not been heard from yet and still counts.
func TestKeepEarlierDF_InterimDFWithdrawnKeepsTheHold(t *testing.T) {
	a, fh := restartedESApplier(t, true, nil)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:5:5::")})
	if got := dfAddr(fh, testESI); got != "fd00:2:2::" {
		t.Fatalf("DF = %s after the RT4 of fd00:5:5::, want the earlier run's fd00:2:2:: (lower)", got)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fd00:5:5::")})
	if got := dfAddr(fh, testESI); got != "fd00:2:2::" {
		t.Errorf("DF = %s after fd00:5:5:: withdrew, want the earlier run's fd00:2:2:: back", got)
	}
	if !hasESPeer(fh, "fd00:2:2::") {
		t.Error("the earlier run's member fd00:2:2:: left esi_peer_map while the segment is held")
	}
	if len(a.evpn.esHeld) != 1 {
		t.Errorf("held %v, want the segment still held", a.evpn.esHeld)
	}
}

// es df-set during the hold ends it: the DF the operator writes is not put
// back by the earlier run's at the next RT4, such as when that DF went away
// while this PE was down and its RT4 never comes back.
func TestKeepEarlierDF_DFSetEndsTheHold(t *testing.T) {
	a, fh := restartedESApplier(t, true, nil)
	if err := a.WriteOperatorDF(testESI, func() error { // es df-set fd00:9:9::
		_, err := fh.SetEsiDfPe(testESI, netip.MustParseAddr("fd00:9:9::").As16())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(a.evpn.esHeld) != 0 {
		t.Errorf("held %v after es df-set, want none", a.evpn.esHeld)
	}
	if hasESPeer(fh, "fd00:2:2::") {
		t.Error("the earlier run's member stays after es df-set ended the hold")
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:a:a::")})
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Errorf("DF = %s after the next RT4, want this PE fd00:9:9::, not the earlier run's DF", got)
	}
}

// The restored segments are elected at start as after es create: an RT4 of
// another PE that came and went before then does not keep the recorded
// operator DF from holding again.
func TestElectRestoredDF_OperatorDFHoldsAgain(t *testing.T) {
	a, fh := evpnApplier(t)
	seedLocalEsi(fh, testESI, "fd00:9:9::")
	a.SetESBook(&fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{
		testESI: netip.MustParseAddr("fd00:2:2::").As16(),
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:a:a::")})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: rt4(testESI, "fd00:a:a::")})
	a.ElectRestoredDF(testESI)
	if got := dfAddr(fh, testESI); got != "fd00:2:2::" {
		t.Errorf("DF = %s after the restored election, want the operator's fd00:2:2::", got)
	}
}

// A DF above this PE in esi_map (one the operator wrote with es df-set
// while RT4s were there) counts as a candidate but cannot win over this
// PE: with every RT4 back the election chooses this PE.
func TestKeepEarlierDF_HigherEarlierDFLosesToThisPE(t *testing.T) {
	fh := newFakeHeadend()
	seedLocalEsi(fh, testESI, "fd00:9:9::")
	fh.esis[testESI].DfPeSrcAddr = netip.MustParseAddr("fd00:f:f::").As16()
	vm := vrfbgp.NewManager()
	a := NewApplier(heldDFDP{fakeHeadend: fh}, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	a.KeepEarlierDF([][bpf.ESILen]byte{testESI})
	a.ElectRestoredDF(testESI)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:f:f::")})
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Errorf("DF = %s with every RT4 back, want this PE fd00:9:9:: (fd00:f:f:: is higher)", got)
	}
}

// The operator's DF the earlier run had in force, as no RT4 of another PE
// came, stays in force across the restart: it is not a candidate this PE,
// lower, could win over, and this PE does not forward beside it. Once RT4s
// of other PEs arrive, election decides as at any time, without it.
func TestKeepEarlierDF_OperatorDFInForceStays(t *testing.T) {
	fh := newFakeHeadend()
	seedLocalEsi(fh, testESI, "fd00:9:9::")
	fh.esis[testESI].DfPeSrcAddr = netip.MustParseAddr("fd00:f:f::").As16()
	vm := vrfbgp.NewManager()
	a := NewApplier(heldDFDP{fakeHeadend: fh}, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	a.SetESBook(&fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{
		testESI: netip.MustParseAddr("fd00:f:f::").As16(),
	}})
	a.KeepEarlierDF([][bpf.ESILen]byte{testESI})
	a.ElectRestoredDF(testESI)
	if got := dfAddr(fh, testESI); got != "fd00:f:f::" {
		t.Errorf("DF = %s while held, want the operator's fd00:f:f::", got)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:a:a::")})
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Errorf("DF = %s after the RT4 of fd00:a:a::, want this PE fd00:9:9:: (fd00:f:f:: is no member)", got)
	}
}

// An operator's DF below this PE that is no member does not count as a
// candidate once RT4s of other PEs arrive: the earlier run would not have
// elected it then either.
func TestKeepEarlierDF_LowerOperatorDFIsNoCandidate(t *testing.T) {
	fh := newFakeHeadend()
	seedLocalEsi(fh, testESI, "fd00:9:9::")
	fh.esis[testESI].DfPeSrcAddr = netip.MustParseAddr("fd00:1:1::").As16()
	vm := vrfbgp.NewManager()
	a := NewApplier(heldDFDP{fakeHeadend: fh}, testLocatorManager(t), vm, &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	a.SetESBook(&fakeDFBook{fh: fh, operator: map[[bpf.ESILen]byte][bpf.IPv6AddrLen]byte{
		testESI: netip.MustParseAddr("fd00:1:1::").As16(),
	}})
	a.KeepEarlierDF([][bpf.ESILen]byte{testESI})
	a.ElectRestoredDF(testESI)
	if got := dfAddr(fh, testESI); got != "fd00:1:1::" {
		t.Errorf("DF = %s while held with no RT4, want the operator's fd00:1:1::", got)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "fd00:a:a::")})
	if got := dfAddr(fh, testESI); got != "fd00:9:9::" {
		t.Errorf("DF = %s after the RT4 of fd00:a:a::, want this PE fd00:9:9::", got)
	}
}
