package export

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/rand"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

var adID = esiID{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
var adMAC = net.HardwareAddr{2, 0, 0, 0, 0, 9}

const adRD = "10.0.0.1:7"

type adRecorder struct {
	fakeEVPNAdv
	ads                   []bgp.EVPNRoute
	gone                  []bgp.EVPNADKey
	events                []string
	refused, failWithdraw bool
	refuseEVI             bool
	macErr                error // fails the RT2 pushes and withdrawals only
	refuseMACOnly         bool
	hostErr               error // fails the MAC+IP withdrawals only
}

func (a *adRecorder) PushEVPNEthernetAD(_ context.Context, r bgp.EVPNRoute) error {
	if a.refused || (a.refuseEVI && !r.IsPerES()) {
		return bgp.ErrAdvertisedByAnotherProducer
	}
	a.ads = append(a.ads, r)
	a.events = append(a.events, fmt.Sprint("AD ", r.EthernetTag))
	return nil
}
func (a *adRecorder) WithdrawEVPNEthernetAD(_ context.Context, k bgp.EVPNADKey) error {
	if a.failWithdraw {
		return fmt.Errorf("unavailable")
	}
	a.gone = append(a.gone, k)
	a.events = append(a.events, fmt.Sprint("-AD ", k.EthernetTag))
	return nil
}
func (a *adRecorder) PushEVPNEthernetSegment(ctx context.Context, r bgp.EVPNRoute) error {
	a.events = append(a.events, "ES")
	return a.fakeEVPNAdv.PushEVPNEthernetSegment(ctx, r)
}
func (a *adRecorder) PushEVPNMac(ctx context.Context, r bgp.EVPNRoute) error {
	if a.macErr != nil {
		return a.macErr
	}
	if a.refuseMACOnly && r.IPAddr == "" {
		return bgp.ErrAdvertisedByAnotherProducer
	}
	a.events = append(a.events, "MAC")
	return a.fakeEVPNAdv.PushEVPNMac(ctx, r)
}
func (a *adRecorder) WithdrawEVPNMac(ctx context.Context, k bgp.EVPNMACKey) error {
	if a.macErr != nil {
		return a.macErr
	}
	if a.hostErr != nil && k.IPAddr != "" {
		return a.hostErr
	}
	return a.fakeEVPNAdv.WithdrawEVPNMac(ctx, k)
}

func newADExporter(t *testing.T) (*EVPNExporter, *adRecorder, *bpf.FdbEntry) {
	e, _, ops := newTestEVPNExporter(t)
	f := &bpf.FdbEntry{Oif: 7, PeerIndex: 10}
	e.sidOps = &fdbEntrySidOps{fakeSidOps: ops, entries: map[string]*bpf.FdbEntry{adMAC.String(): f}}
	a := new(adRecorder)
	e.evpn = a
	return e, a, f
}

func attachAD(t *testing.T, e *EVPNExporter) {
	t.Helper()
	if err := e.ConfigureES(adID, adRD, testLocalPE, false, true); err != nil {
		t.Fatal(err)
	}
}

func TestAutoESIAttachOrder(t *testing.T) {
	for _, order := range []string{"abc", "acb", "bac", "bca", "cab", "cba"} {
		t.Run(order, func(t *testing.T) {
			e, a, _ := newADExporter(t)
			for _, step := range order {
				switch step {
				case 'a':
					attachAD(t, e)
				case 'b':
					if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
						t.Fatal(err)
					}
				case 'c':
					e.CircuitChanged(7, 10, 100, adID, true)
				}
			}
			e.OnLocalMAC(100, adMAC, true)
			attachAD(t, e)
			e.CircuitChanged(8, 10, 100, adID, true)
			e.CircuitPortChanged(8, false)
			if !slices.Equal(a.events, []string{"ES", "AD 4294967295", "AD 0", "MAC"}) || len(a.gone) > 0 {
				t.Fatalf("order or duplicate: %v", a.events)
			}
			es, evi, mac := a.ads[0], a.ads[1], a.pushed[0]
			if es.RD != adRD || es.SRv6SID != "::" || es.SingleActive || !es.IsPerES() || !es.AutoESIRoutes || !evi.AutoESIRoutes || !mac.AutoESIRoutes {
				t.Fatalf("A-D flags %+v", a.ads)
			}
			if es.NextHop != e.nextHop || es.NextHop != mac.NextHop || evi.NextHop != es.NextHop || mac.ESI != adID || evi.ESI != adID || es.ESI != adID || evi.SRv6SID != mac.SRv6SID || evi.SIDStructure != mac.SIDStructure || evi.RD != mac.RD || evi.SRv6SID == "" {
				t.Fatalf("inconsistent routes %+v %+v", a.ads, mac)
			}
			e.CircuitPortChanged(7, false)
			if len(a.gone) != 2 || a.gone[0].EthernetTag != bgp.EVPNMaxEthernetTag || len(a.withdrawn) != 1 || len(a.withdrawnES) != 1 {
				t.Fatalf("last link loss: %+v", a)
			}
			e.CircuitPortChanged(7, true)
			if len(a.ads) != 4 || len(a.pushed) != 2 || len(a.pushedES) != 2 {
				t.Fatalf("reattach: %v", a.events)
			}
		})
	}
}

func TestAutoESIMixedCircuitsAndIRB(t *testing.T) {
	e, a, f := newADExporter(t)
	core, logs := observer.New(zap.WarnLevel)
	e.logger = zap.New(core)
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	e.CircuitChanged(7, 10, 100, adID, true)
	e.CircuitChanged(7, 20, 100, esiID{}, true)
	e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("10.0.0.1"), true)
	e.OnLocalMAC(100, adMAC, true)
	check := func(want esiID) {
		t.Helper()
		if len(a.pushed) != 2 || a.pushed[0].ESI != want || a.pushed[1].ESI != want || a.pushed[0].IPAddr == a.pushed[1].IPAddr {
			t.Fatalf("MAC and IP need ESI %x: %+v", want, a.pushed)
		}
		a.pushed = nil
	}
	check(esiID{})
	attachAD(t, e)
	check(adID)
	f.PeerIndex = 20
	e.OnLocalMAC(100, adMAC, true)
	check(esiID{})
	f.PeerIndex = 10
	e.OnLocalMAC(100, adMAC, true)
	check(adID)
	f.PeerIndex = 0
	e.CircuitChanged(7, 0, 100, adID, true)
	e.OnLocalMAC(100, adMAC, true)
	check(esiID{})
	if logs.Len() != 1 {
		t.Fatalf("ambiguous circuit warnings %d", logs.Len())
	}
	f.PeerIndex = 10
	e.OnLocalMAC(100, adMAC, true)
	check(adID)
	if err := e.EnableES(adID, adRD, testLocalPE); err != nil {
		t.Fatal(err)
	}
	check(esiID{})
	if len(a.gone) != 2 {
		t.Fatalf("opt-out left A-D: %v", a.events)
	}
}

func TestAutoESIDetach(t *testing.T) {
	e, a, f := newADExporter(t)
	attachAD(t, e)
	e.CircuitChanged(7, 10, 100, adID, true)
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	e.OnLocalMAC(100, adMAC, true)
	e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("10.0.0.1"), true)
	e.CircuitChanged(7, 10, 0, esiID{}, false)
	// Deleting the circuit can leave the same FDB entry until ageing.
	e.OnLocalMAC(100, adMAC, true)
	if len(a.gone) != 2 || a.gone[0].RD != adRD || len(a.withdrawnES) != 1 || len(a.withdrawn) != 2 || len(a.pushed) != 2 {
		t.Fatalf("detach left stale MAC or host: %v, withdrawals %v", a.events, a.withdrawn)
	}
	e.CircuitChanged(7, 10, 100, adID, true)
	if len(a.pushed) != 4 || a.pushed[3].ESI != adID {
		t.Fatalf("missing RT2s after reattach: %v", a.events)
	}
	f.Oif = 0 // the neighbour survives an aged learn
	e.WithdrawGoneMACs()
	if len(a.pushed) != 4 || len(a.withdrawn) != 2 {
		t.Fatalf("ageing changed the live segment: %v", a.events)
	}
}

func TestAutoESIHostMovedRemote(t *testing.T) {
	e, a, f := newADExporter(t)
	attachAD(t, e)
	e.CircuitChanged(7, 10, 100, adID, true)
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("10.0.0.1")
	e.OnLocalNeigh(100, adMAC, ip, true)
	f.IsRemote = 1
	e.OnLocalNeigh(100, adMAC, ip, true)
	if len(a.pushed) != 1 || len(a.withdrawn) != 1 {
		t.Fatal("neighbour refresh advertised a remote MAC")
	}
}

func TestAutoESITargetUnion(t *testing.T) {
	e, a, _ := newADExporter(t)
	attachAD(t, e)
	for _, bd := range []uint16{100, 200} {
		b := evpnTestBinding()
		b.VRFName = fmt.Sprint("evi", bd)
		b.RD = fmt.Sprintf("65000:%d", bd)
		b.Families[bgp.FamilyEVPN] = vrfbgp.FamilyPolicy{RouteTargets: []vrfbgp.RouteTarget{{RT: b.RD, Direction: vrfbgp.DirectionExport}, {RT: "65000:300", Direction: vrfbgp.DirectionExport}}}
		e.CircuitChanged(uint32(bd), 10, bd, adID, true)
		if err := e.EnableBD(b, bd, uint32(bd)); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.ads) != 4 || !slices.Equal(a.ads[2].RTs, []string{"65000:100", "65000:200", "65000:300"}) || a.ads[1].SRv6SID == a.ads[3].SRv6SID {
		t.Fatalf("target union %+v", a.ads)
	}
	e.DisableBD(100)
	if len(a.gone) != 1 || a.gone[0].RD != "65000:100" || !slices.Equal(a.ads[4].RTs, []string{"65000:200", "65000:300"}) {
		t.Fatalf("wrong partial withdrawal %+v", a)
	}
	e.DisableES(adID)
	if len(a.gone) != 3 || a.gone[1].RD != adRD {
		t.Fatalf("wrong ES withdrawal %v", a.gone)
	}
}

func TestAutoESIRT4Retry(t *testing.T) {
	e, a, _ := newADExporter(t)
	e.CircuitChanged(7, 10, 100, adID, true)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	a.pushErr = bgp.ErrAdvertisedByAnotherProducer
	if err := e.ConfigureES(adID, adRD, testLocalPE, true, true); err == nil || e.AutoESIError(adID) == "" {
		t.Fatalf("RT4 must retry with status: %v", err)
	}
	e.OnLocalMAC(100, adMAC, true)
	if len(a.ads)+len(a.pushed) != 0 {
		t.Fatalf("sent dependent routes without RT4: ads=%v pushed=%v events=%v", a.ads, a.pushed, a.events)
	}
	a.pushErr = nil
	e.WithdrawGoneMACs()
	if len(a.pushedES) != 1 || !a.pushedES[0].DFEC || len(a.ads) != 2 || len(a.pushed) != 1 {
		t.Fatalf("failed to recover: %v", a.events)
	}
}

func TestAutoESIPerEVIRetry(t *testing.T) {
	e, a, _ := newADExporter(t)
	core, logs := observer.New(zap.WarnLevel)
	e.logger = zap.New(core)
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	e.CircuitChanged(7, 10, 100, adID, true)
	if err := e.EnableES(adID, adRD, testLocalPE); err != nil {
		t.Fatal(err)
	}
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("10.0.0.1"), true)
	e.OnLocalMAC(100, adMAC, true)
	a.refuseEVI = true
	attachAD(t, e)
	e.WithdrawGoneMACs()
	if len(a.esOps) != 1 || len(a.ads) != 1 || len(a.pushed) != 4 || a.pushed[2].ESI != adID || a.pushed[3].ESI != adID || len(a.withdrawn) != 0 || logs.Len() != 1 {
		t.Fatalf("flap or repeated warning: %v %v %v", a.esOps, a.events, logs.All())
	}
	a.refuseEVI = false
	e.WithdrawGoneMACs()
	if len(a.ads) != 2 || len(a.pushed) != 4 || a.pushed[2].ESI != adID || a.pushed[3].ESI != adID || a.pushed[2].IPAddr == a.pushed[3].IPAddr || len(a.withdrawn) != 0 {
		t.Fatalf("did not upgrade both RT2s in place: %v", a.events)
	}
}

func TestAutoESIRefusalRetry(t *testing.T) {
	e, a, _ := newADExporter(t)
	e.nextHop = netip.AddrFrom16(testLocalPE).String()
	e.CircuitChanged(7, 10, 100, adID, true)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	e.OnLocalMAC(100, adMAC, true)
	a.refused = true
	attachAD(t, e)
	e.WithdrawGoneMACs()
	if len(a.pushed) != 1 || a.pushed[0].ESI != (esiID{}) || len(a.withdrawn) != 0 || e.AutoESIError(adID) == "" {
		t.Fatalf("lost the original RT2: %+v", a)
	}
	e.CircuitPortChanged(7, false)
	if len(a.gone) > 0 {
		t.Fatal("withdrew an operator RT1")
	}
	e.CircuitPortChanged(7, true)
	a.refused = false
	e.WithdrawGoneMACs()
	if len(a.pushed) != 3 || a.pushed[1].ESI != (esiID{}) || a.pushed[2].ESI != adID || len(a.ads) != 2 || e.AutoESIError(adID) != "" {
		t.Fatalf("missing retry %v", a.events)
	}
	a.failWithdraw = true
	e.CircuitPortChanged(7, false)
	a.failWithdraw = false
	e.WithdrawGoneMACs()
	if len(a.gone) != 2 {
		t.Fatal("left stale routes after failed withdrawal")
	}
}

func TestAutoESIRetryBeforeReuse(t *testing.T) {
	e, a, _ := newADExporter(t)
	e.CircuitChanged(7, 10, 100, adID, true)
	attachAD(t, e)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	a.failWithdraw = true
	e.DisableES(adID)
	attachAD(t, e)
	if len(a.ads) != 2 {
		t.Fatal("reused A-D keys before withdrawal")
	}
	a.failWithdraw = false
	e.WithdrawGoneMACs()
	if len(a.gone) != 2 || len(a.ads) != 4 {
		t.Fatalf("retry lost replacement: %v", a.events)
	}
}

func TestAutoESITargetLimit(t *testing.T) {
	e, a, _ := newADExporter(t)
	attachAD(t, e)
	e.CircuitChanged(7, 10, 100, adID, true)
	b := evpnTestBinding()
	var policy vrfbgp.FamilyPolicy
	for i := 1; i <= maxESRouteTargets+1; i++ {
		policy.RouteTargets = append(policy.RouteTargets, vrfbgp.RouteTarget{RT: fmt.Sprintf("65000:%d", i), Direction: vrfbgp.DirectionExport})
		if i < maxESRouteTargets {
			continue
		}
		b.Families[bgp.FamilyEVPN] = policy
		if err := e.EnableBD(b, 100, 10); err != nil {
			t.Fatal(err)
		}
		e.OnLocalMAC(100, adMAC, true)
	}
	if len(a.pushed) != 2 || a.pushed[0].ESI != adID || a.pushed[1].ESI != (esiID{}) || e.AutoESIError(adID) == "" {
		t.Fatalf("missing fallback %v", a.events)
	}
	if len(a.ads) != 2 || len(a.ads[0].RTs) != maxESRouteTargets || len(a.gone) != 2 {
		t.Fatalf("truncated target list %v", a.events)
	}
}

func TestAutoESIRestart(t *testing.T) {
	for _, gr := range []bool{false, true} {
		t.Run(fmt.Sprint("GR=", gr), func(t *testing.T) {
			store := &memSIDStore{}
			e, a, _ := newADExporter(t)
			e.SetServiceSIDRecords(NewServiceSIDRecords(store, zap.NewNop()))
			start := func(e *EVPNExporter) {
				e.CircuitChanged(7, 10, 100, adID, true)
				attachAD(t, e)
				if err := e.EnableBD(evpnTestBinding(), 100, 50); err != nil {
					t.Fatal(err)
				}
				e.OnLocalMAC(100, adMAC, true)
			}
			start(e)
			if gr {
				e.Detach()
			} else {
				e.Close()
			}
			if (len(a.gone) == 0) != gr || (len(a.withdrawnES) == 0) != gr || (len(a.withdrawn) == 0) != gr || len(store.recs) != 2 {
				t.Fatal("wrong shutdown behavior")
			}
			next, adv, _ := newADExporter(t)
			records := NewServiceSIDRecords(store, zap.NewNop())
			next.SetServiceSIDRecords(records)
			base := next.sidOps.(*fdbEntrySidOps).fakeSidOps
			if gr {
				inv := &inventorySidOps{fakeSidOps: base, entries: map[string]*bpf.SidFunctionEntry{}, owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
				for _, r := range store.recs {
					inv.addL2(r.SID.String()+"/128", r.Action, 100, 50, bpf.OwnerBuiltin)
				}
				next.SetRetainedSIDs(RetainSIDsWithBridges(inv, next.locators, records, nil, mapBridgeResolver{100: 50}, zap.NewNop()))
			}
			start(next)
			if !slices.Equal(adv.events, []string{"ES", "AD 4294967295", "AD 0", "MAC"}) || adv.ads[1].SRv6SID != a.ads[1].SRv6SID || adv.pushed[0].ESI != adID || (len(base.created) == 0) != gr {
				t.Fatalf("restart events %v created=%v", adv.events, base.created)
			}
		})
	}
}

func TestAutoESIPointToPoint(t *testing.T) {
	e, a, _ := newADExporter(t)
	if err := e.EnableES(adID, adRD, testLocalPE); err != nil {
		t.Fatal(err)
	}
	e.CircuitChanged(7, 10, 0, adID, true)
	attachAD(t, e)
	e.CircuitPortChanged(7, false)
	if len(a.pushedES) != 1 || len(a.withdrawnES) != 0 || len(a.ads) != 0 {
		t.Fatalf("changed RT4 for point-to-point circuit: %+v", a)
	}
}

func TestAutoESIPreflight(t *testing.T) {
	e, a, _ := newADExporter(t)
	for _, bd := range []uint16{100, 101} {
		e.CircuitChanged(uint32(bd), 10, bd, adID, true)
		if err := e.EnableBD(evpnTestBinding(), bd, uint32(bd)); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.CheckAutoESI(adID, adRD); err == nil || len(a.events) != 0 {
		t.Fatalf("duplicate EVI RD: %v %v", err, a.events)
	}
}

func TestAutoESIOperatorRestore(t *testing.T) {
	e, a, _ := newADExporter(t)
	b := evpnTestBinding()
	saved := &netresource.ManagedBgpRoutes{
		EvpnAd:  []netresource.ManagedBgpEvpnAd{{RD: b.RD, ESI: bpf.FormatESI(adID)}},
		EvpnMac: []netresource.ManagedBgpEvpnMac{{RD: b.RD, MAC: adMAC.String()}, {RD: b.RD, MAC: "02:00:00:00:00:0A"}, {RD: b.RD, MAC: "02:00:00:00:00:0A", IPAddr: "192.0.2.10"}},
	}
	e.sidOps.(*fdbEntrySidOps).entries["02:00:00:00:00:0a"] = &bpf.FdbEntry{Oif: 8}
	release := e.ReserveSegmentRoutes(saved)
	e.CircuitChanged(7, 10, 100, adID, true)
	attachAD(t, e)
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatal(err)
	}
	e.OnLocalMAC(100, adMAC, true)
	plain := net.HardwareAddr{2, 0, 0, 0, 0, 10}
	e.OnLocalMAC(100, plain, true)
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	e.OnLocalNeigh(100, plain, netip.MustParseAddr("192.0.2.10"), true)
	if len(a.ads) != 1 || !a.ads[0].IsPerES() || len(a.pushed) != 2 || a.pushed[0].MAC != plain.String() || a.pushed[1].MAC != plain.String() || saved.Empty() {
		t.Fatalf("changed restore priority: %+v", a)
	}
	release()
	if len(a.ads) != 2 || len(a.pushed) != 3 || a.pushed[2].ESI != adID {
		t.Fatalf("unused keys left reserved: %v", a.events)
	}

	// Releasing a MAC-only reservation with no retrying RT1 must still advertise unused MACs.
	e2, a2, _ := newADExporter(t)
	releaseMACOnly := e2.ReserveSegmentRoutes(&netresource.ManagedBgpRoutes{
		EvpnMac: []netresource.ManagedBgpEvpnMac{{RD: b.RD, MAC: adMAC.String()}, {RD: b.RD, MAC: adMAC.String(), IPAddr: "192.0.2.9"}},
	})
	e2.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	e2.CircuitChanged(7, 10, 100, adID, true)
	attachAD(t, e2)
	if err := e2.EnableBD(b, 100, 10); err != nil {
		t.Fatal(err)
	}
	e2.OnLocalMAC(100, adMAC, true)
	e2.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.9"), true)
	if len(a2.ads) != 2 || len(a2.pushed) != 0 {
		t.Fatalf("before release: ads=%d pushed=%d", len(a2.ads), len(a2.pushed))
	}
	releaseMACOnly()
	if len(a2.pushed) != 2 || a2.pushed[0].ESI != adID || a2.pushed[1].ESI != adID {
		t.Fatalf("MAC-only reservation left unadvertised after release: %+v", a2.pushed)
	}
}

type recordingADDF struct {
	fakeMobility
	sent, failed, legacy int
	sole, returning      bool
}

func (d *recordingADDF) LegacyRT4Changed(esiID, netip.Addr) { d.legacy++ }
func (d *recordingADDF) RT4SentFrom(_ esiID, _ netip.Addr, returning bool) {
	d.sent++
	d.returning = returning
}
func (d *recordingADDF) RT4Lost(esiID) (bool, error) {
	d.failed++
	sole := d.sole
	d.sole = false
	return sole, nil
}

func TestAutoESIRetiringRT4Failure(t *testing.T) {
	e, a, _ := newADExporter(t)
	df := &recordingADDF{}
	e.SetMACMobility(df)
	e.CircuitChanged(7, 10, 100, adID, true)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	if err := e.ConfigureES(adID, adRD, testLocalPE, true, true); err != nil {
		t.Fatal(err)
	}
	if df.sent != 1 || df.failed != 0 || len(a.ads) != 2 {
		t.Fatalf("initial configure: sent=%d failed=%d ads=%d", df.sent, df.failed, len(a.ads))
	}
	a.failWithdraw = true
	if err := e.ConfigureES(adID, "10.0.0.1:8", testLocalPE, true, true); err != nil || df.failed != 0 || len(a.pushedES) != 2 || len(a.ads) != 3 {
		t.Fatalf("old A-D retirement blocked replacement RT4: err=%v failed=%d", err, df.failed)
	}
}

func TestAutoESIStartInputs(t *testing.T) {
	for _, required := range []bool{false, true} {
		e, _, _ := newADExporter(t)
		core, logs := observer.New(zap.WarnLevel)
		e.logger = zap.New(core)
		err := e.StartSegmentInputs(required, func() error { return errors.New("dump failed") })
		if (err != nil) != required || (logs.Len() == 1) == required {
			t.Fatalf("required=%t: err=%v logs=%v", required, err, logs.All())
		}
	}
}

func TestAutoESILateOptIn(t *testing.T) {
	e, a, _ := newADExporter(t)
	failing, dumps := true, 0
	circuits := func() error {
		dumps++
		if failing {
			return errors.New("dump failed")
		}
		e.CircuitChanged(7, 10, 100, adID, true)
		return nil
	}
	if err := e.StartSegmentInputs(false, circuits); err != nil {
		t.Fatal(err)
	}
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	e.OnLocalMAC(100, adMAC, true)
	if len(a.pushed) != 1 || a.pushed[0].ESI != (esiID{}) || len(a.ads) != 0 {
		t.Fatalf("before opt-in: %+v %v", a.pushed, a.events)
	}
	if err := e.CheckAutoESI(adID, adRD); err == nil {
		t.Fatal("opt-in accepted while circuits are unknown")
	}
	if len(a.ads) != 0 || len(a.pushed) != 1 || len(e.ad.enabled) != 0 {
		t.Fatalf("refused opt-in left state: %v", a.events)
	}
	failing = false
	if err := e.CheckAutoESI(adID, adRD); err != nil {
		t.Fatal(err)
	}
	attachAD(t, e)
	if dumps != 3 {
		t.Fatalf("dump %d times", dumps)
	}
	last := a.pushed[len(a.pushed)-1]
	if len(a.ads) != 2 || last.ESI != adID || last.MAC != adMAC.String() || e.ad.enabled[100] != 1 {
		t.Fatalf("late opt-in: RT1 %d, last RT2 %+v, events %v", len(a.ads), last, a.events)
	}
	if err := e.CheckAutoESI(adID, adRD); err != nil || dumps != 3 {
		t.Fatalf("second check ran dump again: %v, %d", err, dumps)
	}
}

func TestAutoESIEnabledBDCountWalk(t *testing.T) {
	ids := []esiID{{}, adID, {0, 9, 9, 9, 9, 9, 9, 9, 9, 9}}
	bds := []uint16{0, 100, 101}
	rds := []string{adRD, "10.0.0.1:8"}
	for seed := int64(1); seed <= 40; seed++ {
		rng := rand.New(rand.NewSource(seed))
		e, a, _ := newADExporter(t)
		for step := range 300 {
			switch rng.Intn(12) {
			case 0, 1, 2, 3:
				e.CircuitChanged(uint32(7+rng.Intn(3)), uint16(10*rng.Intn(3)), bds[rng.Intn(3)], ids[rng.Intn(3)], rng.Intn(2) == 0)
			case 4:
				e.CircuitChanged(uint32(7+rng.Intn(3)), uint16(10*rng.Intn(3)), 0, esiID{}, false)
			case 5:
				e.CircuitPortChanged(uint32(7+rng.Intn(3)), rng.Intn(2) == 0)
			case 6, 7:
				_ = e.ConfigureES(ids[1+rng.Intn(2)], rds[rng.Intn(2)], testLocalPE, rng.Intn(2) == 0, rng.Intn(4) != 0)
			case 8:
				e.DisableES(ids[1+rng.Intn(2)])
			case 9:
				a.failWithdraw = !a.failWithdraw
			case 10:
				bd := bds[1+rng.Intn(2)]
				if rng.Intn(2) == 0 {
					b := evpnTestBinding()
					if bd == 101 && rng.Intn(3) != 0 {
						b.RD = "65000:101"
					}
					_ = e.EnableBD(b, bd, uint32(bd))
				} else {
					e.DisableBD(bd)
				}
			case 11:
				if rng.Intn(20) == 0 {
					e.Detach()
				} else {
					e.WithdrawGoneMACs()
				}
			}
			want := map[uint16]int{}
			for id := range e.ad.segments {
				for bd, n := range e.ad.byES[id] {
					want[bd] += n
				}
			}
			if !maps.Equal(e.ad.enabled, want) {
				t.Fatalf("seed %d step %d: enabled %v, want %v", seed, step, e.ad.enabled, want)
			}
		}
	}
}

func TestAutoESIRT4LastDown(t *testing.T) {
	for _, how := range []string{"last-down", "delete", "RD-change", "reattach"} {
		t.Run(how, func(t *testing.T) {
			e, a, _ := newADExporter(t)
			df := &recordingADDF{}
			e.SetMACMobility(df)
			e.CircuitChanged(7, 10, 100, adID, true)
			if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
				t.Fatal(err)
			}
			if err := e.ConfigureES(adID, adRD, testLocalPE, true, true); err != nil {
				t.Fatal(err)
			}
			if len(a.pushedES) != 1 || len(a.ads) != 2 || df.sent != 1 {
				t.Fatalf("failed setup: %v", a.events)
			}
			a.esWithdrawErr = errors.New("injected RT4 delete failure")
			switch how {
			case "delete":
				e.DisableES(adID)
			case "RD-change":
				if err := e.ConfigureES(adID, "10.0.0.1:8", testLocalPE, true, true); err != nil {
					t.Log(err)
				}
			default:
				e.CircuitPortChanged(7, false)
			}
			t.Logf("after failure: attempts=%v, retired RT1=%d, df resets=%d, retry=%v, known RT4=%v, status=%q", a.esOps, len(a.gone), df.failed, e.ad.retry[adID], e.es, e.AutoESIError(adID))
			if got := e.PendingRT4Withdrawals(); got != 1 {
				t.Fatalf("pending RT4 withdrawals = %d, want 1", got)
			}
			a.esWithdrawErr = nil
			if how == "reattach" {
				e.CircuitPortChanged(7, true)
			}
			for range 3 {
				e.WithdrawGoneMACs()
			}
			t.Logf("after 3 successful passes: attempts=%v, successful deletes=%v", a.esOps, a.withdrawnES)
			if e.PendingRT4Withdrawals() != 0 {
				t.Fatal("pending retry survived successful passes")
			}
			if how == "reattach" {
				if len(a.withdrawnES) != 0 || len(a.pushedES) != 2 {
					t.Fatal("stale retry ate replacement")
				}
			} else if len(a.withdrawnES) != 1 || a.withdrawnES[0].RD != adRD {
				t.Errorf("lost RT4 withdrawal of %s, want retry without a new event", adRD)
			}
		})
	}
}

func TestAutoESIRewriteBeforeRetirement(t *testing.T) {
	for _, step := range []string{"retry", "reenable", "down", "delete failure"} {
		t.Run(step, func(t *testing.T) {
			e, a, _ := newADExporter(t)
			e.CircuitChanged(7, 10, 100, adID, true)
			attachAD(t, e)
			if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
				t.Fatal(err)
			}
			e.OnLocalMAC(100, adMAC, true)
			e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
			e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.9"), true)
			a.events = nil
			a.pushErr = errors.New("write failed")
			_ = e.ConfigureES(adID, adRD, testLocalPE, false, false)
			if len(a.gone) != 0 || len(a.pushed) != 2 || e.ad.retiring[adID] == nil {
				t.Fatalf("lost coverage: %v", a.events)
			}
			a.events = nil
			if step == "down" {
				e.CircuitPortChanged(7, false)
				if len(a.gone) != 2 {
					t.Fatal("last link down waited for rewrite")
				}
				return
			}
			a.pushErr = nil
			if step == "reenable" {
				attachAD(t, e)
				e.WithdrawGoneMACs()
				if len(a.ads) != 2 || len(a.gone) != 0 || len(a.pushed) != 2 {
					t.Fatal("obsolete retirement or churn")
				}
				return
			}
			a.failWithdraw = step == "delete failure"
			e.WithdrawGoneMACs()
			if a.failWithdraw {
				if len(a.gone) != 0 || e.ad.retiring[adID] == nil {
					t.Fatal("forgot failed delete")
				}
				a.failWithdraw = false
				e.WithdrawGoneMACs()
			}
			if !slices.Equal(a.events, []string{"MAC", "MAC", "-AD 4294967295", "-AD 0"}) || len(a.pushed) != 4 || a.pushed[2].ESI != (esiID{}) || a.pushed[3].ESI != (esiID{}) {
				t.Fatalf("fallback order %v", a.events)
			}
		})
	}
}

func TestAutoESISourceWarning(t *testing.T) {
	const base, loop = "fd00:1:1::", "2001:db8:ff::1"
	for _, tc := range []struct {
		local, next string
		warn        bool
	}{
		{base, loop, false}, {loop, loop, true},
		{base, base, false}, {loop, base, true},
		{loop, "2001:db8:ff::2", true},
	} {
		t.Run(tc.local+"/"+tc.next, func(t *testing.T) {
			e, _, _ := newADExporter(t)
			core, logs := observer.New(zap.WarnLevel)
			e.logger = zap.New(core)
			e.nextHop = tc.next
			e.SetSourceLocator("LOC1")
			configure := func(local string) {
				t.Helper()
				if err := e.ConfigureES(adID, adRD, netip.MustParseAddr(local).As16(), false, true); err != nil {
					t.Fatal(err)
				}
			}
			configure(tc.local)
			if msg := e.AutoESIError(adID); !strings.Contains(msg, "no running circuit") {
				t.Fatal(msg)
			}
			e.CircuitChanged(7, 10, 100, adID, true)
			configure(tc.local)
			msg := e.AutoESIError(adID)
			if !tc.warn {
				if msg != "" || logs.Len() != 0 {
					t.Fatalf("unexpected status %q or warnings %v", msg, logs.All())
				}
				return
			}
			for _, part := range []string{"--local-pe", tc.local, "bgp.global.source_locator", base} {
				if !strings.Contains(msg, part) {
					t.Fatalf("missing %q in %q", part, msg)
				}
			}
			if strings.Contains(msg, "no running circuit") || logs.Len() != 1 {
				t.Fatalf("status %q, want one warning, got %v", msg, logs.All())
			}
			configure(base)
			if msg := e.AutoESIError(adID); msg != "" {
				t.Fatal(msg)
			}
			configure(tc.local)
			if logs.Len() != 2 {
				t.Fatalf("want a new warning after recovery, got %v", logs.All())
			}
		})
	}
}

func TestAutoESILostCircuitAfterFlush(t *testing.T) {
	for _, change := range []string{"down", "detach", "rebind"} {
		for _, age := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/age=%t", change, age), func(t *testing.T) {
				e, a, row := newADExporter(t)
				attachAD(t, e)
				e.CircuitChanged(7, 10, 100, adID, true)
				e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
				if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
					t.Fatal(err)
				}
				hosts := []netip.Addr{netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("2001:db8::9")}
				e.OnLocalMAC(100, adMAC, true)
				for _, ip := range hosts {
					e.OnLocalNeigh(100, adMAC, ip, true)
				}
				if len(a.pushed) != 3 {
					t.Fatalf("initial routes: %v", a.events)
				}
				entries := e.sidOps.(*fdbEntrySidOps).entries
				delete(entries, adMAC.String())
				if age {
					e.WithdrawGoneMACs()
				} else {
					e.OnLocalMAC(100, adMAC, false)
				}
				before := len(a.pushed)
				if age {
					a.stuckMAC = adMAC.String()
				}
				switch change {
				case "down":
					e.CircuitPortChanged(7, false)
				case "detach":
					e.CircuitChanged(7, 10, 0, esiID{}, false)
				case "rebind":
					e.CircuitChanged(7, 10, 101, adID, true)
				}
				for _, ip := range hosts {
					e.OnLocalNeigh(100, adMAC, ip, true)
				}
				a.stuckMAC = ""
				e.WithdrawGoneMACs()
				if len(a.withdrawn) != 3 || len(a.pushed) != before {
					t.Fatalf("lost circuit advertised: %d withdrawals, %d new pushes, events=%v", len(a.withdrawn), len(a.pushed)-before, a.events)
				}
				// A fresh learn on another circuit supersedes the old one.
				e.CircuitChanged(8, 10, 100, adID, true)
				row.Oif = 8
				entries[adMAC.String()] = row
				e.OnLocalMAC(100, adMAC, true)
				if len(a.pushed) != before+3 {
					t.Fatalf("missing routes on return: %v", a.events)
				}
				for _, r := range a.pushed[before:] {
					if r.ESI != adID {
						t.Fatalf("relearned ESI %x", r.ESI)
					}
				}
			})
		}
	}
}

func TestAutoESIRefillAfterLostHost(t *testing.T) {
	for _, event := range []string{"sweep", "neighbour", "link", "MAC", "raise cap", "IRB"} {
		t.Run(event, func(t *testing.T) {
			e, a, _ := newADExporter(t)
			attachAD(t, e)
			e.CircuitChanged(7, 10, 100, adID, true)
			e.CircuitChanged(8, 10, 100, adID, true)
			e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
			b := evpnTestBinding()
			b.MaxPrefixes = 1
			if err := e.EnableBD(b, 100, 10); err != nil {
				t.Fatal(err)
			}
			// The queued host sorts before the lost host in a reconciliation.
			other := net.HardwareAddr{2, 0, 0, 0, 0, 8}
			entries := e.sidOps.(*fdbEntrySidOps).entries
			entries[other.String()] = &bpf.FdbEntry{Oif: 8, PeerIndex: 10}
			e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.9"), true)
			e.OnLocalNeigh(100, other, netip.MustParseAddr("192.0.2.10"), true)
			delete(entries, adMAC.String())
			e.WithdrawGoneMACs()
			if event != "link" {
				a.stuckMAC = adMAC.String()
			}
			e.CircuitPortChanged(7, false)
			if event != "link" && (len(a.failedWithdraws) == 0 || e.bds[100].waitingHosts.Len() != 1) {
				t.Fatal("expected failed withdrawal and a queued host")
			}
			a.stuckMAC = ""
			switch event {
			case "sweep":
				e.WithdrawGoneMACs()
			case "neighbour":
				e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.9"), true)
			case "MAC":
				e.OnLocalMAC(100, adMAC, true)
			case "IRB":
				e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
			case "raise cap":
				e.OnLocalMAC(100, other, true)
				b.MaxPrefixes = 2
				if err := e.EnableBD(b, 100, 10); err != nil {
					t.Fatal(err)
				}
			}
			if len(a.withdrawn) != 1 || a.pushed[len(a.pushed)-1].IPAddr != "192.0.2.10" {
				t.Fatalf("retry left the freed slot unused: %v", a.events)
			}
		})
	}
}

// A registered SVI continues to report neighbours while its L3 VRF has
// no SID. Remember both new hosts and moves during this interval.
func TestAutoESILostCircuitWhileIRBUnready(t *testing.T) {
	for _, moved := range []bool{false, true} {
		t.Run(fmt.Sprintf("moved=%t", moved), func(t *testing.T) {
			e, a, row := newADExporter(t)
			attachAD(t, e)
			e.CircuitChanged(7, 10, 100, adID, true)
			e.CircuitChanged(8, 10, 100, adID, true)
			if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
				t.Fatal(err)
			}
			cfg := &BDIRBExportConfig{
				L3VRFName: "tenant-a",
				RouterMAC: "02:00:00:00:01:00",
				L3Info: L3IRBExportInfo{
					V4SID:       netip.MustParseAddr("fd00:1:1:100::"),
					L3ExportRTs: []string{"65000:200"},
				},
			}
			e.SetBDIRB(100, cfg)
			if moved {
				row.Oif = 8
			}
			e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.9"), true)
			if moved {
				row.Oif = 7
				e.OnLocalMAC(100, adMAC, true)
			}
			delete(e.sidOps.(*fdbEntrySidOps).entries, adMAC.String())
			e.OnLocalMAC(100, adMAC, false)
			e.CircuitPortChanged(7, false)
			before := len(a.pushed)
			cfg.L3Info.Ready = true
			e.SetBDIRB(100, cfg)
			if len(a.pushed) != before || len(a.withdrawn) != before {
				t.Fatalf("unreachable host published on L3 recovery: %v", a.events)
			}
			row.Oif = 8
			e.sidOps.(*fdbEntrySidOps).entries[adMAC.String()] = row
			e.OnLocalMAC(100, adMAC, true)
			if len(a.pushed) != before+2 || a.pushed[before+1].IPAddr == "" || a.pushed[before+1].ESI != adID {
				t.Fatalf("missing host after relearn: %v", a.events)
			}
		})
	}
}

func TestAutoESILocalStaticMove(t *testing.T) {
	e, a, row := newADExporter(t)
	attachAD(t, e)
	e.CircuitChanged(7, 10, 100, adID, true)
	e.CircuitChanged(8, 10, 100, adID, true)
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.9"), true)
	row.IsStatic, row.Oif = 1, 8
	e.CircuitPortChanged(7, false)
	if o := e.bds[100].advertisedHosts; len(a.withdrawn) != 0 || len(a.pushed) != 1 || len(o) != 1 || a.pushed[0].ESI != adID {
		t.Fatalf("a pin on the segment's other circuit moved the host: %v", a.events)
	}
}

func TestAutoESIRefillAfterMACRetry(t *testing.T) {
	e, a, _ := newADExporter(t)
	attachAD(t, e)
	e.CircuitChanged(7, 10, 100, adID, true)
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	b := evpnTestBinding()
	b.MaxPrefixes = 1
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatal(err)
	}
	e.OnLocalMAC(100, adMAC, true)
	other := net.HardwareAddr{2, 0, 0, 0, 0, 8}
	e.sidOps.(*fdbEntrySidOps).entries[other.String()] = &bpf.FdbEntry{Oif: 8}
	e.OnLocalNeigh(100, other, netip.MustParseAddr("192.0.2.8"), true)
	if err := e.ConfigureES(adID, adRD, testLocalPE, false, false); err != nil {
		t.Fatal(err)
	}
	a.stuckMAC = adMAC.String()
	e.CircuitPortChanged(7, false)
	a.stuckMAC = ""
	e.OnLocalMAC(100, adMAC, true)
	if len(a.withdrawn) != 1 || a.pushed[len(a.pushed)-1].MAC != other.String() {
		t.Fatalf("MAC retry did not refill queued host: %v", a.events)
	}
}

func TestAutoESIStaticOnLastPort(t *testing.T) {
	for _, vlan := range []uint16{0, 10} {
		e, a, row := newADExporter(t)
		attachAD(t, e)
		e.CircuitChanged(7, 10, 100, adID, true)
		e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
		if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
			t.Fatal(err)
		}
		e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.9"), true)
		// A static entry records only the port if VLAN resolution fails.
		row.IsStatic, row.PeerIndex = 1, vlan
		e.WithdrawGoneMACs()
		e.CircuitPortChanged(7, false)
		if len(a.withdrawn) != 1 {
			t.Errorf("static VLAN %d hid the lost circuit: withdrawn=%v pushed=%v events=%v", vlan, a.withdrawn, a.pushed, a.events)
		}
	}
}

// VLAN zero identifies a new circuit when it is the only one on the
// port. A static entry can then supersede a removed tagged circuit.
func TestAutoESIStaticOnNewUntaggedCircuit(t *testing.T) {
	e, a, row := newADExporter(t)
	attachAD(t, e)
	e.CircuitChanged(7, 10, 100, adID, true)
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.9")
	e.OnLocalNeigh(100, adMAC, ip, true)
	e.CircuitChanged(7, 10, 0, esiID{}, false)
	e.CircuitChanged(7, 0, 100, adID, true)
	row.IsStatic, row.PeerIndex = 1, 0
	e.OnLocalNeigh(100, adMAC, ip, true)
	if len(a.withdrawn) != 1 || len(a.pushed) != 2 || a.pushed[1].ESI != adID {
		t.Fatalf("static untagged move lost host: %v", a.events)
	}
}

type segmentKeyCheck struct {
	*adRecorder
	keys []bgp.EVPNMACKey
}

func (a *segmentKeyCheck) CheckSegmentKeys(_ esiID, _ string, _ []string, keys []bgp.EVPNMACKey) error {
	a.keys = keys
	return nil
}

func TestAutoESIPreflightStaticPin(t *testing.T) {
	e, a, row := newADExporter(t)
	check := &segmentKeyCheck{adRecorder: a}
	e.evpn = check
	e.CircuitChanged(7, 10, 100, adID, true)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	a.pushErr = bgp.ErrAdvertisedByAnotherProducer
	e.OnLocalMAC(100, adMAC, true)
	for _, static := range []uint8{0, 1} {
		row.IsStatic = static
		if err := e.CheckAutoESI(adID, adRD); err != nil {
			t.Fatal(err)
		}
		if len(check.keys) != 1 {
			t.Fatalf("static=%d: conflicting segment keys %v", static, check.keys)
		}
	}
	// A host at another PE needs no key, even if it was on the segment.
	attachAD(t, e)
	row.IsStatic, row.IsRemote = 0, 1
	if err := e.CheckAutoESI(adID, adRD); err != nil || len(check.keys) != 0 {
		t.Fatalf("remote: conflicting segment keys %v: %v", check.keys, err)
	}
}

func TestAutoESIStaticOnTaggedPort(t *testing.T) {
	// The pinned circuit is removed. The pin is then an ordinary one on the
	// port, whatever else runs there.
	for _, tc := range []struct {
		name string
		bd   uint16
		up   bool
	}{
		{"live", 100, true}, {"down", 100, false}, {"other domain", 101, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, a, row := newADExporter(t)
			attachAD(t, e)
			e.CircuitChanged(7, 10, 100, adID, true)
			e.CircuitChanged(7, 20, tc.bd, esiID{}, tc.up)
			e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
			if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
				t.Fatal(err)
			}
			e.OnLocalMAC(100, adMAC, true)
			e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.9"), true)
			row.IsStatic, row.PeerIndex = 1, 0
			e.WithdrawGoneMACs()
			e.CircuitChanged(7, 10, 0, esiID{}, false)
			st := e.bds[100]
			if len(a.withdrawn) != 0 || st.rt2Count() != 2 || len(a.pushed) != 4 {
				t.Fatalf("static port lost routes: %v", a.events)
			}
			for _, r := range a.pushed[2:] {
				if r.ESI != (esiID{}) {
					t.Fatalf("static ESI %x", r.ESI)
				}
			}
		})
	}
}

func TestAutoESIRememberedHostMoves(t *testing.T) {
	other := esiID{0, 7}
	for _, tc := range []struct {
		name   string
		id     esiID
		static bool
		want   esiID
	}{
		{"single homed", esiID{}, false, esiID{}},
		{"another segment", other, false, other},
		{"static pin", other, true, other},
		{"static pin, single homed", esiID{}, true, esiID{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, a, row := newADExporter(t)
			attachAD(t, e)
			if err := e.ConfigureES(other, "10.0.0.1:8", testLocalPE, false, true); err != nil {
				t.Fatal(err)
			}
			e.CircuitChanged(7, 10, 100, adID, true)
			e.CircuitChanged(8, 10, 100, tc.id, true)
			e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
			if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
				t.Fatal(err)
			}
			ip := netip.MustParseAddr("192.0.2.9")
			e.OnLocalNeigh(100, adMAC, ip, true)
			row.Oif = 8
			if tc.static {
				row.IsStatic = 1
			}
			e.OnLocalMAC(100, adMAC, true)
			delete(e.sidOps.(*fdbEntrySidOps).entries, adMAC.String())
			e.WithdrawGoneMACs()
			e.CircuitPortChanged(7, false)
			e.OnLocalNeigh(100, adMAC, ip, true)
			st := e.bds[100]
			k := bgp.EVPNMACKey{RD: st.binding.RD, MAC: adMAC.String(), IPAddr: ip.String()}
			origin, ok := st.advertisedHosts[k]
			if !ok || origin.esi != tc.want || len(a.withdrawn) != 1 || a.withdrawn[0].IPAddr != "" {
				t.Fatalf("retained wrong location after move: %v %v", st.advertisedHosts, a.withdrawn)
			}
			e.OnLocalNeigh(100, adMAC, ip, false)
			e.OnLocalNeigh(100, adMAC, ip, true)
			if o, ok := st.advertisedHosts[k]; !ok || o.esi != tc.want {
				t.Fatalf("the neighbour came back with %+v (%t)", o, ok)
			}
		})
	}
}

// The last circuit of a host outlives its FDB row and its neighbour. When the
// neighbour comes back alone, the host is where it was last seen, and it is
// withheld once that circuit is lost. A host on no segment is advertised as
// without the option in every case.
func TestAutoESIHostMemoryLifetime(t *testing.T) {
	irb := &BDIRBExportConfig{Asymmetric: true}
	for _, home := range []esiID{adID, {}} {
		for _, event := range []string{"remote pass", "remote refresh", "neighbour", "clear", "nil", "new binding"} {
			t.Run(fmt.Sprintf("%x/%s", home[1], event), func(t *testing.T) {
				e, _, row := newADExporter(t)
				attachAD(t, e)
				e.CircuitChanged(7, 10, 100, adID, true)
				e.CircuitChanged(8, 10, 100, home, true)
				e.SetBDIRB(100, irb)
				if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
					t.Fatal(err)
				}
				row.Oif = 8
				ip := netip.MustParseAddr("192.0.2.9")
				e.OnLocalMAC(100, adMAC, true)
				e.OnLocalNeigh(100, adMAC, ip, true)
				e.OnLocalMAC(100, adMAC, false)
				entries := e.sidOps.(*fdbEntrySidOps).entries
				if event != "remote pass" && event != "remote refresh" {
					delete(entries, adMAC.String())
				}
				switch event {
				case "remote pass":
					row.IsRemote = 1
					e.WithdrawGoneMACs()
				case "remote refresh":
					row.IsRemote = 1
					e.OnLocalNeigh(100, adMAC, ip, true)
					e.WithdrawGoneMACs()
				case "neighbour":
					e.OnLocalNeigh(100, adMAC, ip, false)
				case "clear":
					e.ClearBDIRB(100)
				case "nil":
					e.SetBDIRB(100, nil)
				case "new binding":
					b := evpnTestBinding()
					b.RD = "65000:7"
					if err := e.EnableBD(b, 100, 10); err != nil {
						t.Fatal(err)
					}
				}
				if n := len(e.bds[100].advertisedHosts); n != 0 {
					t.Fatalf("%d hosts still advertised", n)
				}
				delete(entries, adMAC.String())
				e.SetBDIRB(100, irb)
				e.OnLocalNeigh(100, adMAC, ip, true)
				st := e.bds[100]
				k := bgp.EVPNMACKey{RD: st.binding.RD, MAC: adMAC.String(), IPAddr: ip.String()}
				if o, ok := st.advertisedHosts[k]; !ok || o.esi != home {
					t.Fatalf("the neighbour came back with %+v (%t)", o, ok)
				}
				e.CircuitPortChanged(8, false)
				if _, ok := st.advertisedHosts[k]; ok != (home == esiID{}) {
					t.Fatalf("circuit down: advertised %t", ok)
				}
			})
		}
	}
}

func TestAutoESIStaticFDBWithoutCircuit(t *testing.T) {
	e, a, row := newADExporter(t)
	row.IsStatic, row.Oif, row.PeerIndex = 1, 99, 0
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.9"), true)
	e.OnLocalMAC(100, adMAC, true)
	if len(a.pushed) != 2 {
		t.Fatalf("ordinary static FDB was suppressed: pushed=%v events=%v", a.pushed, a.events)
	}
	var mac, host bool
	for _, route := range a.pushed {
		mac = mac || route.IPAddr == "" && route.MAC == adMAC.String()
		host = host || route.IPAddr != ""
		if route.ESI != (esiID{}) {
			t.Fatalf("ordinary static FDB acquired an ESI: %+v", a.pushed)
		}
	}
	if !mac || !host {
		t.Fatalf("ordinary static FDB missed MAC or SVI host: pushed=%v", a.pushed)
	}
}

// A BD without automatic segments retains the ordinary retry and refill
// points even when the operator sets a prefix cap.
func TestAutoESIOffRefillTiming(t *testing.T) {
	e, a, _ := newADExporter(t)
	e.CircuitChanged(7, 10, 100, adID, true)
	if err := e.EnableES(adID, adRD, testLocalPE); err != nil {
		t.Fatal(err)
	}
	ready := &BDIRBExportConfig{Asymmetric: true}
	e.SetBDIRB(100, ready)
	b := evpnTestBinding()
	b.MaxPrefixes = 1
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("192.0.2.9")
	e.OnLocalNeigh(100, adMAC, ip, true)
	e.OnLocalMAC(100, adMAC, true)
	a.withdrawErr = errors.New("busy")
	e.OnLocalNeigh(100, adMAC, ip, false)
	e.WithdrawGoneMACs()
	if len(a.withdrawn) != 0 {
		t.Fatal("FDB pass retried an ordinary neighbour deletion")
	}
	e.SetBDIRB(100, ready)
	if len(a.withdrawn) != 1 || len(a.pushed) != 1 {
		t.Fatal("IRB refresh changed ordinary refill timing")
	}
	a.pushErr = errors.New("busy")
	before := len(a.events)
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatal(err)
	}
	if len(a.events)-before != 1 {
		t.Fatalf("unexpected retry on BD refresh: %v", a.events[before:])
	}
	a.pushErr = nil
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatal(err)
	}
	if len(a.pushed) != 2 || a.pushed[1].IPAddr != "" {
		t.Fatal("queued MAC never sent")
	}
}

func TestAutoESISetBDIRBRefillsQueuedMAC(t *testing.T) {
	e, a, _ := newADExporter(t)
	attachAD(t, e)
	e.CircuitChanged(7, 10, 100, adID, true)
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	b := evpnTestBinding()
	b.MaxPrefixes = 2
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatal(err)
	}
	ip := netip.MustParseAddr("2001:db8::9")
	e.OnLocalMAC(100, adMAC, true)
	e.OnLocalNeigh(100, adMAC, ip, true)
	other := net.HardwareAddr{2, 0, 0, 0, 0, 8}
	e.sidOps.(*fdbEntrySidOps).entries[other.String()] = &bpf.FdbEntry{Oif: 7, PeerIndex: 10}
	e.OnLocalMAC(100, other, true)
	if len(a.pushed) != 2 || e.bds[100].waiting.Len() != 1 {
		t.Fatalf("want one queued MAC at the cap: pushed=%v waiting=%d", a.pushed, e.bds[100].waiting.Len())
	}
	e.SetBDIRB(100, &BDIRBExportConfig{L3Info: L3IRBExportInfo{
		V4SID: netip.MustParseAddr("fd00:1:1:100::"), Ready: true,
	}})
	if len(a.pushed) != 3 || a.pushed[2].MAC != other.String() {
		t.Fatalf("SetBDIRB did not refill the queued MAC: pushed=%v withdrawn=%v waiting=%d hosts=%v", a.pushed, a.withdrawn, e.bds[100].waiting.Len(), e.bds[100].advertisedHosts)
	}
}
