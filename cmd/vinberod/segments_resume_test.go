package main

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vinbero"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// After the session starts, a restored segment gets what EsCreate gives it:
// a locally attached one its DF election, one with an RD its RT4 too.
func TestResumeSegments(t *testing.T) {
	recs := []netresource.ManagedEthernetSegment{
		{ESI: "01:00:00:00:00:00:00:00:01:00", LocalAttached: true, RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE", LocalPeSrcAddr: "fc00:1::1", RD: "65000:1"},
		{ESI: "01:00:00:00:00:00:00:00:02:00", LocalAttached: true, RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE", LocalPeSrcAddr: "fc00:1::1"},
		{ESI: "01:00:00:00:00:00:00:00:03:00", RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE", RD: "65000:3"},
		// An ESI that peers would reject is neither elected nor advertised.
		{ESI: "01:00:00:00:00:00:00:00:00:01", LocalAttached: true, RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE", LocalPeSrcAddr: "fc00:1::1", RD: "65000:4"},
	}
	var elected []string
	enabled := map[string]string{}
	resumeSegments(recs,
		func(esi [bpf.ESILen]byte) { elected = append(elected, bpf.FormatESI(esi)) },
		func(esi [bpf.ESILen]byte, rd string, localPE [bpf.IPv6AddrLen]byte, rfc, _ bool, _ string) error {
			if rfc {
				t.Fatal("legacy RT4 with a DF community")
			}
			enabled[bpf.FormatESI(esi)] = rd + " " + netip.AddrFrom16(localPE).String()
			return nil
		},
		zap.NewNop())
	if len(elected) != 2 || elected[0] != recs[0].ESI || elected[1] != recs[1].ESI {
		t.Errorf("elected %v", elected)
	}
	// Its RT4 is advertised from its local PE address, as EsCreate does.
	if len(enabled) != 1 || enabled[recs[0].ESI] != "65000:1 fc00:1::1" {
		t.Errorf("enabled %v", enabled)
	}
	// Without BGP hooks nothing is called.
	resumeSegments(recs, nil, nil, zap.NewNop())
}

func TestResumeRFCDF(t *testing.T) {
	recs := []netresource.ManagedEthernetSegment{{
		ESI: "01:00:00:00:00:00:00:00:01:00", LocalAttached: true,
		RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE", LocalPeSrcAddr: "fc00:1::1",
		DFElection: "rfc7432",
	}}
	if checkRestoredDF(recs, true) == nil {
		t.Fatal("restored an attached RFC segment without an RD")
	}
	recs[0].RD = "65000:1"
	if checkRestoredDF(recs, false) == nil {
		t.Fatal("restored an attached RFC segment without auto-advertise")
	}
	if err := checkRestoredDF(recs, true); err != nil {
		t.Fatal(err)
	}
	var rfc bool
	resumeSegments(recs, nil, func(_ [bpf.ESILen]byte, _ string, _ [bpf.IPv6AddrLen]byte, enabled, _ bool, _ string) error {
		rfc = enabled
		return nil
	}, zap.NewNop())
	if !rfc {
		t.Fatal("restored RT4 lost DF election community")
	}
}

type resumeFIB struct{}

func (resumeFIB) Add(fib.Route) error        { return nil }
func (resumeFIB) Delete(netip.Prefix) error  { return nil }
func (resumeFIB) List() ([]fib.Route, error) { return nil, nil }

type resumedRT4s struct {
	export.EVPNAdvertiser
	routes []bgp.EVPNRoute
}

func (r *resumedRT4s) PushEVPNEthernetSegment(_ context.Context, route bgp.EVPNRoute) error {
	r.routes = append(r.routes, route)
	return nil
}

func TestResumeDFAdvertisement(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	records := []netresource.ManagedEthernetSegment{
		{ESI: "01:00:00:00:00:00:00:00:01:00", LocalAttached: true, RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE", LocalPeSrcAddr: "fc00:1::1", RD: "65000:1"},
		{ESI: "01:00:00:00:00:00:00:00:02:00", LocalAttached: true, RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE", LocalPeSrcAddr: "fc00:1::1", RD: "65000:2", DFElection: "rfc7432"},
	}
	for _, r := range records {
		esi, e, err := vinbero.SegmentEntry(r)
		if err != nil {
			t.Fatal(err)
		}
		if err := ops.CreateEsi(esi, e); err != nil {
			t.Fatal(err)
		}
	}
	synctest.Test(t, func(t *testing.T) {
		adv := new(resumedRT4s)
		lg := zap.NewNop()
		loc := locator.NewManager()
		bc := bgpComponents{
			applier:      apply.NewApplier(ops, loc, vrfbgp.NewManager(), resumeFIB{}, "LOC1", 65000, lg, apply.WithGracefulRestart()),
			evpnExporter: export.NewEVPNExporter(adv, nil, loc, "fc00:1::1", lg),
		}
		defer bc.applier.Close()
		bc.evpnExporter.SetMACMobility(bc.applier)
		bc.resumeEthernetSegments(records, lg)
		if len(adv.routes) != 2 || adv.routes[0].DFEC || !adv.routes[1].DFEC {
			t.Fatalf("restored RT4s: %+v", adv.routes)
		}
		for _, ready := range []bool{false, true} {
			if ready {
				time.Sleep(3 * time.Second)
				synctest.Wait()
			}
			e, err := ops.GetEsi(adv.routes[1].ESI)
			if err != nil || e.IsDF(101) != ready {
				t.Fatalf("want ready=%v: %+v %v", ready, e, err)
			}
		}
	})
}

func (*resumedRT4s) PushEVPNEthernetAD(context.Context, bgp.EVPNRoute) error          { return nil }
func (*resumedRT4s) WithdrawEVPNEthernetAD(context.Context, bgp.EVPNADKey) error      { return nil }
func (*resumedRT4s) WithdrawEVPNEthernetSegment(context.Context, bgp.EVPNESKey) error { return nil }

func TestAutoESIResumeDF(t *testing.T) {
	for _, automatic := range []bool{true, false} {
		t.Run(map[bool]string{true: "automatic", false: "ordinary"}[automatic], func(t *testing.T) { testResumeLinkDF(t, automatic) })
	}
}

func testResumeLinkDF(t *testing.T, automatic bool) {
	records := []netresource.ManagedEthernetSegment{{
		ESI: "01:00:00:00:00:00:00:00:02:00", LocalAttached: true, AutoESIRoutes: automatic,
		RedundancyMode: "ESI_REDUNDANCY_MODE_ALL_ACTIVE", LocalPeSrcAddr: "fc00:1::1", RD: "10.0.0.1:7",
	}}
	if automatic && checkRestoredDF(records, false) == nil {
		t.Fatal("restored automatic segment routes with export disabled")
	}
	records[0].DFElection = "rfc7432"
	cfg := &config.Config{}
	wait := 3 * time.Second
	if automatic {
		wait = 200 * time.Millisecond
		cfg.BGP.Global.EVPNDFWait = wait
	}
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	id, entry, err := vinbero.SegmentEntry(records[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.CreateEsi(id, entry); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		adv, loc, lg := new(resumedRT4s), locator.NewManager(), zap.NewNop()
		bc := bgpComponents{
			applier:      apply.NewApplier(ops, loc, vrfbgp.NewManager(), resumeFIB{}, "LOC1", 65000, lg, applierOptions(cfg, nil, nil)...),
			evpnExporter: export.NewEVPNExporter(adv, ops, loc, "fc00:1::1", lg),
		}
		defer bc.applier.Close()
		e := bc.evpnExporter
		e.SetMACMobility(bc.applier)
		start := e.DeferAutoDF()
		auto, ordinary, err := startEVPNExporterInputs(e, records, func() error {
			e.CircuitChanged(7, 10, 100, id, false)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		bc.resumeEthernetSegments(auto, lg)
		bc.resumeEthernetSegments(ordinary, lg)
		check := func(n int, ready bool) {
			t.Helper()
			cur, err := ops.GetEsi(id)
			if err != nil || cur.AutoESIRoutes() != automatic || cur.IsDF(100) != ready || len(adv.routes) != n {
				t.Fatalf("RT4 count=%d, want %d, DF ready=%t: %+v %v", len(adv.routes), n, ready, cur, err)
			}
		}
		time.Sleep(4 * time.Second)
		check(0, false)
		for i := 1; i <= 2; i++ {
			e.CircuitPortChanged(7, true)
			// The first advertisement at boot still needs discovery.
			// After losing its ready rank, the sole PE resumes at once.
			check(i, i == 2)
			if i == 1 {
				time.Sleep(4 * time.Second)
				synctest.Wait()
				check(i, false)
				start()
				time.Sleep(wait - time.Millisecond)
				synctest.Wait()
				check(i, false)
				time.Sleep(time.Millisecond)
				synctest.Wait()
				check(i, true)
			}
			e.CircuitPortChanged(7, false)
			check(i, false)
		}
	})
}

func TestStartEVPNExporterInputs(t *testing.T) {
	ordinaryRec := netresource.ManagedEthernetSegment{ESI: "01:00:00:00:00:00:00:00:01:00"}
	autoRec := netresource.ManagedEthernetSegment{ESI: "01:00:00:00:00:00:00:00:02:00", AutoESIRoutes: true}

	// Both kinds of saved segments start with configuration-driven RT4 when the snapshot fails.
	e := export.NewEVPNExporter(new(resumedRT4s), nil, locator.NewManager(), "fc00:1::1", zap.NewNop())
	fail := func() error { return errors.New("circuits failed") }
	auto, ord, err := startEVPNExporterInputs(e, []netresource.ManagedEthernetSegment{ordinaryRec}, fail)
	if err != nil || len(auto) != 0 || len(ord) != 1 {
		t.Fatalf("ordinary startup: %v %v %v", auto, ord, err)
	}
	auto, ord, err = startEVPNExporterInputs(e, []netresource.ManagedEthernetSegment{ordinaryRec, autoRec}, fail)
	if err != nil || len(auto) != 1 || len(ord) != 1 {
		t.Fatalf("automatic startup: %v %v %v", auto, ord, err)
	}
	for _, rec := range []netresource.ManagedEthernetSegment{ordinaryRec, autoRec} {
		id, _ := bpf.ParseESI(rec.ESI)
		if err := e.ConfigureESLinks(id, "10.0.0.1:7", netip.MustParseAddr("fc00:1::1").As16(), false, rec.AutoESIRoutes, "on"); err != nil {
			t.Fatal(err)
		}
		if status := e.DFLinkStatus(id); !status.Advertised || status.Tracked || status.Reason != "circuits unreadable" {
			t.Fatalf("boot fallback: %+v", status)
		}
	}
}
