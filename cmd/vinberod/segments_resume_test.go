package main

import (
	"context"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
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
		func(esi [bpf.ESILen]byte, rd string, localPE [bpf.IPv6AddrLen]byte, rfc bool) error {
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
	resumeSegments(recs, nil, func(_ [bpf.ESILen]byte, _ string, _ [bpf.IPv6AddrLen]byte, enabled bool) error {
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
