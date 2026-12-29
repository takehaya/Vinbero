package server

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vinbero"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

type dfAdvertiser struct {
	export.EVPNAdvertiser
	routes []bgp.EVPNRoute
	fail   error
}

func (d *dfAdvertiser) PushEVPNEthernetSegment(_ context.Context, r bgp.EVPNRoute) error {
	d.routes = append(d.routes, r)
	return d.fail
}

func (d *dfAdvertiser) WithdrawEVPNEthernetSegment(context.Context, bgp.EVPNESKey) error {
	return nil
}

func dfTestServer(t *testing.T) (*EthernetSegmentServer, *apply.Applier, *dfAdvertiser, *hookedESStore) {
	t.Helper()
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	a := apply.NewApplier(ops, locator.NewManager(), vrfbgp.NewManager(), esNoFIB{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)
	store := &hookedESStore{}
	book := vinbero.NewEthernetSegments(ops, store, zap.NewNop())
	a.SetESBook(book)
	adv := new(dfAdvertiser)
	exp := export.NewEVPNExporter(adv, nil, locator.NewManager(), "fc00::1", zap.NewNop())
	s := NewEthernetSegmentServer(ops, a.ReelectDF, exp, zap.NewNop())
	s.SetSegments(book)
	s.SetOperatorWrite(a.WriteOperatorES)
	s.SetOperatorDFWrite(a.WriteOperatorDF)
	s.df = a
	return s, a, adv, store
}

func TestRFCDFRPC(t *testing.T) {
	s, a, adv, store := dfTestServer(t)
	h := NewHeadendL2Server(s.mapOps)
	h.dfMu = &s.opMu
	const raw = "01:00:00:00:00:00:00:00:01:00"
	esi, _ := bpf.ParseESI(raw)
	req := &v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::1", Rd: "65000:1"}
	ctx := context.Background()
	create := func(vlan uint32, id *uint32, ok bool) {
		t.Helper()
		ac := &v1.HeadendL2{InterfaceName: "lo", VlanId: vlan, Esi: raw, BdId: 7, DfId: id, Mode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2}
		resp, err := h.HeadendL2Create(ctx, connect.NewRequest(&v1.HeadendL2CreateRequest{HeadendL2S: []*v1.HeadendL2{ac}}))
		if err != nil || (len(resp.Msg.Created) == 1) != ok || (!ok && (len(resp.Msg.Errors) == 0 || !strings.Contains(resp.Msg.Errors[0].Reason, "--df-id"))) {
			t.Fatalf("VLAN %d: %v %v", vlan, resp, err)
		}
	}
	if got, err := s.createOne(req); err != nil || got.DfElection != v1.DfElection_DF_ELECTION_LEGACY {
		t.Fatalf("default %v %v", got, err)
	}
	if len(adv.routes) != 1 || adv.routes[0].DFEC {
		t.Fatal("legacy RT4 must omit the DF community")
	}
	create(0, nil, true)
	create(4095, nil, true)
	req.DfElection = v1.DfElection_DF_ELECTION_RFC7432
	if _, err := s.createOne(req); err == nil || !strings.Contains(err.Error(), "VLAN 0") || !strings.Contains(err.Error(), "VLAN 4095") || !strings.Contains(err.Error(), "--df-id") {
		t.Fatalf("invalid switch %v", err)
	}
	id, other := uint32(70001), uint32(100)
	create(0, &id, true)
	create(4095, &id, true)
	if got, err := s.createOne(req); err != nil || got.DfReady {
		t.Fatalf("cold attach %v %v", got, err)
	}
	if len(adv.routes) != 2 || !adv.routes[1].DFEC {
		t.Fatal("RFC RT4 missing the DF community")
	}
	create(0, nil, true)
	create(0, new(uint32), false)
	create(4095, &other, false)
	create(101, nil, false)
	req.DfElection = 0
	if got, err := s.createOne(req); err != nil || got.DfElection != v1.DfElection_DF_ELECTION_RFC7432 || store.EthernetSegments()[0].DFElection != "rfc7432" {
		t.Fatalf("omitted mode %v %v", got, err)
	}
	req.DfPeSrcAddr = "fc00::2"
	if _, err := s.createOne(req); err == nil {
		t.Fatal("allowed --df-pe")
	}
	if _, err := s.EsSetDf(ctx, connect.NewRequest(&v1.EsSetDfRequest{Esi: raw, DfPeSrcAddr: req.DfPeSrcAddr})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("df-set %v", err)
	}
	if _, err := s.EsClearDf(ctx, connect.NewRequest(&v1.EsClearDfRequest{Esi: raw})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("df-clear %v", err)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetSegment, ESI: esi, IPAddr: "192.0.2.1", NextHop: "fc00::2"}})
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := s.EsList(ctx, connect.NewRequest(&v1.EsListRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		e := resp.Msg.Entries[0]
		if e.DfReady {
			if e.DfCount != 2 || e.DfRank != 1 || e.Origins[0] != "192.0.2.1" || len(e.DomainDfs) != 1 || !e.DomainDfs[0].LocalDf || e.DomainDfs[0].DfId != id {
				t.Fatalf("list %v", e)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("DF wait never ended")
		}
		time.Sleep(100 * time.Millisecond)
	}
	req.DfElection = v1.DfElection_DF_ELECTION_LEGACY
	if _, err := s.createOne(req); err != nil || store.EthernetSegments()[0].DFElection != "" {
		t.Fatalf("downgrade %v", err)
	}
}

func TestRFCDFPushFailure(t *testing.T) {
	s, a, adv, store := dfTestServer(t)
	const raw = "01:00:00:00:00:00:00:00:01:00"
	esi, _ := bpf.ParseESI(raw)
	req := &v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::1", Rd: "65000:1", DfElection: v1.DfElection_DF_ELECTION_RFC7432}
	push := func(fail bool) {
		t.Helper()
		adv.fail = nil
		if fail {
			adv.fail = errors.New("RT4 already owned")
		}
		resp, err := s.EsCreate(t.Context(), connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{req}}))
		if err != nil {
			t.Fatal(err)
		}
		if !fail {
			if len(resp.Msg.Created) != 1 || len(resp.Msg.Errors) != 0 {
				t.Fatalf("push: %v", resp.Msg)
			}
			return
		}
		if len(resp.Msg.Created) != 0 || len(resp.Msg.Errors) != 1 || resp.Msg.Errors[0].TriggerPrefix != raw || !strings.Contains(resp.Msg.Errors[0].Reason, adv.fail.Error()) || !strings.Contains(resp.Msg.Errors[0].Reason, "repeat es create") {
			t.Fatalf("failed push: %v", resp.Msg)
		}
		if records := store.EthernetSegments(); len(records) != 1 || records[0].RD != req.Rd {
			t.Fatalf("lost segment on failed push: %v", records)
		}
		if rd, ok := s.evpn.RDForESI(esi); ok {
			t.Fatalf("still advertising RT4 for %s after failed push", rd)
		}
	}
	check := func(want string) {
		t.Helper()
		resp, err := s.EsList(t.Context(), connect.NewRequest(&v1.EsListRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		if len(resp.Msg.Entries) != 1 || resp.Msg.Entries[0].DfReady || resp.Msg.Entries[0].DfNotReadyReason != want {
			t.Fatalf("want %s, got %v", want, resp.Msg)
		}
	}
	push(true)
	check("RT4 not advertised")
	push(false)
	check("waiting")
	// Model an already elected segment on a subsequent replacement.
	e, err := s.getEsi(esi)
	if err != nil {
		t.Fatal(err)
	}
	e.DfReady, e.DfCount = 1, 1
	if err := s.mapOps.CreateEsi(esi, e); err != nil {
		t.Fatal(err)
	}
	req.Rd = "65000:2"
	push(true)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetSegment, ESI: esi, IPAddr: "fc00::2", NextHop: "fc00::2"}})
	check("RT4 not advertised")
}

func TestRFCDFPrerequisites(t *testing.T) {
	s, _, _, _ := dfTestServer(t)
	const raw = "01:00:00:00:00:00:00:00:01:00"
	req := &v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::1", Rd: "65000:1", DfElection: v1.DfElection_DF_ELECTION_RFC7432}
	df, hook := s.df, s.evpn
	for _, missing := range []string{"BGP", "auto-advertise", "RD"} {
		s.df, s.evpn, req.Rd = df, hook, "65000:1"
		switch missing {
		case "BGP":
			s.df = nil
		case "auto-advertise":
			s.evpn = nil
		case "RD":
			req.Rd = ""
		}
		if _, err := s.createOne(req); err == nil || !strings.Contains(err.Error(), "requires BGP") {
			t.Fatalf("missing %s: %v", missing, err)
		}
		if entries, err := s.mapOps.ListEsi(); err != nil || len(entries) != 0 {
			t.Fatalf("wrote before refusing: %v %v", entries, err)
		}
	}
}

func TestRFCDFListFallback(t *testing.T) {
	s, _, _, _ := dfTestServer(t)
	first, other := [bpf.ESILen]byte{0, 1}, [bpf.ESILen]byte{0, 2}
	for i, esi := range [][bpf.ESILen]byte{first, other} {
		e := &bpf.EsiEntry{LocalAttached: 1, DfMode: bpf.DFRFC7432, DfReady: 1, DfCount: 3, DfRank: uint8(i)}
		e.LocalPeSrcAddr[0] = 0xfc
		if err := s.mapOps.CreateEsi(esi, e); err != nil {
			t.Fatal(err)
		}
		if err := s.mapOps.CreateHeadendL2WithDF(uint32(10+i), uint16(100+i), &bpf.HeadendEntry{BdId: 7}, esi, uint32(99+2*i)); err != nil {
			t.Fatal(err)
		}
	}
	// First wins for 99. Neither the other's rank nor its own ID wins.
	resp, err := s.EsList(t.Context(), connect.NewRequest(&v1.EsListRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Entries) != 2 {
		t.Fatalf("entries: %v", resp.Msg)
	}
	for _, e := range resp.Msg.Entries {
		if len(e.DomainDfs) != 1 {
			t.Fatalf("domains: %v", e)
		}
		d := e.DomainDfs[0]
		if !d.LocalDf || d.FallbackEsi != bpf.FormatESI(first) || d.DfId != 99 || !d.ExplicitId {
			t.Fatalf("fallback: %v", e)
		}
	}
}
