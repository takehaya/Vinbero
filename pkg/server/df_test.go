package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vinbero"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func TestRFCDFRPC(t *testing.T) {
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
	s := NewEthernetSegmentServer(ops, a.ReelectDF, &recordingES{}, zap.NewNop())
	s.SetSegments(book)
	s.SetOperatorWrite(a.WriteOperatorES)
	s.SetOperatorDFWrite(a.WriteOperatorDF)
	s.df = a
	h := NewHeadendL2Server(ops)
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
