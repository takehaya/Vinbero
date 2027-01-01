package server

import (
	"context"
	"errors"
	"net"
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
	routes      []bgp.EVPNRoute
	fail        error
	withdrawErr error
}

func (d *dfAdvertiser) PushEVPNEthernetSegment(_ context.Context, r bgp.EVPNRoute) error {
	d.routes = append(d.routes, r)
	return d.fail
}

func (d *dfAdvertiser) WithdrawEVPNEthernetSegment(context.Context, bgp.EVPNESKey) error {
	return d.withdrawErr
}

func dfTestServer(t *testing.T) (*EthernetSegmentServer, *apply.Applier, *dfAdvertiser, *hookedESStore) {
	t.Helper()
	s, a, adv, store, _ := dfTestServerWithMaps(t)
	return s, a, adv, store
}

func dfTestServerWithMaps(t *testing.T) (*EthernetSegmentServer, *apply.Applier, *dfAdvertiser, *hookedESStore, *bpf.BpfObjects) {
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
	exp.SetMACMobility(a)
	s := NewEthernetSegmentServer(ops, a.ReelectDF, exp, zap.NewNop())
	s.SetSegments(book)
	s.SetOperatorWrite(a.WriteOperatorES)
	s.SetOperatorDFWrite(a.WriteOperatorDF)
	s.df = a
	return s, a, adv, store, objs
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
		if len(resp.Msg.Created) != 0 || len(resp.Msg.Errors) != 1 || resp.Msg.Errors[0].TriggerPrefix != raw || !strings.Contains(resp.Msg.Errors[0].Reason, adv.fail.Error()) || !strings.Contains(resp.Msg.Errors[0].Reason, "retry automatically") {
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

func TestDFLinkListUnreadable(t *testing.T) {
	s, _, _, _, objs := dfTestServerWithMaps(t)
	const raw = "01:00:00:00:00:00:00:00:01:00"
	id, _ := bpf.ParseESI(raw)
	if err := s.mapOps.CreateHeadendL2WithDF(7, 100, &bpf.HeadendEntry{BdId: 7}, id, 100); err != nil {
		t.Fatal(err)
	}
	exp := s.evpn.(*export.EVPNExporter)
	if err := exp.StartSegmentInputs(false, func() error { return errors.New("cannot read extensions") }); err != nil {
		t.Fatal(err)
	}
	req := &v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::1", Rd: "65000:1", DfElection: v1.DfElection_DF_ELECTION_RFC7432}
	if _, err := s.createOne(req); err != nil {
		t.Fatal(err)
	}
	// The same extension map is needed for per-domain DF diagnostics.
	if err := objs.HeadendL2ExtMap.Close(); err != nil {
		t.Fatal(err)
	}
	resp, err := s.EsList(t.Context(), connect.NewRequest(&v1.EsListRequest{}))
	if err != nil || !resp.Msg.SupportsDfLinkTracking || len(resp.Msg.Entries) != 1 {
		t.Fatalf("list lost the segment or capabilities: %v %v", resp, err)
	}
	got := resp.Msg.Entries[0]
	if got.DfLinkTracked || !strings.Contains(got.DfLinkReason, "circuits unreadable") || !got.Rt4Advertised || len(got.DomainDfs) != 0 {
		t.Fatalf("unreadable evidence: %v", got)
	}
}

type dfStatusHook struct {
	EvpnEsHook
	beforeStatus func()
}

func (h dfStatusHook) DFLinkStatus(id [bpf.ESILen]byte) export.DFLinkStatus {
	h.beforeStatus()
	return h.EvpnEsHook.DFLinkStatus(id)
}

func TestEsListDuringCreate(t *testing.T) {
	s, _, _, store := dfTestServer(t)
	store.setSave(func() error {
		// Create still holds opMu while the state file is being saved.
		done := make(chan error, 1)
		go func() {
			list, err := s.EsList(t.Context(), connect.NewRequest(&v1.EsListRequest{}))
			if err == nil && len(list.Msg.Entries) != 0 {
				err = errors.New("list showed an uncommitted create")
			}
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(2 * time.Second):
			return errors.New("list waited for create")
		}
	})
	if _, err := s.createOne(&v1.EthernetSegment{Esi: "01:00:00:00:00:00:00:00:01:00"}); err != nil {
		t.Fatal(err)
	}
}

func TestManualDFResponseSnapshot(t *testing.T) {
	s, a, _, store := dfTestServer(t)
	const raw = "01:00:00:00:00:00:00:00:01:00"
	id, _ := bpf.ParseESI(raw)
	if _, err := s.createOne(&v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::2"}); err != nil {
		t.Fatal(err)
	}
	// A peer replaces the requested DF during the save.
	store.setSave(func() error {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetSegment, RD: "65000:2", ESI: id, ESImportRT: "01:00:00:00:00:01", NextHop: "fc00::1",
		}})
		return nil
	})
	// Another command can write during list, but cannot erase the
	// replacement from the first command's own response.
	var wrote bool
	s.evpn = dfStatusHook{s.evpn, func() {
		if s.opMu.TryLock() {
			defer s.opMu.Unlock()
			wrote = true
			err := a.WriteOperatorDF(id, func() error {
				manual, _ := bpf.ParseIPv6("fc00::3")
				_, err := s.writeDF(id, manual)
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
		}
	}}
	set, err := s.EsSetDf(t.Context(), connect.NewRequest(&v1.EsSetDfRequest{Esi: raw, DfPeSrcAddr: "fc00::2"}))
	if err != nil || set.Msg.Updated.DfPeSrcAddr != "fc00::1" || set.Msg.Updated.ReplacedDfPeSrcAddr != "fc00::2" {
		t.Errorf("set: %v %v", set, err)
	}
	wrote = false
	list, err := s.EsList(t.Context(), connect.NewRequest(&v1.EsListRequest{}))
	// The write ran after the list took its snapshot. Its new DF and
	// cleared replacement belong together in the next list.
	if !wrote || err != nil || len(list.Msg.Entries) != 1 || list.Msg.Entries[0].DfPeSrcAddr != "fc00::1" || list.Msg.Entries[0].ReplacedDfPeSrcAddr != "fc00::2" {
		t.Errorf("write during list = %t, list: %v %v", wrote, list, err)
	}
	s.evpn = s.evpn.(dfStatusHook).EvpnEsHook
	list, err = s.EsList(t.Context(), connect.NewRequest(&v1.EsListRequest{}))
	if err != nil || len(list.Msg.Entries) != 1 || list.Msg.Entries[0].DfPeSrcAddr != "fc00::3" || list.Msg.Entries[0].ReplacedDfPeSrcAddr != "" {
		t.Errorf("list after write: %v %v", list, err)
	}
}

func TestDFLinkReplacedManualDF(t *testing.T) {
	s, a, _, store := dfTestServer(t)
	s.segments.SetRT4AutoAdvertise(true)
	const raw, manual = "01:00:00:00:00:00:00:00:01:00", "fc00::2"
	id, _ := bpf.ParseESI(raw)
	exp := s.evpn.(*export.EVPNExporter)
	exp.CircuitChanged(7, 100, 100, id, true)
	req := &v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::1", Rd: "10.0.0.1:1", ReplacedDfPeSrcAddr: manual}
	created, err := s.createOne(req)
	if err != nil || created.ReplacedDfPeSrcAddr != "" {
		t.Fatalf("create echoed output-only status: %v %v", created, err)
	}
	if _, err := s.EsSetDf(t.Context(), connect.NewRequest(&v1.EsSetDfRequest{Esi: raw, DfPeSrcAddr: manual})); err != nil {
		t.Fatal(err)
	}
	check := func(want, replaced string) {
		t.Helper()
		resp, err := s.EsList(t.Context(), connect.NewRequest(&v1.EsListRequest{}))
		if err != nil || len(resp.Msg.Entries) != 1 {
			t.Fatalf("list: %v %v", resp, err)
		}
		got := resp.Msg.Entries[0]
		if got.DfPeSrcAddr != want || got.ReplacedDfPeSrcAddr != replaced {
			t.Fatalf("want current %q replaced %q, got %v", want, replaced, got)
		}
	}
	check(manual, "")
	exp.CircuitPortChanged(7, false)
	exp.CircuitPortChanged(7, true)
	check(req.LocalPeSrcAddr, manual)
	// Recreate on PE2. When PE1 withdraws, PE2 wins by election.
	req.LocalPeSrcAddr = manual
	if _, err := s.createOne(req); err != nil {
		t.Fatal(err)
	}
	peer := bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeEthernetSegment, RD: "65000:2", ESI: id, ESImportRT: "01:00:00:00:00:01", NextHop: "fc00::1",
	}}
	store.setSave(func() error { a.Apply(peer); return nil })
	set, err := s.EsSetDf(t.Context(), connect.NewRequest(&v1.EsSetDfRequest{Esi: raw, DfPeSrcAddr: manual}))
	if err != nil || set.Msg.Updated.DfPeSrcAddr != "fc00::1" || set.Msg.Updated.ReplacedDfPeSrcAddr != manual {
		t.Fatalf("election during save: %v %v", set, err)
	}
	peer.IsWithdraw = true
	a.Apply(peer)
	check(manual, manual)
	if _, err := s.EsSetDf(t.Context(), connect.NewRequest(&v1.EsSetDfRequest{Esi: raw, DfPeSrcAddr: manual})); err != nil {
		t.Fatal(err)
	}
	check(manual, "")
	if _, err := s.EsClearDf(t.Context(), connect.NewRequest(&v1.EsClearDfRequest{Esi: raw})); err != nil {
		t.Fatal(err)
	}
	check("", "")
}

func TestDFLinkListWithoutExporter(t *testing.T) {
	s, _, _, _ := dfTestServer(t)
	s.evpn = nil
	const raw = "01:00:00:00:00:00:00:00:01:00"
	id, _ := bpf.ParseESI(raw)
	if _, err := s.createOne(&v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::1"}); err != nil {
		t.Fatal(err)
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	for _, vid := range []uint16{100, 101} {
		if err := s.mapOps.CreateHeadendL2WithDF(uint32(lo.Index), vid, &bpf.HeadendEntry{BdId: vid}, id, 0); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := s.EsList(t.Context(), connect.NewRequest(&v1.EsListRequest{}))
	if err != nil || len(resp.Msg.Entries) != 1 {
		t.Fatalf("list: %v %v", resp, err)
	}
	check := func(op string, got *v1.EthernetSegment) {
		t.Helper()
		if got.DfLinkTracked || !strings.Contains(got.DfLinkReason, "RD missing") || got.BridgeCircuits != 2 || got.RunningBridgeCircuits != 2 {
			t.Errorf("%s: %v", op, got)
		}
	}
	check("list", resp.Msg.Entries[0])
	req := &v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::1"}
	created, err := s.EsCreate(t.Context(), connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{req}}))
	if err != nil || len(created.Msg.Created) != 1 {
		t.Fatalf("create: %v %v", created, err)
	}
	check("create", created.Msg.Created[0])
	set, err := s.EsSetDf(t.Context(), connect.NewRequest(&v1.EsSetDfRequest{Esi: raw, DfPeSrcAddr: "fc00::2"}))
	if err != nil {
		t.Fatal(err)
	}
	check("set", set.Msg.Updated)
	cleared, err := s.EsClearDf(t.Context(), connect.NewRequest(&v1.EsClearDfRequest{Esi: raw}))
	if err != nil {
		t.Fatal(err)
	}
	check("clear", cleared.Msg.Updated)
}

func TestDFLinkList(t *testing.T) {
	s, _, adv, _ := dfTestServer(t)
	exp := s.evpn.(*export.EVPNExporter)
	const raw = "01:00:00:00:00:00:00:00:01:00"
	id, _ := bpf.ParseESI(raw)
	exp.CircuitChanged(7, 10, 100, id, false)
	req := &v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::1", Rd: "65000:1", DfElection: v1.DfElection_DF_ELECTION_RFC7432}
	if _, err := s.createOne(req); err != nil {
		t.Fatal(err)
	}
	list := func() *v1.EthernetSegment {
		t.Helper()
		resp, err := s.EsList(t.Context(), connect.NewRequest(&v1.EsListRequest{}))
		if err != nil || !resp.Msg.SupportsDfLinkTracking || len(resp.Msg.Entries) != 1 {
			t.Fatalf("list: %v %v", resp, err)
		}
		return resp.Msg.Entries[0]
	}
	if x := list(); x.GetDfLinkTracking() != "auto" || !x.DfLinkTracked || x.Rd != req.Rd || x.BridgeCircuits != 1 || x.RunningBridgeCircuits != 0 || x.Rt4Advertised || x.DfNotReadyReason != "RT4 not advertised" || len(x.Origins) != 0 {
		t.Fatalf("stopped: %v", x)
	}
	adv.fail = errors.New("no session")
	exp.CircuitPortChanged(7, true)
	if x := list(); x.Rt4Advertised || !strings.Contains(x.Rt4Pending, "no session") || x.DfNotReadyReason != "RT4 not advertised" {
		t.Fatalf("pending: %v", x)
	}
	adv.fail = nil
	exp.WithdrawGoneMACs()
	if x := list(); !x.Rt4Advertised || x.Rt4Pending != "" || x.DfNotReadyReason != "waiting" || x.RunningBridgeCircuits != 1 || len(x.Origins) != 1 {
		t.Fatalf("recovered: %v", x)
	}
	adv.withdrawErr = errors.New("session busy")
	exp.CircuitPortChanged(7, false)
	req.LocalPeSrcAddr = "fc00::2"
	if _, err := s.createOne(req); err != nil {
		t.Fatal(err)
	}
	if x := list(); !x.Rt4Advertised || !strings.Contains(x.Rt4Pending, "session busy") || x.DfNotReadyReason != "RT4 withdrawal pending" || len(x.Origins) != 0 {
		t.Fatalf("only the previous origin is still advertised: %v", x)
	}
}

func TestEsListCommittedDF(t *testing.T) {
	s, a, _, store := dfTestServer(t)
	s.segments.SetRT4AutoAdvertise(true)
	const raw = "01:00:00:00:00:00:00:00:01:00"
	id, _ := bpf.ParseESI(raw)
	if _, err := s.createOne(&v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::2", Rd: "10.0.0.1:1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EsSetDf(t.Context(), connect.NewRequest(&v1.EsSetDfRequest{Esi: raw, DfPeSrcAddr: "fc00::2"})); err != nil {
		t.Fatal(err)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeEthernetSegment, RD: "65000:2", ESI: id, ESImportRT: "01:00:00:00:00:01", NextHop: "fc00::1",
	}})

	check := func() {
		t.Helper()
		resp, err := s.EsList(t.Context(), connect.NewRequest(&v1.EsListRequest{}))
		if err != nil || len(resp.Msg.Entries) != 1 {
			t.Fatalf("list: %v %v", resp, err)
		}
		e := resp.Msg.Entries[0]
		if e.DfPeSrcAddr != "fc00::1" || e.ReplacedDfPeSrcAddr != "fc00::2" || e.Rd != "10.0.0.1:1" || e.GetDfLinkTracking() != "auto" {
			t.Errorf("wanted the committed segment during and after rollback, got %v", e)
		}
	}
	check()
	store.setSave(func() error {
		check()
		return errors.New("disk full")
	})
	if _, err := s.EsSetDf(t.Context(), connect.NewRequest(&v1.EsSetDfRequest{Esi: raw, DfPeSrcAddr: "fc00::3"})); err == nil {
		t.Fatal("expected save failure")
	}
	check()
	store.setSave(func() error {
		check()
		return errors.New("disk full")
	})
	if _, err := s.deleteOne(id); err == nil {
		t.Fatal("expected delete to roll back")
	}
	check()
	// A segment with no current DF cannot report a displaced choice.
	out := &v1.EthernetSegment{}
	_, displaced := s.segments.ReplyEntry(id)
	describeLegacyDF(&bpf.EsiEntry{LocalAttached: 1}, out, displaced)
	if out.ReplacedDfPeSrcAddr != "" {
		t.Fatal("reported a replacement without a current DF")
	}
}

func TestDFReplyDuringElection(t *testing.T) {
	s, a, _, _ := dfTestServer(t)
	const raw = "01:00:00:00:00:00:00:00:01:00"
	id, _ := bpf.ParseESI(raw)
	if _, err := s.createOne(&v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::2"}); err != nil {
		t.Fatal(err)
	}
	// Deliver the RT4 between the operator write and the reply.
	s.SetOperatorDFWrite(func(esi [bpf.ESILen]byte, write func() error) error {
		if err := a.WriteOperatorDF(esi, write); err != nil {
			return err
		}
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetSegment, RD: "65000:2", ESI: id, ESImportRT: "01:00:00:00:00:01", NextHop: "fc00::1",
		}})
		return nil
	})
	resp, err := s.EsSetDf(t.Context(), connect.NewRequest(&v1.EsSetDfRequest{Esi: raw, DfPeSrcAddr: "fc00::2"}))
	if err != nil || resp.Msg.Updated.DfPeSrcAddr != "fc00::1" || resp.Msg.Updated.ReplacedDfPeSrcAddr != "fc00::2" {
		t.Fatalf("inconsistent reply: %v %v", resp, err)
	}
}

type dfReplyMaps struct {
	*bpf.MapOperations
	fail   bool
	onList func()
}

func (m *dfReplyMaps) GetEsi(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	if m.fail {
		return nil, errors.New("map unavailable")
	}
	return m.MapOperations.GetEsi(esi)
}

func TestDFReplyReadOutage(t *testing.T) {
	s, _, _, store := dfTestServer(t)
	maps := &dfReplyMaps{MapOperations: s.mapOps}
	book := vinbero.NewEthernetSegments(maps, store, nil)
	a := apply.NewApplier(maps, locator.NewManager(), vrfbgp.NewManager(), esNoFIB{}, "LOC1", 65000, zap.NewNop())
	t.Cleanup(a.Close)
	a.SetESBook(book)
	s.SetSegments(book)
	s.SetOperatorWrite(a.WriteOperatorES)
	s.SetOperatorDFWrite(a.WriteOperatorDF)
	s.df = a
	const raw = "01:00:00:00:00:00:00:00:01:00"
	id, _ := bpf.ParseESI(raw)
	if _, err := s.createOne(&v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::2"}); err != nil {
		t.Fatal(err)
	}
	store.setSave(func() error {
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetSegment, RD: "65000:2", ESI: id, ESImportRT: "01:00:00:00:00:01", NextHop: "fc00::1",
		}})
		maps.fail = true
		return nil
	})
	resp, err := s.EsSetDf(t.Context(), connect.NewRequest(&v1.EsSetDfRequest{Esi: raw, DfPeSrcAddr: "fc00::2"}))
	if err != nil || resp.Msg.Updated.DfPeSrcAddr != "fc00::1" || resp.Msg.Updated.ReplacedDfPeSrcAddr != "fc00::2" {
		t.Fatalf("lost the successful election during a read outage: %v %v", resp, err)
	}
}

func (m *dfReplyMaps) ListEsi() (map[[bpf.ESILen]byte]*bpf.EsiEntry, error) {
	if m.onList != nil {
		m.onList()
	}
	return m.MapOperations.ListEsi()
}

func TestEsListAfterFailedSnapshotRead(t *testing.T) {
	s, a, _, store := dfTestServer(t)
	maps := &dfReplyMaps{MapOperations: s.mapOps}
	book := vinbero.NewEthernetSegments(maps, store, nil)
	s.SetSegments(book)
	a.SetESBook(book)
	const raw = "01:00:00:00:00:00:00:00:01:00"
	id, _ := bpf.ParseESI(raw)
	if _, err := s.createOne(&v1.EthernetSegment{Esi: raw, LocalAttached: true, LocalPeSrcAddr: "fc00::2"}); err != nil {
		t.Fatal(err)
	}
	maps.onList = func() {
		// The map walk must not hold the election lock.
		done := make(chan struct{})
		go func() {
			a.DFOrigins(id, &bpf.EsiEntry{})
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("map walk blocked access to election state")
		}
	}
	maps.fail = true
	err := a.WriteOperatorDF(id, func() error {
		maps.fail = false
		resp, err := s.EsList(t.Context(), connect.NewRequest(&v1.EsListRequest{}))
		if err != nil || len(resp.Msg.Entries) != 1 || resp.Msg.Entries[0].LocalPeSrcAddr != "fc00::2" {
			t.Errorf("expected entry from map walk: %v %v", resp, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
