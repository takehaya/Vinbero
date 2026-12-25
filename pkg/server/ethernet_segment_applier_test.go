package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/apply"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vinbero"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

type esNoFIB struct{}

func (esNoFIB) Add(fib.Route) error        { return nil }
func (esNoFIB) Delete(netip.Prefix) error  { return nil }
func (esNoFIB) List() ([]fib.Route, error) { return nil, nil }

// hookedESStore is a state file whose next write runs save, when set, and
// fails with its error.
type hookedESStore struct {
	mu   sync.Mutex
	recs []netresource.ManagedEthernetSegment
	save func() error
}

func (h *hookedESStore) setSave(f func() error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.save = f
}

func (h *hookedESStore) EthernetSegments() []netresource.ManagedEthernetSegment {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.recs)
}

func (h *hookedESStore) SaveEthernetSegments(recs []netresource.ManagedEthernetSegment) error {
	h.mu.Lock()
	f := h.save
	h.save = nil
	h.mu.Unlock()
	if f != nil {
		if err := f(); err != nil {
			return err
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.recs = slices.Clone(recs)
	return nil
}

// The Server built with the BGP applier sends the operator's writes of a
// segment through it, on real maps: an RT4 that arrives while es create
// writes the state file is applied then, and when that write fails and puts
// the entry back, the DF still follows the RT4; es df-set after RT4s came
// and went gives the DF to the operator again, so the next event with no
// other PE keeps it.
func TestServerSendsSegmentWritesThroughTheApplier(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	applier := apply.NewApplier(ops, locator.NewManager(), vrfbgp.NewManager(), esNoFIB{}, "LOC1", 65000, zap.NewNop())
	store := &hookedESStore{}
	book := vinbero.NewEthernetSegments(ops, store, zap.NewNop())
	applier.SetESBook(book)
	s := NewServer(&config.Config{}, ops, nil, nil, locator.NewManager(), vrfbgp.NewManager(), nil, nil, nil, nil, applier, nil, nil, nil, nil, zap.NewNop())
	s.SetRuntimeStores(nil, book, nil)
	s.Setup()
	ts := httptest.NewServer(s.Mux())
	t.Cleanup(ts.Close)
	c := vinberov1connect.NewEthernetSegmentServiceClient(http.DefaultClient, ts.URL)
	ctx := context.Background()

	const esiStr = "01:00:00:00:00:00:00:00:01:00"
	esi, _ := bpf.ParseESI(esiStr)
	rt4 := func(withdraw bool) {
		applier.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: withdraw, EVPN: &bgp.EVPNRoute{
			Type: bgp.EVPNRouteTypeEthernetSegment, RD: "65000:2", ESI: esi, ESImportRT: "01:00:00:00:00:01", NextHop: "fc00::2",
		}})
	}
	df := func() string {
		t.Helper()
		e, err := ops.GetEsi(esi)
		if err != nil {
			t.Fatal(err)
		}
		return netip.AddrFrom16(e.DfPeSrcAddr).String()
	}
	create := func() *v1.EsCreateResponse {
		t.Helper()
		resp, err := c.EsCreate(ctx, connect.NewRequest(&v1.EsCreateRequest{Entries: []*v1.EthernetSegment{{
			Esi: esiStr, LocalAttached: true, LocalPeSrcAddr: "fc00:1::1",
			RedundancyMode: v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE,
		}}}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}

	if r := create(); len(r.Errors) != 0 || df() != "fc00:1::1" {
		t.Fatalf("create: %+v, DF %s", r.Errors, df())
	}
	store.setSave(func() error {
		applied := make(chan struct{})
		go func() { rt4(false); close(applied) }()
		select {
		case <-applied:
		case <-time.After(5 * time.Second):
			t.Error("the RT4 waited for the state file write of es create")
		}
		return errors.New("disk full")
	})
	if r := create(); len(r.Errors) != 1 {
		t.Fatalf("create with a failed save: %+v", r)
	}
	if got := df(); got != "fc00::2" {
		t.Errorf("DF after the failed create = %s, want fc00::2 elected from the RT4 that came during it", got)
	}

	rt4(true)
	if got := df(); got != "fc00:1::1" {
		t.Fatalf("precondition: DF after the RT4 went = %s, want this PE", got)
	}
	if _, err := c.EsSetDf(ctx, connect.NewRequest(&v1.EsSetDfRequest{Esi: esiStr, DfPeSrcAddr: "fc00:9::9"})); err != nil {
		t.Fatal(err)
	}
	rt4(true) // an event of the segment with no other PE
	if got := df(); got != "fc00:9::9" {
		t.Errorf("DF after es df-set = %s, want the operator's fc00:9::9", got)
	}
}
