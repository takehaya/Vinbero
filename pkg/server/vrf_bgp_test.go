package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
)

// fakeEvpnBridge records the EVPN coordinator's exporter calls so the
// binding-axis tests can assert which bridge domains were enabled / disabled.
// Like the exporter, it (re-)enables a bridge domain only when the binding
// changes what is advertised (RD, default locator, EVPN export RTs).
type fakeEvpnBridge struct {
	enabled    map[uint16]bool            // bd_ids currently enabled
	bindings   map[uint16]vrfbgp.Binding  // the binding each bd_id last got
	disabled   []uint16                   // each DisableBD's bd_id, in order
	enableCnt  int                        // ApplyBD calls that (re-)enabled, so the FDB is replayed
	applyCnt   int                        // every ApplyBD call
	disableCnt int                        // total DisableBD calls
	refuse     func(vrfbgp.Binding) error // when set, a binding it refuses fails CheckBD and ApplyBD and changes nothing
	applyErr   error                      // when set, ApplyBD fails with it and changes nothing (a SID that cannot be installed)
}

func (f *fakeEvpnBridge) CheckBD(b vrfbgp.Binding, _ uint16) error {
	if f.refuse != nil {
		return f.refuse(b)
	}
	return nil
}

func (f *fakeEvpnBridge) ApplyBD(b vrfbgp.Binding, bdID uint16, _ uint32) (bool, error) {
	f.applyCnt++
	if err := f.CheckBD(b, bdID); err != nil {
		return false, err
	}
	if f.applyErr != nil {
		return false, f.applyErr
	}
	if f.enabled == nil {
		f.enabled = make(map[uint16]bool)
		f.bindings = make(map[uint16]vrfbgp.Binding)
	}
	prev, had := f.bindings[bdID]
	f.bindings[bdID] = b
	if had && f.enabled[bdID] && prev.RD == b.RD && prev.DefaultLocator == b.DefaultLocator &&
		sameSet(prev.ExportRTsForFamily(bgp.FamilyEVPN), b.ExportRTsForFamily(bgp.FamilyEVPN)) {
		return false, nil
	}
	f.enabled[bdID] = true
	f.enableCnt++
	return true, nil
}

func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func (f *fakeEvpnBridge) DisableBD(bdID uint16) {
	delete(f.enabled, bdID)
	delete(f.bindings, bdID)
	f.disabled = append(f.disabled, bdID)
	f.disableCnt++
}

func (f *fakeEvpnBridge) SIDsForBD(uint16) []string { return nil }

// testFacetResolver resolves a VRF name to its bridge facet on m, the same
// closure shape main.go wires into the real coordinator.
func testFacetResolver(m *vrf.Manager) func(string) (vrf.Bridge, bool) {
	return func(vrfName string) (vrf.Bridge, bool) {
		v, ok := m.Get(vrfName)
		if !ok || v.Bridge == nil {
			return vrf.Bridge{}, false
		}
		return *v.Bridge, true
	}
}

// newEvpnCoordForTest builds a coordinator over hook whose facet resolver
// reads mgr's VRF objects (seed facets with mgr.VRF().SetBridge); replayFDB
// is a no-op.
func newEvpnCoordForTest(hook EvpnBridgeHook, mgr *vrfbgp.Manager) *EvpnCoordinator {
	return NewEvpnCoordinator(
		hook,
		testFacetResolver(mgr.VRF()),
		func(...int) error { return nil },
		zap.NewNop(),
	)
}

// newEvpnTestMgr returns a binding manager whose VRF objects carry the given
// bridge facets, so the coordinator's resolver and commitBinding's facet
// checks see them.
func newEvpnTestMgr(t *testing.T, facets map[string]vrf.Bridge) *vrfbgp.Manager {
	t.Helper()
	mgr := vrfbgp.NewManager()
	for name, br := range facets {
		if _, err := mgr.VRF().SetBridge(name, br); err != nil {
			t.Fatalf("SetBridge(%s): %v", name, err)
		}
	}
	return mgr
}

type fakeVrfExporter struct {
	added    []string
	removed  []string
	addErr   error
	failOnRD string                    // AddVRF fails for a binding whose RD equals this
	enabled  map[string]vrfbgp.Binding // current enabled state, modelling the real exporter
	ifindex  map[string]uint32         // AdvertisedIfindex of an enabled VRF
	// keepOnErr makes addErr a refusal before the teardown, which leaves
	// the VRF enabled as it was.
	keepOnErr bool
}

func (f *fakeVrfExporter) AdvertisedIfindex(name string) uint32 {
	if _, ok := f.enabled[name]; !ok {
		return 0
	}
	return f.ifindex[name]
}

// AddVRF models the real Exporter: it removes any prior enablement before
// (attempting and possibly) failing, so a failed AddVRF leaves the VRF disabled.
func (f *fakeVrfExporter) AddVRF(b vrfbgp.Binding) error {
	if f.enabled == nil {
		f.enabled = make(map[string]vrfbgp.Binding)
	}
	if f.addErr != nil {
		if !f.keepOnErr {
			delete(f.enabled, b.VRFName)
		}
		return f.addErr
	}
	if f.failOnRD != "" && b.RD == f.failOnRD {
		delete(f.enabled, b.VRFName)
		return errors.New("boom")
	}
	f.enabled[b.VRFName] = b
	f.added = append(f.added, b.VRFName)
	return nil
}

func (f *fakeVrfExporter) RemoveVRF(name string) {
	delete(f.enabled, name)
	f.removed = append(f.removed, name)
}

// A successful bind drives the exporter's AddVRF, and an unbind its RemoveVRF.
func TestVrfBgpBind_DrivesExporter(t *testing.T) {
	exp := &fakeVrfExporter{}
	s := NewVrfBgpServer(vrfbgp.NewManager(), exp, nil, nil, nil)
	resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{
			{VrfName: "vrf1", Rd: "65100:200", ExportRts: []string{"65000:200"}, DefaultLocator: "LOC1", Redistribute: []string{"static"}},
		},
	}))
	if err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if len(resp.Msg.Bound) != 1 {
		t.Fatalf("bound=%v errors=%v", resp.Msg.Bound, resp.Msg.Errors)
	}
	if len(exp.added) != 1 || exp.added[0] != "vrf1" {
		t.Errorf("AddVRF should be called for vrf1, got %v", exp.added)
	}
	if _, err := s.VrfBgpUnbind(context.Background(), connect.NewRequest(&v1.VrfBgpUnbindRequest{VrfNames: []string{"vrf1"}})); err != nil {
		t.Fatalf("VrfBgpUnbind: %v", err)
	}
	if len(exp.removed) != 1 || exp.removed[0] != "vrf1" {
		t.Errorf("RemoveVRF should be called for vrf1, got %v", exp.removed)
	}
}

// A failing AddVRF is a per-item error and rolls the manager bind back so the
// registry and the exporter stay consistent.
func TestVrfBgpBind_AddVRFFailureRollsBack(t *testing.T) {
	mgr := vrfbgp.NewManager()
	s := NewVrfBgpServer(mgr, &fakeVrfExporter{addErr: errors.New("boom")}, nil, nil, nil)
	resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{
			{VrfName: "vrf1", Rd: "65100:200", DefaultLocator: "LOC1", Redistribute: []string{"static"}},
		},
	}))
	if err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if len(resp.Msg.Errors) != 1 {
		t.Errorf("AddVRF failure should be a per-item error; errors=%v", resp.Msg.Errors)
	}
	if got := mgr.List(); len(got) != 0 {
		t.Errorf("failed AddVRF must roll back the manager bind; got %+v", got)
	}
}

// Re-binding an already-bound VRF with a change the exporter rejects must
// restore the prior binding rather than dropping it from both registries.
func TestVrfBgpBind_RebindFailureRestoresPrior(t *testing.T) {
	mgr := vrfbgp.NewManager()
	exp := &fakeVrfExporter{failOnRD: "65100:999"}
	s := NewVrfBgpServer(mgr, exp, nil, nil, nil)

	// Initial bind succeeds.
	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{
			{VrfName: "vrf1", Rd: "65100:200", DefaultLocator: "LOC1", Redistribute: []string{"static"}},
		},
	})); err != nil {
		t.Fatalf("initial VrfBgpBind: %v", err)
	}

	// Re-bind with a changed RD the exporter rejects.
	resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{
			{VrfName: "vrf1", Rd: "65100:999", DefaultLocator: "LOC1", Redistribute: []string{"static"}},
		},
	}))
	if err != nil {
		t.Fatalf("re-bind VrfBgpBind: %v", err)
	}
	if len(resp.Msg.Errors) != 1 {
		t.Errorf("re-bind failure should be a per-item error; errors=%v", resp.Msg.Errors)
	}
	got := mgr.List()
	if len(got) != 1 || got[0].RD != "65100:200" {
		t.Errorf("re-bind failure must restore the prior binding (RD 65100:200); got %+v", got)
	}
	// The exporter must be re-enabled with the prior binding too, not just the
	// manager: without the restore AddVRF(prev), the failed re-bind would leave
	// the VRF disabled in the exporter.
	if eb, ok := exp.enabled["vrf1"]; !ok || eb.RD != "65100:200" {
		t.Errorf("re-bind failure must re-apply the prior binding to the exporter (RD 65100:200); got enabled=%+v", exp.enabled)
	}
}

// Two concurrent same-VRF binds — one the exporter accepts, one it rejects — must
// leave the manager and the exporter agreeing on the VRF, never the desync where
// the manager loses the binding while the exporter keeps advertising (or vice
// versa). Run under -race.
func TestVrfBgpBind_ConcurrentSameVRFStaysConsistent(t *testing.T) {
	for i := range 300 {
		mgr := vrfbgp.NewManager()
		exp := &fakeVrfExporter{failOnRD: "65000:2"}
		s := NewVrfBgpServer(mgr, exp, nil, nil, nil)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, _, _ = s.bindOne(&v1.VrfBgpBinding{VrfName: "vrf1", Rd: "65000:1", DefaultLocator: "LOC1", Redistribute: []string{"static"}})
		}()
		go func() {
			defer wg.Done()
			_, _, _ = s.bindOne(&v1.VrfBgpBinding{VrfName: "vrf1", Rd: "65000:2", DefaultLocator: "LOC1", Redistribute: []string{"static"}})
		}()
		wg.Wait()

		mb, mok := mgr.Get("vrf1")
		eb, eok := exp.enabled["vrf1"]
		if !mok {
			t.Fatalf("iter %d: the accepted bind is gone", i)
		}
		if mok != eok {
			t.Fatalf("iter %d: manager has vrf1=%v but exporter has vrf1=%v (desync)", i, mok, eok)
		}
		if mok && mb.RD != eb.RD {
			t.Fatalf("iter %d: manager RD=%q != exporter RD=%q (desync)", i, mb.RD, eb.RD)
		}
	}
}

// The new rd / redistribute / max_prefixes fields survive a bind -> list round
// trip through protoToBinding and back, and import/export RTs are not swapped.
func TestVrfBgpList_RoundTripsNewFields(t *testing.T) {
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, nil, nil)
	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{
			{
				VrfName:             "vrf1",
				Rd:                  "65100:200",
				ImportRts:           []string{"65000:200"},
				ExportRts:           []string{"65000:201"},
				Redistribute:        []string{"connected", "static"},
				MaxPrefixes:         42,
				DefaultLocator:      "LOC1",
				MupGtp4SourcePrefix: "fd00:d::/64",
				EndpointBehavior:    0x8001,
			},
		},
	})); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	resp, err := s.VrfBgpList(context.Background(), connect.NewRequest(&v1.VrfBgpListRequest{}))
	if err != nil {
		t.Fatalf("VrfBgpList: %v", err)
	}
	if len(resp.Msg.Bindings) != 1 {
		t.Fatalf("want 1 binding, got %d", len(resp.Msg.Bindings))
	}
	b := resp.Msg.Bindings[0]
	if b.GetRd() != "65100:200" {
		t.Errorf("rd = %q, want 65100:200", b.GetRd())
	}
	if got := b.GetRedistribute(); len(got) != 2 || got[0] != "connected" || got[1] != "static" {
		t.Errorf("redistribute = %v, want [connected static]", got)
	}
	if b.GetMaxPrefixes() != 42 {
		t.Errorf("max_prefixes = %d, want 42", b.GetMaxPrefixes())
	}
	if got := b.GetImportRts(); len(got) != 1 || got[0] != "65000:200" {
		t.Errorf("import_rts = %v, want [65000:200] (import/export must not be swapped)", got)
	}
	if got := b.GetExportRts(); len(got) != 1 || got[0] != "65000:201" {
		t.Errorf("export_rts = %v, want [65000:201] (import/export must not be swapped)", got)
	}
	if got := b.GetMupGtp4SourcePrefix(); got != "fd00:d::/64" {
		t.Errorf("mup_gtp4_source_prefix = %q, want fd00:d::/64", got)
	}
	if got := b.GetEndpointBehavior(); got != 0x8001 {
		t.Errorf("endpoint_behavior = %#x, want 0x8001", got)
	}
}

// An endpoint behavior outside 0x8000-0xFFFE is a per-item error and nothing
// is stored; 0 and the range are accepted.
func TestVrfBgpBind_EndpointBehaviorValidation(t *testing.T) {
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, nil, nil)
	bad := []*v1.VrfBgpBinding{
		{VrfName: "v1", Rd: "65001:1", EndpointBehavior: 0x0013},
		{VrfName: "v2", Rd: "65001:2", EndpointBehavior: 0x7FFF},
		{VrfName: "v3", Rd: "65001:3", EndpointBehavior: 0xFFFF},
		{VrfName: "v4", Rd: "65001:4", EndpointBehavior: 0x18001},
	}
	resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: bad}))
	if err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if len(resp.Msg.Errors) != len(bad) || len(resp.Msg.Bound) != 0 {
		t.Errorf("every out-of-range behavior must be a per-item error; bound=%v errors=%v",
			resp.Msg.Bound, resp.Msg.Errors)
	}
	if got := s.mgr.List(); len(got) != 0 {
		t.Errorf("no invalid binding may be stored; got %+v", got)
	}
	good := []*v1.VrfBgpBinding{
		{VrfName: "g1", Rd: "65001:1"},
		{VrfName: "g2", Rd: "65001:2", EndpointBehavior: 0x8000},
		{VrfName: "g3", Rd: "65001:3", EndpointBehavior: 0xFFFE},
	}
	resp, err = s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: good}))
	if err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if len(resp.Msg.Errors) != 0 || len(resp.Msg.Bound) != len(good) {
		t.Errorf("valid behaviors refused: bound=%v errors=%v", resp.Msg.Bound, resp.Msg.Errors)
	}
}

// The endpoint behavior reaches the exporter with the binding, a route-target
// edit keeps it, and an UpdateBinding that omits it returns the VRF to the
// built-in behavior (a full replace, like every other field).
func TestVrfBgpBind_EndpointBehaviorReachesExporter(t *testing.T) {
	exp := &fakeVrfExporter{}
	s := NewVrfBgpServer(vrfbgp.NewManager(), exp, nil, nil, nil)
	ctx := context.Background()
	if _, err := s.VrfBgpBind(ctx, connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: []*v1.VrfBgpBinding{{
		VrfName: "tenant-a", Rd: "65000:100", Redistribute: []string{"static"}, EndpointBehavior: 0x8001,
		Families: map[string]*v1.VrfBgpFamily{"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: "both"}}}},
	}}})); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if got := exp.enabled["tenant-a"].EndpointBehavior; got != 0x8001 {
		t.Fatalf("exporter got endpoint behavior %#x, want 0x8001", got)
	}
	if _, err := s.AddRouteTarget(ctx, connect.NewRequest(&v1.AddRouteTargetRequest{
		VrfName: "tenant-a", Family: "vpnv4", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:101", Direction: "export"},
	})); err != nil {
		t.Fatalf("AddRouteTarget: %v", err)
	}
	if got := exp.enabled["tenant-a"]; got.EndpointBehavior != 0x8001 || len(got.ExportRTsForFamily(bgp.FamilyVPNv4)) != 2 {
		t.Errorf("a route-target edit must keep the endpoint behavior: %+v", got)
	}
	if _, err := s.UpdateBinding(ctx, connect.NewRequest(&v1.UpdateBindingRequest{Binding: &v1.VrfBgpBinding{
		VrfName: "tenant-a", Rd: "65000:100", Redistribute: []string{"static"}, DefaultLocator: "LOC1",
		Families: map[string]*v1.VrfBgpFamily{"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: "both"}}}},
	}})); err != nil {
		t.Fatalf("UpdateBinding: %v", err)
	}
	if got := exp.enabled["tenant-a"].EndpointBehavior; got != 0 {
		t.Errorf("a replace without an endpoint behavior kept %#x", got)
	}
}

// fakeMupSrc records the RDs the binding mutations re-reconciled so the
// MUP GTP4 source-embed hook tests can pin when (and for which RD) it fires.
type fakeMupSrc struct {
	rds            []string
	uplinkRecycles int
}

func (f *fakeMupSrc) ReconcileMUPGTP4SrcForRD(rd string) { f.rds = append(f.rds, rd) }
func (f *fakeMupSrc) ReconcileMUPUplinkInstances()       { f.uplinkRecycles++ }

// The MUP source-embed hook fires on a bind that carries a prefix, on a
// prefix change, and on an RD move (both RDs); it stays silent on an
// unrelated mutation of the same binding.
func TestVrfBgpBind_DrivesMupSrcReconcile(t *testing.T) {
	hook := &fakeMupSrc{}
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, hook, nil)

	bind := func(b *v1.VrfBgpBinding) {
		t.Helper()
		resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
			Bindings: []*v1.VrfBgpBinding{b},
		}))
		if err != nil {
			t.Fatalf("VrfBgpBind: %v", err)
		}
		if len(resp.Msg.Errors) != 0 {
			t.Fatalf("VrfBgpBind errors: %v", resp.Msg.Errors)
		}
	}

	// First bind with a prefix: one reconcile for the RD.
	bind(&v1.VrfBgpBinding{VrfName: "mup1", Rd: "65001:1", MupGtp4SourcePrefix: "fd00:d::/64"})
	if want := []string{"65001:1"}; !slices.Equal(hook.rds, want) {
		t.Fatalf("after first bind rds = %v, want %v", hook.rds, want)
	}

	// Unrelated re-bind (same prefix, new max_prefixes): no reconcile.
	bind(&v1.VrfBgpBinding{VrfName: "mup1", Rd: "65001:1", MupGtp4SourcePrefix: "fd00:d::/64", MaxPrefixes: 7})
	if len(hook.rds) != 1 {
		t.Fatalf("unrelated mutation must not reconcile; rds = %v", hook.rds)
	}

	// Prefix change: one reconcile.
	bind(&v1.VrfBgpBinding{VrfName: "mup1", Rd: "65001:1", MupGtp4SourcePrefix: "fd00:e::/64"})
	if want := []string{"65001:1", "65001:1"}; !slices.Equal(hook.rds, want) {
		t.Fatalf("after prefix change rds = %v, want %v", hook.rds, want)
	}

	// RD move with the prefix kept: both the new and the old RD reconcile
	// (the old one reverts to the plain encap source).
	bind(&v1.VrfBgpBinding{VrfName: "mup1", Rd: "65001:2", MupGtp4SourcePrefix: "fd00:e::/64"})
	if want := []string{"65001:1", "65001:1", "65001:2", "65001:1"}; !slices.Equal(hook.rds, want) {
		t.Fatalf("after RD move rds = %v, want %v", hook.rds, want)
	}

	// Prefix removed: one reconcile so the installs revert.
	bind(&v1.VrfBgpBinding{VrfName: "mup1", Rd: "65001:2"})
	if want := []string{"65001:1", "65001:1", "65001:2", "65001:1", "65001:2"}; !slices.Equal(hook.rds, want) {
		t.Fatalf("after prefix removal rds = %v, want %v", hook.rds, want)
	}
}

// Unbinding a VRF whose binding carried a source prefix reconciles its RD so
// the installed downlinks revert to the plain encap source.
func TestVrfBgpUnbind_DrivesMupSrcReconcile(t *testing.T) {
	hook := &fakeMupSrc{}
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, hook, nil)
	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{
			{VrfName: "mup1", Rd: "65001:1", MupGtp4SourcePrefix: "fd00:d::/64"},
			{VrfName: "plain", Rd: "65001:9"},
		},
	})); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	hook.rds = nil
	if _, err := s.VrfBgpUnbind(context.Background(), connect.NewRequest(&v1.VrfBgpUnbindRequest{
		VrfNames: []string{"plain", "mup1"},
	})); err != nil {
		t.Fatalf("VrfBgpUnbind: %v", err)
	}
	// Each binding's RD reconciles: the one without a prefix may have been
	// a second binding of an RD that has one.
	if want := []string{"65001:9", "65001:1"}; !slices.Equal(hook.rds, want) {
		t.Errorf("unbind rds = %v, want %v", hook.rds, want)
	}
}

// A second binding of an RD, without a prefix, turns the embed of the RD's
// downlinks off (BindingByRD is ambiguous), and its removal or RD change
// turns it on again: each reconciles the RD.
func TestVrfBgpBind_DuplicateRDDrivesMupSrcReconcile(t *testing.T) {
	hook := &fakeMupSrc{}
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, hook, nil)
	bind := func(b *v1.VrfBgpBinding) {
		t.Helper()
		resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: []*v1.VrfBgpBinding{b}}))
		if err != nil || len(resp.Msg.Errors) != 0 {
			t.Fatalf("VrfBgpBind: %v %v", err, resp.Msg.GetErrors())
		}
	}
	bind(&v1.VrfBgpBinding{VrfName: "mup1", Rd: "65001:1", MupGtp4SourcePrefix: "fd00:d::/64"})
	hook.rds = nil
	bind(&v1.VrfBgpBinding{VrfName: "dup", Rd: "65001:1"})
	if want := []string{"65001:1"}; !slices.Equal(hook.rds, want) {
		t.Fatalf("after the second binding of the RD rds = %v, want %v", hook.rds, want)
	}
	bind(&v1.VrfBgpBinding{VrfName: "dup", Rd: "65001:3"})
	if want := []string{"65001:1", "65001:3", "65001:1"}; !slices.Equal(hook.rds, want) {
		t.Fatalf("after the second binding moved to another RD rds = %v, want %v", hook.rds, want)
	}
	bind(&v1.VrfBgpBinding{VrfName: "dup", Rd: "65001:1"})
	hook.rds = nil
	if _, err := s.VrfBgpUnbind(context.Background(), connect.NewRequest(&v1.VrfBgpUnbindRequest{VrfNames: []string{"dup"}})); err != nil {
		t.Fatalf("VrfBgpUnbind: %v", err)
	}
	if want := []string{"65001:1"}; !slices.Equal(hook.rds, want) {
		t.Fatalf("after the second binding went rds = %v, want %v", hook.rds, want)
	}
}

// An invalid mup_gtp4_source_prefix — bad syntax, IPv4, longer than /96, or
// set without an rd — is a per-item bind error, and UpdateBinding surfaces
// it as InvalidArgument.
func TestVrfBgpBind_MupGtp4SourcePrefixValidation(t *testing.T) {
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, nil, nil)
	bad := []*v1.VrfBgpBinding{
		{VrfName: "v1", Rd: "65001:1", MupGtp4SourcePrefix: "not-a-prefix"},
		{VrfName: "v2", Rd: "65001:2", MupGtp4SourcePrefix: "10.0.0.0/24"},
		{VrfName: "v3", Rd: "65001:3", MupGtp4SourcePrefix: "fd00:d::/97"},
		{VrfName: "v4", MupGtp4SourcePrefix: "fd00:d::/64"}, // no rd
	}
	resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: bad}))
	if err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if len(resp.Msg.Errors) != len(bad) || len(resp.Msg.Bound) != 0 {
		t.Errorf("every invalid prefix must be a per-item error; bound=%v errors=%v",
			resp.Msg.Bound, resp.Msg.Errors)
	}
	if got := s.mgr.List(); len(got) != 0 {
		t.Errorf("no invalid binding may be stored; got %+v", got)
	}
}

// Binding a VRF whose bridge domain already has a bridge enables EVPN
// auto-advertise on the binding axis; binding one whose bridge has not been
// attached yet is a no-op (VrfBridgeAttach enables it when the bridge arrives).
func TestVrfBgpBind_EnablesEvpnOnlyWhenBridgeUp(t *testing.T) {
	hook := &fakeEvpnBridge{}
	// evi-up's bridge facet exists (bd 100); evi-down has no facet yet.
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi-up": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	coord := newEvpnCoordForTest(hook, mgr)
	s := NewVrfBgpServer(mgr, nil, coord, nil, nil)

	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{
			// An EVPN policy is family-scoped (the legacy flat RT lists
			// expand to the L3VPN families only); commitBinding fires Enable
			// when the evpn family carries an export RT.
			{VrfName: "evi-up", Rd: "65100:100", Families: map[string]*v1.VrfBgpFamily{
				"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: "both"}}},
			}},
			{VrfName: "evi-down", Rd: "65100:200", Families: map[string]*v1.VrfBgpFamily{
				"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "both"}}},
			}},
			{VrfName: "l3-only", Rd: "65100:300"}, // no evpn family: never EVPN
		},
	})); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if !hook.enabled[100] {
		t.Errorf("bd_id 100 (bridge up) must be EVPN-enabled on bind; enabled=%v", hook.enabled)
	}
	if hook.enabled[200] {
		t.Errorf("bd_id 200 (no bridge yet) must NOT be enabled on bind; enabled=%v", hook.enabled)
	}
	if hook.enabled[0] {
		t.Errorf("an L3VPN-only binding (bd_id 0) must never touch EVPN; enabled=%v", hook.enabled)
	}
}

// Unbinding a VRF disables its bridge domain's EVPN auto-advertise even though
// the bridge device is still up — closing the gap where the exporter kept
// originating RT2/RT3 under a removed RD/RT.
func TestVrfBgpUnbind_DisablesEvpn(t *testing.T) {
	hook := &fakeEvpnBridge{}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	coord := newEvpnCoordForTest(hook, mgr)
	s := NewVrfBgpServer(mgr, nil, coord, nil, nil)

	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{VrfName: "evi", Rd: "65100:100", Families: map[string]*v1.VrfBgpFamily{
			"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: "both"}}},
		}}},
	})); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if !hook.enabled[100] {
		t.Fatalf("precondition: bd_id 100 should be enabled after bind; enabled=%v", hook.enabled)
	}
	if _, err := s.VrfBgpUnbind(context.Background(), connect.NewRequest(&v1.VrfBgpUnbindRequest{VrfNames: []string{"evi"}})); err != nil {
		t.Fatalf("VrfBgpUnbind: %v", err)
	}
	if len(hook.disabled) != 1 || hook.disabled[0] != 100 {
		t.Errorf("VrfBgpUnbind must DisableBD(100); disabled=%v", hook.disabled)
	}
	if hook.enabled[100] {
		t.Errorf("bd_id 100 must be disabled after unbind; enabled=%v", hook.enabled)
	}
}

// A binding that declares FamilyEVPN but has no export-direction RT (e.g.
// `family add --family evpn` with no --rt, or import-only EVPN) must NOT
// fire Enable: pushing RT3/RT2 with an empty extended-community RT list is
// unimportable on every peer.
func TestVrfBgpBind_NoExportRTsKeepsEvpnGated(t *testing.T) {
	hook := &fakeEvpnBridge{}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi-empty":    {Name: "br100", BdID: 100, Ifindex: 5},
		"evi-imp-only": {Name: "br101", BdID: 101, Ifindex: 6},
		"evi-ok":       {Name: "br102", BdID: 102, Ifindex: 7},
	})
	coord := newEvpnCoordForTest(hook, mgr)
	s := NewVrfBgpServer(mgr, nil, coord, nil, nil)

	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{
			{VrfName: "evi-empty", Rd: "65100:100", Families: map[string]*v1.VrfBgpFamily{"evpn": {}}},
			{VrfName: "evi-imp-only", Rd: "65100:101", Families: map[string]*v1.VrfBgpFamily{
				"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:101", Direction: "import"}}},
			}},
			{VrfName: "evi-ok", Rd: "65100:102", Families: map[string]*v1.VrfBgpFamily{
				"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:102", Direction: "export"}}},
			}},
		},
	})); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if hook.enabled[100] {
		t.Errorf("evpn family with zero RTs must not enable; enabled=%v", hook.enabled)
	}
	if hook.enabled[101] {
		t.Errorf("evpn family with import-only RT must not enable; enabled=%v", hook.enabled)
	}
	if !hook.enabled[102] {
		t.Errorf("evpn family with an export RT must enable; enabled=%v", hook.enabled)
	}
}

// bindForRPC sets up a one-binding fixture for the new RPC tests so each test
// does not re-do the VrfBgpBind boilerplate. Returns the server and the
// initial families on the binding so the test can assert "post-RPC state vs.
// initial state".
func bindForRPC(t *testing.T, vrfName string, families map[string]*v1.VrfBgpFamily) *VrfBgpServer {
	t.Helper()
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, nil, nil)
	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{VrfName: vrfName, Rd: "65100:1", Families: families}},
	})); err != nil {
		t.Fatalf("setup VrfBgpBind: %v", err)
	}
	return s
}

// connectCode unwraps a connect.Error so tests can assert the gRPC code.
func connectCode(t *testing.T, err error) connect.Code {
	t.Helper()
	var ce *connect.Error
	if !errors.As(err, &ce) {
		t.Fatalf("expected *connect.Error, got %T: %v", err, err)
	}
	return ce.Code()
}

// AddRouteTarget is idempotent: re-adding the same {family, rt, direction}
// returns success and the families map is unchanged (single entry, same
// direction bits, no duplicate).
func TestAddRouteTarget_Idempotent(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	add := func() {
		_, err := s.AddRouteTarget(context.Background(), connect.NewRequest(&v1.AddRouteTargetRequest{
			VrfName:     "vrf1",
			Family:      "vpnv4",
			RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:200", Direction: "import"},
		}))
		if err != nil {
			t.Fatalf("AddRouteTarget: %v", err)
		}
	}
	add()
	add()
	stored, _ := s.mgr.Get("vrf1")
	fp := stored.Families["vpnv4"]
	if len(fp.RouteTargets) != 1 || fp.RouteTargets[0].RT != "65000:200" || fp.RouteTargets[0].Direction != vrfbgp.DirectionImport {
		t.Errorf("re-adding the same {rt,direction} must be idempotent; families=%+v", stored.Families)
	}
}

// AddRouteTarget on the same RT with a different direction OR's the direction
// bits (import + export = both), keeping a single RT entry.
func TestAddRouteTarget_DirectionOR(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	for _, dir := range []string{"import", "export"} {
		if _, err := s.AddRouteTarget(context.Background(), connect.NewRequest(&v1.AddRouteTargetRequest{
			VrfName:     "vrf1",
			Family:      "vpnv4",
			RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:200", Direction: dir},
		})); err != nil {
			t.Fatalf("AddRouteTarget %s: %v", dir, err)
		}
	}
	stored, _ := s.mgr.Get("vrf1")
	fp := stored.Families["vpnv4"]
	if len(fp.RouteTargets) != 1 || fp.RouteTargets[0].Direction != vrfbgp.DirectionBoth {
		t.Errorf("import+export must OR to both on the same RT; families=%+v", stored.Families)
	}
}

// AddRouteTarget on an undeclared family returns NotFound rather than silently
// promoting an RT-level call into a family-level one.
func TestAddRouteTarget_UndeclaredFamilyIsNotFound(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	_, err := s.AddRouteTarget(context.Background(), connect.NewRequest(&v1.AddRouteTargetRequest{
		VrfName:     "vrf1",
		Family:      "evpn",
		RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:200", Direction: "import"},
	}))
	if err == nil {
		t.Fatalf("AddRouteTarget on undeclared family should fail")
	}
	if got := connectCode(t, err); got != connect.CodeNotFound {
		t.Errorf("undeclared family must be NotFound, got %v", got)
	}
}

// AddRouteTarget on an unknown vrf_name returns NotFound per the error code
// table (the design's "vrf_name 無し" column).
func TestAddRouteTarget_UnknownVRFIsNotFound(t *testing.T) {
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, nil, nil)
	_, err := s.AddRouteTarget(context.Background(), connect.NewRequest(&v1.AddRouteTargetRequest{
		VrfName:     "missing",
		Family:      "vpnv4",
		RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:200", Direction: "import"},
	}))
	if err == nil || connectCode(t, err) != connect.CodeNotFound {
		t.Errorf("unknown vrf_name must be NotFound, got %v", err)
	}
}

// AddRouteTarget rejects malformed family / direction strings as
// InvalidArgument (the design table's "family 名不正 / direction 不正").
func TestAddRouteTarget_InvalidArgs(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	tests := []struct {
		name string
		req  *v1.AddRouteTargetRequest
	}{
		{"bad family", &v1.AddRouteTargetRequest{VrfName: "vrf1", Family: "bogus", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:1", Direction: "import"}}},
		{"bad direction", &v1.AddRouteTargetRequest{VrfName: "vrf1", Family: "vpnv4", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:1", Direction: "bogus"}}},
		{"empty rt", &v1.AddRouteTargetRequest{VrfName: "vrf1", Family: "vpnv4", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "", Direction: "import"}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.AddRouteTarget(context.Background(), connect.NewRequest(tc.req))
			if err == nil || connectCode(t, err) != connect.CodeInvalidArgument {
				t.Errorf("want InvalidArgument, got %v", err)
			}
		})
	}
}

// RemoveRouteTarget with a specific direction clears only that direction bit,
// leaving the other bit in place; the RT is not removed while any bit remains.
func TestRemoveRouteTarget_DirectionLevel(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{
		"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "both"}}},
	})
	if _, err := s.RemoveRouteTarget(context.Background(), connect.NewRequest(&v1.RemoveRouteTargetRequest{
		VrfName: "vrf1", Family: "vpnv4", Rt: "65000:200", Direction: "export",
	})); err != nil {
		t.Fatalf("RemoveRouteTarget: %v", err)
	}
	stored, _ := s.mgr.Get("vrf1")
	fp := stored.Families["vpnv4"]
	if len(fp.RouteTargets) != 1 || fp.RouteTargets[0].Direction != vrfbgp.DirectionImport {
		t.Errorf("removing export from both should leave import; families=%+v", stored.Families)
	}
}

// RemoveRouteTarget with an empty direction strips the entire RT regardless of
// which bits were set (the design's "direction 省略 (= 空文字) なら direction
// に関わらず削除").
func TestRemoveRouteTarget_EmptyDirectionRemovesAll(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{
		"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "both"}}},
	})
	if _, err := s.RemoveRouteTarget(context.Background(), connect.NewRequest(&v1.RemoveRouteTargetRequest{
		VrfName: "vrf1", Family: "vpnv4", Rt: "65000:200",
	})); err != nil {
		t.Fatalf("RemoveRouteTarget: %v", err)
	}
	stored, _ := s.mgr.Get("vrf1")
	if got := stored.Families["vpnv4"].RouteTargets; len(got) != 0 {
		t.Errorf("empty direction must remove the RT entirely; got %+v", got)
	}
}

// RemoveRouteTarget on a missing entry is idempotent success (per the error
// code table's "該当 RT が無くても idempotent success").
func TestRemoveRouteTarget_MissingIsIdempotent(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	if _, err := s.RemoveRouteTarget(context.Background(), connect.NewRequest(&v1.RemoveRouteTargetRequest{
		VrfName: "vrf1", Family: "vpnv4", Rt: "65000:999",
	})); err != nil {
		t.Errorf("removing a missing RT must succeed (idempotent); got %v", err)
	}
}

// AddFamily on an already-declared family returns AlreadyExists so the
// operator picks UpdateBinding for a deliberate replace.
func TestAddFamily_AlreadyExists(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	_, err := s.AddFamily(context.Background(), connect.NewRequest(&v1.AddFamilyRequest{
		VrfName: "vrf1", Family: "vpnv4", Config: &v1.VrfBgpFamily{},
	}))
	if err == nil || connectCode(t, err) != connect.CodeAlreadyExists {
		t.Errorf("re-AddFamily must be AlreadyExists, got %v", err)
	}
}

// RemoveFamily on a missing family returns NotFound (the design's
// "RemoveFamily は family が無い場合は NotFound" rule, distinguishing a true
// miss from a silent no-op).
func TestRemoveFamily_MissingIsNotFound(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	_, err := s.RemoveFamily(context.Background(), connect.NewRequest(&v1.RemoveFamilyRequest{
		VrfName: "vrf1", Family: "evpn",
	}))
	if err == nil || connectCode(t, err) != connect.CodeNotFound {
		t.Errorf("RemoveFamily on missing family must be NotFound, got %v", err)
	}
}

// ListRouteTargets with no filter returns every family; a family filter
// restricts to that one family; a direction filter drops RTs whose direction
// bitmask does not cover the filter direction.
func TestListRouteTargets_Filters(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{
		"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{
			{Rt: "65000:200", Direction: "import"},
			{Rt: "65000:201", Direction: "export"},
		}},
		"vpnv6": {RouteTargets: []*v1.VrfBgpRouteTarget{
			{Rt: "65000:300", Direction: "both"},
		}},
	})
	all, err := s.ListRouteTargets(context.Background(), connect.NewRequest(&v1.ListRouteTargetsRequest{VrfName: "vrf1"}))
	if err != nil {
		t.Fatalf("ListRouteTargets: %v", err)
	}
	if len(all.Msg.Families) != 2 {
		t.Errorf("unfiltered list must return every family; got %+v", all.Msg.Families)
	}
	byFam, err := s.ListRouteTargets(context.Background(), connect.NewRequest(&v1.ListRouteTargetsRequest{VrfName: "vrf1", Family: "vpnv6"}))
	if err != nil {
		t.Fatalf("ListRouteTargets family filter: %v", err)
	}
	if len(byFam.Msg.Families) != 1 || byFam.Msg.Families[0].GetFamily() != "vpnv6" {
		t.Errorf("family filter must keep only vpnv6; got %+v", byFam.Msg.Families)
	}
	byDir, err := s.ListRouteTargets(context.Background(), connect.NewRequest(&v1.ListRouteTargetsRequest{VrfName: "vrf1", Direction: "import"}))
	if err != nil {
		t.Fatalf("ListRouteTargets direction filter: %v", err)
	}
	// import filter keeps the import RT under vpnv4 and the both RT under vpnv6
	// (both covers import); the export-only RT under vpnv4 is filtered out.
	gotRTs := map[string]string{}
	for _, fam := range byDir.Msg.Families {
		for _, rt := range fam.GetRouteTargets() {
			gotRTs[rt.GetRt()] = fam.GetFamily()
		}
	}
	if gotRTs["65000:201"] != "" {
		t.Errorf("direction=import must drop export-only RT 65000:201; got %v", gotRTs)
	}
	if gotRTs["65000:200"] == "" || gotRTs["65000:300"] == "" {
		t.Errorf("direction=import must keep import and both RTs; got %v", gotRTs)
	}
}

// UpdateBinding is a full replace: a new families map drops out the entries
// that were on the prior binding but not on the new one.
func TestUpdateBinding_FullReplaceDropsOldFamilies(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{
		"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "import"}}},
		"vpnv6": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:300", Direction: "import"}}},
	})
	if _, err := s.UpdateBinding(context.Background(), connect.NewRequest(&v1.UpdateBindingRequest{
		Binding: &v1.VrfBgpBinding{
			VrfName: "vrf1",
			Rd:      "65100:1",
			Families: map[string]*v1.VrfBgpFamily{
				"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:999", Direction: "import"}}},
			},
		},
	})); err != nil {
		t.Fatalf("UpdateBinding: %v", err)
	}
	stored, _ := s.mgr.Get("vrf1")
	if _, has := stored.Families["vpnv6"]; has {
		t.Errorf("UpdateBinding full replace must drop vpnv6 that is absent from the new binding; families=%+v", stored.Families)
	}
	rts := stored.Families["vpnv4"].RouteTargets
	if len(rts) != 1 || rts[0].RT != "65000:999" {
		t.Errorf("UpdateBinding must replace vpnv4 RTs with the new list; got %+v", rts)
	}
}

// UpdateBinding with a non-empty expected_version is rejected so a future
// optimistic-concurrency client does not silently no-op on this build.
func TestUpdateBinding_ExpectedVersionReserved(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	_, err := s.UpdateBinding(context.Background(), connect.NewRequest(&v1.UpdateBindingRequest{
		Binding:         &v1.VrfBgpBinding{VrfName: "vrf1", Rd: "65100:1"},
		ExpectedVersion: "v0",
	}))
	if err == nil || connectCode(t, err) != connect.CodeUnimplemented {
		t.Errorf("expected_version must return Unimplemented in P0, got %v", err)
	}
}

// BatchModifyRouteTargets runs ops in order and the result reflects all of
// them; a clean batch leaves the binding in the documented final state.
func TestBatchModifyRouteTargets_Sequential(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	_, err := s.BatchModifyRouteTargets(context.Background(), connect.NewRequest(&v1.BatchModifyRouteTargetsRequest{
		VrfName: "vrf1",
		Ops: []*v1.RouteTargetOp{
			{Kind: v1.RouteTargetOp_KIND_ADD, Family: "vpnv4", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:1", Direction: "import"}},
			{Kind: v1.RouteTargetOp_KIND_ADD, Family: "vpnv4", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:2", Direction: "both"}},
			{Kind: v1.RouteTargetOp_KIND_REMOVE, Family: "vpnv4", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:1"}},
		},
	}))
	if err != nil {
		t.Fatalf("BatchModifyRouteTargets: %v", err)
	}
	stored, _ := s.mgr.Get("vrf1")
	rts := stored.Families["vpnv4"].RouteTargets
	if len(rts) != 1 || rts[0].RT != "65000:2" || rts[0].Direction != vrfbgp.DirectionBoth {
		t.Errorf("batch result mismatch; rts=%+v", rts)
	}
}

// BatchModifyRouteTargets rolls back every op when any one fails: a partial
// commit would leave the binding in an inconsistent state the client cannot
// undo.
func TestBatchModifyRouteTargets_RollbackOnMidFailure(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{
		"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "import"}}},
	})
	_, err := s.BatchModifyRouteTargets(context.Background(), connect.NewRequest(&v1.BatchModifyRouteTargetsRequest{
		VrfName: "vrf1",
		Ops: []*v1.RouteTargetOp{
			{Kind: v1.RouteTargetOp_KIND_ADD, Family: "vpnv4", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:201", Direction: "import"}},
			{Kind: v1.RouteTargetOp_KIND_ADD, Family: "evpn", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:300", Direction: "import"}}, // family not declared
		},
	}))
	if err == nil {
		t.Fatalf("BatchModifyRouteTargets must fail when an op references an undeclared family")
	}
	stored, _ := s.mgr.Get("vrf1")
	rts := stored.Families["vpnv4"].RouteTargets
	if len(rts) != 1 || rts[0].RT != "65000:200" {
		t.Errorf("failed batch must roll back: vpnv4 must be unchanged; rts=%+v", rts)
	}
	if _, has := stored.Families["evpn"]; has {
		t.Errorf("failed batch must not leave evpn behind; families=%+v", stored.Families)
	}
}

// BatchModifyRouteTargets on an unknown vrf_name is NotFound per the error
// code table.
func TestBatchModifyRouteTargets_UnknownVRFIsNotFound(t *testing.T) {
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, nil, nil)
	_, err := s.BatchModifyRouteTargets(context.Background(), connect.NewRequest(&v1.BatchModifyRouteTargetsRequest{
		VrfName: "missing",
		Ops:     []*v1.RouteTargetOp{{Kind: v1.RouteTargetOp_KIND_ADD, Family: "vpnv4", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:1"}}},
	}))
	if err == nil || connectCode(t, err) != connect.CodeNotFound {
		t.Errorf("unknown vrf_name must be NotFound, got %v", err)
	}
}

// The RPC boundary must not panic on nil entries the JSON / proto wire can
// produce (a `{"families":{"vpnv4":null}}` payload, a nil element inside a
// repeated RT list, a nil op in BatchModifyRouteTargets, a nil cfg on
// AddFamily). protobuf-go's generated Get methods are nil-safe on the
// receiver and return zero values, so each path either treats the nil as
// an empty-but-valid entry or rejects it as InvalidArgument -- never
// dereferences and panics. Pin that contract here.
func TestVrfBgp_RPCNilEntriesDoNotPanic(t *testing.T) {
	// (1) families with a nil VrfBgpFamily value.
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, nil, nil)
	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName:  "vrf-nil-fam",
			Rd:       "65100:1",
			Families: map[string]*v1.VrfBgpFamily{"vpnv4": nil},
		}},
	})); err != nil {
		t.Fatalf("nil family value must not panic; VrfBgpBind err=%v", err)
	}
	// (2) nil element in a repeated RT list -- ValidateRouteTarget catches the
	//     empty rt the nil entry decodes to and surfaces InvalidArgument.
	s2 := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	if _, err := s2.AddFamily(context.Background(), connect.NewRequest(&v1.AddFamilyRequest{
		VrfName: "vrf1",
		Family:  "vpnv6",
		Config:  &v1.VrfBgpFamily{RouteTargets: []*v1.VrfBgpRouteTarget{nil}},
	})); err == nil || connectCode(t, err) != connect.CodeInvalidArgument {
		t.Errorf("nil RT element must be InvalidArgument, got %v", err)
	}
	// (3) nil op in BatchModifyRouteTargets -- GetKind returns KIND_UNSPECIFIED
	//     so the switch's default branch fires with "op.kind is required".
	if _, err := s2.BatchModifyRouteTargets(context.Background(), connect.NewRequest(&v1.BatchModifyRouteTargetsRequest{
		VrfName: "vrf1",
		Ops:     []*v1.RouteTargetOp{nil},
	})); err == nil {
		t.Error("nil op must surface an error, not panic and not no-op")
	}
	// (4) AddFamily with nil Config -- GetRouteTargets returns nil so the
	//     family is registered with an empty RT list (the existing API contract
	//     for "register a family without RTs").
	if _, err := s2.AddFamily(context.Background(), connect.NewRequest(&v1.AddFamilyRequest{
		VrfName: "vrf1",
		Family:  "evpn",
		Config:  nil,
	})); err != nil {
		t.Errorf("nil cfg must register an empty family without panic, got %v", err)
	}
}

// UpdateBinding on an unknown vrf_name must be NotFound, not a silent create.
// VrfBgpBind is the only verb that may register a new binding; an Update verb
// against a typo must surface as NotFound so the operator notices.
func TestUpdateBinding_UnknownVRFIsNotFound(t *testing.T) {
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, nil, nil)
	_, err := s.UpdateBinding(context.Background(), connect.NewRequest(&v1.UpdateBindingRequest{
		Binding: &v1.VrfBgpBinding{VrfName: "missing", Rd: "65100:1"},
	}))
	if err == nil || connectCode(t, err) != connect.CodeNotFound {
		t.Errorf("unknown vrf_name on UpdateBinding must be NotFound, got %v", err)
	}
}

// BatchModifyRouteTargets must preserve the per-op connect.Error code so a
// batch call returns the same code the single-call mutator would (NotFound
// when the family is undeclared rather than wrapping as InvalidArgument).
func TestBatchModifyRouteTargets_PreservesPerOpErrorCode(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	_, err := s.BatchModifyRouteTargets(context.Background(), connect.NewRequest(&v1.BatchModifyRouteTargetsRequest{
		VrfName: "vrf1",
		Ops: []*v1.RouteTargetOp{
			{Kind: v1.RouteTargetOp_KIND_ADD, Family: "evpn", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:1", Direction: "import"}},
		},
	}))
	if err == nil || connectCode(t, err) != connect.CodeNotFound {
		t.Errorf("undeclared family op must preserve NotFound from addRouteTarget, got %v", err)
	}
	// The outer NewError prepends the code once; the wrapper must not also
	// embed the inner *connect.Error's "code: " prefix or the operator sees
	// the code twice in the wire string.
	if msg := err.Error(); strings.Count(msg, "not_found:") != 1 {
		t.Errorf("error message must contain the code prefix exactly once, got %q", msg)
	}
}

// EmptyForFamily must treat a family declared with zero RTs as undeclared so
// `vbctl vrf-bgp family add --family mup_ipv4` (no --rt) cannot flip the
// global MUP default-allow off and drop every received MUP route.
func TestAddFamily_EmptyDoesNotFlipDefaultAllow(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	if _, err := s.AddFamily(context.Background(), connect.NewRequest(&v1.AddFamilyRequest{
		VrfName: "vrf1", Family: "mup_ipv4", Config: &v1.VrfBgpFamily{},
	})); err != nil {
		t.Fatalf("AddFamily: %v", err)
	}
	if !s.mgr.EmptyForFamily("mup_ipv4") {
		t.Errorf("a 0-RT family must not flip EmptyForFamily off; that would drop MUP across the box")
	}
}

// ListRouteTargets with direction=both is the operator's natural "show
// everything" filter and must include import-only and export-only RTs.
// Direction.Has(DirectionBoth) requires both bits set, so the handler
// translates a "both" filter into "no narrowing".
// direction=both selects only RTs whose direction has BOTH bits set, i.e.
// the strict bidirectional RTs. Empty direction is the "no filter" (show
// every RT) path; the import/export filters via bitmask containment include
// "both" RTs naturally.
func TestListRouteTargets_BothFilterIsStrict(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{
		"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{
			{Rt: "65000:1", Direction: "import"},
			{Rt: "65000:2", Direction: "export"},
			{Rt: "65000:3", Direction: "both"},
		}},
	})
	resp, err := s.ListRouteTargets(context.Background(), connect.NewRequest(&v1.ListRouteTargetsRequest{VrfName: "vrf1", Direction: "both"}))
	if err != nil {
		t.Fatalf("ListRouteTargets: %v", err)
	}
	if len(resp.Msg.Families) != 1 || len(resp.Msg.Families[0].GetRouteTargets()) != 1 {
		t.Fatalf("direction=both must return only RTs with both bits set; got %+v", resp.Msg.Families)
	}
	if got := resp.Msg.Families[0].GetRouteTargets()[0].GetRt(); got != "65000:3" {
		t.Errorf("direction=both must return only the bidirectional RT 65000:3; got %q", got)
	}
	// "everything" is the empty-direction filter.
	all, err := s.ListRouteTargets(context.Background(), connect.NewRequest(&v1.ListRouteTargetsRequest{VrfName: "vrf1"}))
	if err != nil {
		t.Fatalf("ListRouteTargets no filter: %v", err)
	}
	if len(all.Msg.Families) != 1 || len(all.Msg.Families[0].GetRouteTargets()) != 3 {
		t.Errorf("empty direction must return every RT; got %+v", all.Msg.Families)
	}
}

// AddRouteTarget rejects an RT whose format is neither ASN:value nor
// IPv4:value, so a CLI typo that slipped through the client-side parser is
// caught at the server boundary rather than stored as garbage.
func TestAddRouteTarget_RejectsMalformedRT(t *testing.T) {
	s := bindForRPC(t, "vrf1", map[string]*v1.VrfBgpFamily{"vpnv4": {}})
	_, err := s.AddRouteTarget(context.Background(), connect.NewRequest(&v1.AddRouteTargetRequest{
		VrfName:     "vrf1",
		Family:      "vpnv4",
		RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:200:imprt", Direction: "import"},
	}))
	if err == nil || connectCode(t, err) != connect.CodeInvalidArgument {
		t.Errorf("malformed RT must be InvalidArgument, got %v", err)
	}
}

// RemoveFamily("evpn") on a binding whose bd_id stays unchanged must Disable
// the prior EVPN bridge domain. Without this, EvpnCoordinator keeps the BD
// active and re-advertises RT2/RT3 even though the operator declared "no
// EVPN here anymore".
func TestRemoveFamily_EVPNDisablesBridgeDomain(t *testing.T) {
	hook := &fakeEvpnBridge{}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	coord := newEvpnCoordForTest(hook, mgr)
	s := NewVrfBgpServer(mgr, nil, coord, nil, nil)
	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName: "evi", Rd: "65100:100",
			Families: map[string]*v1.VrfBgpFamily{
				"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: "both"}}},
			},
		}},
	})); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if !hook.enabled[100] {
		t.Fatalf("precondition: bd_id 100 must be EVPN-enabled after bind; enabled=%v", hook.enabled)
	}
	if _, err := s.RemoveFamily(context.Background(), connect.NewRequest(&v1.RemoveFamilyRequest{
		VrfName: "evi", Family: "evpn",
	})); err != nil {
		t.Fatalf("RemoveFamily: %v", err)
	}
	if hook.enabled[100] {
		t.Errorf("RemoveFamily(evpn) must Disable bd_id 100 even when BDID is unchanged; enabled=%v", hook.enabled)
	}
}

// A per-RT mutation on a non-EVPN family (vpnv4 RT add) on a BDID-bound
// binding must NOT re-enable the bridge domain: the exporter gets every bind
// and finds nothing changed, so the FDB is not replayed on an unrelated edit
// (an O(N-MACs) RT2 storm).
func TestAddRouteTarget_OnVPNv4FamilyDoesNotReFireEVPN(t *testing.T) {
	hook := &fakeEvpnBridge{}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi-mixed": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	replays := 0
	coord := NewEvpnCoordinator(hook, testFacetResolver(mgr.VRF()), func(...int) error { replays++; return nil }, zap.NewNop())
	s := NewVrfBgpServer(mgr, nil, coord, nil, nil)
	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName: "evi-mixed", Rd: "65100:100",
			Families: map[string]*v1.VrfBgpFamily{
				"evpn":  {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: "both"}}},
				"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "both"}}},
			},
		}},
	})); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	priorEnable, priorApply := hook.enableCnt, hook.applyCnt
	if _, err := s.AddRouteTarget(context.Background(), connect.NewRequest(&v1.AddRouteTargetRequest{
		VrfName: "evi-mixed", Family: "vpnv4",
		RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:999", Direction: "export"},
	})); err != nil {
		t.Fatalf("AddRouteTarget: %v", err)
	}
	if hook.applyCnt != priorApply+1 {
		t.Errorf("the edit reached the exporter %d times, want once: it pushes again what failed", hook.applyCnt-priorApply)
	}
	if hook.enableCnt != priorEnable || replays != 1 {
		t.Errorf("vpnv4 RT add must NOT re-enable the bridge domain or replay its FDB; enableCnt %d -> %d, %d replays, want 1", priorEnable, hook.enableCnt, replays)
	}
}

// An RT add on the EVPN family itself MUST re-drive EnableBD so the
// re-export reflects the new RT2/RT3 RT set.
func TestAddRouteTarget_OnEVPNFamilyReFiresEVPN(t *testing.T) {
	hook := &fakeEvpnBridge{}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	coord := newEvpnCoordForTest(hook, mgr)
	s := NewVrfBgpServer(mgr, nil, coord, nil, nil)
	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName: "evi", Rd: "65100:100",
			Families: map[string]*v1.VrfBgpFamily{
				"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: "both"}}},
			},
		}},
	})); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	priorEnable := hook.enableCnt
	if _, err := s.AddRouteTarget(context.Background(), connect.NewRequest(&v1.AddRouteTargetRequest{
		VrfName: "evi", Family: "evpn",
		RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:101", Direction: "export"},
	})); err != nil {
		t.Fatalf("AddRouteTarget: %v", err)
	}
	if hook.enableCnt <= priorEnable {
		t.Errorf("evpn RT add must re-drive EnableBD so the export set updates; enableCnt %d -> %d", priorEnable, hook.enableCnt)
	}
}

// V6 regression: a binding on a facet-carrying VRF but without FamilyEVPN
// (e.g. operator forgot --rt evpn:...) would otherwise advertise RT3 with
// empty extended-community RTs, which no peer can import. commitBinding
// must skip Enable when FamilyEVPN is absent.
func TestVrfBgpBind_FacetWithoutEvpnFamilySkipsEnable(t *testing.T) {
	hook := &fakeEvpnBridge{}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi-no-evpn-rt": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	coord := newEvpnCoordForTest(hook, mgr)
	s := NewVrfBgpServer(mgr, nil, coord, nil, nil)
	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName: "evi-no-evpn-rt", Rd: "65100:100",
			// Only vpnv4 declared; FamilyEVPN never populated after Normalize.
			Families: map[string]*v1.VrfBgpFamily{
				"vpnv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:200", Direction: "both"}}},
			},
		}},
	})); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if hook.applyCnt != 0 || hook.enabled[100] {
		t.Errorf("bind on a facet-carrying VRF without FamilyEVPN must NOT call ApplyBD (would push empty-RT RT3); applyCnt=%d enabled=%v", hook.applyCnt, hook.enabled)
	}
}

// V7 regression: an update that only changes --max-prefixes on an EVPN
// binding reaches the exporter, which applies the new RT2 cap in place, but
// must NOT re-enable the bridge domain (and therefore replayFDB), so a cap
// tweak does not trigger an O(N MACs) RT2 origination storm.
func TestUpdateBinding_MaxPrefixesAloneSkipsEVPNReFire(t *testing.T) {
	hook := &fakeEvpnBridge{}
	mgr := newEvpnTestMgr(t, map[string]vrf.Bridge{
		"evi": {Name: "br100", BdID: 100, Ifindex: 5},
	})
	replays := 0
	coord := NewEvpnCoordinator(hook, testFacetResolver(mgr.VRF()), func(...int) error { replays++; return nil }, zap.NewNop())
	s := NewVrfBgpServer(mgr, nil, coord, nil, nil)
	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName: "evi", Rd: "65100:100",
			Families: map[string]*v1.VrfBgpFamily{
				"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: "both"}}},
			},
		}},
	})); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if replays != 1 {
		t.Fatalf("FDB replayed %d times by the first bind, want 1", replays)
	}
	priorEnable := hook.enableCnt
	if _, err := s.UpdateBinding(context.Background(), connect.NewRequest(&v1.UpdateBindingRequest{
		Binding: &v1.VrfBgpBinding{
			VrfName: "evi", Rd: "65100:100", MaxPrefixes: 5000,
			Families: map[string]*v1.VrfBgpFamily{
				"evpn": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:100", Direction: "both"}}},
			},
		},
	})); err != nil {
		t.Fatalf("UpdateBinding: %v", err)
	}
	if hook.enableCnt != priorEnable {
		t.Errorf("update changing only MaxPrefixes must NOT re-enable the BD; enableCnt %d -> %d", priorEnable, hook.enableCnt)
	}
	if replays != 1 {
		t.Errorf("update changing only MaxPrefixes replayed the FDB (%d replays, want 1)", replays)
	}
	if got := hook.bindings[100].MaxPrefixes; got != 5000 {
		t.Errorf("the exporter holds max_prefixes %d, want the updated 5000", got)
	}
}

// V9 regression: when exporter.AddVRF(updated) fails AND the rollback
// exporter.AddVRF(prev) also fails, commitBinding must NOT call
// mgr.Unbind(updated.VRFName) -- the manager was never touched, so prev is
// still authoritative. Unbinding it would silently delete the operator's
// prior binding from the only place it still lives.
func TestVrfBgpBind_DoubleAddVRFFailureKeepsManagerPrev(t *testing.T) {
	mgr := vrfbgp.NewManager()
	exp := &fakeVrfExporter{}
	s := NewVrfBgpServer(mgr, exp, nil, nil, nil)
	// Initial bind: prev lands in both manager and exporter.
	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{VrfName: "vrf1", Rd: "65100:200", DefaultLocator: "LOC1"}},
	})); err != nil {
		t.Fatalf("initial VrfBgpBind: %v", err)
	}
	// Re-bind: flip the exporter to fail every AddVRF (both updated and the
	// AddVRF(prev) rollback). commitBinding must keep prev in the manager.
	exp.addErr = errors.New("boom")
	resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{VrfName: "vrf1", Rd: "65100:999", DefaultLocator: "LOC1"}},
	}))
	if err != nil {
		t.Fatalf("re-bind VrfBgpBind: %v", err)
	}
	if len(resp.Msg.Errors) != 1 {
		t.Fatalf("double AddVRF failure must surface as a per-item error; errors=%v", resp.Msg.Errors)
	}
	got := mgr.List()
	if len(got) != 1 || got[0].RD != "65100:200" {
		t.Errorf("double AddVRF failure must NOT Unbind prev; manager should still hold RD 65100:200; got %+v", got)
	}
}

// The uplink-reconcile hook fires on a binding mutation that changes the
// binding's MUP import route targets — the only field that moves which VRF
// (and so which vrf_id) a received T2ST installs under. Edits that cannot
// change that (a plain bind, a max_prefixes change, an unchanged RT set) stay
// silent. Ingress AC membership lives on the VRF object, not the binding, so
// it never drives this hook (VrfService reconciles ingress separately).
func TestVrfBgpBind_DrivesMupUplinkReconcile(t *testing.T) {
	hook := &fakeMupSrc{}
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, hook, nil)

	mupFamily := func(rt string) map[string]*v1.VrfBgpFamily {
		return map[string]*v1.VrfBgpFamily{
			"mup_ipv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: rt, Direction: "import"}}},
		}
	}
	bind := func(b *v1.VrfBgpBinding) {
		t.Helper()
		resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
			Bindings: []*v1.VrfBgpBinding{b},
		}))
		if err != nil {
			t.Fatalf("VrfBgpBind: %v", err)
		}
		if len(resp.Msg.Errors) != 0 {
			t.Fatalf("VrfBgpBind errors: %v", resp.Msg.Errors)
		}
	}

	// A plain binding with no MUP RTs: silent.
	bind(&v1.VrfBgpBinding{VrfName: "plain", Rd: "65001:9"})
	if hook.uplinkRecycles != 0 {
		t.Fatalf("plain bind fired the uplink hook %d times, want 0", hook.uplinkRecycles)
	}

	// Declaring MUP import RTs: fires (a change from the empty set).
	bind(&v1.VrfBgpBinding{VrfName: "mup1", Rd: "65001:1", Families: mupFamily("100:1")})
	if hook.uplinkRecycles != 1 {
		t.Fatalf("MUP RT declaration fired %d times, want 1", hook.uplinkRecycles)
	}

	// An unrelated mutation (max_prefixes) on a binding with no MUP RTs: silent.
	bind(&v1.VrfBgpBinding{VrfName: "plain", Rd: "65001:9", MaxPrefixes: 7})
	if hook.uplinkRecycles != 1 {
		t.Fatalf("unrelated mutation fired %d times, want 1", hook.uplinkRecycles)
	}

	// Adding MUP import RTs to the plain binding re-scopes which binding a
	// T2ST matches: fires.
	bind(&v1.VrfBgpBinding{VrfName: "plain", Rd: "65001:9", MaxPrefixes: 7, Families: mupFamily("100:5")})
	if hook.uplinkRecycles != 2 {
		t.Fatalf("MUP import RT add fired %d times, want 2", hook.uplinkRecycles)
	}

	// Dropping the MUP RTs from mup1 re-scopes its matched sessions: fires.
	bind(&v1.VrfBgpBinding{VrfName: "mup1", Rd: "65001:1"})
	if hook.uplinkRecycles != 3 {
		t.Fatalf("MUP RT removal fired %d times, want 3", hook.uplinkRecycles)
	}

	// Re-binding plain with the SAME MUP RT (only max_prefixes differs): the
	// import RT set is unchanged, so no session can move: silent.
	bind(&v1.VrfBgpBinding{VrfName: "plain", Rd: "65001:9", MaxPrefixes: 9, Families: mupFamily("100:5")})
	if hook.uplinkRecycles != 3 {
		t.Fatalf("unchanged MUP RT set fired %d times, want 3", hook.uplinkRecycles)
	}
}

// Unbinding a binding that imported MUP RTs re-keys its sessions (the routes
// it matched may now match a different VRF or none); unbinding a plain binding
// is silent.
func TestVrfBgpUnbind_DrivesMupUplinkReconcile(t *testing.T) {
	hook := &fakeMupSrc{}
	s := NewVrfBgpServer(vrfbgp.NewManager(), nil, nil, hook, nil)
	bindReq := &v1.VrfBgpBindRequest{Bindings: []*v1.VrfBgpBinding{
		{VrfName: "mup1", Rd: "65001:1", Families: map[string]*v1.VrfBgpFamily{
			"mup_ipv4": {RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "100:1", Direction: "import"}}},
		}},
		{VrfName: "plain", Rd: "65001:9"},
	}}
	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(bindReq)); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	fired := hook.uplinkRecycles

	unbind := func(name string) {
		t.Helper()
		resp, err := s.VrfBgpUnbind(context.Background(), connect.NewRequest(&v1.VrfBgpUnbindRequest{
			VrfNames: []string{name},
		}))
		if err != nil {
			t.Fatalf("VrfBgpUnbind: %v", err)
		}
		if len(resp.Msg.Errors) != 0 {
			t.Fatalf("VrfBgpUnbind errors: %v", resp.Msg.Errors)
		}
	}

	// The MUP-importing binding goes away: fires once.
	unbind("mup1")
	if hook.uplinkRecycles != fired+1 {
		t.Fatalf("MUP-importing unbind fired %d times, want %d", hook.uplinkRecycles, fired+1)
	}

	// A plain unbind (no MUP RTs): silent.
	unbind("plain")
	if hook.uplinkRecycles != fired+1 {
		t.Fatalf("plain unbind fired %d times, want %d", hook.uplinkRecycles, fired+1)
	}
}

// A binding change that widens the EVPN import surface asks for the EVPN
// replay that rescues the routes received before, through the binding
// manager's import-filter hook alone: a new binding with an EVPN import RT,
// an import RT added, and a second VRF importing an RT another one imports
// already. An unchanged re-bind and an export-only change ask for nothing.
func TestVrfBgpBind_EVPNImportSurfaceAsksForAnEVPNReplay(t *testing.T) {
	s, got := vpnReplayRecorder(t)
	evpnReplays := func() int {
		n := 0
		for _, fams := range *got {
			if slices.Contains(fams, bgp.FamilyEVPN) {
				n++
			}
		}
		return n
	}
	step := func(what string, want int) {
		t.Helper()
		if n := evpnReplays(); n != want {
			t.Errorf("%s: EVPN replays = %d, want %d (%v)", what, n, want, *got)
		}
	}
	vpnTestBind(t, s, vpnTestBinding("evi", map[string]*v1.VrfBgpFamily{"evpn": vpnTestRT("65000:100", "import")}))
	step("binding with an EVPN import RT", 1)
	vpnTestBind(t, s, vpnTestBinding("evi", map[string]*v1.VrfBgpFamily{"evpn": vpnTestRT("65000:100", "import")}))
	step("unchanged re-bind", 1)
	if _, err := s.AddRouteTarget(context.Background(), connect.NewRequest(&v1.AddRouteTargetRequest{
		VrfName: "evi", Family: "evpn", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:101", Direction: "import"},
	})); err != nil {
		t.Fatalf("AddRouteTarget: %v", err)
	}
	step("import RT added", 2)
	vpnTestBind(t, s, vpnTestBinding("evi-b", map[string]*v1.VrfBgpFamily{"evpn": vpnTestRT("65000:100", "import")}))
	step("an RT another VRF imports already", 3)
	if _, err := s.AddRouteTarget(context.Background(), connect.NewRequest(&v1.AddRouteTargetRequest{
		VrfName: "evi", Family: "evpn", RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:102", Direction: "export"},
	})); err != nil {
		t.Fatalf("AddRouteTarget: %v", err)
	}
	step("export RT added", 3)
}

// fakeCplane counts ReconcileAdvertised calls and answers Forget with
// forgetErr; the rest of CplaneManager is inert. It stands in for the plugin
// manager so the binding-to-plugin re-derivation wiring can be asserted. With
// vrfMu set, it also counts the calls made while that lock was held.
type fakeCplane struct {
	reconciles int
	forgetErr  error
	vrfMu      *sync.Mutex
	underLock  int
}

func (f *fakeCplane) Register(context.Context, cplane.Registration) error { return nil }
func (f *fakeCplane) Unregister(context.Context, string) error            { return nil }
func (f *fakeCplane) List() []string                                      { return nil }
func (f *fakeCplane) Stats() []cplane.PluginStats                         { return nil }
func (f *fakeCplane) StatsFor(string) (cplane.PluginStats, bool)          { return cplane.PluginStats{}, false }
func (f *fakeCplane) Unrestored() []cplane.UnrestoredPlugin               { return nil }
func (f *fakeCplane) Forget(string) error                                 { return f.forgetErr }
func (f *fakeCplane) ReconcileLocator(context.Context, string)            {}
func (f *fakeCplane) ReconcileAdvertised(context.Context, ...string) {
	f.reconciles++
	if f.vrfMu == nil {
		return
	}
	if !f.vrfMu.TryLock() {
		f.underLock++
		return
	}
	f.vrfMu.Unlock()
}
func (f *fakeCplane) EndtVRFGrantLease() *sync.Mutex { return nil }

// A binding edit and an unbind both re-derive plugin advertisements, since a
// plugin route takes its RD, RTs and cap from the binding. Without this wiring
// the wire would keep carrying stale values until a plugin next redeclared.
func TestVrfBgpBindAndUnbindReconcilePluginAdvertisements(t *testing.T) {
	cp := &fakeCplane{}
	s := NewVrfBgpServer(vrfbgp.NewManager(), &fakeVrfExporter{}, nil, nil, nil)
	s.SetCplaneManager(cp)

	if _, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{
			{VrfName: "vrf1", Rd: "65100:200", ExportRts: []string{"65000:200"}, DefaultLocator: "LOC1", Redistribute: []string{"static"}},
		},
	})); err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if cp.reconciles < 1 {
		t.Fatalf("a binding edit did not reconcile plugin advertisements (reconciles=%d)", cp.reconciles)
	}

	afterBind := cp.reconciles
	if _, err := s.VrfBgpUnbind(context.Background(), connect.NewRequest(&v1.VrfBgpUnbindRequest{VrfNames: []string{"vrf1"}})); err != nil {
		t.Fatalf("VrfBgpUnbind: %v", err)
	}
	if cp.reconciles != afterBind+1 {
		t.Fatalf("an unbind batch reconciled %d times, want exactly one more than after bind (%d)", cp.reconciles-afterBind, afterBind)
	}

	// An unbind that removed nothing does not reconcile.
	afterUnbind := cp.reconciles
	if _, err := s.VrfBgpUnbind(context.Background(), connect.NewRequest(&v1.VrfBgpUnbindRequest{VrfNames: []string{"nonexistent"}})); err != nil {
		t.Fatalf("VrfBgpUnbind(nonexistent): %v", err)
	}
	if cp.reconciles != afterUnbind {
		t.Errorf("an unbind that removed nothing still reconciled (%d -> %d)", afterUnbind, cp.reconciles)
	}
}

// lockProbeMupFollower records the RDs it is asked to follow and how many
// of those calls came while vrfMu was held.
type lockProbeMupFollower struct {
	vrfMu     *sync.Mutex
	rds       []string
	underLock int
}

func (f *lockProbeMupFollower) FollowBindingRouteTargets(_ context.Context, rd string) {
	f.rds = append(f.rds, rd)
	if !f.vrfMu.TryLock() {
		f.underLock++
		return
	}
	f.vrfMu.Unlock()
}

// Re-deriving what the plugins advertise waits for each plugin's apply lock
// and for GoBGP, and so does re-advertising the MUP routes whose route
// targets follow a binding, so no binding RPC does either while holding the
// VRF lock, which every VRF, bridge, CNI and SID port check RPC takes. A
// batch of binds re-derives once, after the last of them.
func TestVrfBgpBindingEditsReconcilePluginsOutsideTheVrfLock(t *testing.T) {
	vrfMu := &sync.Mutex{}
	cp := &fakeCplane{vrfMu: vrfMu}
	mup := &lockProbeMupFollower{vrfMu: vrfMu}
	s := NewVrfBgpServer(vrfbgp.NewManager(), &fakeVrfExporter{}, nil, nil, vrfMu)
	s.SetCplaneManager(cp)
	s.SetMupRouteTargetFollowers(mup)
	ctx := context.Background()
	binding := func(name string) *v1.VrfBgpBinding {
		return &v1.VrfBgpBinding{
			VrfName: name, Rd: "65100:200", DefaultLocator: "LOC1",
			Families: map[string]*v1.VrfBgpFamily{"vpnv4": vpnTestRT("65000:200", "both")},
		}
	}
	rt := &v1.VrfBgpRouteTarget{Rt: "65000:201", Direction: "import"}
	// mup says whether the call changes what a MUP route following the
	// binding carries, so its RD is followed.
	calls := []struct {
		name string
		mup  bool
		call func() error
	}{
		{"VrfBgpBind", true, func() error {
			resp, err := s.VrfBgpBind(ctx, connect.NewRequest(&v1.VrfBgpBindRequest{
				Bindings: []*v1.VrfBgpBinding{binding("vrf1"), binding("vrf2")},
			}))
			if err == nil && len(resp.Msg.GetErrors()) != 0 {
				err = fmt.Errorf("%v", resp.Msg.GetErrors())
			}
			return err
		}},
		{"UpdateBinding", false, func() error {
			_, err := s.UpdateBinding(ctx, connect.NewRequest(&v1.UpdateBindingRequest{Binding: binding("vrf1")}))
			return err
		}},
		{"BatchModifyRouteTargets", false, func() error {
			_, err := s.BatchModifyRouteTargets(ctx, connect.NewRequest(&v1.BatchModifyRouteTargetsRequest{
				VrfName: "vrf1",
				Ops:     []*v1.RouteTargetOp{{Kind: v1.RouteTargetOp_KIND_ADD, Family: "vpnv4", RouteTarget: rt}},
			}))
			return err
		}},
		{"AddRouteTarget", false, func() error {
			_, err := s.AddRouteTarget(ctx, connect.NewRequest(&v1.AddRouteTargetRequest{
				VrfName: "vrf2", Family: "vpnv4", RouteTarget: rt,
			}))
			return err
		}},
		{"AddFamily", true, func() error {
			_, err := s.AddFamily(ctx, connect.NewRequest(&v1.AddFamilyRequest{
				VrfName: "vrf2", Family: "mup_ipv4", Config: vpnTestRT("65000:300", "export"),
			}))
			return err
		}},
		{"VrfBgpUnbind", true, func() error {
			_, err := s.VrfBgpUnbind(ctx, connect.NewRequest(&v1.VrfBgpUnbindRequest{VrfNames: []string{"vrf1", "vrf2"}}))
			return err
		}},
	}
	for _, c := range calls {
		before, followed := cp.reconciles, len(mup.rds)
		if err := c.call(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := cp.reconciles - before; got != 1 {
			t.Errorf("%s re-derived the plugin routes %d times, want 1", c.name, got)
		}
		if got := mup.rds[followed:]; c.mup != (len(got) > 0) || slices.ContainsFunc(got, func(rd string) bool { return rd != "65100:200" }) {
			t.Errorf("%s followed the MUP route targets of %v, want 65100:200: %v", c.name, got, c.mup)
		}
	}
	if cp.underLock != 0 {
		t.Errorf("%d of %d re-derivations ran while the VRF lock was held", cp.underLock, cp.reconciles)
	}
	if mup.underLock != 0 {
		t.Errorf("%d of %d MUP route target follows ran while the VRF lock was held", mup.underLock, len(mup.rds))
	}

	// An edit that commits nothing re-derives nothing.
	before := cp.reconciles
	if _, err := s.AddRouteTarget(ctx, connect.NewRequest(&v1.AddRouteTargetRequest{
		VrfName: "vrf1", Family: "vpnv4", RouteTarget: rt,
	})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("AddRouteTarget on an unbound VRF: %v, want NotFound", err)
	}
	if cp.reconciles != before {
		t.Errorf("a refused edit re-derived the plugin routes")
	}
}

// vpnReplayRecorder is a VrfBgpServer whose binding manager reports import
// filter changes through the daemon's hook, with the VPN replay requests
// recorded.
func vpnReplayRecorder(t *testing.T) (*VrfBgpServer, *[][]bgp.Family) {
	t.Helper()
	mgr := newEvpnTestMgr(t, nil)
	s := NewVrfBgpServer(mgr, nil, nil, nil, nil)
	var got [][]bgp.Family
	mgr.SetImportFilterHook(vpnImportFilterHook(func(families []bgp.Family) {
		families = slices.Clone(families)
		slices.Sort(families)
		got = append(got, families)
	}, zap.NewNop(), mgr))
	return s, &got
}

func vpnTestBinding(vrf string, families map[string]*v1.VrfBgpFamily) *v1.VrfBgpBinding {
	return &v1.VrfBgpBinding{VrfName: vrf, Rd: "65100:100", Families: families}
}

func vpnTestRT(value, direction string) *v1.VrfBgpFamily {
	return &v1.VrfBgpFamily{RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: value, Direction: direction}}}
}

func vpnTestBind(t *testing.T, s *VrfBgpServer, bs ...*v1.VrfBgpBinding) {
	t.Helper()
	resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{Bindings: bs}))
	if err != nil {
		t.Fatalf("VrfBgpBind: %v", err)
	}
	if len(resp.Msg.GetErrors()) != 0 {
		t.Fatalf("VrfBgpBind errors: %v", resp.Msg.GetErrors())
	}
}

func wantReplays(t *testing.T, what string, got [][]bgp.Family, want ...[]bgp.Family) {
	t.Helper()
	if !slices.EqualFunc(got, want, slices.Equal[[]bgp.Family]) {
		t.Errorf("%s: replays = %v, want %v", what, got, want)
	}
}

// A binding change that widens what the import-RT filter accepts requests a
// replay of exactly the families affected. A route received
// before a runtime binding exists is dropped by the filter and never
// re-delivered by the watch stream, so without the replay a VRF bound at
// runtime misses every route that arrived before it.
func TestVrfBgpBind_RequestsVpnReplayForWidenedFamilies(t *testing.T) {
	v4 := []bgp.Family{bgp.FamilyVPNv4}
	both := map[string]*v1.VrfBgpFamily{"vpnv4": vpnTestRT("65000:100", "both")}

	s, got := vpnReplayRecorder(t)
	vpnTestBind(t, s, vpnTestBinding("evi", both))
	wantReplays(t, "new binding importing vpnv4", *got, v4)
	vpnTestBind(t, s, vpnTestBinding("evi", both))
	wantReplays(t, "unchanged re-bind", *got, v4)
	if _, err := s.AddRouteTarget(context.Background(), connect.NewRequest(&v1.AddRouteTargetRequest{
		VrfName: "evi", Family: "vpnv4",
		RouteTarget: &v1.VrfBgpRouteTarget{Rt: "65000:101", Direction: "import"},
	})); err != nil {
		t.Fatalf("AddRouteTarget: %v", err)
	}
	wantReplays(t, "import RT add", *got, v4, v4)

	// An RT another VRF already imports places the routes carrying it in one
	// more VRF.
	vpnTestBind(t, s, vpnTestBinding("other", map[string]*v1.VrfBgpFamily{"vpnv4": vpnTestRT("65000:100", "import")}))
	wantReplays(t, "RT already imported elsewhere", *got, v4, v4, v4)

	// Export-only still ends the family's default-allow (any RT under the
	// family does), so routes installed under it have to be re-evaluated.
	s, got = vpnReplayRecorder(t)
	vpnTestBind(t, s, vpnTestBinding("evi", map[string]*v1.VrfBgpFamily{"vpnv4": vpnTestRT("65000:100", "export")}))
	wantReplays(t, "export-only bind", *got, v4)

	// vpnv6 only: vpnv4 is not rescanned.
	s, got = vpnReplayRecorder(t)
	vpnTestBind(t, s, vpnTestBinding("evi", map[string]*v1.VrfBgpFamily{"vpnv6": vpnTestRT("65000:100", "both")}))
	wantReplays(t, "vpnv6 bind", *got, []bgp.Family{bgp.FamilyVPNv6})

	// In a batch each binding that changes the filter requests its own
	// replay; the replayer merges the requests that arrive while one runs.
	s, got = vpnReplayRecorder(t)
	vpnTestBind(t, s,
		vpnTestBinding("evi", map[string]*v1.VrfBgpFamily{"vpnv4": vpnTestRT("65000:100", "both")}),
		vpnTestBinding("evi2", map[string]*v1.VrfBgpFamily{"vpnv6": vpnTestRT("65000:200", "both")}),
	)
	wantReplays(t, "batch", *got, []bgp.Family{bgp.FamilyVPNv4}, []bgp.Family{bgp.FamilyVPNv6})
}

// A binding change that narrows the filter requests a replay too, so routes no
// VRF imports any more leave the data plane: an import RT removed, a family
// removed, a binding updated to import less, or a binding deleted. Removing
// the last binding of a family restores its default-allow, which a replay
// applies to the routes already received.
func TestVrfBgpServer_RequestsVpnReplayWhenImportsShrink(t *testing.T) {
	ctx := context.Background()
	v4 := []bgp.Family{bgp.FamilyVPNv4}
	twoRTs := &v1.VrfBgpFamily{RouteTargets: []*v1.VrfBgpRouteTarget{
		{Rt: "65000:100", Direction: "both"},
		{Rt: "65000:101", Direction: "import"},
	}}
	setup := func(t *testing.T) (*VrfBgpServer, *[][]bgp.Family) {
		s, got := vpnReplayRecorder(t)
		vpnTestBind(t, s,
			vpnTestBinding("vrf-a", map[string]*v1.VrfBgpFamily{"vpnv4": twoRTs}),
			vpnTestBinding("vrf-b", map[string]*v1.VrfBgpFamily{"vpnv4": vpnTestRT("65000:200", "both")}),
		)
		*got = nil
		return s, got
	}
	unbind := func(t *testing.T, s *VrfBgpServer, names ...string) {
		t.Helper()
		if _, err := s.VrfBgpUnbind(ctx, connect.NewRequest(&v1.VrfBgpUnbindRequest{VrfNames: names})); err != nil {
			t.Fatalf("VrfBgpUnbind: %v", err)
		}
	}

	t.Run("RemoveRouteTarget", func(t *testing.T) {
		s, got := setup(t)
		if _, err := s.RemoveRouteTarget(ctx, connect.NewRequest(&v1.RemoveRouteTargetRequest{
			VrfName: "vrf-a", Family: "vpnv4", Rt: "65000:101",
		})); err != nil {
			t.Fatalf("RemoveRouteTarget: %v", err)
		}
		wantReplays(t, "import RT removed", *got, v4)
		// Dropping only the export bit leaves the import set as it was.
		if _, err := s.RemoveRouteTarget(ctx, connect.NewRequest(&v1.RemoveRouteTargetRequest{
			VrfName: "vrf-a", Family: "vpnv4", Rt: "65000:100", Direction: "export",
		})); err != nil {
			t.Fatalf("RemoveRouteTarget export: %v", err)
		}
		wantReplays(t, "export bit removed", *got, v4)
	})

	t.Run("RemoveFamily", func(t *testing.T) {
		s, got := setup(t)
		if _, err := s.RemoveFamily(ctx, connect.NewRequest(&v1.RemoveFamilyRequest{
			VrfName: "vrf-b", Family: "vpnv4",
		})); err != nil {
			t.Fatalf("RemoveFamily: %v", err)
		}
		wantReplays(t, "family removed", *got, v4)
	})

	t.Run("UpdateBinding", func(t *testing.T) {
		s, got := setup(t)
		if _, err := s.UpdateBinding(ctx, connect.NewRequest(&v1.UpdateBindingRequest{
			Binding: vpnTestBinding("vrf-a", map[string]*v1.VrfBgpFamily{"vpnv4": vpnTestRT("65000:100", "both")}),
		})); err != nil {
			t.Fatalf("UpdateBinding: %v", err)
		}
		wantReplays(t, "binding updated to import less", *got, v4)
	})

	t.Run("Unbind", func(t *testing.T) {
		s, got := setup(t)
		unbind(t, s, "vrf-b")
		wantReplays(t, "binding deleted", *got, v4)
		// The last binding goes and vpnv4 is default-allow again.
		unbind(t, s, "vrf-a")
		wantReplays(t, "last binding deleted", *got, v4, v4)
	})

	t.Run("UnbindBatch", func(t *testing.T) {
		s, got := setup(t)
		unbind(t, s, "vrf-a", "vrf-b", "missing")
		wantReplays(t, "batch unbind", *got, v4, v4)
	})
}

// vrfStateRecorder is a vrf.StateStore that keeps the last state written,
// or fails every write while err is set.
type vrfStateRecorder struct {
	last vrf.State
	err  error
}

func (r *vrfStateRecorder) StageVRFState(st vrf.State) func() error {
	if r.err != nil {
		return func() error { return r.err }
	}
	r.last = st
	return func() error { return nil }
}
func (r *vrfStateRecorder) Synced() func() error { return func() error { return nil } }

func (r *vrfStateRecorder) savedID(name string) (uint32, bool) {
	for _, v := range r.last.VRFs {
		if v.Name == name {
			return v.ID, true
		}
	}
	return 0, false
}

// idCheckingExporter checks, at AddVRF, that the binding names the VRF
// object by its vrf_id, and that VRFSaved says whether the id is on disk.
type idCheckingExporter struct {
	fakeVrfExporter
	t     *testing.T
	mgr   *vrfbgp.Manager
	saved *vrfStateRecorder
	ids   []uint32
}

func (e *idCheckingExporter) AddVRF(b vrfbgp.Binding) error {
	v, ok := e.mgr.VRF().Get(b.VRFName)
	if !ok || v.ID == 0 || b.VRFID != v.ID {
		e.t.Errorf("AddVRF(%q) with vrf_id %d; the VRF object is %+v (exists %v)", b.VRFName, b.VRFID, v, ok)
	}
	if id, ok := e.saved.savedID(b.VRFName); b.VRFSaved != (ok && id == b.VRFID) {
		e.t.Errorf("AddVRF(%q): VRFSaved %v, on disk: vrf_id %d (%v)", b.VRFName, b.VRFSaved, id, ok)
	}
	e.ids = append(e.ids, b.VRFID)
	return e.fakeVrfExporter.AddVRF(b)
}

// The first bind of a VRF that has no VRF object yet makes and saves the
// object before the exporter installs the binding's SIDs, which name it by
// its vrf_id; binding again keeps the id; a VRF made again under the same
// name gets another.
func TestVrfBgpBind_ExporterGetsTheSavedVRFObject(t *testing.T) {
	mgr := vrfbgp.NewManager()
	saved := &vrfStateRecorder{}
	mgr.VRF().SetStore(saved)
	exp := &idCheckingExporter{t: t, mgr: mgr, saved: saved}
	s := NewVrfBgpServer(mgr, exp, nil, nil, nil)
	bind := func() {
		t.Helper()
		resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
			Bindings: []*v1.VrfBgpBinding{
				{VrfName: "fresh", Rd: "65100:200", ExportRts: []string{"65000:200"}, DefaultLocator: "LOC1", Redistribute: []string{"static"}},
			},
		}))
		if err != nil || len(resp.Msg.Bound) != 1 {
			t.Fatalf("VrfBgpBind: %v %+v", err, resp)
		}
	}
	unbind := func() {
		t.Helper()
		if _, err := s.VrfBgpUnbind(context.Background(), connect.NewRequest(&v1.VrfBgpUnbindRequest{VrfNames: []string{"fresh"}})); err != nil {
			t.Fatalf("VrfBgpUnbind: %v", err)
		}
	}
	bind()
	unbind()
	bind()
	unbind()
	mgr.VRF().Delete("fresh")
	bind()
	if len(exp.ids) != 3 || exp.ids[0] != exp.ids[1] || exp.ids[2] == exp.ids[0] {
		t.Errorf("vrf_ids at AddVRF = %v, want the same id twice, then another", exp.ids)
	}
}

// A VRF state that cannot be written does not fail the change of a binding
// the config declares (which writes no binding): the exporter installs the
// SIDs for an id that is not on disk (VRFSaved false, so their identity is
// Unknown).
func TestVrfBgpBind_UnsavedVRFIsNotRefused(t *testing.T) {
	mgr := vrfbgp.NewManager()
	saved := &vrfStateRecorder{err: errors.New("disk full")}
	mgr.VRF().SetStore(saved)
	mgr.SetConfigDeclared([]string{"fresh"})
	exp := &idCheckingExporter{t: t, mgr: mgr, saved: saved}
	s := NewVrfBgpServer(mgr, exp, nil, nil, nil)
	resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{
			{VrfName: "fresh", Rd: "65100:200", ExportRts: []string{"65000:200"}, DefaultLocator: "LOC1", Redistribute: []string{"static"}},
		},
	}))
	if err != nil || len(resp.Msg.Bound) != 1 {
		t.Fatalf("VrfBgpBind with an unwritable VRF state: %v %+v", err, resp)
	}
	if b := exp.enabled["fresh"]; b.VRFID == 0 || b.VRFSaved {
		t.Errorf("exporter got %+v, want the object's id, not saved", b)
	}
}

// A binding named "global" (the global VRF, vrf_id 0) gets the same identity
// when the runtime bind hands it to the exporter, from Get and List, and from
// the binding registry after a restart: one function stamps VRFSaved.
func TestVrfBgpBind_GlobalBindingKeepsItsIdentity(t *testing.T) {
	mgr := vrfbgp.NewManager()
	mgr.VRF().SetStore(&vrfStateRecorder{})
	exp := &fakeVrfExporter{}
	s := NewVrfBgpServer(mgr, exp, nil, nil, nil)
	resp, err := s.VrfBgpBind(context.Background(), connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{
			{VrfName: "global", Rd: "65100:1", ExportRts: []string{"65000:1"}, DefaultLocator: "LOC1", Redistribute: []string{"static"}},
		},
	}))
	if err != nil || len(resp.Msg.Bound) != 1 {
		t.Fatalf("VrfBgpBind global: %v %+v", err, resp)
	}
	identity := func(b vrfbgp.Binding) sidhold.Identity {
		return sidhold.VRF(sidhold.VRFRef{Name: b.VRFName, ID: b.VRFID, Saved: b.VRFSaved}, 8)
	}
	want := sidhold.VRF(sidhold.VRFRef{Name: "global", ID: 0, Saved: true}, 8)
	got, _ := mgr.Get("global")
	if id := identity(exp.enabled["global"]); id != want {
		t.Errorf("exporter got %q, want %q", id, want)
	}
	if id, l := identity(got), mgr.List(); id != want || len(l) != 1 || identity(l[0]) != want {
		t.Errorf("Get %q, List %+v, want %q", id, l, want)
	}
	restarted := vrfbgp.NewManager()
	if err := restarted.Restore(mgr.List()); err != nil {
		t.Fatal(err)
	}
	if l := restarted.List(); len(l) != 1 || identity(l[0]) != want {
		t.Errorf("after a restart: %+v, want %q", l, want)
	}
}

func TestEnableOrWarnReplaysNewBridgesTogether(t *testing.T) {
	facets := map[string]vrf.Bridge{
		"first":   {BdID: 100, Ifindex: 5},
		"refused": {BdID: 200, Ifindex: 6},
		"last":    {BdID: 300, Ifindex: 7},
	}
	var calls [][]int
	c := NewEvpnCoordinator(&fakeEvpnBridge{refuse: refuseLocator("missing")},
		func(name string) (vrf.Bridge, bool) { br, ok := facets[name]; return br, ok },
		func(ids ...int) error { calls = append(calls, ids); return nil }, zap.NewNop())
	bindings := []vrfbgp.Binding{
		{VRFName: "first"}, {VRFName: "refused", DefaultLocator: "missing"},
		{VRFName: "no-bridge"}, {VRFName: "last"},
	}
	c.EnableOrWarn(bindings...)
	c.EnableOrWarn(bindings...)
	if len(calls) != 1 || !slices.Equal(calls[0], []int{5, 7}) {
		t.Fatalf("replays %v, want one replay of newly enabled bridges 5 and 7", calls)
	}
}
