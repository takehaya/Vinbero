package main

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// hookMaps records the hooks wireClaimedExport sets, as MapOperations would
// run them.
type hookMaps struct {
	onChange      func(uint32)
	preUnregister func(uint32) error
}

func (h *hookMaps) SetEndpointSlotHooks(onChange func(uint32), preUnregister func(uint32) error) {
	h.onChange, h.preUnregister = onChange, preUnregister
}

// slotSIDSource serves one plugin SID for one VRF, from one endpoint slot,
// while the slot holds a program.
type slotSIDSource struct {
	mu        sync.Mutex
	sid       netip.Addr
	slot      uint32
	vrf       string
	slotReady bool
}

func (s *slotSIDSource) setSlotReady(ready bool) {
	s.mu.Lock()
	s.slotReady = ready
	s.mu.Unlock()
}

// readyDuring reports the slot ready only while fn runs, so whatever the
// exporter advertises meanwhile is the doing of fn and not of a retry tick
// that happens to run before or after it.
func (s *slotSIDSource) readyDuring(fn func()) {
	s.setSlotReady(true)
	fn()
	s.setSlotReady(false)
}

func (s *slotSIDSource) ResolveClaimedVRFSID(vrfName string, _ uint16) (netip.Addr, bgp.SIDStructure, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if vrfName != s.vrf || !s.slotReady {
		return netip.Addr{}, bgp.SIDStructure{}, false
	}
	return s.sid, bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}, true
}

func (s *slotSIDSource) DecapVRFsForSlot(slot uint32) []string {
	if slot == s.slot {
		return []string{s.vrf}
	}
	return nil
}

type routeLog struct {
	mu   sync.Mutex
	live map[bgp.RouteKey]bgp.VPNRoute
	// failWithdraw names the prefixes whose withdrawal fails.
	failWithdraw map[string]bool
}

func (r *routeLog) Advertise(_ context.Context, vr bgp.VPNRoute) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.live[vr.Key()] = vr
	return nil
}

func (r *routeLog) AdvertiseUnicast(context.Context, bgp.UnicastRoute) error { return nil }

func (r *routeLog) Withdraw(_ context.Context, key bgp.RouteKey) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.failWithdraw[key.Prefix] {
		return errors.New("session busy")
	}
	delete(r.live, key)
	return nil
}

func (r *routeLog) setFailWithdraw(prefixes ...string) {
	r.mu.Lock()
	r.failWithdraw = make(map[string]bool, len(prefixes))
	for _, p := range prefixes {
		r.failWithdraw[p] = true
	}
	r.mu.Unlock()
}

func (r *routeLog) prefixes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.live))
	for k := range r.live {
		out = append(out, k.Prefix)
	}
	slices.Sort(out)
	return out
}

type noSIDOps struct{}

func (noSIDOps) CreateSidFunctionAs(string, *bpf.SidFunctionEntry, *bpf.SidAuxEntry, bpf.OwnerTag, sidhold.Identity) error {
	return errors.New("a claimed-behavior VRF mints no SID")
}
func (noSIDOps) DeleteSidFunction(string, bpf.OwnerTag) error { return nil }

type oneVRF struct{ ifindex, table uint32 }

func (v oneVRF) Resolve(string) (uint32, uint32, error) { return v.ifindex, v.table, nil }

// The hooks wireClaimedExport puts on the endpoint PROG_ARRAY follow the
// program behind a plugin SID. UnregisterPlugin answers "not ready" for the
// slot before it runs the pre-unregister hook, which then withdraws the
// VRF's routes while the program still forwards, or refuses the removal when
// a withdrawal fails. The change hook that UnregisterPlugin runs after a
// refused removal advertises again what was withdrawn before the failure.
func TestWireClaimedExportFollowsEndpointSlot(t *testing.T) {
	const table, slot = 100, 32
	const p1, p2 = "10.100.16.5/32", "10.100.16.6/32"
	routes := &routeLog{live: make(map[bgp.RouteKey]bgp.VPNRoute)}
	exp := export.New(routes, noSIDOps{}, locator.NewManager(), vrfbgp.NewManager(), oneVRF{ifindex: 7, table: table},
		"2001:db8::1", export.UnderlayConfig{}, zap.NewNop())
	t.Cleanup(exp.Stop)
	src := &slotSIDSource{sid: netip.MustParseAddr("fd00:1:0:1::"), slot: slot, vrf: "tenant-a"}
	maps := &hookMaps{}
	wireClaimedExport(maps, src, exp)
	if maps.onChange == nil || maps.preUnregister == nil {
		t.Fatal("wireClaimedExport left a hook unset")
	}

	binding := vrfbgp.Binding{VRFName: "tenant-a", RD: "65000:100", ExportRTs: []string{"65000:100"}, EndpointBehavior: 0x8001}
	if _, err := exp.EnableVRF(binding); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	exp.OnRoute(table, netip.MustParsePrefix(p1), true)
	exp.OnRoute(table, netip.MustParsePrefix(p2), true)
	if got := routes.prefixes(); len(got) != 0 {
		t.Fatalf("advertised %v before the slot held a program", got)
	}

	src.setSlotReady(true)
	maps.onChange(slot)
	if got := routes.prefixes(); !slices.Equal(got, []string{p1, p2}) {
		t.Fatalf("advertised %v after the program was loaded, want both prefixes", got)
	}

	// A removal whose second withdrawal fails is refused; the first route
	// is already gone at that point.
	src.setSlotReady(false)
	routes.setFailWithdraw(p2)
	if err := maps.preUnregister(slot); err == nil {
		t.Fatal("the pre-unregister hook allowed the removal although a withdrawal failed")
	}
	if got := routes.prefixes(); !slices.Equal(got, []string{p2}) {
		t.Fatalf("advertised %v right after the refused removal, want only %s", got, p2)
	}
	// UnregisterPlugin keeps the program and runs the change hook: both
	// routes are advertised again, with no route event. First let the
	// pending withdrawal finish with the slot still empty: that clears the
	// exporter's retry, so the change hook is the only thing left that can
	// advertise.
	routes.setFailWithdraw()
	if err := exp.ReconcileClaimedVRFsFor("tenant-a", nil); err != nil {
		t.Fatalf("finish the withdrawal: %v", err)
	}
	if got := routes.prefixes(); len(got) != 0 {
		t.Fatalf("advertised %v once the withdrawal finished, want none", got)
	}
	src.readyDuring(func() { maps.onChange(slot) })
	if got := routes.prefixes(); !slices.Equal(got, []string{p1, p2}) {
		t.Fatalf("advertised %v after the refused removal was rolled back, want both prefixes", got)
	}
	src.setSlotReady(true)

	// A removal whose withdrawals go through withdraws everything first.
	src.setSlotReady(false)
	if err := maps.preUnregister(slot); err != nil {
		t.Fatalf("pre-unregister hook: %v", err)
	}
	if got := routes.prefixes(); len(got) != 0 {
		t.Fatalf("%v still advertised when the program may go", got)
	}

	unwireClaimedExport(maps)
	if maps.onChange != nil || maps.preUnregister != nil {
		t.Fatal("unwireClaimedExport left a hook set")
	}
}
