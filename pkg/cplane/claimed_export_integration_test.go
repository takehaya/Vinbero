package cplane

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

type integrationAdvertiser struct {
	mu           sync.Mutex
	advertised   []bgp.VPNRoute
	withdrawn    []bgp.RouteKey
	failWithdraw bool
}

func (a *integrationAdvertiser) Advertise(_ context.Context, r bgp.VPNRoute) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.advertised = append(a.advertised, r)
	return nil
}

func (a *integrationAdvertiser) AdvertiseUnicast(_ context.Context, _ bgp.UnicastRoute) error {
	return nil
}

func (a *integrationAdvertiser) Withdraw(_ context.Context, key bgp.RouteKey) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failWithdraw {
		return errors.New("transient withdraw failure")
	}
	a.withdrawn = append(a.withdrawn, key)
	return nil
}

func (a *integrationAdvertiser) counts() (int, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.advertised), len(a.withdrawn)
}

func (a *integrationAdvertiser) lastAdvertised() bgp.VPNRoute {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.advertised[len(a.advertised)-1]
}

type staticIntegrationVRFResolver struct {
	ifindex uint32
	table   uint32
}

func (r staticIntegrationVRFResolver) Resolve(string) (uint32, uint32, error) {
	return r.ifindex, r.table, nil
}

type noopExportSIDOps struct{}

func (noopExportSIDOps) CreateSidFunctionAs(string, *bpf.SidFunctionEntry, *bpf.SidAuxEntry, bpf.OwnerTag, sidhold.Identity) error {
	return nil
}

func (noopExportSIDOps) DeleteSidFunction(string, bpf.OwnerTag) error {
	return nil
}

// TestClaimedVRFExportIntegrationWithManager exercises the full wiring across
// vrfbgp.Manager, demux.ClaimRegistry, cplane.Manager (LocalSID lifecycle +
// OnClaimedSIDChange), and export.Exporter: fail-closed before plugin SID
// publication and while its endpoint slot has no program, origination with
// the claimed behavior, the plugin's SID and its SID structure once both are
// ready, keeping the BPF dispatch entry live if BGP withdrawal fails
// transiently on plugin unregister, and clean teardown once withdrawal
// recovers.
func TestClaimedVRFExportIntegrationWithManager(t *testing.T) {
	ctx := context.Background()
	sids, grants := newFakeSIDOps(), newFakeGrantOps()
	sids.grants = grants
	adv := &integrationAdvertiser{}

	locMgr := locator.NewManager()
	if err := locMgr.Add(&locator.Locator{
		Name: "main", Prefix: netip.MustParsePrefix("fd00:1::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("register locator: %v", err)
	}

	vrfMgr := vrfbgp.NewManager()
	binding := vrfbgp.Binding{
		VRFName:          testVRF,
		RD:               "65000:100",
		DefaultLocator:   "main",
		Redistribute:     []string{"static"},
		EndpointBehavior: 0x8001,
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
		},
	}
	if err := vrfMgr.Bind(binding); err != nil {
		t.Fatalf("bind: %v", err)
	}

	const tableID = 100
	exp := export.New(adv, noopExportSIDOps{}, locMgr, vrfMgr, staticIntegrationVRFResolver{ifindex: 7, table: tableID}, "2001:db8::1", export.UnderlayConfig{}, zap.NewNop())

	slotReady := false
	var slotReadyMu sync.RWMutex
	mgr, err := NewManager(exampleManagerConfig(ManagerConfig{
		Source: newFakeSource(), Claims: demux.NewClaimRegistry(nil), Headend: newFakeHeadendOps(),
		Locators: locMgr, SIDFunctions: sids, EndtVRFGrants: grants,
		ResolveVRF:         byIfindex(func(string) (uint32, error) { return 7, nil }),
		EncapSource:        testEncapSource,
		LocatorInfo:        testLocators(),
		VRFBindings:        testBindings(),
		OnClaimedSIDChange: exp.ReconcileClaimedVRFsFor,
		EndpointSlotReady: func(slot uint32) bool {
			slotReadyMu.RLock()
			defer slotReadyMu.RUnlock()
			return slot == 32 && slotReady
		},
	}))
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	defer mgr.Close(ctx)
	exp.SetClaimedSIDResolver(mgr)

	if _, err := exp.EnableVRF(binding); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}

	// Route arrives before plugin registration: must fail closed (nothing advertised).
	exp.OnRoute(tableID, netip.MustParsePrefix("10.100.16.5/32"), true)
	if nAdv, _ := adv.counts(); nAdv != 0 {
		t.Fatalf("advertised %d routes before plugin SID existed, want 0", nAdv)
	}

	// Register plugin claiming 0x8001 and allocating a DecapVRF LocalSID for testVRF.
	caps, err := wasm.ParseCapabilities([]string{string(wasm.CapLocalSID)})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ParseScope(ScopeSpec{Locators: []string{"main"}, VRFs: []string{testVRF}, EndpointSlots: []uint32{32}})
	if err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`{"schema_version":1,"routing":{"decap_vrf":%q}}`, testVRF)
	if err := mgr.Register(ctx, exampleRegistration(Registration{
		Name: "custom-behavior", Module: examplePlugin(t), Config: []byte(cfg),
		Behaviors: []uint16{0x8001}, Capabilities: caps, Scope: scope,
	})); err != nil {
		t.Fatalf("register: %v", err)
	}
	waitDelivered(t, mgr, "custom-behavior")

	// The SID is installed, but its endpoint slot has no program yet.
	if _, _, ok := mgr.ResolveClaimedVRFSID(testVRF, 0x8001); ok {
		t.Fatal("plugin SID resolved while its endpoint slot had no program")
	}
	if nAdv, _ := adv.counts(); nAdv != 0 {
		t.Fatalf("advertised %d routes before the endpoint slot was ready, want 0", nAdv)
	}
	// The program is loaded: the daemon's slot hook reconciles the VRFs whose
	// SIDs dispatch to the slot.
	slotReadyMu.Lock()
	slotReady = true
	slotReadyMu.Unlock()
	for _, vrfName := range mgr.DecapVRFsForSlot(32) {
		if err := exp.ReconcileClaimedVRFsFor(vrfName, nil); err != nil {
			t.Fatalf("reconcile %s after the slot became ready: %v", vrfName, err)
		}
	}

	sid, structure, ok := mgr.ResolveClaimedVRFSID(testVRF, 0x8001)
	if !ok {
		t.Fatal("plugin SID did not resolve after registration")
	}
	if want := (bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}); structure != want {
		t.Fatalf("plugin SID structure = %+v, want the locator's %+v", structure, want)
	}
	if nAdv, _ := adv.counts(); nAdv != 1 {
		t.Fatalf("advertised %d routes after plugin SID appeared, want 1", nAdv)
	}
	gotRoute := adv.lastAdvertised()
	if gotRoute.Prefix != "10.100.16.5/32" || gotRoute.SRv6SID != sid.String() || gotRoute.EndpointBehavior != 0x8001 ||
		gotRoute.SIDStructure != structure {
		t.Fatalf("unexpected advertised route: %+v (want sid=%s behavior=0x8001 structure=%+v)", gotRoute, sid, structure)
	}

	// Upgrading the plugin to drop 0x8001 while BGP withdrawal fails must fail
	// the upgrade and roll back the 0x8001 claim, keeping the SID and claim live.
	adv.mu.Lock()
	adv.failWithdraw = true
	adv.mu.Unlock()
	if err := mgr.Register(ctx, exampleRegistration(Registration{
		Name: "custom-behavior", Module: examplePlugin(t), Config: []byte(cfg),
		Behaviors: []uint16{0x8002}, Capabilities: caps, Scope: scope,
	})); err == nil {
		t.Fatal("upgrade dropping 0x8001 succeeded despite transient BGP withdrawal failure")
	}
	if gotSID, _, ok := mgr.ResolveClaimedVRFSID(testVRF, 0x8001); !ok || gotSID != sid {
		t.Fatalf("0x8001 claim was lost after failed upgrade rollback: (%s, %v)", gotSID, ok)
	}

	// Transient BGP withdraw failure on unregister must keep the BPF dispatch entry live.
	if err := mgr.Unregister(ctx, "custom-behavior"); err == nil {
		t.Fatal("Unregister succeeded despite transient BGP withdrawal failure")
	}
	if _, installed := sids.entryFor(sid.String() + "/128"); !installed {
		t.Fatal("BPF dispatch entry was deleted while BGP route withdrawal failed")
	}

	// Once BGP withdrawal recovers, retrying Unregister withdraws the route and deletes the SID.
	adv.mu.Lock()
	adv.failWithdraw = false
	adv.mu.Unlock()
	if err := mgr.Unregister(ctx, "custom-behavior"); err != nil {
		t.Fatalf("retry Unregister: %v", err)
	}
	if _, nWd := adv.counts(); nWd != 1 {
		t.Fatalf("withdrawn %d routes on retry unregister, want 1", nWd)
	}
	if sids.count() != 0 {
		t.Fatalf("%d BPF dispatch entries left after successful unregister", sids.count())
	}
}
