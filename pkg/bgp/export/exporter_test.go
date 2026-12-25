package export

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// fakeAdvertiser records advertise / withdraw calls so a test can assert what
// the exporter pushed without a live BGP session.
type fakeAdvertiser struct {
	mu         sync.Mutex
	advertised []bgp.VPNRoute
	unicast    []bgp.UnicastRoute
	withdrawn  []bgp.RouteKey
	advErr     error
	attempts   int // Advertise calls, refused ones included
}

func (f *fakeAdvertiser) attempted() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.attempts
}

func (f *fakeAdvertiser) setAdvErr(err error) {
	f.mu.Lock()
	f.advErr = err
	f.mu.Unlock()
}

func (f *fakeAdvertiser) advertisedRoutes() []bgp.VPNRoute {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.advertised)
}

func (f *fakeAdvertiser) withdrawnKeys() []bgp.RouteKey {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.withdrawn)
}

func (f *fakeAdvertiser) Advertise(_ context.Context, r bgp.VPNRoute) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.attempts++
	if f.advErr != nil {
		return f.advErr
	}
	f.advertised = append(f.advertised, r)
	return nil
}

func (f *fakeAdvertiser) AdvertiseUnicast(_ context.Context, r bgp.UnicastRoute) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.advErr != nil {
		return f.advErr
	}
	f.unicast = append(f.unicast, r)
	return nil
}

func (f *fakeAdvertiser) Withdraw(_ context.Context, key bgp.RouteKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.withdrawn = append(f.withdrawn, key)
	return nil
}

// sidCreate captures one CreateSidFunction call's identity (the trigger
// prefix and the endpoint behavior).
type sidCreate struct {
	prefix string
	action uint8
	id     sidhold.Identity
}

type fakeSidOps struct {
	created    []sidCreate
	deleted    []string
	failOnCall int   // 0 = never; N = fail the Nth CreateSidFunction call
	deleteErr  error // when set, DeleteSidFunction fails (e.g. to test rollback)
	calls      int
}

func (f *fakeSidOps) CreateSidFunctionAs(triggerPrefix string, entry *bpf.SidFunctionEntry, _ *bpf.SidAuxEntry, _ bpf.OwnerTag, id sidhold.Identity) error {
	f.calls++
	if f.failOnCall != 0 && f.calls == f.failOnCall {
		return errors.New("create failed")
	}
	f.created = append(f.created, sidCreate{prefix: triggerPrefix, action: entry.Action, id: id})
	return nil
}

func (f *fakeSidOps) DeleteSidFunction(triggerPrefix string, _ bpf.OwnerTag) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	f.deleted = append(f.deleted, triggerPrefix)
	return nil
}

type fakeResolver struct {
	ifindex uint32
	table   uint32
	err     error
}

func (f fakeResolver) Resolve(_ string) (uint32, uint32, error) {
	return f.ifindex, f.table, f.err
}

const testTable = 100

func newTestExporter(t *testing.T) (*Exporter, *fakeAdvertiser, *fakeSidOps) {
	t.Helper()
	return newTestExporterLogger(t, zap.NewNop())
}

func newTestExporterLogger(t *testing.T, logger *zap.Logger) (*Exporter, *fakeAdvertiser, *fakeSidOps) {
	t.Helper()
	locs := locator.NewManager()
	if err := locs.Add(&locator.Locator{
		Name:              "LOC1",
		Prefix:            netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		ArgumentLen:       64,
		Behavior:          locator.BehaviorClassic,
		FunctionAutoStart: 0x10,
		FunctionAutoEnd:   0xfffe,
	}); err != nil {
		t.Fatalf("add locator: %v", err)
	}
	adv := &fakeAdvertiser{}
	sid := &fakeSidOps{}
	e := New(adv, sid, locs, vrfbgp.NewManager(), fakeResolver{ifindex: 10, table: testTable}, "2001:db8:ff::1", UnderlayConfig{}, logger)
	return e, adv, sid
}

func testBinding() vrfbgp.Binding {
	return vrfbgp.Binding{
		VRFName:        "vrf1",
		VRFID:          3,
		VRFSaved:       true,
		RD:             "65000:100",
		ExportRTs:      []string{"65000:100"},
		DefaultLocator: "LOC1",
	}
}

// sidForAction returns the trigger prefix the exporter installed for the given
// endpoint behavior, so a test can correlate an advertised SID back to its
// sid_function_map entry.
func sidForAction(created []sidCreate, action uint8) (string, bool) {
	for _, c := range created {
		if c.action == action {
			return c.prefix, true
		}
	}
	return "", false
}

func TestEnableVRFInstallsBothEndpointSIDs(t *testing.T) {
	e, _, sid := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if len(sid.created) != 2 {
		t.Fatalf("want 2 endpoint SIDs installed, got %d: %+v", len(sid.created), sid.created)
	}
	if _, ok := sidForAction(sid.created, endpointActionDT4); !ok {
		t.Errorf("no End.DT4 SID installed: %+v", sid.created)
	}
	if _, ok := sidForAction(sid.created, endpointActionDT6); !ok {
		t.Errorf("no End.DT6 SID installed: %+v", sid.created)
	}
}

func TestEnableVRFRejectsMissingRDOrLocator(t *testing.T) {
	e, _, _ := newTestExporter(t)
	noRD := testBinding()
	noRD.RD = ""
	if _, err := e.EnableVRF(noRD); err == nil {
		t.Error("EnableVRF without RD should fail")
	}
	noLoc := testBinding()
	noLoc.DefaultLocator = ""
	if _, err := e.EnableVRF(noLoc); err == nil {
		t.Error("EnableVRF without default_locator should fail")
	}
}

func TestEnableVRFRejectsDuplicate(t *testing.T) {
	e, _, _ := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("first EnableVRF: %v", err)
	}
	if _, err := e.EnableVRF(testBinding()); err == nil {
		t.Error("second EnableVRF for the same VRF should fail")
	}
}

func TestEnableVRFRollsBackDT4WhenDT6Fails(t *testing.T) {
	e, _, sid := newTestExporter(t)
	// DT4 installs (call 1), DT6 (call 2) fails -> the DT4 rollback path runs.
	sid.failOnCall = 2
	if _, err := e.EnableVRF(testBinding()); err == nil {
		t.Fatal("EnableVRF should fail when the DT6 SID install fails")
	}
	if len(sid.created) != 1 {
		t.Fatalf("want 1 SID installed (DT4) before the failure, got %d", len(sid.created))
	}
	if len(sid.deleted) != 1 {
		t.Fatalf("want the DT4 SID rolled back, got %d deletes", len(sid.deleted))
	}
	if sid.created[0].prefix != sid.deleted[0] {
		t.Errorf("rolled-back SID %q != installed DT4 SID %q", sid.deleted[0], sid.created[0].prefix)
	}
	// Re-enable must work (the DT4 function was returned to the pool).
	sid.failOnCall = 0
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("re-enable after rollback: %v", err)
	}
}

func TestOnRouteAdvertisesV4(t *testing.T) {
	e, adv, sid := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)

	if len(adv.advertised) != 1 {
		t.Fatalf("want 1 advertised route, got %d", len(adv.advertised))
	}
	r := adv.advertised[0]
	if r.Family != bgp.FamilyVPNv4 {
		t.Errorf("family = %q, want vpnv4", r.Family)
	}
	if r.Prefix != "10.0.0.0/24" {
		t.Errorf("prefix = %q", r.Prefix)
	}
	if r.RD != "65000:100" {
		t.Errorf("rd = %q", r.RD)
	}
	if len(r.RTs) != 1 || r.RTs[0] != "65000:100" {
		t.Errorf("rts = %v", r.RTs)
	}
	if r.NextHop != "2001:db8:ff::1" {
		t.Errorf("nexthop = %q, want 2001:db8:ff::1", r.NextHop)
	}
	wantSID, ok := sidForAction(sid.created, endpointActionDT4)
	if !ok || r.SRv6SID+"/128" != wantSID {
		t.Errorf("SID = %q, want the DT4 endpoint %q", r.SRv6SID, wantSID)
	}
}

// V4 regression: a binding that declares only FamilyVPNv4 (no vpnv6 RTs)
// must NOT advertise a VPNv6 NLRI -- ExportRTsForFamily(FamilyVPNv6)
// returns nil and the wire would carry empty extended-community RTs, which
// no peer can import. The exporter skips the advertisement and logs a
// warn instead.
func TestOnRoute_SkipsVPNv6WithoutVpnv6Family(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	b := vrfbgp.Binding{
		VRFName:        "vrf-v4-only",
		VRFID:          4,
		VRFSaved:       true,
		RD:             "65000:100",
		DefaultLocator: "LOC1",
		// Per-family vpnv4 RT only; FamilyVPNv6 absent.
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionExport}}},
		},
	}
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("2001:db8::/64"), true)
	if len(adv.advertised) != 0 {
		t.Errorf("VPNv6 prefix on a vpnv4-only binding must not be advertised (empty RTs would be unimportable); got %+v", adv.advertised)
	}
	// And the same v4 prefix on this binding should still advertise fine
	// (regression guard so the skip is family-scoped, not blanket).
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	if len(adv.advertised) != 1 || adv.advertised[0].Family != bgp.FamilyVPNv4 {
		t.Errorf("vpnv4 prefix on a vpnv4-only binding must still advertise; got %+v", adv.advertised)
	}
}

func TestOnRouteAdvertisesV6(t *testing.T) {
	e, adv, sid := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("2001:db8::/64"), true)

	if len(adv.advertised) != 1 {
		t.Fatalf("want 1 advertised route, got %d", len(adv.advertised))
	}
	r := adv.advertised[0]
	if r.Family != bgp.FamilyVPNv6 {
		t.Errorf("family = %q, want vpnv6", r.Family)
	}
	wantSID, ok := sidForAction(sid.created, endpointActionDT6)
	if !ok || r.SRv6SID+"/128" != wantSID {
		t.Errorf("SID = %q, want the DT6 endpoint %q", r.SRv6SID, wantSID)
	}
}

func TestOnRouteIgnoresUnknownTable(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable+1, netip.MustParsePrefix("10.0.0.0/24"), true)
	if len(adv.advertised) != 0 {
		t.Errorf("a route in an unowned table must not be advertised, got %d", len(adv.advertised))
	}
}

func TestOnRouteWithdrawMirrorsAdvertise(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	prefix := netip.MustParsePrefix("10.0.0.0/24")
	e.OnRoute(testTable, prefix, true)
	e.OnRoute(testTable, prefix, false)

	if len(adv.withdrawn) != 1 {
		t.Fatalf("want 1 withdraw, got %d", len(adv.withdrawn))
	}
	k := adv.withdrawn[0]
	if k.Family != bgp.FamilyVPNv4 || k.Prefix != "10.0.0.0/24" || k.RD != "65000:100" {
		t.Errorf("withdraw key = %+v", k)
	}
}

// IPv4 link-local prefixes are ordinary unicast inside a VRF (a static route
// to a metadata address, a /30 on a tunnel): they are advertised as VPNv4
// and withdrawn like any other prefix.
func TestOnRouteAdvertisesIPv4LinkLocalPrefixes(t *testing.T) {
	for _, cidr := range []string{"169.254.169.254/32", "169.254.10.0/30"} {
		t.Run(cidr, func(t *testing.T) {
			e, adv, _ := newTestExporter(t)
			b := testBinding()
			b.RD = "65000:7"
			if _, err := e.EnableVRF(b); err != nil {
				t.Fatalf("EnableVRF: %v", err)
			}
			prefix := netip.MustParsePrefix(cidr)
			e.OnRoute(testTable, prefix, true)
			if len(adv.advertised) != 1 || len(adv.withdrawn) != 0 {
				t.Fatalf("advertised %+v and withdrew %+v, want %s advertised", adv.advertised, adv.withdrawn, cidr)
			}
			want := bgp.RouteKey{Family: bgp.FamilyVPNv4, Prefix: cidr, RD: "65000:7"}
			if got := adv.advertised[0]; got.Key() != want || !slices.Equal(got.RTs, []string{"65000:100"}) {
				t.Fatalf("advertised %+v with RTs %v, want %+v with RT 65000:100", got.Key(), got.RTs, want)
			}
			e.OnRoute(testTable, prefix, false)
			if len(adv.withdrawn) != 1 || adv.withdrawn[0] != want {
				t.Errorf("withdrawn %+v, want %+v", adv.withdrawn, want)
			}
		})
	}
}

func TestDisableVRFWithdrawsAllAndReleases(t *testing.T) {
	e, adv, sid := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.1.0/24"), true)

	e.DisableVRF("vrf1")

	if len(adv.withdrawn) != 2 {
		t.Errorf("want 2 prefixes withdrawn on disable, got %d", len(adv.withdrawn))
	}
	if len(sid.deleted) != 2 {
		t.Errorf("want 2 endpoint SIDs deleted on disable, got %d", len(sid.deleted))
	}
	// The VRF is gone, so re-enabling must succeed (and reusing the released
	// functions must not error).
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("re-enable after disable: %v", err)
	}
}

func TestOnRouteRespectsMaxPrefixes(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	b := testBinding()
	b.MaxPrefixes = 1
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.1.0/24"), true)
	if len(adv.advertised) != 1 {
		t.Errorf("max_prefixes=1 should cap advertisements at 1, got %d", len(adv.advertised))
	}
}

// A flood of over-cap prefixes logs the cap-reached warning once, not once per
// prefix held back, and a withdraw that frees headroom re-arms the warning.
func TestOnRouteMaxPrefixesLogsOncePerCrossing(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	e, _, _ := newTestExporterLogger(t, zap.New(core))
	b := testBinding()
	b.MaxPrefixes = 1
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	const msg = "VRF prefix limit reached; capping auto-advertise"
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true) // advertised (1/1)
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.1.0/24"), true) // capped, logs once
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.2.0/24"), true) // still capped, no new log
	if n := logs.FilterMessage(msg).Len(); n != 1 {
		t.Fatalf("a flood of over-cap prefixes must log once, got %d", n)
	}
	// Withdrawing the advertised prefix re-arms the warning. A held-back
	// prefix takes the place at once and another still waits, which is the
	// second crossing; a further prefix logs nothing.
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), false)
	if n := logs.FilterMessage(msg).Len(); n != 2 {
		t.Errorf("a fresh crossing after freeing headroom must log again, got %d total", n)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.3.0/24"), true)
	if n := logs.FilterMessage(msg).Len(); n != 2 {
		t.Errorf("a prefix held back while capped must not log again, got %d total", n)
	}
}

func TestCloseDisablesEveryVRF(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	e.Close()
	if len(adv.withdrawn) != 1 {
		t.Errorf("Close should withdraw advertised routes, got %d", len(adv.withdrawn))
	}
}

func TestOnRouteUnderlayAdvertisesIPv6Unicast(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	e.underlay = newUnderlayState()
	e.OnRoute(unix.RT_TABLE_MAIN, netip.MustParsePrefix("2001:db8:ff::1/128"), true)
	if len(adv.unicast) != 1 {
		t.Fatalf("want 1 IPv6 unicast advertised, got %d", len(adv.unicast))
	}
	if adv.unicast[0].Prefix != "2001:db8:ff::1/128" || adv.unicast[0].NextHop != "2001:db8:ff::1" {
		t.Errorf("unicast route = %+v", adv.unicast[0])
	}
	// IPv4, link-local, and the default route are never SRv6 underlay
	// advertisements; they must be skipped.
	e.OnRoute(unix.RT_TABLE_MAIN, netip.MustParsePrefix("10.9.0.0/24"), true)
	e.OnRoute(unix.RT_TABLE_MAIN, netip.MustParsePrefix("fe80::/64"), true)
	e.OnRoute(unix.RT_TABLE_MAIN, netip.MustParsePrefix("::/0"), true)
	if len(adv.unicast) != 1 {
		t.Errorf("IPv4 / link-local / default underlay routes must be skipped, got %d", len(adv.unicast))
	}
	// Withdraw on delete.
	e.OnRoute(unix.RT_TABLE_MAIN, netip.MustParsePrefix("2001:db8:ff::1/128"), false)
	if len(adv.withdrawn) != 1 {
		t.Errorf("underlay delete should withdraw, got %d", len(adv.withdrawn))
	}
}

func TestOnRouteWithdrawUnadvertisedIsNoop(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	// Delete a prefix we never advertised (capped, or its Advertise failed):
	// must NOT issue a Withdraw that could hit another owner's same-NLRI path.
	e.OnRoute(testTable, netip.MustParsePrefix("10.5.0.0/24"), false)
	if len(adv.withdrawn) != 0 {
		t.Errorf("withdraw of an unadvertised prefix must be a no-op, got %d", len(adv.withdrawn))
	}
}

func TestEnableVRFRejectsReservedTable(t *testing.T) {
	// A VRF resolving to the reserved main table (254) must be rejected before
	// any SID is minted, so it never mis-dispatches into the underlay path.
	e := New(&fakeAdvertiser{}, &fakeSidOps{}, locator.NewManager(), vrfbgp.NewManager(),
		fakeResolver{ifindex: 10, table: unix.RT_TABLE_MAIN}, "2001:db8:ff::1", UnderlayConfig{}, zap.NewNop())
	if _, err := e.EnableVRF(testBinding()); err == nil {
		t.Error("EnableVRF must reject a VRF resolving to the reserved main table")
	}
}

func TestOnRouteUnderlayRespectsMaxPrefixes(t *testing.T) {
	adv := &fakeAdvertiser{}
	e := New(adv, &fakeSidOps{}, locator.NewManager(), vrfbgp.NewManager(),
		fakeResolver{ifindex: 10, table: testTable}, "2001:db8:ff::1",
		UnderlayConfig{Redistribute: []string{"connected"}, MaxPrefixes: 1}, zap.NewNop())
	e.underlay = newUnderlayState()
	e.OnRoute(unix.RT_TABLE_MAIN, netip.MustParsePrefix("2001:db8:1::/64"), true)
	e.OnRoute(unix.RT_TABLE_MAIN, netip.MustParsePrefix("2001:db8:2::/64"), true)
	if len(adv.unicast) != 1 {
		t.Errorf("underlay max_prefixes=1 should cap at 1, got %d", len(adv.unicast))
	}
}

func TestEnableVRFRejectsDuplicateTable(t *testing.T) {
	e, _, _ := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("first EnableVRF: %v", err)
	}
	// Different VRF name, same table id (the fake resolver always returns
	// testTable), which would otherwise overwrite byTable and mis-attribute
	// prefixes.
	other := testBinding()
	other.VRFName = "vrf2"
	if _, err := e.EnableVRF(other); err == nil {
		t.Error("EnableVRF should reject a second VRF mapping to an already-exported table")
	}
}

func TestOnRouteAdvertiseFailureNotRecorded(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	adv.advErr = errors.New("advertise failed")
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	// The advertise failed, so the route must NOT be recorded -- otherwise a
	// later disable/Close would withdraw a route that was never advertised.
	e.DisableVRF("vrf1")
	if len(adv.withdrawn) != 0 {
		t.Errorf("a failed advertise must not be recorded, but disable withdrew %d", len(adv.withdrawn))
	}
}

func TestOnRouteAddIsIdempotent(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	p := netip.MustParsePrefix("10.0.0.0/24")
	e.OnRoute(testTable, p, true)
	e.OnRoute(testTable, p, true) // duplicate NEWROUTE / replay of the existing routes
	if len(adv.advertised) != 1 {
		t.Errorf("a duplicate add should advertise once, got %d", len(adv.advertised))
	}
}

// A runtime AddVRF for a binding with no redistribute set enables nothing: it is
// receive-only, so no Endpoint SID is minted and no table is watched.
func TestAddVRFEmptyRedistributeIsNoop(t *testing.T) {
	e, _, sid := newTestExporter(t)
	if err := e.AddVRF(testBinding()); err != nil { // testBinding has no Redistribute
		t.Fatalf("AddVRF with empty redistribute: %v", err)
	}
	if len(e.vrfs) != 0 {
		t.Errorf("a binding with no redistribute set must enable nothing; vrfs=%v", e.vrfs)
	}
	if len(sid.created) != 0 {
		t.Errorf("a no-op AddVRF must mint no Endpoint SID, got %d", len(sid.created))
	}
}

// When RegisterTable rejects the redistribute set, enableAndWatch self-disables
// the VRF so it leaves no SID installed -- the invariant Start's unwind
// relies on. An unknown protocol keyword makes RegisterTable fail without
// touching netlink, so this stays a pure unit test. (AddVRF refuses such a
// binding before it mints anything: TestRefusedRebindKeepsTheVRF.)
func TestEnableAndWatchRollsBackOnRegisterTableFailure(t *testing.T) {
	e, _, sid := newTestExporter(t)
	b := testBinding()
	b.Redistribute = []string{"bogus"}
	if err := e.enableAndWatch(b, false); err == nil {
		t.Fatal("enableAndWatch should fail when RegisterTable rejects the redistribute set")
	}
	if len(e.vrfs) != 0 {
		t.Errorf("a RegisterTable failure must self-disable the VRF; vrfs=%v", e.vrfs)
	}
	if len(sid.created) != 2 || len(sid.deleted) != 2 {
		t.Errorf("both Endpoint SIDs must be minted then rolled back; created=%d deleted=%d",
			len(sid.created), len(sid.deleted))
	}
}

// vrfFullBinding is testBinding plus a redistribute set and a second export RT,
// so the set/order-independence of the re-bind idempotency check is exercised.
func vrfFullBinding() vrfbgp.Binding {
	b := testBinding()
	b.ExportRTs = []string{"65000:100", "65000:200"}
	b.Redistribute = []string{"connected", "static"}
	return b
}

// vrfAdvertiseUnchanged treats an identical re-bind (and one that only reorders
// the RT / redistribute sets) as unchanged, but any change to an
// advertisement-affecting field forces a re-enable.
func TestVRFAdvertiseUnchanged(t *testing.T) {
	e, _, _ := newTestExporter(t)
	b := vrfFullBinding()
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if !e.vrfAdvertiseUnchanged(b) {
		t.Error("an identical re-bind must be unchanged")
	}
	reordered := b
	reordered.ExportRTs = []string{"65000:200", "65000:100"}
	reordered.Redistribute = []string{"static", "connected"}
	if !e.vrfAdvertiseUnchanged(reordered) {
		t.Error("reordered RT / redistribute sets must be unchanged")
	}
	for name, mut := range map[string]func(*vrfbgp.Binding){
		"rd":           func(x *vrfbgp.Binding) { x.RD = "65000:999" },
		"export rts":   func(x *vrfbgp.Binding) { x.ExportRTs = []string{"65000:100"} },
		"redistribute": func(x *vrfbgp.Binding) { x.Redistribute = []string{"connected"} },
		"locator":      func(x *vrfbgp.Binding) { x.DefaultLocator = "LOC2" },
		"max prefixes": func(x *vrfbgp.Binding) { x.MaxPrefixes = 5 },
	} {
		changed := b
		changed.ExportRTs = slices.Clone(b.ExportRTs)
		changed.Redistribute = slices.Clone(b.Redistribute)
		mut(&changed)
		if e.vrfAdvertiseUnchanged(changed) {
			t.Errorf("a changed %s must force re-enable", name)
		}
	}
	other := b
	other.VRFName = "vrf2"
	if e.vrfAdvertiseUnchanged(other) {
		t.Error("an unenabled VRF must not report unchanged")
	}
}

// A VRF netdev recreated under the same name with a new ifindex or table must
// force a re-enable, so the End.DT4/DT6 aux and table mapping refresh.
func TestVRFAdvertiseUnchangedDetectsDeviceChange(t *testing.T) {
	e, _, _ := newTestExporter(t) // fakeResolver{ifindex:10, table:testTable}
	b := vrfFullBinding()
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.resolver = fakeResolver{ifindex: 11, table: testTable}
	if e.vrfAdvertiseUnchanged(b) {
		t.Error("a recreated device (new ifindex) must force re-enable")
	}
	e.resolver = fakeResolver{ifindex: 10, table: testTable + 1}
	if e.vrfAdvertiseUnchanged(b) {
		t.Error("a changed routing table must force re-enable")
	}
}

// A transient resolve failure on an otherwise-unchanged binding stays a no-op
// (don't tear down a working VRF over a momentary netlink error), but a binding
// change is still detected without needing resolve at all.
func TestVRFAdvertiseUnchangedResolveFailure(t *testing.T) {
	e, _, _ := newTestExporter(t)
	b := vrfFullBinding()
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.resolver = fakeResolver{err: errors.New("netlink busy")}
	if !e.vrfAdvertiseUnchanged(b) {
		t.Error("a transient resolve failure on an unchanged binding must stay a no-op")
	}
	changed := b
	changed.RD = "65000:999"
	if e.vrfAdvertiseUnchanged(changed) {
		t.Error("a binding change must force re-enable even when resolve would fail (binding compared first)")
	}
}

// RemoveVRF of an unknown VRF is a no-op: nothing to withdraw, no SID to release.
func TestRemoveVRFUnknownIsNoop(t *testing.T) {
	e, adv, sid := newTestExporter(t)
	e.RemoveVRF("nope")
	if len(adv.withdrawn) != 0 || len(sid.deleted) != 0 {
		t.Errorf("RemoveVRF of an unknown VRF must be a no-op; withdrawn=%d deleted=%d",
			len(adv.withdrawn), len(sid.deleted))
	}
}

// RemoveVRF withdraws the VRF's advertised prefixes, releases both Endpoint
// SIDs, and unregisters its table from the watcher.
func TestRemoveVRFWithdrawsAndUnregisters(t *testing.T) {
	e, adv, sid := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if err := e.watcher.RegisterTable(testTable, []string{"connected"}); err != nil {
		t.Fatalf("RegisterTable: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)

	e.RemoveVRF("vrf1")

	if len(adv.withdrawn) != 1 {
		t.Errorf("RemoveVRF must withdraw the advertised prefix, got %d", len(adv.withdrawn))
	}
	if len(sid.deleted) != 2 {
		t.Errorf("RemoveVRF must release both Endpoint SIDs, got %d", len(sid.deleted))
	}
	// The table must be unregistered: SyncTable now reports it as not registered.
	if err := e.watcher.SyncTable(testTable); err == nil {
		t.Error("RemoveVRF must unregister the table from the watcher")
	}
}

// A failed delete leaves the SID's entry installed, so its function is not
// returned to the pool: the next allocation would be given the address of
// an entry that still decapsulates into the disabled VRF.
func TestDisableVRFKeepsTheFunctionOfAFailedDelete(t *testing.T) {
	e, _, sids := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	sids.deleteErr = errors.New("map busy")
	e.DisableVRF("vrf1")
	for _, fn := range []uint32{0x10, 0x11} {
		if _, _, err := e.locators.AllocateSID("LOC1", &fn); err == nil {
			t.Errorf("function %#x of an entry whose delete failed was released", fn)
		}
	}
}

// A re-bind that EnableVRF or the watcher would refuse for a reason that
// needs no attempt (a locator that is not registered, an unknown
// redistribute keyword, a VRF device that cannot be resolved or resolves to
// a reserved table or to another VRF's table) is refused before the VRF is
// torn down: nothing is withdrawn, no SID is deleted or minted, and the VRF
// keeps advertising under its current binding with the same SIDs. The error
// is the one the enable would have returned.
func TestRefusedRebindKeepsTheVRF(t *testing.T) {
	type device struct{ ifindex, table uint32 }
	for _, tc := range []struct {
		name    string
		change  func(*vrfbgp.Binding)
		vrf1    *device // what vrf1 resolves to at the re-bind; nil: nothing
		wantErr string
	}{
		{"unknown locator", func(b *vrfbgp.Binding) { b.DefaultLocator = "LOCX" },
			&device{10, testTable}, `vrf "vrf1": install End.DT4 SID: locator: not found: "LOCX"`},
		{"unknown redistribute keyword", func(b *vrfbgp.Binding) { b.Redistribute = []string{"connected", "bogus"} },
			&device{10, testTable}, `unknown redistribute protocol "bogus" (want connected|static)`},
		{"device gone", func(b *vrfbgp.Binding) { b.RD = "65000:300" },
			nil, `resolve vrf "vrf1": unknown vrf`},
		{"reserved table", func(b *vrfbgp.Binding) { b.RD = "65000:300" },
			&device{10, 254}, `vrf "vrf1": routing table 254 is reserved`},
		{"another VRF's table", func(b *vrfbgp.Binding) { b.RD = "65000:300" },
			&device{10, 101}, `vrf "vrf1": routing table 101 is already exported by vrf "vrf2"`},
		// With several faults, the one enabling meets first is reported.
		{"another VRF's table and an unknown locator and keyword", func(b *vrfbgp.Binding) {
			b.DefaultLocator, b.Redistribute = "LOCX", []string{"bogus"}
		}, &device{10, 101}, `vrf "vrf1": routing table 101 is already exported by vrf "vrf2"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, adv, sid := newTestExporter(t)
			res := &mapVRFResolver{vrfs: map[string]struct{ ifindex, table uint32 }{
				"vrf1": {10, testTable},
				"vrf2": {11, 101},
			}}
			e.resolver = res
			b := vrfFullBinding()
			other := vrfFullBinding()
			other.VRFName, other.RD = "vrf2", "65000:200"
			for _, x := range []vrfbgp.Binding{b, other} {
				if err := e.AddVRF(x); err != nil {
					t.Fatalf("AddVRF %s: %v", x.VRFName, err)
				}
			}
			e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
			before := e.vrfs["vrf1"]
			v4SID, created := before.v4SID, len(sid.created)

			rebind := b
			tc.change(&rebind)
			delete(res.vrfs, "vrf1")
			if tc.vrf1 != nil {
				res.vrfs["vrf1"] = *tc.vrf1
			}
			err := e.AddVRF(rebind)
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("AddVRF = %v, want %q", err, tc.wantErr)
			}
			if len(adv.withdrawn) != 0 || len(sid.deleted) != 0 || len(sid.created) != created {
				t.Fatalf("the refused re-bind withdrew %v, deleted %v, minted %d SIDs",
					keysOf(adv.withdrawn), sid.deleted, len(sid.created)-created)
			}
			if st := e.vrfs["vrf1"]; st != before || st.binding.RD != b.RD || st.v4SID != v4SID {
				t.Fatal("the refused re-bind replaced the VRF's enablement")
			}
			e.OnRoute(testTable, netip.MustParsePrefix("10.0.1.0/24"), true)
			if got := prefixesOf(adv.advertised); !slices.Equal(got, []string{"10.0.0.0/24", "10.0.1.0/24"}) {
				t.Fatalf("advertised %v, want vrf1 still following its table", got)
			}
		})
	}
}
