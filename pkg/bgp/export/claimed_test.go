package export

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

const claimedBehavior = 0x8001

var (
	pluginSID       = netip.MustParseAddr("fd00:1:1:40::")
	pluginSID2      = netip.MustParseAddr("fd00:1:1:41::")
	pluginStructure = bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
)

// fakeClaimedSIDs answers ResolveClaimedVRFSID from a table a test edits, as
// the plugin manager would as plugins come and go.
type fakeClaimedSIDs struct {
	mu    sync.Mutex
	sids  map[claimedKeyT]claimedPath // what a plugin vouches for
	calls int
}

type claimedKeyT struct {
	vrf      string
	behavior uint16
}

func claimedKey(vrf string, behavior uint16) claimedKeyT {
	return claimedKeyT{vrf: vrf, behavior: behavior}
}

func (f *fakeClaimedSIDs) ResolveClaimedVRFSID(vrf string, behavior uint16) (netip.Addr, bgp.SIDStructure, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	p, ok := f.sids[claimedKey(vrf, behavior)]
	return p.sid, p.structure, ok
}

func (f *fakeClaimedSIDs) set(vrf string, sid netip.Addr) {
	f.setFor(vrf, claimedBehavior, sid)
}

func (f *fakeClaimedSIDs) setFor(vrf string, behavior uint16, sid netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sids[claimedKey(vrf, behavior)] = claimedPath{sid: sid, structure: pluginStructure}
}

func (f *fakeClaimedSIDs) clear(vrf string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sids, claimedKey(vrf, claimedBehavior))
}

// claimedBinding is testBinding bound to a plugin's behavior. It names no
// default locator: the SID is not the exporter's to mint.
func claimedBinding() vrfbgp.Binding {
	b := testBinding()
	b.DefaultLocator = ""
	b.EndpointBehavior = claimedBehavior
	return b
}

func newClaimedExporter(t *testing.T) (*Exporter, *fakeAdvertiser, *fakeSidOps, *fakeClaimedSIDs) {
	t.Helper()
	e, adv, sid := newTestExporter(t)
	res := &fakeClaimedSIDs{sids: map[claimedKeyT]claimedPath{}}
	e.SetClaimedSIDResolver(res)
	t.Cleanup(e.Stop)
	return e, adv, sid, res
}

func prefixesOf(routes []bgp.VPNRoute) []string {
	out := make([]string, 0, len(routes))
	for _, r := range routes {
		out = append(out, r.Prefix)
	}
	slices.Sort(out)
	return out
}

func keysOf(keys []bgp.RouteKey) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k.Prefix)
	}
	slices.Sort(out)
	return out
}

// A binding that names a plugin's behavior mints no End.DT4 / End.DT6, needs
// no default locator, and leaves the SIDs of an earlier run alone.
func TestEnableVRFClaimedMintsNoSID(t *testing.T) {
	e, adv, base, _ := newClaimedExporter(t)
	inv := earlierRunSIDs(e, base)
	r := retainEarlierRun(e, inv)
	e.SetRetainedSIDs(r)
	kept := len(r.kept)

	table, err := e.EnableVRF(claimedBinding())
	if err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if table != testTable {
		t.Errorf("table = %d, want %d", table, testTable)
	}
	if len(base.created) != 0 {
		t.Errorf("a claimed-behavior VRF must mint no SID, created %v", base.created)
	}
	if len(r.kept) != kept {
		t.Errorf("the earlier run's SIDs must not be taken: %d kept, want %d", len(r.kept), kept)
	}
	if len(adv.advertised) != 0 {
		t.Errorf("EnableVRF must advertise nothing, got %v", adv.advertised)
	}

	e.DisableVRF("vrf1")
	if len(base.deleted) != 0 {
		t.Errorf("disabling a claimed-behavior VRF must delete no SID, deleted %v", base.deleted)
	}
	if len(r.kept) != kept {
		t.Errorf("disable must not touch the earlier run's SIDs: %d kept, want %d", len(r.kept), kept)
	}
}

// The RD stays required: without one there is no route to originate.
func TestEnableVRFClaimedStillRequiresRD(t *testing.T) {
	e, _, _, _ := newClaimedExporter(t)
	b := claimedBinding()
	b.RD = ""
	if _, err := e.EnableVRF(b); err == nil {
		t.Fatal("a claimed-behavior binding without an RD must be rejected")
	}
}

// Fail-closed: while no plugin vouches for a SID nothing is originated, and
// the prefixes seen meanwhile are advertised the moment one does, with the
// plugin's SID, its behavior and the structure its SID was installed with.
func TestClaimedVRFAdvertisesOnlyOnceResolved(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.2/32"), true)
	e.RefreshClaimedVRFs()
	if len(adv.advertised) != 0 {
		t.Fatalf("nothing may be advertised without a plugin SID, got %v", adv.advertised)
	}

	res.set("vrf1", pluginSID)
	e.RefreshClaimedVRFs()
	if got, want := prefixesOf(adv.advertised), []string{"10.100.16.1/32", "10.100.16.2/32"}; !slices.Equal(got, want) {
		t.Fatalf("advertised %v, want %v", got, want)
	}
	for _, r := range adv.advertised {
		if r.SRv6SID != pluginSID.String() || r.EndpointBehavior != claimedBehavior || r.SIDStructure != pluginStructure {
			t.Errorf("route %s: sid=%s behavior=%#x structure=%+v, want the plugin's", r.Prefix, r.SRv6SID, r.EndpointBehavior, r.SIDStructure)
		}
		if r.Family != bgp.FamilyVPNv4 || r.RD != "65000:100" || !slices.Equal(r.RTs, []string{"65000:100"}) || r.NextHop != "2001:db8:ff::1" {
			t.Errorf("route %s: family=%s rd=%s rts=%v nh=%s", r.Prefix, r.Family, r.RD, r.RTs, r.NextHop)
		}
	}

	// A refresh that changes nothing sends nothing.
	e.RefreshClaimedVRFs()
	if len(adv.advertised) != 2 || len(adv.withdrawn) != 0 {
		t.Errorf("an unchanged refresh must be a no-op: advertised=%d withdrawn=%d", len(adv.advertised), len(adv.withdrawn))
	}
}

// With the SID in place first, each prefix is advertised as it appears and
// withdrawn as it goes.
func TestClaimedVRFFollowsRoutes(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	p := netip.MustParsePrefix("10.100.16.1/32")
	e.OnRoute(testTable, p, true)
	e.OnRoute(testTable, p, true) // a replay of the same route
	if len(adv.advertised) != 1 || adv.advertised[0].SRv6SID != pluginSID.String() {
		t.Fatalf("advertised %v, want one route with the plugin SID", adv.advertised)
	}
	e.OnRoute(testTable, p, false)
	if got := keysOf(adv.withdrawn); !slices.Equal(got, []string{"10.100.16.1/32"}) {
		t.Fatalf("withdrawn %v, want the prefix", got)
	}
	// Gone from the table: a later refresh must not bring it back.
	e.RefreshClaimedVRFs()
	if len(adv.advertised) != 1 {
		t.Errorf("a removed prefix came back: %v", adv.advertised)
	}
	// A removal of a prefix that was never advertised withdraws nothing.
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.9/32"), false)
	if len(adv.withdrawn) != 1 {
		t.Errorf("withdrew a route that was never advertised: %v", adv.withdrawn)
	}
}

// A plugin that comes back with another SID has every prefix advertised
// again with it; the routes are replaced, not withdrawn first.
func TestClaimedVRFReadvertisesOnSIDChange(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.2/32"), true)

	res.set("vrf1", pluginSID2)
	e.RefreshClaimedVRFs()
	if len(adv.withdrawn) != 0 {
		t.Errorf("a SID change replaces the routes, withdrew %v", adv.withdrawn)
	}
	again := adv.advertised[2:]
	if got, want := prefixesOf(again), []string{"10.100.16.1/32", "10.100.16.2/32"}; !slices.Equal(got, want) {
		t.Fatalf("re-advertised %v, want %v", got, want)
	}
	for _, r := range again {
		if r.SRv6SID != pluginSID2.String() {
			t.Errorf("route %s re-advertised with %s, want the new SID %s", r.Prefix, r.SRv6SID, pluginSID2)
		}
	}
}

// The next route event notices a changed SID too, without waiting for a
// refresh: the whole VRF moves, not only the prefix of that event.
func TestClaimedVRFRouteEventNoticesSIDChange(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	res.set("vrf1", pluginSID2)
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.2/32"), true)
	again := adv.advertised[1:]
	if got, want := prefixesOf(again), []string{"10.100.16.1/32", "10.100.16.2/32"}; !slices.Equal(got, want) {
		t.Fatalf("after the SID changed, advertised %v, want %v", got, want)
	}
	for _, r := range again {
		if r.SRv6SID != pluginSID2.String() {
			t.Errorf("route %s advertised with %s, want %s", r.Prefix, r.SRv6SID, pluginSID2)
		}
	}
}

// When the plugin's SID goes, every route naming it is withdrawn, and a
// prefix that appears meanwhile is held back. They all return with the SID.
func TestClaimedVRFWithdrawsWhenUnresolved(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.2/32"), true)

	res.clear("vrf1")
	e.RefreshClaimedVRFs()
	if got, want := keysOf(adv.withdrawn), []string{"10.100.16.1/32", "10.100.16.2/32"}; !slices.Equal(got, want) {
		t.Fatalf("withdrawn %v, want %v", got, want)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.3/32"), true)
	if len(adv.advertised) != 2 {
		t.Fatalf("a prefix was advertised without a plugin SID: %v", adv.advertised[2:])
	}
	// The same event path withdraws too: an unresolved answer seen on a
	// route event must not leave earlier routes behind.
	e.RefreshClaimedVRFs()
	if len(adv.withdrawn) != 2 {
		t.Errorf("withdrew again with nothing advertised: %v", adv.withdrawn)
	}

	res.set("vrf1", pluginSID2)
	e.RefreshClaimedVRFs()
	back := adv.advertised[2:]
	if got, want := prefixesOf(back), []string{"10.100.16.1/32", "10.100.16.2/32", "10.100.16.3/32"}; !slices.Equal(got, want) {
		t.Fatalf("after the SID came back, advertised %v, want %v", got, want)
	}
}

// A route event that finds the SID gone withdraws the VRF by itself.
func TestClaimedVRFRouteEventNoticesLostSID(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	res.clear("vrf1")
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.2/32"), true)
	if len(adv.advertised) != 1 {
		t.Errorf("advertised without a plugin SID: %v", adv.advertised[1:])
	}
	if got := keysOf(adv.withdrawn); !slices.Equal(got, []string{"10.100.16.1/32"}) {
		t.Errorf("withdrawn %v, want the route that named the lost SID", got)
	}
}

// Without a resolver a claimed-behavior VRF advertises nothing.
func TestClaimedVRFWithoutResolver(t *testing.T) {
	e, adv, _ := newTestExporter(t)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	e.RefreshClaimedVRFs()
	if len(adv.advertised) != 0 {
		t.Errorf("advertised without a resolver: %v", adv.advertised)
	}
}

// A refresh leaves a VRF on the built-in End.DT4 / End.DT6 alone and never
// asks the resolver about it.
func TestRefreshClaimedVRFsLeavesBuiltinVRFs(t *testing.T) {
	e, adv, sid, res := newClaimedExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.1.0.0/24"), true)
	if len(sid.created) != 2 || len(adv.advertised) != 1 {
		t.Fatalf("built-in VRF: created=%d advertised=%d, want 2 and 1", len(sid.created), len(adv.advertised))
	}
	if adv.advertised[0].EndpointBehavior != 0 {
		t.Errorf("a built-in VRF names no behavior override, got %#x", adv.advertised[0].EndpointBehavior)
	}
	e.RefreshClaimedVRFs()
	if len(adv.advertised) != 1 || len(adv.withdrawn) != 0 || res.calls != 0 {
		t.Errorf("refresh touched a built-in VRF: advertised=%d withdrawn=%d resolver calls=%d",
			len(adv.advertised), len(adv.withdrawn), res.calls)
	}
}

// An IPv6 prefix of the VRF is advertised as VPNv6 with the same plugin SID.
func TestClaimedVRFAdvertisesV6WithTheSameSID(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("2001:db8:a::/64"), true)
	if len(adv.advertised) != 1 {
		t.Fatalf("advertised %v, want one VPNv6 route", adv.advertised)
	}
	r := adv.advertised[0]
	if r.Family != bgp.FamilyVPNv6 || r.SRv6SID != pluginSID.String() || r.EndpointBehavior != claimedBehavior {
		t.Errorf("family=%s sid=%s behavior=%#x", r.Family, r.SRv6SID, r.EndpointBehavior)
	}
}

// A family the binding exports no route target for is not advertised.
func TestClaimedVRFSkipsFamilyWithoutExportRT(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	b := claimedBinding()
	b.ExportRTs = nil
	b.Families = map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyVPNv4: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
	}
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("2001:db8:a::/64"), true)
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	if got := prefixesOf(adv.advertised); !slices.Equal(got, []string{"10.100.16.1/32"}) {
		t.Errorf("advertised %v, want only the VPNv4 prefix", got)
	}
}

// max_prefixes caps a claimed-behavior VRF as it caps a built-in one, and a
// prefix the cap held back is advertised by a later reconcile with room.
func TestClaimedVRFRespectsMaxPrefixes(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	b := claimedBinding()
	b.MaxPrefixes = 2
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	for _, p := range []string{"10.100.16.3/32", "10.100.16.1/32", "10.100.16.2/32"} {
		e.OnRoute(testTable, netip.MustParsePrefix(p), true)
	}
	res.set("vrf1", pluginSID)
	e.RefreshClaimedVRFs()
	if got, want := prefixesOf(adv.advertised), []string{"10.100.16.1/32", "10.100.16.2/32"}; !slices.Equal(got, want) {
		t.Fatalf("advertised %v, want the cap's worth in prefix order %v", got, want)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), false)
	e.RefreshClaimedVRFs()
	if got := adv.advertised[len(adv.advertised)-1].Prefix; got != "10.100.16.3/32" {
		t.Errorf("after room was freed the held-back prefix must be advertised, last was %s", got)
	}
}

// A route that cannot be re-advertised after the SID changed must not keep
// naming the SID the plugin gave up: it is withdrawn, and advertised again
// once the advertise works.
func TestClaimedVRFWithdrawsWhatItCannotReadvertise(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)

	res.set("vrf1", pluginSID2)
	adv.setAdvErr(errors.New("session down"))
	e.RefreshClaimedVRFs()
	if got := keysOf(adv.withdrawnKeys()); !slices.Equal(got, []string{"10.100.16.1/32"}) {
		t.Fatalf("withdrawn %v, want the route still naming the old SID", got)
	}

	adv.setAdvErr(nil)
	e.RefreshClaimedVRFs()
	adved := adv.advertisedRoutes()
	last := adved[len(adved)-1]
	if len(adved) != 2 || last.SRv6SID != pluginSID2.String() {
		t.Errorf("after the advertise recovered: %v, want the prefix with the new SID", adved)
	}
}

// withdrawFailAdvertiser fails withdraws until told otherwise.
type withdrawFailAdvertiser struct {
	*fakeAdvertiser
	mu   sync.Mutex
	fail bool
}

func (f *withdrawFailAdvertiser) setFail(fail bool) {
	f.mu.Lock()
	f.fail = fail
	f.mu.Unlock()
}

func (f *withdrawFailAdvertiser) Withdraw(ctx context.Context, key bgp.RouteKey) error {
	f.mu.Lock()
	fail := f.fail
	f.mu.Unlock()
	if fail {
		return errors.New("withdraw failed")
	}
	return f.fakeAdvertiser.Withdraw(ctx, key)
}

// A withdraw that fails when the SID goes is tried again by the next
// reconcile, so the route does not stay out naming a SID nobody serves.
func TestClaimedVRFRetriesFailedWithdraw(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	wf := &withdrawFailAdvertiser{fakeAdvertiser: adv}
	e.advertiser = wf
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)

	res.clear("vrf1")
	wf.setFail(true)
	e.RefreshClaimedVRFs()
	if len(adv.withdrawn) != 0 {
		t.Fatalf("the failing withdraw was recorded: %v", adv.withdrawn)
	}
	wf.setFail(false)
	e.RefreshClaimedVRFs()
	if got := keysOf(adv.withdrawn); !slices.Equal(got, []string{"10.100.16.1/32"}) {
		t.Errorf("withdrawn %v, want the retry to withdraw the route", got)
	}
}

// A route that left the table while its withdraw failed is withdrawn by the
// next reconcile, even though the SID is still the same and the prefix is no
// longer a local one.
func TestClaimedVRFRetriesWithdrawOfRouteThatLeftTheTable(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	wf := &withdrawFailAdvertiser{fakeAdvertiser: adv}
	e.advertiser = wf
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.2/32"), true)

	wf.setFail(true)
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), false)
	if len(adv.withdrawn) != 0 {
		t.Fatalf("the failing withdraw was recorded: %v", adv.withdrawn)
	}
	wf.setFail(false)
	e.RefreshClaimedVRFs()
	if got := keysOf(adv.withdrawn); !slices.Equal(got, []string{"10.100.16.1/32"}) {
		t.Errorf("withdrawn %v, want the route that left the table", got)
	}
	if got := prefixesOf(adv.advertised); !slices.Equal(got, []string{"10.100.16.1/32", "10.100.16.2/32"}) {
		t.Errorf("advertised %v: the route still in the table must not be advertised again", got)
	}
}

// When a route leaves a VRF at its max_prefixes cap, a prefix the cap held
// back takes the place, without waiting for another reconcile.
func TestClaimedVRFFillsThePlaceAWithdrawFrees(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	b := claimedBinding()
	b.MaxPrefixes = 2
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	for _, p := range []string{"10.100.16.1/32", "10.100.16.2/32", "10.100.16.4/32", "10.100.16.3/32"} {
		e.OnRoute(testTable, netip.MustParsePrefix(p), true)
	}
	if got, want := prefixesOf(adv.advertised), []string{"10.100.16.1/32", "10.100.16.2/32"}; !slices.Equal(got, want) {
		t.Fatalf("advertised %v, want the first two %v", got, want)
	}
	// A held-back prefix that leaves frees nothing.
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.4/32"), false)
	if len(adv.advertised) != 2 || len(adv.withdrawn) != 0 {
		t.Fatalf("a held-back prefix leaving changed the routes: advertised %v withdrawn %v", adv.advertised, adv.withdrawn)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), false)
	if got := keysOf(adv.withdrawn); !slices.Equal(got, []string{"10.100.16.1/32"}) {
		t.Fatalf("withdrawn %v, want the route that left", got)
	}
	if len(adv.advertised) != 3 || adv.advertised[2].Prefix != "10.100.16.3/32" {
		t.Errorf("advertised %v, want the held-back 10.100.16.3/32 to take the freed place", prefixesOf(adv.advertised))
	}
}

// Disabling the VRF withdraws its routes and leaves the plugin's SID alone.
func TestDisableClaimedVRFWithdrawsAll(t *testing.T) {
	e, adv, sid, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.2/32"), true)
	if _, ok := e.DisableVRF("vrf1"); !ok {
		t.Fatal("DisableVRF: unknown VRF")
	}
	if got, want := keysOf(adv.withdrawn), []string{"10.100.16.1/32", "10.100.16.2/32"}; !slices.Equal(got, want) {
		t.Errorf("withdrawn %v, want %v", got, want)
	}
	if len(sid.deleted) != 0 || len(sid.created) != 0 {
		t.Errorf("the plugin's SID is not the exporter's: created=%v deleted=%v", sid.created, sid.deleted)
	}
	// Nothing left to follow.
	e.RefreshClaimedVRFs()
	if len(adv.advertised) != 2 {
		t.Errorf("a disabled VRF advertised again: %v", adv.advertised[2:])
	}
}

// Changing the behavior a binding names is a change of what is advertised,
// in every direction: built-in to claimed, claimed to built-in, and one
// claimed codepoint to another.
func TestVRFAdvertiseUnchangedDetectsEndpointBehavior(t *testing.T) {
	e, _, _, _ := newClaimedExporter(t)
	b := vrfFullBinding()
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	toClaimed := b
	toClaimed.EndpointBehavior = claimedBehavior
	if e.vrfAdvertiseUnchanged(toClaimed) {
		t.Error("built-in to claimed must force re-enable")
	}

	e.DisableVRF(b.VRFName)
	if _, err := e.EnableVRF(toClaimed); err != nil {
		t.Fatalf("EnableVRF claimed: %v", err)
	}
	if !e.vrfAdvertiseUnchanged(toClaimed) {
		t.Error("an identical claimed re-bind must be unchanged")
	}
	diffLoc := toClaimed
	diffLoc.DefaultLocator = "OTHER_LOC"
	if !e.vrfAdvertiseUnchanged(diffLoc) {
		t.Error("changing unused DefaultLocator on a claimed binding must not force re-enable")
	}
	if e.vrfAdvertiseUnchanged(b) {
		t.Error("claimed to built-in must force re-enable")
	}
	other := toClaimed
	other.EndpointBehavior = 0x8002
	if e.vrfAdvertiseUnchanged(other) {
		t.Error("another claimed codepoint must force re-enable")
	}
}

// After Detach (the shutdown of a graceful restart) a late change of the
// plugin's SID must neither advertise nor withdraw: the routes are left for
// the next run.
func TestRefreshClaimedVRFsAfterDetachDoesNothing(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	e.Detach()
	res.clear("vrf1")
	e.RefreshClaimedVRFs()
	res.set("vrf1", pluginSID2)
	e.RefreshClaimedVRFs()
	if len(adv.advertised) != 1 || len(adv.withdrawn) != 0 {
		t.Errorf("a refresh after Detach changed the routes: advertised=%d withdrawn=%d", len(adv.advertised), len(adv.withdrawn))
	}
}

// A withdrawal that fails while a claimed VRF is disabled (on its own or by
// a rebind) is kept: ReconcileClaimedVRFsFor keeps reporting it for that VRF,
// so the plugin's SID is not removed under the route, until a retry
// withdraws it.
func TestRebindAndDisableRetainFailedWithdrawals(t *testing.T) {
	captureClaimedRetryTimer(t)
	e, adv, _, res := newClaimedExporter(t)
	wf := &withdrawFailAdvertiser{fakeAdvertiser: adv}
	e.advertiser = wf
	res.set("vrf1", pluginSID)

	b1 := claimedBinding()
	if _, err := e.EnableVRF(b1); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	if len(adv.advertised) != 1 {
		t.Fatalf("expected 1 advertised route, got %d", len(adv.advertised))
	}

	// A reconcile reports the failed withdrawal when the SID disappears.
	res.clear("vrf1")
	wf.setFail(true)
	if err := e.ReconcileClaimedVRFsFor("", nil); err == nil {
		t.Fatal("ReconcileClaimedVRFsFor returned nil despite withdraw failure")
	}
	res.set("vrf1", pluginSID)
	if err := e.ReconcileClaimedVRFsFor("vrf1", nil); err != nil {
		t.Fatalf("ReconcileClaimedVRFsFor with the SID back: %v", err)
	}

	// Rebinding to a new RD disables the old binding first (AddVRF; this
	// binding redistributes nothing, so the test enables the new one itself):
	// the old route's failed withdrawal is kept, and the new RD is advertised.
	b2 := b1
	b2.RD = "65000:200"
	if err := e.AddVRF(b2); err != nil {
		t.Fatalf("AddVRF: %v", err)
	}
	if err := e.ReconcileClaimedVRFsFor("vrf1", nil); err == nil {
		t.Fatal("the old RD's pending withdrawal was not reported after the rebind")
	}
	if err := e.ReconcileClaimedVRFsFor("", []uint16{claimedBehavior}); err == nil {
		t.Fatal("the old RD's pending withdrawal was not reported for its behavior")
	}
	if _, err := e.EnableVRF(b2); err != nil {
		t.Fatalf("EnableVRF with the new RD: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	if last := adv.advertised[len(adv.advertised)-1]; last.RD != "65000:200" {
		t.Fatalf("last advertisement %+v, want the new RD", last)
	}

	// DisableVRF with a failing withdraw keeps a second pending withdrawal.
	if _, ok := e.DisableVRF("vrf1"); !ok {
		t.Fatal("DisableVRF: unknown VRF")
	}
	if n := len(e.pendingWithdraw); n != 2 {
		t.Fatalf("%d pending withdrawals after DisableVRF, want both RDs", n)
	}
	wf.setFail(false)
	if err := e.ReconcileClaimedVRFsFor("vrf1", nil); err != nil {
		t.Fatalf("retry pending withdraw: %v", err)
	}
	if n := len(e.pendingWithdraw); n != 0 {
		t.Fatalf("%d pending withdrawals left after a successful retry", n)
	}
	var rds []string
	for _, k := range adv.withdrawn {
		rds = append(rds, k.RD)
	}
	slices.Sort(rds)
	if !slices.Equal(rds, []string{"65000:100", "65000:200"}) {
		t.Errorf("withdrawn RDs %v, want both the old and the new RD", rds)
	}
}

// Failing withdrawal on one claimed VRF (active or disabled tombstone) must
// not block rebinding or reconciling an unrelated VRF, and built-in
// endpoint_behavior == 0 rebinds keep their legacy behavior on transient
// withdrawal failure.
func TestWithdrawalFailuresAreScopedAndBuiltinRebindUnchanged(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	wf := &withdrawFailAdvertiser{fakeAdvertiser: adv}
	e.advertiser = wf
	e.resolver = &mapVRFResolver{vrfs: map[string]struct{ ifindex, table uint32 }{
		"vrf1":  {ifindex: 10, table: 100},
		"vrf2":  {ifindex: 11, table: 101},
		"built": {ifindex: 12, table: 102},
	}}

	res.set("vrf1", pluginSID)
	res.setFor("vrf2", 0x8002, pluginSID2)

	b1 := claimedBinding()
	b2 := claimedBinding()
	b2.VRFName = "vrf2"
	b2.RD = "65000:102"
	b2.EndpointBehavior = 0x8002

	if _, err := e.EnableVRF(b1); err != nil {
		t.Fatalf("EnableVRF vrf1: %v", err)
	}
	if _, err := e.EnableVRF(b2); err != nil {
		t.Fatalf("EnableVRF vrf2: %v", err)
	}
	e.OnRoute(100, netip.MustParsePrefix("10.100.1.1/32"), true)

	// Disable vrf1 while withdrawal fails -> leaves a tombstone scoped to vrf1.
	wf.setFail(true)
	e.DisableVRF("vrf1")

	// Unrelated vrf2 rebind and vrf2 reconcile must succeed despite vrf1's tombstone.
	if err := e.ReconcileClaimedVRFsFor("vrf2", nil); err != nil {
		t.Fatalf("unrelated vrf2 reconcile failed due to vrf1 tombstone: %v", err)
	}
	if err := e.ReconcileClaimedVRFsFor("", []uint16{0x8002}); err != nil {
		t.Fatalf("unrelated behavior 0x8002 reconcile failed due to vrf1 tombstone: %v", err)
	}
	b2New := b2
	b2New.RD = "65000:202"
	if err := e.AddVRF(b2New); err != nil {
		t.Fatalf("unrelated vrf2 rebind failed due to vrf1 tombstone: %v", err)
	}
	// vrf1's own reconcile or behavior 0x8001 reconcile still reports the failure.
	if err := e.ReconcileClaimedVRFsFor("vrf1", nil); err == nil {
		t.Fatal("vrf1 reconcile missed its own pending tombstone")
	}
	if err := e.ReconcileClaimedVRFsFor("", []uint16{claimedBehavior}); err == nil {
		t.Fatal("behavior 0x8001 reconcile missed vrf1's pending tombstone")
	}

	// Built-in endpoint_behavior == 0 rebind keeps legacy behavior on withdraw failure.
	bb := vrfFullBinding()
	bb.VRFName = "built"
	bb.RD = "65000:300"
	if _, err := e.EnableVRF(bb); err != nil {
		t.Fatalf("EnableVRF built: %v", err)
	}
	e.OnRoute(102, netip.MustParsePrefix("10.200.1.1/32"), true)
	bb2 := bb
	bb2.RD = "65000:301"
	if err := e.AddVRF(bb2); err != nil {
		t.Fatalf("built-in endpoint_behavior == 0 rebind must preserve legacy behavior on withdraw failure: %v", err)
	}
}

type mapVRFResolver struct {
	vrfs map[string]struct{ ifindex, table uint32 }
}

func (m *mapVRFResolver) Resolve(vrfName string) (uint32, uint32, error) {
	v, ok := m.vrfs[vrfName]
	if !ok {
		return 0, 0, errors.New("unknown vrf")
	}
	return v.ifindex, v.table, nil
}

// After Detach, ReconcileClaimedVRFsFor must refuse SID removal with
// ErrExporterDetached while claimed-behavior routes remain advertised, so a
// late shutdown removal cannot delete a dispatch entry that retained routes
// still reference.
func TestReconcileClaimedVRFsForAfterDetachPreservesSID(t *testing.T) {
	e, _, _, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	e.Detach()
	if err := e.ReconcileClaimedVRFsFor("vrf1", nil); !errors.Is(err, ErrExporterDetached) {
		t.Fatalf("ReconcileClaimedVRFsFor after Detach = %v, want ErrExporterDetached", err)
	}
	if err := e.ReconcileClaimedVRFsFor("other-vrf", nil); err != nil {
		t.Fatalf("unrelated VRF after Detach = %v, want nil", err)
	}
}

type liveRIBAdvertiser struct {
	mu          sync.Mutex
	live        map[bgp.RouteKey]bgp.VPNRoute
	advErr      error
	withdrawErr error
	canonical   bool
}

func newLiveRIBAdvertiser(canonical bool) *liveRIBAdvertiser {
	return &liveRIBAdvertiser{
		live:      make(map[bgp.RouteKey]bgp.VPNRoute),
		canonical: canonical,
	}
}

func (l *liveRIBAdvertiser) CanonicalRD(rd string) (string, error) {
	if canon, ok := canonicalizeRDNumeric(rd); ok {
		return canon, nil
	}
	return rd, nil
}

func (l *liveRIBAdvertiser) Advertise(_ context.Context, r bgp.VPNRoute) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.advErr != nil {
		return l.advErr
	}
	if l.canonical {
		if canon, ok := canonicalizeRDNumeric(r.RD); ok {
			r.RD = canon
		}
	}
	l.live[r.Key()] = r
	return nil
}

func (l *liveRIBAdvertiser) AdvertiseUnicast(_ context.Context, _ bgp.UnicastRoute) error {
	return nil
}

func (l *liveRIBAdvertiser) Withdraw(_ context.Context, key bgp.RouteKey) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.withdrawErr != nil {
		return l.withdrawErr
	}
	if l.canonical {
		if canon, ok := canonicalizeRDNumeric(key.RD); ok {
			key.RD = canon
		}
	}
	delete(l.live, key)
	return nil
}

func (l *liveRIBAdvertiser) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.live)
}

func (l *liveRIBAdvertiser) has(key bgp.RouteKey) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	_, ok := l.live[key]
	return ok
}

// ReconcileClaimedVRFsFor must keep blocking SID removal while Stop is still
// draining routes (stopping=true) and after Close if a withdrawal remains in
// pendingWithdraw.
func TestReconcileClaimedVRFsForDuringAndAfterStop(t *testing.T) {
	e, _, _, res := newClaimedExporter(t)
	adv := newLiveRIBAdvertiser(false)
	e.advertiser = adv
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)

	// Simulate the window between halt(false) and Close() completing.
	e.halt(false)
	if err := e.ReconcileClaimedVRFsFor("vrf1", nil); !errors.Is(err, ErrExporterStopping) {
		t.Fatalf("ReconcileClaimedVRFsFor during Stop = %v, want ErrExporterStopping", err)
	}

	// If Close() fails to withdraw, ReconcileClaimedVRFsFor must still return an error.
	adv.mu.Lock()
	adv.withdrawErr = errors.New("bgp down during close")
	adv.mu.Unlock()
	e.Close()
	if err := e.ReconcileClaimedVRFsFor("vrf1", nil); err == nil {
		t.Fatal("ReconcileClaimedVRFsFor returned nil with pending withdrawal after Stop")
	}
	// Once BGP recovers, retrying clears the pending withdrawal and returns nil.
	adv.mu.Lock()
	adv.withdrawErr = nil
	adv.mu.Unlock()
	if err := e.ReconcileClaimedVRFsFor("vrf1", nil); err != nil {
		t.Fatalf("ReconcileClaimedVRFsFor after pending withdrawal clears = %v, want nil", err)
	}
}

// A pending withdrawal recorded under a non-canonical RD spelling ("065000:0001")
// must be cancelled when another VRF originates the same prefix under its
// canonical wire RD ("65000:1"), so a later retry does not withdraw the new path.
func TestPendingWithdrawCancelledByCanonicalRDReorigination(t *testing.T) {
	e, _, _, res := newClaimedExporter(t)
	t.Cleanup(e.Stop)
	adv := newLiveRIBAdvertiser(true)
	e.advertiser = adv
	e.resolver = &mapVRFResolver{vrfs: map[string]struct{ ifindex, table uint32 }{
		"vrf1": {ifindex: 10, table: 100},
		"vrf2": {ifindex: 11, table: 101},
	}}
	res.set("vrf1", pluginSID)
	res.set("vrf2", pluginSID)

	b1 := claimedBinding()
	b1.VRFName = "vrf1"
	b1.RD = "065000:0001"
	if _, err := e.EnableVRF(b1); err != nil {
		t.Fatalf("EnableVRF vrf1: %v", err)
	}
	p := netip.MustParsePrefix("10.100.16.1/32")
	e.OnRoute(100, p, true)

	// Disable vrf1 while withdraw fails -> leaves pending withdrawal for 065000:0001.
	adv.mu.Lock()
	adv.withdrawErr = errors.New("temporary withdraw error")
	adv.mu.Unlock()
	e.DisableVRF("vrf1")

	// vrf2 originates the same prefix under the canonical spelling "65000:1".
	b2 := claimedBinding()
	b2.VRFName = "vrf2"
	b2.RD = "65000:1"
	if _, err := e.EnableVRF(b2); err != nil {
		t.Fatalf("EnableVRF vrf2: %v", err)
	}
	e.OnRoute(101, p, true)

	// Recover withdraw and trigger a retry: must NOT withdraw vrf2's newly advertised route.
	adv.mu.Lock()
	adv.withdrawErr = nil
	adv.mu.Unlock()
	if err := e.ReconcileClaimedVRFsFor("", nil); err != nil {
		t.Fatalf("ReconcileClaimedVRFs: %v", err)
	}
	wantKey := bgp.RouteKey{Family: bgp.FamilyVPNv4, RD: "65000:1", Prefix: p.String()}
	if !adv.has(wantKey) {
		t.Fatal("stale non-canonical pending withdrawal deleted vrf2's newly originated route")
	}
}

// Disabling a dirty claimed VRF whose initial advertise failed must NOT
// originate an untracked route during DisableVRF; and on a quiet node, a dirty
// claimed VRF is advertised by the retry timer once the advertiser recovers,
// with no further route event.
func TestDirtyClaimedVRFDisableDoesNotOriginateAndQuietTimerRetries(t *testing.T) {
	arms := captureClaimedRetryTimer(t)
	e, _, _, res := newClaimedExporter(t)
	adv := newLiveRIBAdvertiser(false)
	e.advertiser = adv
	res.set("vrf1", pluginSID)
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}

	// Fail initial advertise -> VRF is dirty, nothing advertised.
	adv.mu.Lock()
	adv.advErr = errors.New("bgp transiently busy")
	adv.mu.Unlock()
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.1/32"), true)
	if adv.count() != 0 {
		t.Fatalf("expected 0 advertised routes after failure, got %d", adv.count())
	}

	// Recover advertiser and disable vrf1 immediately: DisableVRF must not originate.
	adv.mu.Lock()
	adv.advErr = nil
	adv.mu.Unlock()
	e.DisableVRF("vrf1")
	if adv.count() != 0 {
		t.Fatalf("DisableVRF originated %d untracked route(s) for dirty outgoing VRF", adv.count())
	}

	// Re-enable, fail once, then recover with NO further route events: the
	// armed retry advertises.
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("re-EnableVRF: %v", err)
	}
	adv.mu.Lock()
	adv.advErr = errors.New("bgp transiently busy")
	adv.mu.Unlock()
	arms.take()
	e.OnRoute(testTable, netip.MustParsePrefix("10.100.16.2/32"), true)
	if got := arms.take(); len(got) != 1 {
		t.Fatalf("retry arms after the failed advertise = %v, want one", got)
	}
	adv.mu.Lock()
	adv.advErr = nil
	adv.mu.Unlock()
	arms.fire(t)
	e.mu.Lock()
	n := len(e.vrfs["vrf1"].advertised)
	e.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d routes advertised after the retry, want 1", n)
	}
	if got := arms.take(); len(got) != 0 {
		t.Fatalf("the retry armed another after it succeeded: %v", got)
	}
}

// retryArms stands in for the exporter's retry timer in one test: it records
// the delay of every arm and keeps the callback, which runs only when the
// test fires it. The tests of this package do not run in parallel, so the
// replaced package variable is theirs alone.
type retryArms struct {
	mu     sync.Mutex
	delays []time.Duration
	armed  func()
}

func captureClaimedRetryTimer(t *testing.T) *retryArms {
	t.Helper()
	a := &retryArms{}
	old := claimedRetryAfterFunc
	claimedRetryAfterFunc = func(d time.Duration, f func()) *time.Timer {
		a.mu.Lock()
		a.delays = append(a.delays, d)
		a.armed = f
		a.mu.Unlock()
		tm := time.AfterFunc(time.Hour, func() {})
		tm.Stop()
		return tm
	}
	t.Cleanup(func() { claimedRetryAfterFunc = old })
	return a
}

// take returns the delays armed since the last call.
func (a *retryArms) take() []time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := a.delays
	a.delays = nil
	return out
}

// fire runs the callback of the last arm, as its timer would.
func (a *retryArms) fire(t *testing.T) {
	t.Helper()
	a.mu.Lock()
	f := a.armed
	a.armed = nil
	a.mu.Unlock()
	if f == nil {
		t.Fatal("no retry timer armed")
	}
	f()
}

type checkedErrorResolver struct {
	mu      sync.Mutex
	sid     netip.Addr
	st      bgp.SIDStructure
	ok      bool
	readErr error
}

func (r *checkedErrorResolver) ResolveClaimedVRFSID(vrfName string, behavior uint16) (netip.Addr, bgp.SIDStructure, bool) {
	sid, st, ok, _ := r.ResolveClaimedVRFSIDChecked(vrfName, behavior)
	return sid, st, ok
}

func (r *checkedErrorResolver) ResolveClaimedVRFSIDChecked(vrfName string, behavior uint16) (netip.Addr, bgp.SIDStructure, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.readErr != nil {
		return netip.Addr{}, bgp.SIDStructure{}, false, r.readErr
	}
	return r.sid, r.st, r.ok, nil
}

// A transient resolver map-read error must fail closed (withdraw) AND keep the
// VRF queued, so the retry timer re-advertises on a quiet VRF once the error
// clears.
func TestClaimedTransientResolverReadErrorFailsClosedAndRetries(t *testing.T) {
	arms := captureClaimedRetryTimer(t)
	e, adv, _, _ := newClaimedExporter(t)
	cr := &checkedErrorResolver{
		sid: netip.MustParseAddr("fc00:1::9"),
		st:  pluginStructure,
		ok:  true,
	}
	e.SetClaimedSIDResolver(cr)

	b := claimedBinding()
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	p := netip.MustParsePrefix("10.202.0.1/32")
	e.OnRoute(testTable, p, true)
	k := bgp.RouteKey{Family: bgp.FamilyVPNv4, RD: b.RD, Prefix: p.String()}
	if len(adv.advertised) != 1 {
		t.Fatalf("expected 1 advertised route before transient error, got %d", len(adv.advertised))
	}

	// Inject a transient read error and trigger reconcile: must withdraw fail-closed.
	cr.mu.Lock()
	cr.readErr = errors.New("transient bpf lookup error")
	cr.mu.Unlock()
	if err := e.ReconcileClaimedVRFsFor("", nil); err != nil {
		t.Fatalf("ReconcileClaimedVRFsFor: %v", err)
	}
	if len(adv.withdrawn) == 0 {
		t.Fatal("expected fail-closed withdrawal on transient resolver read error")
	}

	// Clear the transient error without any new events; the armed retry
	// re-advertises.
	cr.mu.Lock()
	cr.readErr = nil
	cr.mu.Unlock()
	arms.fire(t)
	e.mu.Lock()
	_, advertised := e.vrfs[b.VRFName].advertised[k]
	e.mu.Unlock()
	if !advertised {
		t.Fatal("quiet VRF was not advertised again by the retry after the read error cleared")
	}
}

// A resolver that keeps failing to read leaves the VRF with nothing advertised
// and nothing to do but ask again. Each retry arms the next one with twice
// the delay, up to the cap. Once nothing is left -- here because a reconcile
// outside the timer succeeded -- the timer stops, and the next failure starts
// over at the first delay.
func TestClaimedRetryBackoffGrowsAcrossRepeatedResolverErrors(t *testing.T) {
	arms := captureClaimedRetryTimer(t)
	e, adv, _, _ := newClaimedExporter(t)
	cr := &checkedErrorResolver{
		sid: netip.MustParseAddr("fc00:1::9"),
		st:  pluginStructure,
		ok:  true,
	}
	e.SetClaimedSIDResolver(cr)
	setReadErr := func(err error) {
		cr.mu.Lock()
		cr.readErr = err
		cr.mu.Unlock()
	}

	b := claimedBinding()
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.202.0.1/32"), true)
	if n := len(adv.advertisedRoutes()); n != 1 {
		t.Fatalf("expected 1 advertised route before the read error, got %d", n)
	}

	setReadErr(errors.New("transient bpf lookup error"))
	if err := e.ReconcileClaimedVRFsFor("", nil); err != nil {
		t.Fatalf("ReconcileClaimedVRFsFor: %v", err)
	}
	if n := len(adv.withdrawnKeys()); n != 1 {
		t.Fatalf("expected the route withdrawn on the read error, got %d withdrawals", n)
	}
	want := []time.Duration{claimedRetryInterval}
	for d := claimedRetryInterval * 2; len(want) < 9; d = min(2*d, claimedRetryMaxInterval) {
		want = append(want, d)
	}
	for range len(want) - 1 {
		arms.fire(t)
	}
	if got := arms.take(); !slices.Equal(got, want) {
		t.Fatalf("retry delays with the resolver still failing = %v, want %v", got, want)
	}

	// The read works again and a reconcile outside the timer advertises:
	// nothing is left, so the armed timer is dropped and the delay starts over.
	setReadErr(nil)
	if err := e.ReconcileClaimedVRFsFor("", nil); err != nil {
		t.Fatalf("ReconcileClaimedVRFsFor after recovery: %v", err)
	}
	if n := len(adv.advertisedRoutes()); n != 2 {
		t.Fatalf("expected the route advertised again after recovery, got %d advertisements", n)
	}
	e.mu.Lock()
	armed, backoff := e.retryTimer != nil, e.retryBackoff
	e.mu.Unlock()
	if armed || backoff != 0 {
		t.Fatalf("after recovery: timer armed=%v backoff=%v, want neither", armed, backoff)
	}
	setReadErr(errors.New("transient bpf lookup error"))
	if err := e.ReconcileClaimedVRFsFor("", nil); err != nil {
		t.Fatalf("ReconcileClaimedVRFsFor: %v", err)
	}
	if got := arms.take(); !slices.Equal(got, []time.Duration{claimedRetryInterval}) {
		t.Fatalf("retry delays after a fresh failure = %v, want [%v]", got, claimedRetryInterval)
	}
}

// Stop and Detach mark the exporter stopping before the route watcher has
// drained, so a route event already in flight can still arrive. A built-in
// VRF's event is applied as it always was -- a deleted prefix is withdrawn
// rather than left for the peers to keep as stale -- while a VRF bound to a
// claimed behavior originates and withdraws nothing from then on.
func TestRouteEventsInFlightWhileStopping(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	e.resolver = &mapVRFResolver{vrfs: map[string]struct{ ifindex, table uint32 }{
		"vrf1":  {ifindex: 10, table: 100},
		"built": {ifindex: 12, table: 102},
	}}
	res.set("vrf1", pluginSID)
	built := testBinding()
	built.VRFName, built.RD = "built", "65000:300"
	if _, err := e.EnableVRF(built); err != nil {
		t.Fatalf("EnableVRF built: %v", err)
	}
	if _, err := e.EnableVRF(claimedBinding()); err != nil {
		t.Fatalf("EnableVRF vrf1: %v", err)
	}
	e.OnRoute(102, netip.MustParsePrefix("10.200.1.1/32"), true)
	e.OnRoute(100, netip.MustParsePrefix("10.100.1.1/32"), true)
	if n := len(adv.advertised); n != 2 {
		t.Fatalf("%d routes advertised before Detach, want 2", n)
	}

	e.Detach()
	e.OnRoute(102, netip.MustParsePrefix("10.200.1.1/32"), false)
	e.OnRoute(102, netip.MustParsePrefix("10.200.1.2/32"), true)
	e.OnRoute(100, netip.MustParsePrefix("10.100.1.1/32"), false)
	e.OnRoute(100, netip.MustParsePrefix("10.100.1.2/32"), true)

	if got := keysOf(adv.withdrawn); !slices.Equal(got, []string{"10.200.1.1/32"}) {
		t.Errorf("withdrawn after Detach %v, want only the built-in VRF's deleted prefix", got)
	}
	if got := prefixesOf(adv.advertised); !slices.Equal(got, []string{"10.100.1.1/32", "10.200.1.1/32", "10.200.1.2/32"}) {
		t.Errorf("advertised %v, want the built-in VRF's new prefix and nothing new for the claimed VRF", got)
	}
}

// A VRF bound to a claimed behavior needs an RD of its own: with another
// enabled VRF on the same RD, the same prefix would be advertised under one
// wire key with two SIDs, and either VRF losing its SID would withdraw the
// other's route. EnableVRF refuses the second binding, in either order and
// for any spelling of the RD. Two built-in VRFs sharing an RD are left as
// they are.
func TestClaimedVRFNeedsItsOwnRD(t *testing.T) {
	e, _, _, res := newClaimedExporter(t)
	e.resolver = &mapVRFResolver{vrfs: map[string]struct{ ifindex, table uint32 }{
		"vrf1":   {ifindex: 10, table: 100},
		"vrf2":   {ifindex: 11, table: 101},
		"built":  {ifindex: 12, table: 102},
		"built2": {ifindex: 13, table: 103},
	}}
	res.set("vrf1", pluginSID)

	claimed := claimedBinding()
	if _, err := e.EnableVRF(claimed); err != nil {
		t.Fatalf("EnableVRF vrf1: %v", err)
	}
	built := testBinding()
	built.VRFName = "built"
	built.RD = "065000:0100"
	if _, err := e.EnableVRF(built); err == nil {
		t.Fatal("a built-in VRF was enabled on the RD of a claimed-behavior VRF")
	}
	other := claimedBinding()
	other.VRFName = "vrf2"
	if _, err := e.EnableVRF(other); err == nil {
		t.Fatal("a second claimed-behavior VRF was enabled on the same RD")
	}

	// The other order: built-in first, then the claimed binding.
	e.DisableVRF("vrf1")
	built.RD = claimed.RD
	if _, err := e.EnableVRF(built); err != nil {
		t.Fatalf("EnableVRF built: %v", err)
	}
	if _, err := e.EnableVRF(claimed); err == nil {
		t.Fatal("a claimed-behavior VRF was enabled on the RD of a built-in VRF")
	}

	// Built-in VRFs sharing an RD keep working as before.
	built2 := built
	built2.VRFName = "built2"
	if _, err := e.EnableVRF(built2); err != nil {
		t.Fatalf("two built-in VRFs on one RD: %v", err)
	}
}

// A re-bind onto an RD another enabled VRF uses is refused before the VRF is
// torn down: the VRF keeps advertising under its current binding and nothing
// is withdrawn.
func TestRebindOntoConflictingRDKeepsTheVRF(t *testing.T) {
	e, adv, _, res := newClaimedExporter(t)
	e.resolver = &mapVRFResolver{vrfs: map[string]struct{ ifindex, table uint32 }{
		"vrf1": {ifindex: 10, table: 100},
		"vrf2": {ifindex: 11, table: 101},
	}}
	res.set("vrf1", pluginSID)
	a := claimedBinding()
	b := claimedBinding()
	b.VRFName, b.RD = "vrf2", "65000:200"
	for _, binding := range []vrfbgp.Binding{a, b} {
		if _, err := e.EnableVRF(binding); err != nil {
			t.Fatalf("EnableVRF %s: %v", binding.VRFName, err)
		}
	}
	e.OnRoute(100, netip.MustParsePrefix("10.100.16.1/32"), true)
	if len(adv.advertised) != 1 {
		t.Fatalf("%d routes advertised, want 1", len(adv.advertised))
	}

	rebind := a
	rebind.RD = b.RD
	rebind.Redistribute = []string{"static"}
	if err := e.AddVRF(rebind); err == nil {
		t.Fatal("AddVRF accepted an RD another enabled VRF uses")
	}
	if len(adv.withdrawn) != 0 {
		t.Fatalf("the refused re-bind withdrew %v", keysOf(adv.withdrawn))
	}
	e.OnRoute(100, netip.MustParsePrefix("10.100.16.2/32"), true)
	if got := prefixesOf(adv.advertised); !slices.Equal(got, []string{"10.100.16.1/32", "10.100.16.2/32"}) {
		t.Fatalf("advertised %v, want vrf1 still following its table", got)
	}
	for _, r := range adv.advertised {
		if r.RD != a.RD {
			t.Fatalf("route %s advertised under %s, want vrf1's own RD %s", r.Prefix, r.RD, a.RD)
		}
	}
}

// A removal in a claimed-behavior VRF at its max_prefixes cap takes the next
// held-back prefix the way a VRF with the built-in SIDs does, without
// rebuilding the routes of the whole table: it allocates no more for a large
// table than for a small one.
func TestClaimedVRFAtCapRefillsWithoutRebuildingTheTable(t *testing.T) {
	const local, limit = 4000, 100
	prefix := func(i int) netip.Prefix {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24)
	}
	e, adv, _, res := newClaimedExporter(t)
	res.set("vrf1", pluginSID)
	b := claimedBinding()
	b.MaxPrefixes = limit
	if _, err := e.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	for i := range local {
		e.OnRoute(testTable, prefix(i), true)
	}
	removed := 0
	allocs := testing.AllocsPerRun(50, func() {
		e.OnRoute(testTable, prefix(removed), false) // the lowest prefixes are the advertised ones
		removed++
	})
	if got := len(adv.advertised); got != limit+removed {
		t.Fatalf("advertised %d routes after %d removals at the cap, want %d", got, removed, limit+removed)
	}
	if last := adv.advertised[len(adv.advertised)-1].Prefix; last != prefix(limit+removed-1).String() {
		t.Errorf("last advertised %s, want the smallest held-back prefix %s", last, prefix(limit+removed-1))
	}
	if allocs > 100 {
		t.Errorf("a removal at the cap costs %.0f allocations with %d prefixes in the table, want no allocation per prefix of the table", allocs, local)
	}
}
