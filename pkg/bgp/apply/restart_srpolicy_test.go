package apply

import (
	"errors"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

type srPolicyGRDP struct {
	*fakeHeadend
	mu          sync.Mutex
	policies    map[uint32][]netip.Addr
	delErr      map[uint32]error
	highestHint uint32
}

func newSRPolicyGRDP() *srPolicyGRDP {
	return &srPolicyGRDP{
		fakeHeadend: newFakeHeadend(),
		policies:    make(map[uint32][]netip.Addr),
		delErr:      make(map[uint32]error),
	}
}

func (d *srPolicyGRDP) UpsertSRPolicyLists(id uint32, lists []bpf.PolicyList) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.policies[id] = slices.Clone(lists[0].Segments)
	return nil
}

func (d *srPolicyGRDP) DeleteSRPolicy(id uint32) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.delErr[id]; err != nil {
		return err
	}
	delete(d.policies, id)
	return nil
}

func (d *srPolicyGRDP) HighestSRPolicyIDInUse() (uint32, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	hi := d.highestHint
	for id := range d.policies {
		if id > hi {
			hi = id
		}
	}
	return hi, nil
}

func (d *srPolicyGRDP) ListSRPolicyIDs() ([]uint32, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]uint32, 0, len(d.policies))
	for id := range d.policies {
		out = append(out, id)
	}
	return out, nil
}

func (d *srPolicyGRDP) ListHeadendV4OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	out := make(map[bpf.HeadendID]bpf.OwnerTag, len(d.v4owners))
	for p, o := range d.v4owners {
		out[bpf.HeadendID{VRF: 0, Prefix: p}] = o
	}
	return out, nil
}

func (d *srPolicyGRDP) ListHeadendV6OwnerIDs() (map[bpf.HeadendID]bpf.OwnerTag, error) {
	out := make(map[bpf.HeadendID]bpf.OwnerTag, len(d.v6owners))
	for p, o := range d.v6owners {
		out[bpf.HeadendID{VRF: 0, Prefix: p}] = o
	}
	return out, nil
}

type memSRPolicyStore struct {
	mu      sync.Mutex
	ids     map[string]uint32
	saves   int
	blockCh chan struct{}
	savedCh chan struct{}
}

func (s *memSRPolicyStore) SRPolicyIDs() map[string]uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.ids)
}

func (s *memSRPolicyStore) SaveSRPolicyIDs(ids map[string]uint32) error {
	if s.blockCh != nil {
		<-s.blockCh
	}
	s.mu.Lock()
	s.ids = maps.Clone(ids)
	s.saves++
	s.mu.Unlock()
	if s.savedCh != nil {
		select {
		case s.savedCh <- struct{}{}:
		default:
		}
	}
	return nil
}

func TestSRPolicyGR_AdoptGCProtectionAndAsyncPersist(t *testing.T) {
	dp := newSRPolicyGRDP()
	ep1 := netip.MustParseAddr("2001:db8::1")
	ep2 := netip.MustParseAddr("2001:db8::2")
	seg1 := netip.MustParseAddr("fc00:1::1")
	seg2 := netip.MustParseAddr("fc00:2::1")

	// Seed earlier-run sr_policy_map entries 7 (kept) and 12 (withdrawn).
	dp.policies[7] = []netip.Addr{seg1}
	dp.policies[12] = []netip.Addr{seg2}

	blockCh := make(chan struct{})
	store := &memSRPolicyStore{
		ids: map[string]uint32{
			"100/2001:db8::1": 7,
			"200/2001:db8::2": 12,
		},
		blockCh: blockCh,
		savedCh: make(chan struct{}, 4),
	}

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
		WithGracefulRestart(), WithSRPolicyIDStore(store))

	// Even while store.SaveSRPolicyIDs is blocked on blockCh, BGP Apply MUST
	// complete immediately without deadlocking or blocking on the store!
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Colored VPN route arrives, references policy 7, then withdraws BEFORE SweepRetained!
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: "10.1.0.0/24", RD: "65000:1",
			SRv6SID: "fd00:1:1:a::", Color: 100, NextHop: ep1.String(),
		}})
		a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, IsWithdraw: true, VPN: &bgp.VPNRoute{
			Family: bgp.FamilyVPNv4, Prefix: "10.1.0.0/24", RD: "65000:1",
		}})
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("BGP Apply blocked on SRPolicyIDStore.SaveSRPolicyIDs")
	}

	// Verify gc() did NOT delete or recycle retained policy 7 while retaining==true!
	if got := a.srPolicy.idOf(100, ep1); got != 7 {
		t.Fatalf("policy {100, ep1} id = %d, want retained 7 preserved before sweep", got)
	}
	if _, ok := dp.policies[7]; !ok {
		t.Fatal("sr_policy_map[7] was deleted before SweepRetained")
	}
	if _, ok := dp.policies[12]; !ok {
		t.Fatal("sr_policy_map[12] was deleted before SweepRetained")
	}

	// Now SR Policy {100, ep1} arrives via BGP -> keeps id 7!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilySRPolicyIPv6, SRPolicy: &bgp.SRPolicy{
		Color: 100, Endpoint: ep1,
		Candidates: []bgp.CandidatePath{{Origin: bgp.OriginBGP, Distinguisher: 1, Preference: 100, SegmentList: []netip.Addr{seg1}}},
	}})
	// Brand-new policy {300, ep2} allocates above max(7, 12) = 13!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilySRPolicyIPv6, SRPolicy: &bgp.SRPolicy{
		Color: 300, Endpoint: ep2,
		Candidates: []bgp.CandidatePath{{Origin: bgp.OriginBGP, Distinguisher: 1, Preference: 100, SegmentList: []netip.Addr{seg2}}},
	}})
	if got := a.srPolicy.idOf(300, ep2); got <= 12 {
		t.Fatalf("new SR Policy id = %d, want > 12", got)
	}

	// Unblock store and run SweepRetained -> id 12 is swept, id 7 and id 13 remain!
	close(blockCh)
	res, err := a.SweepRetained()
	if err != nil {
		t.Fatalf("SweepRetained: %v", err)
	}
	if res.SRPolicies != 1 || res.Failed != 0 {
		t.Fatalf("SweepRetained = %+v, want SRPolicies=1 Failed=0", res)
	}
	if _, ok := dp.policies[12]; ok {
		t.Fatal("unreferenced sr_policy_map[12] survived SweepRetained")
	}
	if _, ok := dp.policies[7]; !ok {
		t.Fatal("adopted sr_policy_map[7] deleted by SweepRetained")
	}

	// Close flushes the final snapshot cleanly.
	a.Close()
	saved := store.SRPolicyIDs()
	if saved["100/2001:db8::1"] != 7 || saved["300/2001:db8::2"] != 13 {
		t.Fatalf("persisted sr_policy_ids = %v, want 100->7 and 300->13", saved)
	}
	if _, exists := saved["200/2001:db8::2"]; exists {
		t.Fatalf("swept policy still in persisted sr_policy_ids: %v", saved)
	}
}

func TestSRPolicyGR_UpgradeBootWithoutSavedIDs(t *testing.T) {
	dp := newSRPolicyGRDP()
	// Old state.json has no sr_policy_ids, but pinned sr_policy_map holds id 15.
	dp.policies[15] = []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	dp.highestHint = 15

	store := &memSRPolicyStore{} // empty SRPolicyIDs() simulating old state.json
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
		WithGracefulRestart(), WithSRPolicyIDStore(store))
	t.Cleanup(a.Close)

	ep := netip.MustParseAddr("2001:db8::9")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilySRPolicyIPv6, SRPolicy: &bgp.SRPolicy{
		Color: 500, Endpoint: ep,
		Candidates: []bgp.CandidatePath{{Origin: bgp.OriginBGP, Distinguisher: 1, Preference: 100, SegmentList: []netip.Addr{netip.MustParseAddr("fc00:9::1")}}},
	}})
	if got := a.srPolicy.idOf(500, ep); got <= 15 {
		t.Fatalf("upgrade boot allocated id %d <= surviving 15", got)
	}
	// Surviving id 15 stays until SweepRetained, then sweeps cleanly.
	if _, ok := dp.policies[15]; !ok {
		t.Fatal("surviving id 15 deleted before SweepRetained")
	}
	res, err := a.SweepRetained()
	if err != nil || res.SRPolicies != 1 {
		t.Fatalf("SweepRetained = (%+v, %v), want SRPolicies=1", res, err)
	}
	if _, ok := dp.policies[15]; ok {
		t.Fatal("surviving id 15 not swept after EoR")
	}
}

func TestSRPolicyGR_StuckVPNTriggerHoldsBackSRPolicySweep(t *testing.T) {
	dp := newSRPolicyGRDP()
	const asn = 65000
	segs, n, _ := bpf.ParseSegments([]string{"fd00:1:1:a::"})
	// Seed a retained VPN trigger pointing at policy_id 9 and sr_policy_map[9].
	dp.v4created["10.5.0.0/24"] = &bpf.HeadendEntry{Mode: 2, NumSegments: n, Segments: segs, PolicyId: 9, GroupId: 1}
	dp.v4owners["10.5.0.0/24"] = bpf.OwnerBGPVPN(asn, "")
	dp.ecmpGroups[1] = []bpf.EcmpPath{{Entry: dp.v4created["10.5.0.0/24"], Weight: 1}}
	dp.ecmpOwners[1] = bpf.OwnerBGPVPNGroup(asn)
	dp.policies[9] = []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	dp.deleteErr = errors.New("injected vpn trigger delete error")

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
	t.Cleanup(a.Close)

	// SweepRetained: VPN trigger delete fails -> SR Policy 9 MUST NOT be deleted yet!
	res, err := a.SweepRetained()
	if err == nil || res.SRPolicies != 0 {
		t.Fatalf("SweepRetained = (%+v, %v), want error and SRPolicies=0", res, err)
	}
	if _, ok := dp.policies[9]; !ok {
		t.Fatal("sr_policy_map[9] was deleted while retained VPN trigger was still stuck!")
	}

	// Clear VPN trigger delete error -> ReconcileTracked sweeps VPN trigger, VPN group, AND deferred SR Policy 9!
	dp.deleteErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked after clearing deleteErr: %v", err)
	}
	if _, ok := dp.v4created["10.5.0.0/24"]; ok {
		t.Fatal("VPN trigger still present after ReconcileTracked")
	}
	if _, ok := dp.policies[9]; ok {
		t.Fatal("deferred sr_policy_map[9] not swept after VPN trigger cleared")
	}
}

func TestSRPolicy_LLGRStaleCandidateDePreference(t *testing.T) {
	dp := newSRPolicyGRDP()
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	ep := netip.MustParseAddr("2001:db8::2")
	segHigh := netip.MustParseAddr("fc00:1::1")
	segLow := netip.MustParseAddr("fc00:2::1")
	segLocal := netip.MustParseAddr("fc00:3::1")
	p1 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.1")}
	p2 := bgp.PathSource{Peer: netip.MustParseAddr("192.0.2.2")}

	// High-pref (200) candidate from p1 wins over low-pref (100) from p2.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilySRPolicyIPv6, Source: p1, SRPolicy: &bgp.SRPolicy{
		Color: 100, Endpoint: ep,
		Candidates: []bgp.CandidatePath{{Origin: bgp.OriginBGP, Distinguisher: 1, Preference: 200, SegmentList: []netip.Addr{segHigh}}},
	}})
	a.Apply(bgp.RouteEvent{Family: bgp.FamilySRPolicyIPv6, Source: p2, SRPolicy: &bgp.SRPolicy{
		Color: 100, Endpoint: ep,
		Candidates: []bgp.CandidatePath{{Origin: bgp.OriginBGP, Distinguisher: 2, Preference: 100, SegmentList: []netip.Addr{segLow}}},
	}})
	id := a.srPolicy.idOf(100, ep)
	if !slices.Equal(dp.policies[id], []netip.Addr{segHigh}) {
		t.Fatalf("active transport = %v, want %v", dp.policies[id], segHigh)
	}

	// Mark high-pref candidate LLGR_STALE -> fresh low-pref candidate MUST win!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilySRPolicyIPv6, Source: p1, LLGRStale: true, SRPolicy: &bgp.SRPolicy{
		Color: 100, Endpoint: ep,
		Candidates: []bgp.CandidatePath{{Origin: bgp.OriginBGP, Distinguisher: 1, Preference: 200, SegmentList: []netip.Addr{segHigh}}},
	}})
	if !slices.Equal(dp.policies[id], []netip.Addr{segLow}) {
		t.Fatalf("active transport after p1 stale = %v, want fresh %v", dp.policies[id], segLow)
	}

	// Withdraw p2 -> sole stale candidate p1 remains active!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilySRPolicyIPv6, Source: p2, IsWithdraw: true, SRPolicy: &bgp.SRPolicy{
		Color: 100, Endpoint: ep,
		Candidates: []bgp.CandidatePath{{Origin: bgp.OriginBGP, Distinguisher: 2}},
	}})
	if !slices.Equal(dp.policies[id], []netip.Addr{segHigh}) {
		t.Fatalf("active transport with sole stale candidate = %v, want %v", dp.policies[id], segHigh)
	}

	// Local operator candidate (even lower preference 50) beats LLGR_STALE BGP candidate (pref 200)!
	a.ApplyLocalSRPolicy(LocalSRPolicy(100, ep, []netip.Addr{segLocal}, 50), false)
	if !slices.Equal(dp.policies[id], []netip.Addr{segLocal}) {
		t.Fatalf("active transport with local candidate vs stale BGP = %v, want local %v", dp.policies[id], segLocal)
	}
}

func TestSRPolicyGR_AdoptedButNeverInstalledPolicySweepsStaleMapEntry(t *testing.T) {
	dp := newSRPolicyGRDP()
	ep1 := netip.MustParseAddr("2001:db8::1")
	ep2 := netip.MustParseAddr("2001:db8::2")
	ep3 := netip.MustParseAddr("2001:db8::3")
	segStale := netip.MustParseAddr("fc00:dead::1")

	// Three earlier-run policies saved in state and present in sr_policy_map:
	//  - id 7: referenced by a re-advertised colored VPN route, policy withdrawn during restart.
	//  - id 9: only an unusable SR Policy candidate arrives during restart.
	//  - id 11: referenced by a colored VPN route whose stale map delete fails during sweep.
	dp.policies[7] = []netip.Addr{segStale}
	dp.policies[9] = []netip.Addr{segStale}
	dp.policies[11] = []netip.Addr{segStale}
	dp.delErr[11] = errors.New("transient delete error")

	store := &memSRPolicyStore{
		ids: map[string]uint32{
			"100/2001:db8::1": 7,
			"200/2001:db8::2": 9,
			"300/2001:db8::3": 11,
		},
	}

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(),
		WithGracefulRestart(), WithSRPolicyIDStore(store))
	t.Cleanup(a.Close)

	// VPN route for color 100 adopts id 7; policy {100, ep1} never arrives.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.1.0.0/24", RD: "65000:1",
		SRv6SID: "fd00:1:1:a::", Color: 100, NextHop: ep1.String(),
	}})
	// Unusable candidate (empty segment list) arrives for {200, ep2}, adopting id 9.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilySRPolicyIPv6, SRPolicy: &bgp.SRPolicy{
		Color: 200, Endpoint: ep2,
		Candidates: []bgp.CandidatePath{{Origin: bgp.OriginBGP, Distinguisher: 1, Preference: 100}},
	}})
	// VPN route for color 300 adopts id 11; its delete will fail during sweep.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.3.0.0/24", RD: "65000:3",
		SRv6SID: "fd00:1:1:c::", Color: 300, NextHop: ep3.String(),
	}})

	// Before SweepRetained, all three pre-restart map entries stay intact.
	for _, id := range []uint32{7, 9, 11} {
		if _, ok := dp.policies[id]; !ok {
			t.Fatalf("sr_policy_map[%d] removed before SweepRetained", id)
		}
	}

	res, err := a.SweepRetained()
	if err == nil {
		t.Fatalf("SweepRetained succeeded despite injected delete error on id 11: %+v", res)
	}
	if res.SRPolicies != 2 || res.Failed != 1 {
		t.Fatalf("SweepRetained = %+v, want SRPolicies=2 Failed=1", res)
	}
	// Stale map entries 7 and 9 MUST be deleted while their states/ids stay allocated.
	if _, ok := dp.policies[7]; ok {
		t.Fatal("stale sr_policy_map[7] survived SweepRetained even though no policy was installed")
	}
	if got := a.srPolicy.idOf(100, ep1); got != 7 {
		t.Fatalf("referenced policy {100, ep1} lost its id: got %d, want 7", got)
	}
	if _, ok := dp.policies[9]; ok {
		t.Fatal("stale sr_policy_map[9] survived SweepRetained with only an unusable candidate")
	}
	if got := a.srPolicy.idOf(200, ep2); got != 9 {
		t.Fatalf("unusable policy {200, ep2} lost its id: got %d, want 9", got)
	}

	// Withdraw the VPN route for color 300 while DeleteSRPolicy(11) still fails:
	// gc() must NOT recycle id 11 onto freeIDs while stale sr_policy_map[11] exists!
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, IsWithdraw: true, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.3.0.0/24", RD: "65000:3",
	}})
	epNew := netip.MustParseAddr("2001:db8::99")
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.9.0.0/24", RD: "65000:9",
		SRv6SID: "fd00:1:1:9::", Color: 900, NextHop: epNew.String(),
	}})
	if got := a.srPolicy.idOf(900, epNew); got == 11 {
		t.Fatal("gc recycled id 11 while stale sr_policy_map[11] could not be deleted")
	}

	// Clear the delete error on 11 and run ReconcileTracked -> stale entry 11 sweeps and id 11 is freed!
	delete(dp.delErr, 11)
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked after clearing delete error: %v", err)
	}
	if _, ok := dp.policies[11]; ok {
		t.Fatal("stale sr_policy_map[11] still present after ReconcileTracked")
	}
	if got := a.srPolicy.idOf(300, ep3); got != 0 {
		t.Fatalf("reaped policy {300, ep3} still holds id %d", got)
	}

	// Withdrawing color 100's VPN route now safely recycles id 7 (with no stale map entry).
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyVPNv4, IsWithdraw: true, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.1.0.0/24", RD: "65000:1",
	}})
	if got := a.srPolicy.idOf(100, ep1); got != 0 {
		t.Fatalf("withdrawn policy {100, ep1} still holds id %d", got)
	}
}

// An earlier-run VPN trigger that stays after the sweep (its removal keeps
// failing) keeps the SR Policy it refers to, and only that one: the sweep
// removes the earlier run's other sr_policy_map entries, and policies this run
// lets go are collected again. The kept entry goes once the trigger is gone.
func TestSRPolicyGR_RemainingVPNTriggerKeepsOnlyTheSRPolicyItRefersTo(t *testing.T) {
	dp := &srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refs: map[uint32]struct{}{9: {}}}
	const asn = 65000
	segs, n, _ := bpf.ParseSegments([]string{"fd00:1:1:a::"})
	dp.v4created["10.5.0.0/24"] = &bpf.HeadendEntry{Mode: 2, NumSegments: n, Segments: segs, PolicyId: 9, GroupId: 1}
	dp.v4owners["10.5.0.0/24"] = bpf.OwnerBGPVPN(asn, "")
	dp.ecmpGroups[1] = []bpf.EcmpPath{{Entry: dp.v4created["10.5.0.0/24"], Weight: 1}}
	dp.ecmpOwners[1] = bpf.OwnerBGPVPNGroup(asn)
	dp.policies[9] = []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	dp.policies[12] = []netip.Addr{netip.MustParseAddr("fc00:2::1")}
	dp.deleteErr = errors.New("injected vpn trigger delete error")

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
	t.Cleanup(a.Close)
	ep := netip.MustParseAddr("2001:db8::7")
	a.ApplyLocalSRPolicy(LocalSRPolicy(7, ep, oneSeg("fd00:7::"), 0), false)

	res, err := a.SweepRetained()
	if err == nil || res.SRPolicies != 1 {
		t.Fatalf("SweepRetained = (%+v, %v), want the trigger's error and SRPolicies=1", res, err)
	}
	if _, ok := dp.policies[9]; !ok {
		t.Fatal("sr_policy_map[9] was deleted while the earlier trigger that refers to it remains")
	}
	if _, ok := dp.policies[12]; ok {
		t.Fatal("sr_policy_map[12], which nothing refers to, was kept while the earlier trigger remains")
	}
	a.ApplyLocalSRPolicy(LocalSRPolicy(7, ep, nil, 0), true)
	if id := a.srPolicy.idOf(7, ep); id != 0 {
		t.Fatalf("withdrawn policy keeps id %d: garbage collection is still held back", id)
	}

	dp.deleteErr = nil
	dp.refs = map[uint32]struct{}{}
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked after clearing deleteErr: %v", err)
	}
	if _, ok := dp.policies[9]; ok {
		t.Fatal("sr_policy_map[9] not swept after the earlier trigger went")
	}
	if a.srPolicy.hasPendingSweep() {
		t.Error("the SR Policy sweep still has work after the retained VPN state went")
	}
}

// When the references cannot be read, the sweep keeps every earlier entry and
// counts a failure, so the tracked pass reads them again and sweeps then, with
// the earlier trigger still in place.
func TestSRPolicyGR_UnreadReferencesAreReadAgainByTheTrackedPass(t *testing.T) {
	dp := &srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refs: map[uint32]struct{}{9: {}}, refsErr: errors.New("injected refs error")}
	const asn = 65000
	segs, n, _ := bpf.ParseSegments([]string{"fd00:1:1:a::"})
	dp.v4created["10.5.0.0/24"] = &bpf.HeadendEntry{Mode: 2, NumSegments: n, Segments: segs, PolicyId: 9}
	dp.v4owners["10.5.0.0/24"] = bpf.OwnerBGPVPN(asn, "")
	dp.policies[9] = []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	dp.policies[12] = []netip.Addr{netip.MustParseAddr("fc00:2::1")}
	dp.deleteErr = errors.New("injected vpn trigger delete error")

	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", asn, zap.NewNop(), WithGracefulRestart())
	t.Cleanup(a.Close)
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("SweepRetained succeeded although the trigger and the references failed")
	}
	if len(dp.policies) != 2 {
		t.Fatalf("sr_policy_map = %v, want both earlier entries kept while the references are unknown", dp.policies)
	}
	var twe *TrackedWriteError
	if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.SRPolicy != 1 {
		t.Fatalf("ReconcileTracked = %v, want one SR Policy failure", err)
	}
	dp.refsErr = nil
	if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.SRPolicy != 0 {
		t.Fatalf("ReconcileTracked = %v, want the trigger failing alone", err)
	}
	if _, ok := dp.policies[12]; ok {
		t.Error("sr_policy_map[12] kept after the references were read")
	}
	if _, ok := dp.policies[9]; !ok {
		t.Error("sr_policy_map[9] deleted while the earlier trigger that refers to it remains")
	}
}

// keptIDSetup is an applier under graceful restart whose earlier run left the
// trigger of 10.5.0.0/24 naming policy_id 9, saved for (7, 2001:db8::7), with
// a removal of that trigger that keeps failing.
func keptIDSetup(t *testing.T) (*Applier, *srPolicyRefDP, netip.Addr) {
	t.Helper()
	dp := &srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refs: map[uint32]struct{}{9: {}}}
	const asn = 65000
	segs, n, _ := bpf.ParseSegments([]string{"fd00:1:1:a::"})
	dp.v4created["10.5.0.0/24"] = &bpf.HeadendEntry{Mode: 2, NumSegments: n, Segments: segs, PolicyId: 9}
	dp.v4owners["10.5.0.0/24"] = bpf.OwnerBGPVPN(asn, "")
	dp.policies[9] = []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	dp.deleteErr = errors.New("injected vpn trigger delete error")
	store := &memSRPolicyStore{ids: map[string]uint32{"7/2001:db8::7": 9}}
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", asn, zap.NewNop(),
		WithGracefulRestart(), WithSRPolicyIDStore(store))
	t.Cleanup(a.Close)
	return a, dp, netip.MustParseAddr("2001:db8::7")
}

func coloredVPN(prefix string, color uint32, nh netip.Addr, withdraw bool) bgp.RouteEvent {
	return bgp.RouteEvent{Family: bgp.FamilyVPNv4, IsWithdraw: withdraw, VPN: &bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: prefix, RD: "65000:1",
		SRv6SID: "fd00:1:1:a::", Color: color, NextHop: nh.String(),
	}}
}

// An id this run took back stays out of reuse while the earlier trigger that
// names it remains, whether its policy was let go after the sweep or before.
func TestSRPolicyGR_IDTakenBackIsNotReusedWhileAnEarlierTriggerNamesIt(t *testing.T) {
	for name, beforeSweep := range map[string]bool{"withdrawn after the sweep": false, "withdrawn before the sweep": true} {
		t.Run(name, func(t *testing.T) {
			a, _, ep := keptIDSetup(t)
			a.ApplyLocalSRPolicy(LocalSRPolicy(7, ep, oneSeg("fd00:7::"), 0), false)
			if id := a.srPolicy.idOf(7, ep); id != 9 {
				t.Fatalf("policy (7, %s) has id %d, want the saved 9", ep, id)
			}
			if beforeSweep {
				a.ApplyLocalSRPolicy(LocalSRPolicy(7, ep, nil, 0), true)
			}
			if _, err := a.SweepRetained(); err == nil {
				t.Fatal("SweepRetained succeeded although the trigger's removal fails")
			}
			if !beforeSweep {
				a.ApplyLocalSRPolicy(LocalSRPolicy(7, ep, nil, 0), true)
			}
			ep2 := netip.MustParseAddr("2001:db8::8")
			a.ApplyLocalSRPolicy(LocalSRPolicy(8, ep2, oneSeg("fd00:8::"), 0), false)
			if id := a.srPolicy.idOf(8, ep2); id == 9 {
				t.Fatalf("id 9, which the remaining earlier trigger names, was given to policy (8, %s)", ep2)
			}
		})
	}
}

// A policy received after the sweep gets a new id, as after any sweep, and
// the kept entry stays with the earlier trigger that names it.
func TestSRPolicyGR_PolicyAfterTheSweepLeavesAKeptIDAlone(t *testing.T) {
	a, dp, ep := keptIDSetup(t)
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("SweepRetained succeeded although the trigger's removal fails")
	}
	a.ApplyLocalSRPolicy(LocalSRPolicy(7, ep, oneSeg("fd00:7::"), 0), false)
	if id := a.srPolicy.idOf(7, ep); id == 9 || id == 0 {
		t.Fatalf("policy (7, %s) has id %d, want a new one", ep, id)
	}
	if got := dp.policies[9]; !slices.Equal(got, []netip.Addr{netip.MustParseAddr("fc00:1::1")}) {
		t.Errorf("sr_policy_map[9] = %v, want the earlier transport the trigger forwards with", got)
	}
}

// The entry of a kept id that a route of this run took back, for a policy not
// received again, goes at the sweep; a removal of it that fails is retried by
// the tracked pass while the earlier trigger remains.
func TestSRPolicyGR_FailedRemovalOfAKeptIDTakenBackIsRetried(t *testing.T) {
	a, dp, ep := keptIDSetup(t)
	a.Apply(coloredVPN("10.1.0.0/24", 7, netip.MustParseAddr("2001:db8::7"), false))
	if id := a.srPolicy.idOf(7, ep); id != 9 {
		t.Fatalf("policy (7, %s) has id %d, want the saved 9", ep, id)
	}
	dp.delErr[9] = errors.New("injected sr_policy_map delete error")
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("SweepRetained succeeded although removals fail")
	}
	if _, ok := dp.policies[9]; !ok {
		t.Fatal("sr_policy_map[9] went although its removal failed")
	}
	delete(dp.delErr, 9)
	var twe *TrackedWriteError
	if err := a.ReconcileTracked(); !errors.As(err, &twe) || twe.SRPolicy != 0 {
		t.Fatalf("ReconcileTracked = %v, want the trigger failing alone", err)
	}
	if _, ok := dp.policies[9]; ok {
		t.Error("sr_policy_map[9], of a policy not received again, was not removed by the tracked pass")
	}
	if id := a.srPolicy.idOf(7, ep); id != 9 {
		t.Errorf("policy (7, %s) has id %d, want 9 kept with its route", ep, id)
	}
}

// What the sweep kept is let go once the earlier triggers are gone: a policy
// and its id are collected as usual afterwards.
func TestSRPolicyGR_KeptIDsAreLetGoOnceTheEarlierTriggersAreGone(t *testing.T) {
	a, dp, ep := keptIDSetup(t)
	nh := netip.MustParseAddr("2001:db8::7")
	a.Apply(coloredVPN("10.1.0.0/24", 7, nh, false))
	if id := a.srPolicy.idOf(7, ep); id != 9 {
		t.Fatalf("policy (7, %s) has id %d, want the saved 9", ep, id)
	}
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("SweepRetained succeeded although the trigger's removal fails")
	}
	a.ApplyLocalSRPolicy(LocalSRPolicy(7, ep, oneSeg("fd00:7::"), 0), false)
	dp.deleteErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked = %v", err)
	}
	a.Apply(coloredVPN("10.1.0.0/24", 7, nh, true))
	a.ApplyLocalSRPolicy(LocalSRPolicy(7, ep, nil, 0), true)
	if id := a.srPolicy.idOf(7, ep); id != 0 {
		t.Errorf("policy (7, %s) keeps id %d after its route and candidate went", ep, id)
	}
	if a.srPolicy.hasPendingSweep() {
		t.Error("the SR Policy sweep still has work after the retained VPN state went")
	}
}

// A second unwritten destination can outlast the first. The tracked pass
// can reclaim the first one's transport as soon as its trigger goes away.
func TestSRPolicyGR_OneUnwrittenTriggerOutlastsAnother(t *testing.T) {
	dp := &srPolicyRefDP{srPolicyGRDP: newSRPolicyGRDP(), refs: map[uint32]struct{}{9: {}, 12: {}}}
	const first, second = "10.5.0.0/24", "10.6.0.0/24"
	for prefix, id := range map[string]uint32{first: 9, second: 12} {
		dp.v4created[prefix] = &bpf.HeadendEntry{Mode: 2, PolicyId: id}
		dp.v4owners[prefix] = bpf.OwnerBGPVPN(65000, "")
		dp.policies[id] = []netip.Addr{netip.MustParseAddr("fc00:1::1")}
	}
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "missing", 65000, zap.NewNop(), WithGracefulRestart())
	t.Cleanup(a.Close)
	asked := 0
	a.SetTrackedRetry(func() { asked++ })
	for _, prefix := range []string{first, second} {
		a.Apply(vpnEvent(prefix, "65000:1", "fd00:1:1:a::", "fd00::1", false))
	}
	if _, err := a.SweepRetained(); err != nil || len(dp.policies) != 2 {
		t.Fatalf("sweep with two unwritten triggers: policies=%v err=%v", dp.policies, err)
	}
	if asked != 0 {
		t.Fatal("waiting for the source locator should not start a retry series")
	}
	a.Apply(vpnEvent(first, "65000:1", "fd00:1:1:a::", "fd00::1", true))
	if asked != 1 {
		t.Errorf("partial withdrawal asked for %d passes, want 1", asked)
	}
	if dp.v4created[first] != nil || dp.v4created[second] == nil {
		t.Fatalf("expected only the second trigger after withdrawal, got %v", dp.v4created)
	}
	delete(dp.refs, 9)
	if err := a.ReconcileTracked(); err != nil {
		t.Fatal(err)
	}
	if len(dp.policies) != 1 || dp.policies[12] == nil {
		t.Fatalf("policies after one trigger went away = %v, want only 12", dp.policies)
	}
}

// The inventory sees live entries too. A saved id that only a live route
// names can be released when that route goes, even if the set of retained
// triggers has not changed.
func TestSRPolicyGR_LiveRouteDropsTheLastReferenceToASavedID(t *testing.T) {
	a, dp, ep := keptIDSetup(t)
	// The older trigger has no policy. Only the live one uses 9.
	dp.v4created["10.5.0.0/24"].PolicyId = 0
	a.Apply(coloredVPN("10.1.0.0/24", 7, ep, false))
	if id := dp.v4created["10.1.0.0/24"].PolicyId; id != 9 {
		t.Fatalf("live trigger names policy %d, want 9", id)
	}
	if _, err := a.SweepRetained(); err == nil {
		t.Fatal("the older trigger still cannot be removed")
	}
	asked := 0
	a.SetTrackedRetry(func() { asked++ })
	asked = 0
	dp.deleteErr = nil
	a.Apply(coloredVPN("10.1.0.0/24", 7, ep, true))
	if asked != 1 {
		t.Errorf("live withdrawal asked for %d passes, want 1", asked)
	}
	delete(dp.refs, 9)
	dp.deleteErr = errors.New("still cannot remove the earlier trigger")
	if err := a.ReconcileTracked(); err == nil {
		t.Fatal("the older trigger still cannot be removed")
	}
	if id := a.srPolicy.idOf(7, ep); id != 0 {
		t.Errorf("policy keeps id %d after the last reference went", id)
	}
}

type partialPolicyInventory struct {
	*srPolicyGRDP
	unreadable bool
}

func (d *partialPolicyInventory) ListSRPolicyIDs() ([]uint32, error) {
	if d.unreadable {
		return []uint32{1}, errors.New("trie unavailable")
	}
	return d.srPolicyGRDP.ListSRPolicyIDs()
}

func TestSRPolicyRetryPartialInventory(t *testing.T) {
	dp := &partialPolicyInventory{newSRPolicyGRDP(), true}
	for _, id := range []uint32{1, 2, 3} {
		dp.policies[id] = segs("fd00::1")
	}
	tbl := newSRPolicyTable(dp, zap.NewNop())
	tbl.initGracefulRestart(nil, true)
	if _, ok := tbl.retainedMapIDs[1]; !ok {
		t.Error("lost partial inventory")
	}
	if _, failed, _ := tbl.sweepRetained(nil); failed == 0 || !tbl.hasPendingSweep() {
		t.Error("incomplete sweep reported success")
	}
	tbl.apply(policy(4, "2001:db8::4", bgpCand(4, 100, "fd00::4")), testSource, false)
	dp.unreadable = false
	tbl.sweepRetained(map[uint32]struct{}{3: {}})
	if got := slices.Sorted(maps.Keys(dp.policies)); !slices.Equal(got, []uint32{3, 4}) {
		t.Fatalf("want protected and owned rows, got %v", got)
	}
	tbl.sweepRetained(nil)
	if tbl.hasPendingSweep() || len(dp.policies) != 1 || dp.policies[4] == nil {
		t.Fatal(dp.policies)
	}
}
