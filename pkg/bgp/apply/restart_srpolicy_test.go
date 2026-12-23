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

func (d *srPolicyGRDP) UpsertSRPolicy(id uint32, tr []netip.Addr) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.policies[id] = slices.Clone(tr)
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
