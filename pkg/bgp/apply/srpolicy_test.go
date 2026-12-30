package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/prober"
)

// fakePolicyMap records the writes the table makes to the data plane.
// deleteErr, when set, makes DeleteSRPolicy fail so the table's
// keep-state-and-retry recovery paths can be exercised.
type fakePolicyMap struct {
	upserts   []upsertCall
	deletes   []uint32
	current   map[uint32][]netip.Addr // id -> last transport written (nil = deleted)
	deleteErr error
	// upsertErr, when set, makes UpsertSRPolicy fail and leave the map as
	// it was, as a full sr_policy_map does for a new key.
	upsertErr error
	// highestInUse models what a restart would find still referenced in the
	// pinned maps; highestErr models that read failing.
	highestInUse uint32
	highestErr   error
}

type upsertCall struct {
	fold      bpf.PolicyFold
	id        uint32
	transport []netip.Addr
}

func newFakePolicyMap() *fakePolicyMap {
	return &fakePolicyMap{current: map[uint32][]netip.Addr{}}
}

func (f *fakePolicyMap) UpsertSRPolicyLists(id uint32, lists []bpf.PolicyList) error {
	transport, fold := lists[0].Segments, lists[0].Fold
	f.upserts = append(f.upserts, upsertCall{fold, id, transport})
	if f.upsertErr != nil {
		return f.upsertErr
	}
	f.current[id] = transport
	return nil
}

func (f *fakePolicyMap) HighestSRPolicyIDInUse() (uint32, error) {
	return f.highestInUse, f.highestErr
}

func (f *fakePolicyMap) DeleteSRPolicy(id uint32) error {
	f.deletes = append(f.deletes, id)
	if f.deleteErr != nil {
		return f.deleteErr // simulate a data-plane delete failure
	}
	delete(f.current, id)
	return nil
}

// testSource is the peer the tests that need only one send from.
var testSource = bgp.PathSource{Peer: netip.MustParseAddr("2001:db8::a")}

func segs(addrs ...string) []netip.Addr {
	out := make([]netip.Addr, len(addrs))
	for i, a := range addrs {
		out[i] = netip.MustParseAddr(a)
	}
	return out
}

func bgpCand(dist, pref uint32, sids ...string) bgp.CandidatePath {
	return bgp.CandidatePath{Origin: bgp.OriginBGP, Distinguisher: dist, Preference: pref, SegmentList: segs(sids...)}
}

func policy(color uint32, endpoint string, cands ...bgp.CandidatePath) bgp.SRPolicy {
	return bgp.SRPolicy{Color: color, Endpoint: netip.MustParseAddr(endpoint), Candidates: cands}
}

func newTestTable() (*srPolicyTable, *fakePolicyMap) {
	fm := newFakePolicyMap()
	return newSRPolicyTable(fm, zap.NewNop()), fm
}

func TestSRPolicyTable_InstallAndWithdraw(t *testing.T) {
	tbl, fm := newTestTable()
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:200:0:1::")), testSource, false)

	id := tbl.idOf(100, netip.MustParseAddr("2001:db8::2"))
	if got, ok := fm.current[id]; !ok || len(got) != 1 || got[0] != netip.MustParseAddr("fd00:200:0:1::") {
		t.Fatalf("after install, map[%d] = %v, want [fd00:200:0:1::]", id, got)
	}

	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:200:0:1::")), testSource, true)
	if _, ok := fm.current[id]; ok {
		t.Errorf("after withdraw, map[%d] still present", id)
	}
	if len(fm.deletes) != 1 || fm.deletes[0] != id {
		t.Errorf("deletes = %v, want [%d]", fm.deletes, id)
	}
}

// Higher preference wins; withdrawing the active path promotes the runner-up.
func TestSRPolicyTable_PreferenceSelectionAndFailover(t *testing.T) {
	tbl, fm := newTestTable()
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::")), testSource, false)
	tbl.apply(policy(100, "2001:db8::2", bgpCand(2, 200, "fd00:2::")), testSource, false)

	id := tbl.idOf(100, netip.MustParseAddr("2001:db8::2"))
	if got := fm.current[id]; len(got) != 1 || got[0] != netip.MustParseAddr("fd00:2::") {
		t.Fatalf("active = %v, want higher-preference fd00:2::", got)
	}

	// Withdraw the winner -> the preference-100 path takes over.
	tbl.apply(policy(100, "2001:db8::2", bgpCand(2, 200, "fd00:2::")), testSource, true)
	if got := fm.current[id]; len(got) != 1 || got[0] != netip.MustParseAddr("fd00:1::") {
		t.Errorf("after failover active = %v, want fd00:1::", got)
	}
}

// On equal preference a locally configured path outranks a BGP one
// (origin tie-break, RFC 9256 §2.4: local 30 > BGP 20).
func TestSRPolicyTable_LocalBeatsBGPOnTie(t *testing.T) {
	tbl, fm := newTestTable()
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:b9::")), testSource, false)
	local := bgp.CandidatePath{Origin: bgp.OriginLocal, Distinguisher: 1, Preference: 100, SegmentList: segs("fd00:10ca::")}
	tbl.apply(policy(100, "2001:db8::2", local), testSource, false)

	id := tbl.idOf(100, netip.MustParseAddr("2001:db8::2"))
	if got := fm.current[id]; len(got) != 1 || got[0] != netip.MustParseAddr("fd00:10ca::") {
		t.Errorf("active = %v, want local path fd00:10ca:: on tie", got)
	}
}

// Equal preference, origin and originator -> highest distinguisher wins (RFC
// 9256 §2.9), whichever arrived last.
func TestSRPolicyTable_DistinguisherTiebreak(t *testing.T) {
	tbl, fm := newTestTable()
	tbl.apply(policy(100, "2001:db8::2", bgpCand(5, 100, "fd00:5::")), testSource, false)
	tbl.apply(policy(100, "2001:db8::2", bgpCand(9, 100, "fd00:9::")), testSource, false)
	tbl.apply(policy(100, "2001:db8::2", bgpCand(2, 100, "fd00:2::")), testSource, false)

	id := tbl.idOf(100, netip.MustParseAddr("2001:db8::2"))
	if got := fm.current[id]; len(got) != 1 || got[0] != netip.MustParseAddr("fd00:9::") {
		t.Errorf("active = %v, want highest-distinguisher fd00:9::", got)
	}
}

// On equal preference and origin the lower Originator wins before the
// distinguisher is looked at: by AS number first, then by node address.
func TestSRPolicyTable_OriginatorTiebreak(t *testing.T) {
	from := func(asn uint32, node string, dist uint32, sid string) bgp.CandidatePath {
		c := bgpCand(dist, 100, sid)
		c.Originator = bgp.Originator{ASN: asn, Node: netip.MustParseAddr(node)}
		return c
	}
	for _, tc := range []struct {
		name  string
		cands []bgp.CandidatePath
	}{
		{"lower AS number", []bgp.CandidatePath{
			from(65001, "192.0.2.9", 1, "fd00:1::"), from(65002, "192.0.2.1", 2, "fd00:2::"),
		}},
		{"lower AS number and higher distinguisher", []bgp.CandidatePath{
			from(65001, "192.0.2.9", 2, "fd00:1::"), from(65002, "192.0.2.1", 1, "fd00:2::"),
		}},
		{"lower node address", []bgp.CandidatePath{
			from(65001, "192.0.2.9", 1, "fd00:1::"), from(65001, "192.0.2.10", 2, "fd00:2::"),
		}},
		{"lower node address and higher distinguisher", []bgp.CandidatePath{
			from(65001, "192.0.2.9", 2, "fd00:1::"), from(65001, "192.0.2.10", 1, "fd00:2::"),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tbl, fm := newTestTable()
			for _, c := range tc.cands {
				tbl.apply(policy(100, "2001:db8::2", c), testSource, false)
			}
			if got := installedTransport(tbl, fm); !slices.Equal(got, segs("fd00:1::")) {
				t.Errorf("active = %v, want the lower originator's fd00:1::", got)
			}
		})
	}
}

// A candidate with an empty transport list is ineligible (would blackhole);
// the eligible lower-preference path is chosen instead.
func TestSRPolicyTable_EmptySegmentListIneligible(t *testing.T) {
	tbl, fm := newTestTable()
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 200 /* empty */)), testSource, false)
	tbl.apply(policy(100, "2001:db8::2", bgpCand(2, 100, "fd00:0c::")), testSource, false)

	id := tbl.idOf(100, netip.MustParseAddr("2001:db8::2"))
	if got := fm.current[id]; len(got) != 1 || got[0] != netip.MustParseAddr("fd00:0c::") {
		t.Errorf("active = %v, want eligible fd00:0c:: despite lower preference", got)
	}
}

// Re-applying the same active path must not re-write the map (diff-and-skip).
func TestSRPolicyTable_DiffSkip(t *testing.T) {
	tbl, fm := newTestTable()
	p := policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::"))
	tbl.apply(p, testSource, false)
	tbl.apply(p, testSource, false)
	tbl.apply(p, testSource, false)
	if len(fm.upserts) != 1 {
		t.Errorf("upserts = %d, want 1 (redundant writes skipped)", len(fm.upserts))
	}
}

// policy_id is stable across updates and unique per {color, endpoint}.
func TestSRPolicyTable_PolicyIDStability(t *testing.T) {
	tbl, _ := newTestTable()
	ep := netip.MustParseAddr("2001:db8::2")
	a1 := tbl.ref(100, ep)
	b := tbl.ref(200, ep)
	a2 := tbl.ref(100, ep)
	if a1 != a2 {
		t.Errorf("policy_id not stable: %d then %d", a1, a2)
	}
	if a1 == b {
		t.Errorf("distinct keys share policy_id %d", a1)
	}
	// An update to the policy keeps the same id.
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::")), testSource, false)
	if a3 := tbl.idOf(100, ep); a3 != a1 {
		t.Errorf("policy_id changed after apply: %d -> %d", a1, a3)
	}
}

// A route that reserves its policy_id before the SR Policy arrives is
// steered without being touched once the policy populates the map.
func TestSRPolicyTable_OrderIndependence(t *testing.T) {
	tbl, fm := newTestTable()
	ep := netip.MustParseAddr("2001:db8::2")

	// Route side first: reserve the id; no map entry yet -> XDP falls back.
	id := tbl.ref(100, ep)
	if _, ok := fm.current[id]; ok {
		t.Fatalf("map entry present before SR Policy arrived")
	}
	// SR Policy arrives later for the same key -> same id populated.
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::")), testSource, false)
	if got, ok := fm.current[id]; !ok || got[0] != netip.MustParseAddr("fd00:1::") {
		t.Errorf("after policy arrival map[%d] = %v, want fd00:1::", id, got)
	}
}

// Withdrawing a key that was never installed is a no-op (no panic, no delete).
func TestSRPolicyTable_WithdrawUnknown(t *testing.T) {
	tbl, fm := newTestTable()
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::")), testSource, true)
	if len(fm.deletes) != 0 || len(fm.upserts) != 0 {
		t.Errorf("withdraw of unknown policy touched the map: upserts=%v deletes=%v", fm.upserts, fm.deletes)
	}
}

// Releasing the last route reference with no candidate path reaps the
// policy and frees its id for reuse by the next distinct key.
func TestSRPolicyTable_RefUnrefReapsAndReusesID(t *testing.T) {
	tbl, _ := newTestTable()
	ep := netip.MustParseAddr("2001:db8::2")

	id := tbl.ref(100, ep)
	if id == 0 {
		t.Fatal("ref returned id 0")
	}
	if got := tbl.idOf(100, ep); got != id {
		t.Fatalf("idOf = %d while referenced, want %d", got, id)
	}

	tbl.unref(100, ep)
	if got := tbl.idOf(100, ep); got != 0 {
		t.Errorf("idOf = %d after last unref, want 0 (reaped)", got)
	}
	// The freed id is reused before nextID grows.
	if reused := tbl.ref(200, ep); reused != id {
		t.Errorf("new key got id %d, want reused %d", reused, id)
	}
}

// A policy stays alive while either a candidate path or a route reference
// remains; it is reaped only when both are gone.
func TestSRPolicyTable_NoReapWhileCandidateOrRefRemains(t *testing.T) {
	tbl, fm := newTestTable()
	ep := netip.MustParseAddr("2001:db8::2")

	id := tbl.ref(100, ep)
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::")), testSource, false)

	// Drop the route reference: the candidate path keeps the policy alive.
	tbl.unref(100, ep)
	if got := tbl.idOf(100, ep); got != id {
		t.Fatalf("policy reaped despite live candidate (idOf=%d)", got)
	}
	if _, ok := fm.current[id]; !ok {
		t.Fatalf("map entry %d dropped despite live candidate", id)
	}

	// Withdraw the candidate too: now nothing references it -> reaped.
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::")), testSource, true)
	if got := tbl.idOf(100, ep); got != 0 {
		t.Errorf("policy not reaped after candidate withdraw (idOf=%d)", got)
	}
	if _, ok := fm.current[id]; ok {
		t.Errorf("map entry %d still present after reap", id)
	}
}

// A candidate whose transport list is too long to install (>= MaxSegments,
// since the route's service SID composes onto the tail) is ineligible: a
// usable shorter candidate wins instead of the policy silently never
// installing.
func TestSRPolicyTable_TooLongCandidateIneligible(t *testing.T) {
	tbl, fm := newTestTable()
	ep := netip.MustParseAddr("2001:db8::2")

	long := make([]netip.Addr, bpf.MaxSegments) // one too long for UpsertSRPolicy
	for i := range long {
		long[i] = netip.MustParseAddr(fmt.Sprintf("fd00:f::%d", i+1))
	}
	// Higher preference, but uninstallable.
	tbl.apply(bgp.SRPolicy{Color: 100, Endpoint: ep, Candidates: []bgp.CandidatePath{
		{Origin: bgp.OriginBGP, Distinguisher: 1, Preference: 300, SegmentList: long},
	}}, testSource, false)
	// Lower preference, but installable.
	tbl.apply(policy(100, "2001:db8::2", bgpCand(2, 100, "fd00:200:0:1::")), testSource, false)

	id := tbl.idOf(100, ep)
	got, ok := fm.current[id]
	if !ok || len(got) != 1 || got[0] != netip.MustParseAddr("fd00:200:0:1::") {
		t.Errorf("active = %v (ok=%v), want the installable shorter candidate fd00:200:0:1::", got, ok)
	}
}

// When the data-plane delete fails, the table must keep the state (and its
// id) rather than free an id whose stale map entry still steers traffic; a
// later candidate withdraw retries the delete and reaps once it succeeds.
func TestSRPolicyTable_GCDeleteFailureKeepsState(t *testing.T) {
	tbl, fm := newTestTable()
	ep := netip.MustParseAddr("2001:db8::2")
	id := tbl.ref(100, ep)
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::")), testSource, false)
	if _, ok := fm.current[id]; !ok {
		t.Fatalf("policy not installed")
	}

	fm.deleteErr = errors.New("boom")
	tbl.unref(100, ep)                                                                   // refs->0 (candidate still present -> no gc delete yet)
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::")), testSource, true) // withdraw candidate: reconcile + gc both attempt the delete and fail
	if tbl.idOf(100, ep) != id {
		t.Fatalf("state reaped despite delete failure -- id %d could be reused while its map entry persists", id)
	}
	if len(fm.deletes) == 0 {
		t.Errorf("expected at least one delete attempt during the failure window")
	}

	fm.deleteErr = nil
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::")), testSource, true) // retry: delete now succeeds -> reaped
	if tbl.idOf(100, ep) != 0 {
		t.Errorf("state not reaped after the delete succeeded on retry")
	}
}

// reconcile's delete-failure path must keep `installed` intact so the entry
// is not treated as gone while the map still holds it; a later active-path
// change still writes correctly.
func TestSRPolicyTable_ReconcileDeleteFailureKeepsInstalled(t *testing.T) {
	tbl, fm := newTestTable()
	ep := netip.MustParseAddr("2001:db8::2")
	id := tbl.ref(100, ep) // refs>0 throughout so gc never reaps; isolates reconcile
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::")), testSource, false)

	fm.deleteErr = errors.New("boom")
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::")), testSource, true) // withdraw -> reconcile delete fails -> installed retained

	fm.deleteErr = nil
	tbl.apply(policy(100, "2001:db8::2", bgpCand(2, 100, "fd00:2::")), testSource, false) // new active path must still be written
	if got := fm.current[id]; len(got) != 1 || got[0] != netip.MustParseAddr("fd00:2::") {
		t.Errorf("after a failed delete then a new candidate, active = %v, want fd00:2::", got)
	}
}

// unref on an unknown / unreferenced key is a no-op and must not underflow
// the reference count.
func TestSRPolicyTable_UnrefUnknownIsNoop(t *testing.T) {
	tbl, _ := newTestTable()
	ep := netip.MustParseAddr("2001:db8::2")
	tbl.unref(100, ep) // never referenced
	tbl.apply(policy(100, "2001:db8::2", bgpCand(1, 100, "fd00:1::")), testSource, false)
	tbl.unref(100, ep) // candidate exists but refs == 0
	if got := tbl.idOf(100, ep); got == 0 {
		t.Errorf("policy reaped by spurious unref")
	}
}

// applyLocalCapped rejects a NEW local policy beyond the cap (atomic count +
// apply), allows updating an existing one at the cap, and treats max=0 as
// unlimited. This pins the security-critical cap core directly, not via a
// server-side fake.
func TestSRPolicyTable_LocalCap(t *testing.T) {
	tbl, _ := newTestTable()
	mk := func(color uint32, ep string) bgp.SRPolicy {
		return LocalSRPolicy(color, netip.MustParseAddr(ep), segs("fd00:1::1"), 100)
	}
	if err := tbl.applyLocalCapped(mk(1, "2001:db8::1"), 2); err != nil {
		t.Fatalf("1st local policy under cap: %v", err)
	}
	if err := tbl.applyLocalCapped(mk(2, "2001:db8::2"), 2); err != nil {
		t.Fatalf("2nd local policy under cap: %v", err)
	}
	if err := tbl.applyLocalCapped(mk(3, "2001:db8::3"), 2); !errors.Is(err, ErrSRPolicyLimitReached) {
		t.Fatalf("3rd NEW policy must hit the cap, got %v", err)
	}
	// Updating an existing policy at the cap is allowed (not a new policy).
	if err := tbl.applyLocalCapped(mk(1, "2001:db8::1"), 2); err != nil {
		t.Errorf("update of an existing policy at the cap must be allowed, got %v", err)
	}
	// max=0 is unlimited.
	if err := tbl.applyLocalCapped(mk(9, "2001:db8::9"), 0); err != nil {
		t.Errorf("max=0 must be unlimited, got %v", err)
	}
}

// TestSRPolicyTable_IDsSurviveRestart covers the pinned-map restart hazard.
// sr_policy_map and the headend maps persist across a vinberod restart, but
// the id allocator does not: if it restarted from zero it would hand a new
// policy an id that a surviving headend entry still points at, steering that
// prefix onto an unrelated transport until BGP re-advertised it.
func TestSRPolicyTable_IDsSurviveRestart(t *testing.T) {
	t.Run("allocation starts above surviving ids", func(t *testing.T) {
		fm := newFakePolicyMap()
		fm.highestInUse = 7 // a pre-restart entry still references id 7
		tbl := newSRPolicyTable(fm, zap.NewNop())

		id := tbl.reserveID(10, netip.MustParseAddr("2001:db8::1"))
		if id <= 7 {
			t.Fatalf("first id after restart = %d, want > 7 (would collide with a surviving entry)", id)
		}
	})

	t.Run("no surviving state starts from one", func(t *testing.T) {
		tbl, _ := newTestTable()
		if id := tbl.reserveID(10, netip.MustParseAddr("2001:db8::1")); id != 1 {
			t.Errorf("first id on a clean start = %d, want 1", id)
		}
	})

	t.Run("distinct policies never share an id after restart", func(t *testing.T) {
		fm := newFakePolicyMap()
		fm.highestInUse = 3
		tbl := newSRPolicyTable(fm, zap.NewNop())

		seen := map[uint32]bool{}
		for i := range 5 {
			id := tbl.reserveID(uint32(100+i), netip.MustParseAddr("2001:db8::1"))
			if id <= 3 {
				t.Fatalf("policy %d got id %d, which a surviving entry may reference", i, id)
			}
			if seen[id] {
				t.Fatalf("id %d handed out twice", id)
			}
			seen[id] = true
		}
	})

	t.Run("a failed read degrades instead of blocking startup", func(t *testing.T) {
		fm := newFakePolicyMap()
		fm.highestErr = errors.New("map iterate failed")
		tbl := newSRPolicyTable(fm, zap.NewNop())
		if tbl == nil {
			t.Fatal("newSRPolicyTable must still build a usable table")
		}
		if id := tbl.reserveID(10, netip.MustParseAddr("2001:db8::1")); id == 0 {
			t.Error("table must still allocate ids after a failed read")
		}
	})
}

func TestPolicyFoldChangesWithoutChangingTransport(t *testing.T) {
	tbl, fm := newTestTable()
	c := bgpCand(1, 100, "fc00:0:1::")
	apply := func() { tbl.apply(policy(100, "2001:db8::2", c), testSource, false) }
	apply()
	c.SegmentMeta = []bgp.SRPolicySegmentMeta{{EndpointBehavior: 0x2b, Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}}}
	apply()
	apply()
	if len(fm.upserts) != 2 || fm.upserts[0].fold != (bpf.PolicyFold{}) || fm.upserts[1].fold != (bpf.PolicyFold{Offset: 6, KindCSID: 2, BlockLen: 4}) {
		t.Fatalf("want a single additional write for a changed fold: %+v", fm.upserts)
	}
	tr := prober.Target{Policy: tbl.probePolicy(fm.upserts[0].id)}
	c = makeReplaceCandidate(1, 100, 1, 2)
	fm.upsertErr = errors.New("write failed")
	apply()
	if len(tr.Transport()) != 0 {
		t.Fatalf("failed update changed probe: %v", tr.Transport())
	}
	fm.upsertErr = nil
	tbl.retryFailed()
	wantProbe := []netip.Addr{c.SegmentList[0], netip.IPv6Unspecified()}
	if got := fm.upserts[len(fm.upserts)-1]; got.fold != (bpf.PolicyFold{Offset: 12, KindCSID: bpf.FoldReplace | 4, BlockLen: 6}) || !slices.Equal(tr.Transport(), wantProbe) {
		t.Fatalf("retry did not publish REPLACE transport and fold together: %+v, probe %v", got, tr.Transport())
	}
}

func TestPolicyProbeOmitsTerminalSIDBeforePacking(t *testing.T) {
	un := bgp.SRPolicySegmentMeta{EndpointBehavior: 0x2b, Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}}
	end := bgp.SRPolicySegmentMeta{EndpointBehavior: 1, Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}}
	for _, tc := range []struct {
		name string
		list []netip.Addr
		meta []bgp.SRPolicySegmentMeta
		want []netip.Addr
	}{
		{"two uN", segs("fc00:0:1::", "fc00:0:2::"), []bgp.SRPolicySegmentMeta{un, un}, segs("fc00:0:1::")},
		{"one uN", segs("fc00:0:2::"), []bgp.SRPolicySegmentMeta{un}, nil},
		{"uN and End", segs("fc00:0:1::", "fc00:0:2:1::"), []bgp.SRPolicySegmentMeta{un, end}, segs("fc00:0:1::")},
		{"two End", segs("fd00:1::", "fd00:2::"), nil, segs("fd00:1::")},
		{"annotated End", segs("fd00:1::", "fd00:2::"), []bgp.SRPolicySegmentMeta{end, end}, segs("fd00:1::")},
		{"one End", segs("fd00:2::"), []bgp.SRPolicySegmentMeta{end}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tbl, fm := newTestTable()
			c := bgpCand(1, 100)
			c.SegmentList, c.SegmentMeta = tc.list, tc.meta
			tbl.apply(policy(100, "2001:db8::2", c), testSource, false)
			if len(fm.upserts) != 1 {
				t.Fatalf("want one policy write, got %v", fm.upserts)
			}
			target := prober.Target{Policy: tbl.probePolicy(fm.upserts[0].id)}
			if got := target.Transport(); !slices.Equal(got, tc.want) {
				t.Fatalf("probe %v, want %v (installed %v)", got, tc.want, fm.upserts[0].transport)
			}
		})
	}
}

func TestPolicyProbeChangesWithoutMapWrite(t *testing.T) {
	tbl, fm := newTestTable()
	c := bgpCand(1, 100, "fc00:0:1::", "fc00:0:2:1::")
	c.SegmentMeta = []bgp.SRPolicySegmentMeta{
		{EndpointBehavior: 0x2b, Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}},
		{EndpointBehavior: 1, Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}},
	}
	tbl.apply(policy(100, "2001:db8::2", c), testSource, false)
	target := prober.Target{Policy: tbl.probePolicy(fm.upserts[0].id)}
	if got := target.Transport(); !slices.Equal(got, c.SegmentList[:1]) {
		t.Fatalf("probe via waypoint = %v", got)
	}
	// The same bytes advertised as one SID leave no waypoint to probe.
	c = bgpCand(1, 100, "fc00:0:1:2:1::")
	tbl.apply(policy(100, "2001:db8::2", c), testSource, false)
	if got := target.Transport(); len(got) != 0 || len(fm.upserts) != 1 {
		t.Fatalf("want a plain echo without another map write, got %v, writes %v", got, fm.upserts)
	}
}

func TestWeightedPolicySources(t *testing.T) {
	for _, origin := range []bgp.Origin{bgp.OriginBGP, bgp.OriginLocal, bgp.OriginPlugin} {
		tbl, fm := newTestTable()
		ep := netip.MustParseAddr("2001:db8::1")
		key := policyKey{7, ep}
		meta := bgp.SRPolicySegmentMeta{EndpointBehavior: 0x2b, Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}}
		lists := []bgp.WeightedSegmentList{
			{Segments: slices.Repeat(segs("fd00::a"), 10)},
			{Segments: segs("fc00:0:1::", "fc00:0:2::"), SegmentMeta: []bgp.SRPolicySegmentMeta{meta, meta}},
			{Segments: segs("fd00::1"), Weight: 3},
		}
		submit := func(ls []bgp.WeightedSegmentList) error {
			if origin == bgp.OriginPlugin {
				return (&Applier{srPolicy: tbl}).ApplyPluginSRPolicyLists(bgp.SRPolicyKey{Color: 7, Endpoint: ep}, 100, ls, 1)
			}
			c := bgp.CandidatePath{Origin: origin, Preference: 100, SegmentLists: ls, SegmentList: ls[0].Segments}
			tbl.apply(policy(7, ep.String(), c), testSource, false)
			return nil
		}
		if err := submit(lists); err != nil {
			t.Fatal(err)
		}
		state := tbl.list()[0].Candidates[0]
		if !slices.Equal(state.SegmentList, lists[1].Segments) || !slices.Equal(state.SegmentMeta, lists[1].SegmentMeta) {
			t.Fatalf("legacy view: %v", state.SegmentList)
		}
		if !state.Active || len(state.Lists) != 3 || state.Lists[0].Installed || state.Lists[0].Reason == "" || !state.Lists[1].Installed || state.Lists[1].Weight != 1 || !state.Lists[2].Installed {
			t.Fatal(state)
		}
		got := tbl.byKey[key].installed
		if len(got) != 2 || !slices.Equal(got[0].Segments, segs("fc00:0:1:2::")) || got[0].Fold.Offset != 8 || got[1].Weight != 3 {
			t.Fatal(got)
		}
		reordered := []bgp.WeightedSegmentList{lists[2], lists[1], lists[0]}
		if err := submit(reordered); err != nil || len(fm.upserts) != 2 || !slices.Equal(fm.upserts[1].transport, lists[2].Segments) {
			t.Fatalf("reorder: %v, writes: %d", err, len(fm.upserts))
		}
		changed := slices.Clone(lists)
		changed[2].Weight = 7
		fm.upsertErr = errors.New("write failed")
		err := submit(changed)
		if (err != nil) != (origin == bgp.OriginPlugin) || tbl.byKey[key].installed[0].Weight != 3 {
			t.Fatalf("failed publication: %v", err)
		}
		if tbl.list()[0].Candidates[0].Active != (origin == bgp.OriginPlugin) {
			t.Fatal("incorrect active candidate after failed weight update")
		}
		retained := tbl.list()[0].Retained
		if origin != bgp.OriginPlugin && (len(retained) != 2 || retained[0].Weight != 3 || !slices.Equal(retained[0].Segments, lists[2].Segments)) {
			t.Fatalf("retained transports after failed publication: %v", retained)
		}
		fm.upsertErr = nil
		if err = submit(changed); err != nil || tbl.byKey[key].installed[1].Weight != 7 {
			t.Fatalf("retry: %v", err)
		}
		if len(tbl.list()[0].Retained) > 0 {
			t.Fatal("old lists survived retry")
		}
	}
}

func TestWeightedPolicyPartialWrites(t *testing.T) {
	table, dp := newTestTable()
	a := &Applier{srPolicy: table}
	key := bgp.SRPolicyKey{Color: 5, Endpoint: netip.MustParseAddr("2001:db8::1")}
	lists := []bgp.WeightedSegmentList{{Weight: 3, Segments: segs("fd00::9")}, {Weight: 1, Segments: segs("fd00::1")}}
	notified := 0
	table.onWriteFailed = func() { notified++ }
	for _, n := range []int{1, 2} {
		dp.upsertErr = &bpf.PolicyWriteError{Installed: n, Err: errors.New("lists map refused")}
		lists[0].Weight++
		if err := a.ApplyPluginSRPolicyLists(key, 100, lists, 1); err != nil {
			t.Fatal(err)
		}
		state := table.list()[0].Candidates[0]
		if !state.Active || !state.Lists[0].Installed || state.Lists[1].Installed != (n == 2) || (state.Lists[1].Reason != "") != (n == 1) {
			t.Fatal(state)
		}
		got, err := a.ActiveSRPolicy(key.Color, key.Endpoint)
		if err != nil || len(got.SegmentLists) != n || !slices.Equal(got.SegmentList, lists[0].Segments) {
			t.Fatal(got, err)
		}
		dp.upsertErr = nil
		writes := len(dp.upserts)
		if table.retryFailed() != 0 || len(dp.upserts) != writes+1 || !table.list()[0].Candidates[0].Lists[1].Installed {
			t.Fatal("incomplete write was not retried")
		}
	}
	dp.deleteErr = &bpf.PolicyWriteError{Err: errors.New("trie delete failed")}
	if err := a.ApplyPluginSRPolicyLists(key, 0, nil, 1); err != nil {
		t.Fatal(err)
	}
	if notified != 3 || table.retryFailed() != 1 || table.idOf(key.Color, key.Endpoint) == 0 || len(table.list()[0].Retained) > 0 {
		t.Fatal("withdrawal must hold the ID, with no live transport")
	}
	dp.deleteErr = nil
	if table.retryFailed() != 0 || table.idOf(key.Color, key.Endpoint) != 0 {
		t.Fatal("orphan cleanup did not release ID")
	}
}

func TestWeightedPolicyRejectedOrphan(t *testing.T) {
	table, dp := newTestTable()
	key := bgp.SRPolicyKey{Color: 5, Endpoint: netip.MustParseAddr("2001:db8::1")}
	lists := []bgp.WeightedSegmentList{{Segments: segs("fd00::9")}, {Segments: segs("fd00::1")}}
	dp.upsertErr = &bpf.PolicyWriteError{Err: errors.New("hash write and trie cleanup failed")}
	if err := (&Applier{srPolicy: table}).ApplyPluginSRPolicyLists(key, 100, lists, 1); err == nil {
		t.Fatal("accepted unpublished policy")
	}
	if table.retryFailed() != 0 || len(dp.deletes) != 1 || len(dp.upserts) != 1 || len(table.byKey) != 0 {
		t.Fatal("retry must remove the orphan without installing the rejected candidate")
	}
}

func TestWeightedPolicyGCPartialDelete(t *testing.T) {
	tbl, dp := newTestTable()
	c := bgpCand(2, 100, "fd00::3", "fd00::4")
	c.SegmentLists = []bgp.WeightedSegmentList{{Segments: c.SegmentList}, {Segments: segs("fd00::5")}}
	p := policy(2, "2001:db8::2", c)
	tbl.apply(p, testSource, false)
	id := tbl.ref(p.Color, p.Endpoint)
	target := prober.Target{Policy: tbl.probePolicy(id)}
	dp.deleteErr = errors.New("hash delete failed")
	tbl.apply(p, testSource, true)
	if len(target.Transport()) == 0 {
		t.Fatal("lost probe before hash deletion")
	}
	dp.deleteErr = &bpf.PolicyWriteError{Err: errors.New("trie delete failed")}
	tbl.unref(p.Color, p.Endpoint)
	if tbl.idOf(p.Color, p.Endpoint) != id || len(tbl.list()[0].Retained) != 0 || len(target.Transport()) != 0 {
		t.Fatal("partial GC must hold only the ID for cleanup")
	}
	dp.deleteErr = nil
	if tbl.retryFailed() != 0 || tbl.idOf(p.Color, p.Endpoint) != 0 {
		t.Fatal("cleanup did not release ID")
	}
}

// A new policy's quota check must not read even one unrelated policy.
// Leave its state unavailable so a table walk fails without a timing test.
func TestSRPolicyTable_LocalCapIgnoresOtherKeys(t *testing.T) {
	tbl, _ := newTestTable()
	ep := netip.MustParseAddr("2001:db8::1")
	tbl.byKey[policyKey{color: 99, endpoint: ep}] = nil
	if err := tbl.applyLocalCapped(LocalSRPolicy(1, ep, segs("fd00:1::1"), 100), 1); err != nil {
		t.Fatal(err)
	}
}

func TestSRPolicyTable_LocalCapCountsKeys(t *testing.T) {
	tbl, _ := newTestTable()
	ep := netip.MustParseAddr("2001:db8::1")
	p := LocalSRPolicy(1, ep, segs("fd00:1::1"), 100)
	q := LocalSRPolicy(2, ep, segs("fd00:1::2"), 100)
	// The key survives even when its last local path goes away.
	tbl.ref(p.Color, ep)
	tbl.apply(p, bgp.PathSource{}, false)
	tbl.apply(p, testSource, false)
	tbl.apply(p, testSource, true)
	tbl.apply(p, testSource, true)
	if err := tbl.applyLocalCapped(q, 1); !errors.Is(err, ErrSRPolicyLimitReached) {
		t.Fatalf("another source still has the local candidate: %v", err)
	}
	tbl.apply(p, bgp.PathSource{}, true)
	if err := tbl.applyLocalCapped(q, 1); err != nil {
		t.Fatalf("last local path removed: %v", err)
	}
	// A failed save withdraws a new candidate and restores the old one
	// through the uncapped path.
	tbl.apply(q, bgp.PathSource{}, true)
	tbl.apply(p, bgp.PathSource{}, false)
	if err := tbl.applyLocalCapped(q, 1); !errors.Is(err, ErrSRPolicyLimitReached) {
		t.Fatalf("restored policy did not count: %v", err)
	}
}
