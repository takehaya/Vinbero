package apply

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/fib"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// cleanupFib answers List from a fixed inventory and records the prefixes it
// was asked to delete. listErr / deleteErr inject the netlink failures the
// shutdown path has to report.
type cleanupFib struct {
	inventory []fib.Route
	deleted   []netip.Prefix
	listErr   error
	deleteErr map[netip.Prefix]error
}

func (f *cleanupFib) Add(fib.Route) error { return nil }

func (f *cleanupFib) List() ([]fib.Route, error) { return f.inventory, f.listErr }

func (f *cleanupFib) Delete(p netip.Prefix) error {
	if err := f.deleteErr[p]; err != nil {
		return err
	}
	f.deleted = append(f.deleted, p)
	return nil
}

// CleanupFIB removes every route List reports, so a graceful shutdown leaves
// no RTPROT_BGP entry behind. A failed listing still removes the routes this
// run recorded, written or pending, and is returned, while one failed delete
// must not keep the others in the kernel.
func TestCleanupFIB(t *testing.T) {
	errList := errors.New("list failed")
	errDelete := errors.New("delete failed")
	p1 := netip.MustParsePrefix("2001:db8:1::/48")
	p2 := netip.MustParsePrefix("2001:db8:2::/48")
	p3 := netip.MustParsePrefix("2001:db8:3::/48")

	cases := []struct {
		name        string
		installed   []netip.Prefix
		pending     []netip.Prefix
		inventory   []fib.Route
		listErr     error
		deleteErr   map[netip.Prefix]error
		wantDeleted []netip.Prefix
		wantErr     error
	}{
		{
			name: "an empty inventory removes nothing",
		},
		{
			name:        "every listed route is removed",
			inventory:   []fib.Route{{Prefix: p1}, {Prefix: p2}},
			wantDeleted: []netip.Prefix{p1, p2},
		},
		{
			name:      "a list failure removes nothing without a record",
			inventory: []fib.Route{{Prefix: p1}},
			listErr:   errList,
			wantErr:   errList,
		},
		{
			name:        "a list failure removes the recorded routes and is returned",
			installed:   []netip.Prefix{p1, p2},
			pending:     []netip.Prefix{p2, p3},
			inventory:   []fib.Route{{Prefix: p1}},
			listErr:     errList,
			wantDeleted: []netip.Prefix{p1, p2, p3},
			wantErr:     errList,
		},
		{
			name:        "one failed delete does not stop the others",
			inventory:   []fib.Route{{Prefix: p1}, {Prefix: p2}},
			deleteErr:   map[netip.Prefix]error{p1: errDelete},
			wantDeleted: []netip.Prefix{p2},
			wantErr:     errDelete,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &cleanupFib{inventory: tc.inventory, listErr: tc.listErr, deleteErr: tc.deleteErr}
			held := newUnicastHeld()
			for _, p := range tc.installed {
				held.installed[p] = unicastRoute{hop: netip.MustParseAddr("fd00:1::2")}
			}
			for _, p := range tc.pending {
				held.pending[p] = nil
			}
			err := (&Applier{fib: f, unicast: held}).CleanupFIB()
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("CleanupFIB() = %v, want nil", err)
				}
			} else if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CleanupFIB() = %v, want an error wrapping %v", err, tc.wantErr)
			}
			slices.SortFunc(f.deleted, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
			if !slices.Equal(f.deleted, tc.wantDeleted) {
				t.Fatalf("deleted %v, want %v", f.deleted, tc.wantDeleted)
			}
		})
	}
}

// EncapSourceAddr exposes the encapSource resolution to callers outside the
// applier: the masked address of the configured source locator's prefix, and
// an error when no usable locator is configured.
func TestApplier_EncapSourceAddr(t *testing.T) {
	cases := []struct {
		name    string
		locator string
		want    string
		wantErr bool
	}{
		{"the registered locator yields its prefix address", "LOC1", "fd00:1:1::", false},
		{"an empty locator name is a configuration error", "", "", true},
		{"a locator name that is not registered is an error", "LOC-missing", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, tc.locator, 65000, zap.NewNop())
			got, err := a.EncapSourceAddr()
			if tc.wantErr {
				if err == nil {
					t.Fatalf("EncapSourceAddr() = %v, want an error", got)
				}
				if got != (netip.Addr{}) {
					t.Errorf("EncapSourceAddr() = %v on error, want the zero address", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("EncapSourceAddr() error: %v", err)
			}
			if want := netip.MustParseAddr(tc.want); got != want {
				t.Errorf("EncapSourceAddr() = %v, want %v", got, want)
			}
		})
	}
}

// activeSnapshot returns the one policy snapshot for color, failing when it is
// absent.
func activeSnapshot(t *testing.T, snaps []SRPolicySnapshot, color uint32) SRPolicySnapshot {
	t.Helper()
	for _, s := range snaps {
		if s.Color == color {
			return s
		}
	}
	t.Fatalf("no snapshot for color %d in %v", color, snaps)
	return SRPolicySnapshot{}
}

// activeSegments returns the segment list of the snapshot's active candidate.
func activeSegments(t *testing.T, snap SRPolicySnapshot) []netip.Addr {
	t.Helper()
	for _, c := range snap.Candidates {
		if c.Active {
			return c.SegmentList
		}
	}
	t.Fatalf("policy %d has no active candidate: %+v", snap.Color, snap.Candidates)
	return nil
}

// ListSRPolicies and HasLocalSRPolicy are what the SrPolicyService RPCs read:
// the snapshot groups candidates per {color, endpoint} and marks the one
// installed, and "local" means an operator-defined candidate -- a policy that
// arrived over BGP must not report as local, or SrPolicyDelete would accept
// removing it.
func TestApplier_SRPolicyIntrospection(t *testing.T) {
	ep1 := netip.MustParseAddr("2001:db8::1")
	ep2 := netip.MustParseAddr("2001:db8::2")
	transport := []netip.Addr{netip.MustParseAddr("fd00:1::10")}
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	a.Apply(bgp.RouteEvent{SRPolicy: &bgp.SRPolicy{
		Color:    10,
		Endpoint: ep1,
		Candidates: []bgp.CandidatePath{{
			Origin:        bgp.OriginBGP,
			Distinguisher: 3,
			Preference:    200,
			SegmentList:   transport,
		}},
	}})
	a.ApplyLocalSRPolicy(LocalSRPolicy(20, ep2, transport, 0), false)

	if a.HasLocalSRPolicy(10, ep1) {
		t.Error("a BGP-learned policy was reported as local")
	}
	if !a.HasLocalSRPolicy(20, ep2) {
		t.Error("an operator-defined policy was not reported as local")
	}
	if a.HasLocalSRPolicy(20, ep1) {
		t.Error("a local policy was reported under another endpoint")
	}
	if a.HasLocalSRPolicy(99, ep2) {
		t.Error("an unknown color was reported as local")
	}

	snaps := a.ListSRPolicies()
	if len(snaps) != 2 {
		t.Fatalf("ListSRPolicies() returned %d policies, want 2: %+v", len(snaps), snaps)
	}
	learned := activeSnapshot(t, snaps, 10)
	if learned.Endpoint != ep1 || learned.PolicyID == 0 {
		t.Errorf("BGP policy snapshot = %+v, want endpoint %v and a nonzero policy id", learned, ep1)
	}
	if len(learned.Candidates) != 1 {
		t.Fatalf("BGP policy has %d candidates, want 1", len(learned.Candidates))
	}
	if c := learned.Candidates[0]; c.Origin != bgp.OriginBGP || c.Distinguisher != 3 ||
		c.Preference != 200 || !c.Active || !slices.Equal(c.SegmentList, transport) {
		t.Errorf("BGP candidate snapshot = %+v, want the advertised path marked active", c)
	}

	local := activeSnapshot(t, snaps, 20)
	if len(local.Candidates) != 1 {
		t.Fatalf("local policy has %d candidates, want 1", len(local.Candidates))
	}
	if c := local.Candidates[0]; c.Origin != bgp.OriginLocal || !c.Active ||
		c.Preference != bgp.SRPolicyDefaultPreference {
		t.Errorf("local candidate snapshot = %+v, want origin local at the RFC default preference", c)
	}
}

// The snapshot's Active flag follows the RFC 9256 §2.9 selection: higher
// Preference first, then higher Protocol-Origin, so a local path only
// outranks a BGP one at equal preference.
func TestApplier_SRPolicySnapshotActiveCandidate(t *testing.T) {
	ep := netip.MustParseAddr("2001:db8::99")
	segsA := []netip.Addr{netip.MustParseAddr("fd00:1::a")}
	segsB := []netip.Addr{netip.MustParseAddr("fd00:1::b")}
	segsC := []netip.Addr{netip.MustParseAddr("fd00:1::c")}
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())

	addBGP := func(distinguisher, preference uint32, segs []netip.Addr) {
		t.Helper()
		a.Apply(bgp.RouteEvent{SRPolicy: &bgp.SRPolicy{
			Color:    5,
			Endpoint: ep,
			Candidates: []bgp.CandidatePath{{
				Origin:        bgp.OriginBGP,
				Distinguisher: distinguisher,
				Preference:    preference,
				SegmentList:   segs,
			}},
		}})
	}

	addBGP(1, 100, segsA)
	if got := activeSegments(t, activeSnapshot(t, a.ListSRPolicies(), 5)); !slices.Equal(got, segsA) {
		t.Fatalf("active transport = %v, want the only candidate %v", got, segsA)
	}

	addBGP(2, 300, segsB)
	if got := activeSegments(t, activeSnapshot(t, a.ListSRPolicies(), 5)); !slices.Equal(got, segsB) {
		t.Fatalf("active transport = %v, want the higher-preference %v", got, segsB)
	}

	// Equal preference: the local origin (30) outranks BGP (20).
	a.ApplyLocalSRPolicy(LocalSRPolicy(5, ep, segsC, 300), false)
	if got := activeSegments(t, activeSnapshot(t, a.ListSRPolicies(), 5)); !slices.Equal(got, segsC) {
		t.Fatalf("active transport = %v, want the local candidate %v at equal preference", got, segsC)
	}
}

// policyRecordingDP records the sr_policy_map writes an applier makes, so a
// test can tell a rejected install from an installed one.
type policyRecordingDP struct {
	*fakeHeadend
	upserts []policyWrite
}

type policyWrite struct {
	id        uint32
	transport []netip.Addr
}

func (d *policyRecordingDP) UpsertSRPolicyLists(id uint32, lists []bpf.PolicyList) error {
	d.upserts = append(d.upserts, policyWrite{id: id, transport: slices.Clone(lists[0].Segments)})
	return nil
}

func (d *policyRecordingDP) DeleteSRPolicy(uint32) error { return nil }

func (d *policyRecordingDP) HighestSRPolicyIDInUse() (uint32, error) { return 0, nil }

func newPolicyRecordingApplier(t *testing.T) (*Applier, *policyRecordingDP) {
	t.Helper()
	dp := &policyRecordingDP{fakeHeadend: newFakeHeadend()}
	a := NewApplier(dp, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	return a, dp
}

func oneSeg(s string) []netip.Addr { return []netip.Addr{netip.MustParseAddr(s)} }

// ApplyLocalSRPolicyCapped counts only operator-defined policies against the
// cap, and rejects a new one before touching the data plane: the cap exists to
// bound what an RPC caller can create, so a rejected create must install
// nothing and an update of an existing policy must not be rejected.
func TestApplyLocalSRPolicyCapped(t *testing.T) {
	ep1 := netip.MustParseAddr("2001:db8::1")
	ep2 := netip.MustParseAddr("2001:db8::2")

	t.Run("a second new local policy is rejected without a write", func(t *testing.T) {
		a, dp := newPolicyRecordingApplier(t)
		if err := a.ApplyLocalSRPolicyCapped(LocalSRPolicy(1, ep1, oneSeg("fd00::1"), 0), 1); err != nil {
			t.Fatalf("first create: %v", err)
		}
		before := len(dp.upserts)
		err := a.ApplyLocalSRPolicyCapped(LocalSRPolicy(2, ep2, oneSeg("fd00::2"), 0), 1)
		if !errors.Is(err, ErrSRPolicyLimitReached) {
			t.Fatalf("second create = %v, want ErrSRPolicyLimitReached", err)
		}
		if len(dp.upserts) != before {
			t.Errorf("the rejected policy wrote %d map entries", len(dp.upserts)-before)
		}
		if a.HasLocalSRPolicy(2, ep2) {
			t.Error("the rejected policy was recorded")
		}
	})

	t.Run("updating an existing local policy is not a new one", func(t *testing.T) {
		a, dp := newPolicyRecordingApplier(t)
		if err := a.ApplyLocalSRPolicyCapped(LocalSRPolicy(1, ep1, oneSeg("fd00::1"), 0), 1); err != nil {
			t.Fatalf("first create: %v", err)
		}
		before := len(dp.upserts)
		if err := a.ApplyLocalSRPolicyCapped(LocalSRPolicy(1, ep1, oneSeg("fd00::9"), 0), 1); err != nil {
			t.Fatalf("update at the cap: %v", err)
		}
		if len(dp.upserts) != before+1 {
			t.Errorf("upserts = %d, want the update written once more (%d)", len(dp.upserts), before+1)
		}
		if !a.HasLocalSRPolicy(1, ep1) {
			t.Error("the updated policy is no longer recorded")
		}
	})

	t.Run("zero means unlimited", func(t *testing.T) {
		a, _ := newPolicyRecordingApplier(t)
		for _, p := range []bgp.SRPolicy{
			LocalSRPolicy(1, ep1, oneSeg("fd00::1"), 0),
			LocalSRPolicy(2, ep2, oneSeg("fd00::2"), 0),
		} {
			if err := a.ApplyLocalSRPolicyCapped(p, 0); err != nil {
				t.Fatalf("create color %d with no cap: %v", p.Color, err)
			}
		}
	})

	t.Run("a BGP-learned policy does not count toward the cap", func(t *testing.T) {
		a, _ := newPolicyRecordingApplier(t)
		a.Apply(bgp.RouteEvent{SRPolicy: &bgp.SRPolicy{
			Color:    50,
			Endpoint: ep2,
			Candidates: []bgp.CandidatePath{{
				Origin:        bgp.OriginBGP,
				Distinguisher: 1,
				Preference:    100,
				SegmentList:   oneSeg("fd00::50"),
			}},
		}})
		if err := a.ApplyLocalSRPolicyCapped(LocalSRPolicy(1, ep1, oneSeg("fd00::1"), 0), 1); err != nil {
			t.Fatalf("create with one BGP policy tracked: %v", err)
		}
		if err := a.ApplyLocalSRPolicyCapped(LocalSRPolicy(2, ep2, oneSeg("fd00::2"), 0), 1); !errors.Is(err, ErrSRPolicyLimitReached) {
			t.Fatalf("second local create = %v, want ErrSRPolicyLimitReached", err)
		}
	})

	t.Run("withdrawing a local policy frees its slot", func(t *testing.T) {
		a, _ := newPolicyRecordingApplier(t)
		p := LocalSRPolicy(1, ep1, oneSeg("fd00::1"), 0)
		if err := a.ApplyLocalSRPolicyCapped(p, 1); err != nil {
			t.Fatalf("first create: %v", err)
		}
		a.ApplyLocalSRPolicy(p, true)
		if a.HasLocalSRPolicy(1, ep1) {
			t.Fatal("the withdrawn policy is still recorded")
		}
		if err := a.ApplyLocalSRPolicyCapped(LocalSRPolicy(2, ep2, oneSeg("fd00::2"), 0), 1); err != nil {
			t.Fatalf("create after the withdraw: %v", err)
		}
	})
}

func TestQueryActiveSRPolicy(t *testing.T) {
	ep := netip.MustParseAddr("2001:db8::a")
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	a.ApplyLocalSRPolicy(LocalSRPolicy(20, ep, segs("fd00:1::"), 123), false)
	cp, err := a.ActiveSRPolicy(20, ep)
	if err != nil || cp.Origin != bgp.OriginLocal || cp.Preference != 123 || !slices.Equal(cp.SegmentList, segs("fd00:1::")) {
		t.Fatal(err, cp)
	}
	a.srPolicy.mu.Lock()
	_, err = a.ActiveSRPolicy(20, ep)
	a.srPolicy.mu.Unlock()
	if err == nil {
		t.Fatal("did not report contention")
	}
}

func TestQueryActiveSRPolicyLists(t *testing.T) {
	ep := netip.MustParseAddr("2001:db8::a")
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	p := LocalSRPolicy(20, ep, segs("fd00::bad"), 123)
	lists := []bgp.WeightedSegmentList{
		{Segments: slices.Repeat(segs("fd00::bad"), bpf.MaxSegments)},
		{Segments: segs("fd00::9"), Weight: 7},
		{Segments: segs("fd00::1", "fd00::2")},
	}
	for len(lists) < bpf.MaxPolicyLists+2 {
		lists = append(lists, bgp.WeightedSegmentList{Segments: segs("fd00::3"), Weight: uint32(len(lists))})
	}
	p.Candidates[0].SegmentLists = lists
	a.ApplyLocalSRPolicy(p, false)
	for range 2 {
		cp, err := a.ActiveSRPolicy(20, ep)
		if err != nil || len(cp.SegmentLists) != bpf.MaxPolicyLists || !slices.Equal(cp.SegmentList, segs("fd00::9")) {
			t.Fatal(err, cp)
		}
		for i, l := range cp.SegmentLists {
			want := lists[i+1]
			if l.Weight != max(1, want.Weight) || !slices.Equal(l.Segments, want.Segments) {
				t.Fatalf("list %d: %+v, want %+v", i, l, want)
			}
			l.Segments[0] = netip.Addr{}
		}
	}
}
