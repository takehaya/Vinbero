package cplane

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
	"google.golang.org/protobuf/proto"
)

type failingPathWrites struct {
	*fakeHeadendOps
	down bool
}

func (m *failingPathWrites) CreateHeadendV4(k string, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	if m.down {
		return errors.New("temporary put failure")
	}
	return m.fakeHeadendOps.CreateHeadendV4(k, e, o)
}

func (m *failingPathWrites) CreateHeadendV6(k string, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	if m.down {
		return errors.New("temporary put failure")
	}
	return m.fakeHeadendOps.CreateHeadendV6(k, e, o)
}

func TestHeadendPathsRetryBothFamilies(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	p := f.plugin(&pathPool{maps: f, prober: f}, "chain")
	maps := &failingPathWrites{fakeHeadendOps: f.fakeHeadendOps}
	r, err := headend.NewReconciler(maps, p.leases)
	if err != nil {
		t.Fatal(err)
	}
	p.headend = r
	p.quotas.MaxECMPGroups = 1
	const a = "10.0.0.0/24"
	const b = "fd00:12::/64"
	declare := func(via string) {
		t.Helper()
		if err := commitPaths(p, AFv4, pathDeclaration(a, via)); err != nil {
			t.Fatal(err)
		}
		if err := commitPaths(p, AFv6, pathDeclaration(b, via)); err != nil {
			t.Fatal(err)
		}
	}
	declare("fd00:2::1")
	old := f.v4[a].GroupId
	var held [2][]HeadendDesired
	if _, err := p.pruneOutOfScopeHeadendsLocked(&held); err != nil {
		t.Fatal(err)
	}
	if err := p.restoreHeadendsLocked(held, nil); err != nil {
		t.Fatal(err)
	}
	declare("fd00:5::1")
	h := p.headendHolds[p.owner]
	if len(f.groups) != 2 || len(h.view[0]) != 1 || len(h.view[1]) != 1 {
		t.Fatal("not deferred")
	}
	maps.down = true
	p.expireHeadendsLocked(h)
	maps.down = false
	if len(p.pending) != 2 {
		t.Fatal("expected two retries", len(p.pending))
	}
	p.RetryPending()
	if f.v4[a].GroupId == old || f.v6[b].GroupId != f.v4[a].GroupId || p.PendingDeclarations() != 0 || len(f.groups) != 1 {
		t.Fatalf("accepted replacement stalled, groups %x/%x pending %d", f.v4[a].GroupId, f.v6[b].GroupId, p.PendingDeclarations())
	}
}

func TestHeadendPathsPendingEditCost(t *testing.T) {
	run := func(n int) float64 {
		p, s := compositionOps(t)
		f := newPathFixture(t, s.fakeHeadendOps)
		p.paths = &pathPool{maps: f, prober: f}
		f.watch(p)
		p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
		p.quotas.MaxECMPGroups, p.quotas.MaxProbeTargets = 512, 512
		group := func(i int, via string) groupDeclared {
			g := grp(fmt.Sprint(i))
			g.Headends = []*v1.PluginHeadendEntry{pathDeclaration(fmt.Sprintf("10.0.1.%d/32", i), via)}
			d, err := p.normalizeGroup(g)
			if err != nil {
				t.Fatal(err)
			}
			return d
		}
		const a, b = "fd00:2::1", "fd00:2::2"
		edits := []groupDeclared{group(1, a), group(1, b)}
		if err := p.applyHeadendGroups([]groupDeclared{edits[0], group(2, a), group(3, b)}); err != nil {
			t.Fatal(err)
		}
		p.paths.used = pluginGroupLimit
		comp := &v1.PluginApplyChunk{DesiredRevision: 1}
		for i := range n {
			h := pathDeclaration(fmt.Sprintf("10.0.0.%d/32", i), fmt.Sprintf("fd00:3::%x", i+1))
			comp.ForwardingHeadends = append(comp.ForwardingHeadends, &v1.PluginForwardingHeadend{Context: "mobile", Entry: h})
		}
		if err := putComposition(p, comp); !errors.Is(err, errPathCapacity) || !p.forwardPending.Load() || p.groups.unsure {
			t.Fatalf("expected pending goal %d: %v", n, err)
		}
		f.resetLists()
		f.takeWrites()
		i := 0
		alloc := testing.AllocsPerRun(8, func() {
			i = 1 - i
			if err := p.applyHeadendGroups(edits[i : i+1]); err != nil {
				t.Fatal(err)
			}
		})
		if calls := len(f.takeWrites()); calls != 9 || f.lists() != 0 {
			t.Fatalf("got %d writes and %d lists for nine edits", calls, f.lists())
		}
		t.Logf("pending paths=%d, allocations/edit=%.0f", n, alloc)
		return alloc
	}
	small, large := run(1), run(256)
	if large > small*1.2+8 {
		t.Error("one keyed edit scales with the pending composition")
	}
}

// Rebuild both indexes without using the incremental accounting helpers or
// the installed references. Supply the expected standalone views explicitly.
func checkPathUsage(t *testing.T, p *PluginOps, family ...*v1.PluginHeadendEntry) {
	t.Helper()
	sets, targets := map[string]int{}, map[string]int{}
	count := func(s *pathSet) {
		if s == nil {
			return
		}
		sets[s.key]++
		if sets[s.key] == 1 {
			for _, m := range s.Members {
				if m.Dst.IsValid() {
					targets[fmt.Sprint(m.Dst, m.Transit)]++
				}
			}
		}
	}
	if got := len(p.usage.family[0]) + len(p.usage.family[1]); got != len(family) {
		t.Fatalf("family views hold %d paths, want %d", got, len(family))
	}
	for _, e := range family {
		af := AFv4
		if netip.MustParsePrefix(e.TriggerPrefix).Addr().Is6() {
			af = AFv6
		}
		d, err := decodeHeadend(e, af, netip.Addr{})
		if err != nil {
			t.Fatal(err)
		}
		if got := p.usage.family[af].at(d.ID()); got == nil || got.key != d.paths.key {
			t.Fatalf("wrong accepted path for %v", d.ID())
		}
		count(d.paths)
	}
	for k, g := range p.groups.groups {
		if k == "" || isRestoredKey(k) {
			continue
		}
		for _, e := range g.headends {
			count(p.setFor(&e))
		}
	}
	if p.forward != nil && !p.forward.abandoned {
		d := p.forward.desired
		for _, set := range [][]declaredHeadend{d.v4, d.v6} {
			for _, h := range set {
				count(h.paths)
			}
		}
	}
	if !maps.Equal(sets, p.usage.sets) || !maps.Equal(targets, p.usage.targets) {
		t.Fatalf("set counts %v, want %v, target counts %v, want %v", p.usage.sets, sets, p.usage.targets, targets)
	}
}

func TestHeadendPathsFamilyCounts(t *testing.T) {
	p, f, _, _ := holdOnePath(t)
	p.quotas.MaxECMPGroups, p.quotas.MaxProbeTargets = 1, 1
	checkPathUsage(t, p)
	a := pathDeclaration("10.0.0.0/24", "fd00:3::1")
	b := pathDeclaration(a.TriggerPrefix, "fd00:5::1")
	c := pathDeclaration("fd00:12::/64", "fd00:3::1")
	for _, entry := range []*v1.PluginHeadendEntry{a, b} {
		if err := commitPaths(p, AFv4, entry); err != nil {
			t.Fatal(err)
		}
		checkPathUsage(t, p, entry)
	}
	if err := commitPaths(p, AFv6, c); !errors.As(err, new(*QuotaError)) {
		t.Fatal("refused family changed quota", err)
	}
	checkPathUsage(t, p, b)
	p.expireHeadendsLocked(p.headendHolds[p.owner])
	checkPathUsage(t, p, b)
	f.failRemove = true
	if err := commitPaths(p, AFv4); err != nil || p.PendingDeclarations() != 1 {
		t.Fatal("retirement should be pending", err)
	}
	checkPathUsage(t, p)
	f.failRemove = false
	if err := commitPaths(p, AFv6, c); err != nil {
		t.Fatal(err)
	}
	checkPathUsage(t, p, c)
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	checkPathUsage(t, p)
}

func TestHeadendPathsCompositionCounts(t *testing.T) {
	p, s := compositionOps(t)
	f := newPathFixture(t, s.fakeHeadendOps)
	p.paths = &pathPool{maps: f, prober: f}
	f.watch(p)
	p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
	p.quotas.MaxECMPGroups, p.quotas.MaxProbeTargets = 1, 1
	declare := func(rev uint64, via string) error {
		h := pathDeclaration("10.0.0.1/32", via)
		return putComposition(p, &v1.PluginApplyChunk{DesiredRevision: rev, ForwardingHeadends: []*v1.PluginForwardingHeadend{{Context: "mobile", Entry: h}}})
	}
	edit := func(via string) error {
		g := grp("edge")
		g.Headends = []*v1.PluginHeadendEntry{pathDeclaration("10.0.0.2/32", via)}
		d, err := p.normalizeGroup(g)
		if err != nil {
			t.Fatal(err)
		}
		return p.applyHeadendGroups([]groupDeclared{d})
	}
	const a, b = "fd00:2::1", "fd00:3::1"
	if err := declare(1, a); err != nil {
		t.Fatal(err)
	}
	checkPathUsage(t, p)
	p.paths.used = pluginGroupLimit
	if err := declare(2, b); !errors.Is(err, errPathCapacity) {
		t.Fatal(err)
	}
	checkPathUsage(t, p)
	p.paths.used = 1
	if err := edit(a); !errors.As(err, new(*QuotaError)) {
		t.Fatal("obsolete installed composition spent quota", err)
	}
	checkPathUsage(t, p)
	if err := edit(b); err != nil {
		t.Fatal("sharing the accepted composition must fit", err)
	}
	checkPathUsage(t, p)
	if err := declare(3, a); !errors.As(err, new(*QuotaError)) {
		t.Fatal("expected refusal", err)
	}
	checkPathUsage(t, p)
	next := compositionOpsOn(t, s)
	next.paths, next.headend, next.applyMu, next.routeIntent = p.paths, p.headend, p.applyMu, p.routeIntent
	f.watch(next)
	next.guard.scope.ProbeDestinations = p.guard.scope.ProbeDestinations
	next.inheritGroups(p)
	checkPathUsage(t, next)
	publishComposition(t, next)
	next.quotas.MaxECMPGroups, next.quotas.MaxProbeTargets = 0, 0
	next.RetryPending()
	if next.forwardPending.Load() || len(f.groups) != 1 {
		t.Fatal("rechecked an accepted composition")
	}
	checkPathUsage(t, next)
	if err := next.Flush(); err != nil {
		t.Fatal(err)
	}
	checkPathUsage(t, next)
}

func TestHeadendPathsWaitingAcrossHold(t *testing.T) {
	for _, filter := range []bool{false, true} {
		t.Run(fmt.Sprint("SID=", filter), func(t *testing.T) {
			p, f, _, _ := holdOnePath(t)
			p.quotas.MaxECMPGroups = 1
			p.paths.used = pluginGroupLimit
			b := pathDeclaration("10.0.0.0/24", "fd00:5::1")
			if err := commitPaths(p, AFv4, b); !errors.Is(err, errPathCapacity) {
				t.Fatal(err)
			}
			checkPathUsage(t, p, b)
			h := p.headendHolds[p.owner]
			if filter {
				if err := p.dropSIDHeadendsLocked(h, map[int]map[netip.Addr]bool{128: {netip.MustParseAddr("fd00:2::1"): true}}); err != nil {
					t.Fatal(err)
				}
			} else {
				p.expireHeadendsLocked(h)
			}
			checkPathUsage(t, p, b)
			p.paths.used = len(f.groups)
			if err := commitPaths(p, AFv6, pathDeclaration("fd00:12::/64", "fd00:6::1")); !errors.As(err, new(*QuotaError)) {
				t.Fatal("spent the waiting reservation", err)
			}
			p.RetryPending()
			checkPathUsage(t, p, b)
			if len(f.v4) != 1 || len(f.v6) != 0 || p.PendingDeclarations() != 0 {
				t.Fatal("lost accepted retry")
			}
		})
	}
}

func TestHeadendPathsHeldGrowth(t *testing.T) {
	p, _, _, _ := holdOnePath(t)
	p.quotas.MaxECMPGroups = 1
	q := pathDeclaration("10.0.1.0/24", "fd00:3::1")
	r := pathDeclaration("fd00:12::/64", "fd00:3::1")
	if err := commitPaths(p, AFv4, q); err != nil {
		t.Fatal(err)
	}
	if err := commitPaths(p, AFv6, r); err != nil {
		t.Fatal(err)
	}
	checkPathUsage(t, p, q, r)
	// Fewer triggers in the maps, but a second set in the declarations.
	if err := commitPaths(p, AFv4, pathDeclaration("10.0.0.0/24", "fd00:2::1")); !errors.As(err, new(*QuotaError)) {
		t.Fatal("accepted quota growth from a held-only key", err)
	}
	checkPathUsage(t, p, r)
}

func TestHeadendPathsSupersededWait(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	p := f.plugin(&pathPool{maps: f, used: pluginGroupLimit}, "chain")
	p.quotas.MaxECMPGroups = 1
	a := pathDeclaration("10.0.1.0/24", "fd00:3::1")
	b := pathDeclaration("10.0.2.0/24", "fd00:5::1")
	if err := commitPaths(p, AFv4, a); !errors.Is(err, errPathCapacity) {
		t.Fatal(err)
	}
	checkPathUsage(t, p, a)
	p.paths.used = 0
	if err := commitPaths(p, AFv4, a, b); !errors.As(err, new(*QuotaError)) {
		t.Fatal("accepted two sets", err)
	}
	if p.PendingDeclarations() != 0 {
		t.Fatal("superseded wait still queued")
	}
	checkPathUsage(t, p)
	c := pathDeclaration("fd00:12::/64", "fd00:6::1")
	if err := commitPaths(p, AFv6, c); err != nil {
		t.Fatal(err)
	}
	checkPathUsage(t, p, c)
}

func TestHeadendPathsKeyedCleanupBackoff(t *testing.T) {
	p, s := compositionOps(t)
	f := newPathFixture(t, s.fakeHeadendOps)
	p.paths = &pathPool{maps: f, prober: f}
	f.watch(p)
	p.routeWake = make(chan struct{}, 1)
	p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
	g := grp("chain")
	g.Headends = []*v1.PluginHeadendEntry{pathDeclaration("10.0.0.1/32", "fd00:1::1")}
	if err := putGroups(p, g); err != nil {
		t.Fatal(err)
	}
	f.failRemove = true
	if err := putGroups(p, grp("chain")); err != nil {
		t.Fatal(err)
	}
	// Bound the clock independently of test load.
	p.pathRetry.Store(time.Now().Add(time.Minute).UnixNano())
	for range 3 {
		p.RetryPending()
	}
	if f.deletes != 1 || p.PendingDeclarations() == 0 {
		t.Fatal("retried the group before the worker deadline", f.deletes, p.PendingDeclarations())
	}
	f.failRemove = false
	if err := p.Flush(); err != nil || len(f.groups) != 0 || p.PendingDeclarations() != 0 {
		t.Fatal("explicit cleanup did not finish", err)
	}
}

func TestHeadendPathsSharedCapacityStatus(t *testing.T) {
	var s v1.PluginItemStatus
	if err := proto.Unmarshal(selfValues[v1.PluginItemStatus_REASON_CAPACITY], &s); err != nil {
		t.Fatal(err)
	}
	if s.Reason != 14 || s.State != v1.PluginItemStatus_STATE_WAITING || s.Text != "waiting for capacity" {
		t.Fatalf("SR Policy and ECMP share this status: %v", &s)
	}
}

func TestHeadendPathsInterruptedReplacement(t *testing.T) {
	for _, staged := range []bool{true, false} {
		t.Run(fmt.Sprint("staged=", staged), func(t *testing.T) {
			f := newPathFixture(t, newFakeHeadendOps())
			p := f.plugin(&pathPool{maps: f, used: pluginGroupLimit}, "chain")
			p.quotas.MaxECMPGroups = 1
			a := pathDeclaration("10.0.1.0/24", "fd00:3::1")
			b := pathDeclaration("10.0.2.0/24", "fd00:5::1")
			if err := commitPaths(p, AFv4, a); !errors.Is(err, errPathCapacity) {
				t.Fatal(err)
			}
			checkPathUsage(t, p, a)
			if staged {
				p.BeginInstance()
				if err := commitPaths(p, AFv4, b); err != nil {
					t.Fatal(err)
				}
				// Configure trapped before publishing B. A still owns its retry.
				p.BeginInstance()
				if err := p.Publish(); err != nil {
					t.Fatal(err)
				}
				checkPathUsage(t, p, a)
				p.paths.used = 0
				p.RetryPending()
				if f.v4[a.TriggerPrefix] == nil || p.PendingDeclarations() != 0 {
					t.Fatal("discarded staging lost the previous retry")
				}
				checkPathUsage(t, p, a)
				return
			}
			chunk := &v1.PluginApplyChunk{HeadendEntries: []*v1.PluginHeadendEntry{b}}
			if err := commitAfterAWait(t, p, v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4, chunk, false); !errors.Is(err, errBudgetEnded) {
				t.Fatal(err)
			}
			// The live commit canceled A, but its budget ran out before applying B.
			checkPathUsage(t, p)
			p.paths.used = 0
			if err := commitPaths(p, AFv6, pathDeclaration("fd00:12::/64", "fd00:6::1")); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHeadendPathsReleaseAfterRefusal(t *testing.T) {
	p, f, _, old := holdOnePath(t)
	b := pathDeclaration("10.0.0.0/24", "fd00:5::1")
	if err := commitPaths(p, AFv4, b); err != nil {
		t.Fatal(err)
	}
	c := pathDeclaration(b.TriggerPrefix, "fd00:6::1")
	c.Paths[0].Probe.Dst = "fd00:9::1"
	if err := commitPaths(p, AFv4, c); err == nil {
		t.Fatal("accepted out-of-scope probe")
	}
	checkPathUsage(t, p, b)
	writes := &failingPathWrites{fakeHeadendOps: f.fakeHeadendOps, down: true}
	r, err := headend.NewReconciler(writes, p.leases)
	if err != nil {
		t.Fatal(err)
	}
	p.headend = r
	p.expireHeadendsLocked(p.headendHolds[p.owner])
	checkPathUsage(t, p, b)
	writes.down = false
	p.RetryPending()
	if e := f.v4[b.TriggerPrefix]; e == nil || e.GroupId == old || p.PendingDeclarations() != 0 {
		t.Fatal("refused commit prevented the accepted release from retrying")
	}
	checkPathUsage(t, p, b)
}

func TestHeadendPathsWaitingForSID(t *testing.T) {
	p, f, _, _ := holdOnePath(t)
	p.paths.used = pluginGroupLimit
	b := pathDeclaration("10.0.0.0/24", "fd00:5::1")
	c := pathDeclaration("10.0.1.0/24", "fd00:6::1")
	c.Paths[0].Segments[1] = "fd00:4::d5"
	if err := commitPaths(p, AFv4, b, c); !errors.Is(err, errPathCapacity) {
		t.Fatal(err)
	}
	checkPathUsage(t, p, b, c)
	prefixes := map[int]map[netip.Addr]bool{128: {netip.MustParseAddr("fd00:4::d4"): true}}
	if err := p.dropSIDHeadendsLocked(p.headendHolds[p.owner], prefixes); err != nil {
		t.Fatal(err)
	}
	checkPathUsage(t, p, c)
	p.paths.used = len(f.groups)
	p.RetryPending()
	if f.v4[b.TriggerPrefix] != nil || f.v4[c.TriggerPrefix] == nil || p.PendingDeclarations() != 0 {
		t.Fatal("retry restored a reference to the departed SID or dropped an unrelated path")
	}
	checkPathUsage(t, p, c)
}

// Every idle path fixture can be checked with a full recount. A keyed
// edit must never pay for this walk in production.
func checkPathCounters(t *testing.T, p *PluginOps) {
	t.Helper()
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	want := p.pathViews()
	if !maps.Equal(want.sets, p.usage.sets) || !maps.Equal(want.targets, p.usage.targets) {
		t.Fatalf("path counters differ from declarations: sets %v want %v, targets %v want %v", p.usage.sets, want.sets, p.usage.targets, want.targets)
	}
}

func (v pathView) at(id headend.ID) *pathSet {
	for _, r := range v {
		if r.ID == id {
			return r.pathSet
		}
	}
	return nil
}
