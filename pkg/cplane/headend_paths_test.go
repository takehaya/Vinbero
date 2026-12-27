package cplane

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/native"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/prober"
	"google.golang.org/protobuf/proto"
)

type pathFixture struct {
	*fakeHeadendOps
	t                     *testing.T
	active                map[bpf.OwnerTag]*PluginOps
	groups                map[uint32]*bpf.EcmpGroupInfo
	entries               map[uint32][]*bpf.HeadendEntry
	owners                map[uint32]bpf.OwnerTag
	probes                map[uint32][]prober.Target
	puts, starts, deletes int
	failPut, failRemove   bool
}

func newPathFixture(t *testing.T, f *fakeHeadendOps) *pathFixture {
	return &pathFixture{fakeHeadendOps: f, t: t, groups: map[uint32]*bpf.EcmpGroupInfo{}, entries: map[uint32][]*bpf.HeadendEntry{}, owners: map[uint32]bpf.OwnerTag{}, probes: map[uint32][]prober.Target{}}
}
func (f *pathFixture) ListEcmpGroupOwners() (map[uint32]bpf.OwnerTag, error)  { return f.owners, nil }
func (f *pathFixture) ListEcmpGroups() (map[uint32]*bpf.EcmpGroupInfo, error) { return f.groups, nil }
func (f *pathFixture) RestoreHeadendOwner(id bpf.HeadendID, group uint32, owner bpf.OwnerTag) error {
	owners := f.owner4
	if netip.MustParsePrefix(id.Prefix).Addr().Is6() {
		owners = f.owner6
	}
	if old := owners[id.Prefix]; old != "" && old != owner {
		return bpf.ErrEntryOwnerMismatch
	}
	owners[id.Prefix] = owner
	return nil
}
func (f *pathFixture) ListHeadendV4IDs() (map[bpf.HeadendID]*bpf.HeadendEntry, error) {
	out := map[bpf.HeadendID]*bpf.HeadendEntry{}
	for prefix, e := range f.v4 {
		out[bpf.HeadendID{Prefix: prefix}] = e
	}
	return out, nil
}
func (f *pathFixture) ListHeadendV6IDs() (map[bpf.HeadendID]*bpf.HeadendEntry, error) {
	out := map[bpf.HeadendID]*bpf.HeadendEntry{}
	for prefix, e := range f.v6 {
		out[bpf.HeadendID{Prefix: prefix}] = e
	}
	return out, nil
}
func (f *pathFixture) GetEcmpGroup(id uint32) (*bpf.EcmpGroupInfo, []*bpf.HeadendEntry, error) {
	return f.groups[id], f.entries[id], nil
}
func (f *pathFixture) PutEcmpGroupPolicy(id uint32, paths []bpf.EcmpPath, owner bpf.OwnerTag, primary uint8, closed bool) error {
	f.puts++
	if f.groups[id] != nil || f.owners[id] != "" {
		f.t.Fatalf("overwrote reserved id %x", id)
	}
	if f.failPut {
		return errors.New("injected ECMP write failure")
	}
	f.owners[id] = owner
	info := &bpf.EcmpGroupInfo{NumPaths: uint8(len(paths)), Primary: primary}
	if closed {
		info.Flags = 1
	}
	f.groups[id] = info
	for i, m := range paths {
		info.Weight[i] = m.Weight
		f.entries[id] = append(f.entries[id], m.Entry)
	}
	return nil
}
func (f *pathFixture) DeleteEcmpGroup(id uint32, owner bpf.OwnerTag) error {
	f.deletes++
	for _, family := range []map[string]*bpf.HeadendEntry{f.v4, f.v6} {
		for prefix, e := range family {
			if e.GroupId == id {
				f.t.Fatalf("%s still references %x", prefix, id)
			}
		}
	}
	if f.failRemove {
		return errors.New("injected group delete failure")
	}
	if got := f.owners[id]; got != "" && got != owner {
		f.t.Fatal("foreign group")
	}
	delete(f.groups, id)
	delete(f.entries, id)
	delete(f.owners, id)
	return nil
}
func (f *pathFixture) RegisterShared(id uint32, targets []prober.Target) {
	if f.groups[id] == nil || f.probes[id] != nil {
		f.t.Fatalf("unexpected register %x", id)
	}
	f.starts++
	f.probes[id] = targets
}
func (f *pathFixture) Unregister(id uint32) { delete(f.probes, id) }

// Check the current holder only. A handoff leaves retired ops with
// references to maps that now belong to the successor.
func (f *pathFixture) watch(p *PluginOps) {
	if f.active == nil {
		f.active = map[bpf.OwnerTag]*PluginOps{}
		f.t.Cleanup(func() {
			for _, ops := range f.active {
				checkPathCounters(f.t, ops)
			}
		})
	}
	f.active[p.owner] = p
}

func (f *pathFixture) plugin(pool *pathPool, name string) *PluginOps {
	scope := testScope()
	scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
	p, err := NewPluginOps(PluginOpsConfig{Headend: f.fakeHeadendOps, Owner: bpf.OwnerPluginBundle(name), Capabilities: wasm.Capabilities{wasm.CapHeadend: {}}, Guard: NewGuard(scope, nil, nil)})
	if err != nil {
		f.t.Fatal(err)
	}
	p.paths = pool
	f.watch(p)
	p.headendHolds = map[bpf.OwnerTag]*headendHold{}
	p.observations = &observations{}
	if err := p.Publish(); err != nil {
		f.t.Fatal(err)
	}
	return p
}
func pathDeclaration(prefix, via string) *v1.PluginHeadendEntry {
	return &v1.PluginHeadendEntry{TriggerPrefix: prefix, FailClosed: true, Paths: []*v1.PluginHeadendPath{
		{SrcAddr: "fd00::1", Segments: []string{via, "fd00:4::d4"}, Weight: 3, Probe: &v1.PluginProbe{Dst: "fd00:4::1"}},
		{SrcAddr: "fd00::1", Segments: []string{"fd00:3::1"}, Tier: 1},
	}}
}
func commitPaths(p *PluginOps, af AddressFamily, h ...*v1.PluginHeadendEntry) error {
	kind := v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4
	if af == AFv6 {
		kind = v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V6
	}
	gen, err := p.ApplyBegin(uint32(kind))
	if err != nil {
		return err
	}
	if len(h) > 0 {
		data, err := proto.Marshal(&v1.PluginApplyChunk{HeadendEntries: h})
		if err != nil {
			return err
		}
		if err = p.ApplyPut(gen, data); err != nil {
			p.ApplyAbort(gen)
			return err
		}
	}
	return p.ApplyCommit(gen)
}

func TestHeadendPathsSharing(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	base := bpf.PluginGroupBase
	f.groups[base] = &bpf.EcmpGroupInfo{}
	f.owners[base+1] = bpf.OwnerRPC
	f.v4["192.0.2.0/24"] = &bpf.HeadendEntry{GroupId: base + 2}
	pool := &pathPool{maps: f, prober: f}
	p := f.plugin(pool, "chain")
	a, b := pathDeclaration("10.0.0.0/24", "fd00:2::1"), pathDeclaration("10.0.1.0/24", "fd00:2::1")
	slices.Reverse(b.Paths)
	f.beforeCreate = func(string) {
		if len(f.probes) == 0 {
			t.Fatal("published trigger before group")
		}
	}
	if err := commitPaths(p, AFv4, a, b); err != nil {
		t.Fatal(err)
	}
	id := f.v4[a.TriggerPrefix].GroupId
	if id != base+3 || f.v4[b.TriggerPrefix].GroupId != id || f.groups[id].Flags != 1 || f.groups[id].Primary == 0 {
		t.Fatalf("invalid group %x", id)
	}
	if got := f.probes[id]; len(got) != 2 || !slices.ContainsFunc(got, func(t prober.Target) bool { return len(t.Segments) == 1 && t.Segments[0].String() == "fd00:2::1" }) {
		t.Fatal(got)
	}
	f.takeWrites()
	if err := commitPaths(p, AFv4, b, a); err != nil || f.puts != 1 || f.starts != 1 || len(f.takeWrites()) != 0 {
		t.Fatalf("no-op wrote maps: %v", err)
	}
	v6 := pathDeclaration("fd00:12::/64", "fd00:2::1")
	if err := commitPaths(p, AFv6, v6); err != nil || f.v6[v6.TriggerPrefix].GroupId != id {
		t.Fatal(err)
	}
	other := f.plugin(pool, "second")
	if err := commitPaths(other, AFv4, pathDeclaration("10.9.0.0/24", "fd00:2::1")); err != nil || pool.used != 2 {
		t.Fatal("owners shared group", err)
	}
	if err := commitPaths(p, AFv4); err != nil || f.groups[id] == nil {
		t.Fatal("v6 lost group", err)
	}
	if err := p.Flush(); err != nil || f.groups[id] != nil || pool.used != 1 || len(f.probes) != 1 {
		t.Fatal(err)
	}
}

func TestHeadendPathsPartialFailure(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	p := f.plugin(&pathPool{maps: f, prober: f}, "chain")
	a, b := pathDeclaration("10.0.0.0/24", "fd00:2::1"), pathDeclaration("10.0.1.0/24", "fd00:2::1")
	if err := commitPaths(p, AFv4, a, b); err != nil {
		t.Fatal(err)
	}
	old := f.v4[a.TriggerPrefix].GroupId
	a.Paths[0].Weight = 2
	b.Paths[0].Weight = 2
	f.failPut = true
	if err := commitPaths(p, AFv4, a, b); err == nil || f.v4[a.TriggerPrefix].GroupId != old || len(f.groups) != 1 {
		t.Fatal("failed put moved a key")
	}
	f.failPut = false
	f.failOn = b.TriggerPrefix
	if err := commitPaths(p, AFv4, a, b); err == nil || len(f.groups) != 2 || f.v4[b.TriggerPrefix].GroupId != old {
		t.Fatal("lost a live group")
	}
	f.failOn = ""
	if err := commitPaths(p, AFv4, a, b); err != nil || f.groups[old] != nil || len(f.groups) != 1 {
		t.Fatal(err)
	}
	f.failDelete(b.TriggerPrefix)
	if err := p.Flush(); err == nil || len(f.probes) != 1 {
		t.Fatal("failed prune released group")
	}
	f.failDelete("")
	f.failRemove = true
	if err := p.Flush(); err == nil || p.paths.used != 1 {
		t.Fatal("failed group delete lost its id")
	}
	f.failRemove = false
	if err := p.Flush(); err != nil || p.paths.used != 0 {
		t.Fatal("cleanup did not converge", err)
	}
}

func TestHeadendPathsScopeQuotaStatus(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	p := f.plugin(&pathPool{maps: f}, "chain")
	a := pathDeclaration("10.0.0.0/24", "fd00:2::1")
	b := pathDeclaration("10.0.1.0/24", "fd00:3::1")
	for i, breakIt := range []func(*v1.PluginHeadendEntry){
		func(e *v1.PluginHeadendEntry) { e.Segments = []string{"fd00::1"} },
		func(e *v1.PluginHeadendEntry) { e.Paths[0].Tier = 2 },
		func(e *v1.PluginHeadendEntry) { e.Paths[0].Mode = 16 },
		func(e *v1.PluginHeadendEntry) { e.Paths[0].Weight = 65536 },
		func(e *v1.PluginHeadendEntry) { e.Paths[0].Probe.Dst = "fd00:5::1" },
		func(e *v1.PluginHeadendEntry) { e.Paths[0].Probe.Transit = []string{"::1"} },
		func(e *v1.PluginHeadendEntry) { e.Paths = make([]*v1.PluginHeadendPath, 9) },
	} {
		bad := proto.Clone(b).(*v1.PluginHeadendEntry)
		breakIt(bad)
		if err := commitPaths(p, AFv4, a, bad); err == nil || f.puts != 0 {
			t.Errorf("bad declaration %d passed", i)
		}
	}
	p.quotas.MaxECMPGroups = 1
	if err := commitPaths(p, AFv4, a, b); err == nil || f.puts != 0 {
		t.Fatal("group quota")
	}
	p.quotas.MaxECMPGroups = 2
	p.quotas.MaxProbeTargets = 1
	if err := commitPaths(p, AFv4, a, b); err == nil || f.puts != 0 {
		t.Fatal("probe quota")
	}
	b.Paths[0].Probe.Transit = []string{"fd00:2::1"}
	p.paths.used = pluginGroupLimit
	if err := commitPaths(p, AFv4, a, b); !errors.Is(err, errPathCapacity) {
		t.Fatal(err)
	}
	p.observeKinds(false)
	if got := p.observations.kinds["headend_v4"]; got != v1.PluginItemStatus_REASON_CAPACITY {
		t.Fatal(got)
	}
	p.paths.used = 0
	p.RetryPending()
	if got := p.observations.kinds["headend_v4"]; got != v1.PluginItemStatus_REASON_UNPROBED || len(f.groups) != 2 {
		t.Fatal(got)
	}
	if err := commitPaths(p, AFv4); err != nil {
		t.Fatal(err)
	}
	p.observeKinds(false)
	if len(p.observations.kinds) != 0 {
		t.Fatal("stale status")
	}
}

func TestHeadendPathsRestartAndScope(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	first := f.plugin(&pathPool{maps: f, store: store}, "chain")
	a := pathDeclaration("10.0.0.0/24", "fd00:2::1")
	if err := commitPaths(first, AFv4, a); err != nil {
		t.Fatal(err)
	}
	id := f.v4[a.TriggerPrefix].GroupId
	p := f.plugin(&pathPool{maps: f, store: store, prober: f}, "chain")
	var held [2][]HeadendDesired
	if _, err := p.pruneOutOfScopeHeadendsLocked(&held); err != nil {
		t.Fatal(err)
	}
	if err := p.restoreHeadendsLocked(held, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.probes[id]) != 2 || f.puts != 1 {
		t.Fatal("probe not restored")
	}
	a.Paths[0].Weight = 2
	if err := commitPaths(p, AFv4, a); err != nil || f.v4[a.TriggerPrefix].GroupId != id || len(f.groups) != 2 {
		t.Fatal("hold lost", err)
	}
	p.BeginInstance()
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}
	p.expireHeadendsLocked(p.headendHolds[p.owner])
	if f.v4[a.TriggerPrefix].GroupId == id || f.groups[id] != nil || len(f.groups) != 1 {
		t.Fatal("held view not released")
	}
	next := f.plugin(p.paths, "chain")
	next.guard.scope.ProbeDestinations = nil
	if _, err := next.PruneOutOfScope(context.Background()); err != nil || len(f.probes) != 0 || len(f.groups) != 0 || len(f.v4) != 0 {
		t.Fatal("out of scope paths survived", err)
	}
}

func TestHeadendPathsGroupsComposition(t *testing.T) {
	p, services := compositionOps(t)
	f := newPathFixture(t, services.fakeHeadendOps)
	p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
	p.paths = &pathPool{maps: f, prober: f}
	f.watch(p)
	for i := 1; i <= 2; i++ {
		g := grp(fmt.Sprint(i))
		g.Headends = []*v1.PluginHeadendEntry{pathDeclaration(fmt.Sprintf("10.0.0.%d/32", i), "fd00:2::1")}
		if err := putGroups(p, g); err != nil {
			t.Fatal(err)
		}
	}
	m := &v1.PluginApplyChunk{DesiredRevision: 1, ForwardingHeadends: []*v1.PluginForwardingHeadend{{Context: "mobile", Entry: pathDeclaration("10.0.0.3/32", "fd00:2::1")}}}
	if err := putComposition(p, m); err != nil || len(f.v4) != 3 || f.puts != 1 {
		t.Fatalf("composition: %v %+v", err, f.v4)
	}
	if err := putGroups(p, grp("1"), grp("2")); err != nil || len(f.groups) != 1 || len(f.v4) != 1 {
		t.Fatal(err)
	}
	if err := putComposition(p, &v1.PluginApplyChunk{DesiredRevision: 2}); err != nil || len(f.groups) != 0 {
		t.Fatal(err)
	}
}

func TestHeadendPathsHeldQuotaAndTakeover(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	p := f.plugin(&pathPool{maps: f, prober: f}, "chain")
	a := pathDeclaration("10.0.0.0/24", "fd00:2::1")
	if err := commitPaths(p, AFv4, a); err != nil {
		t.Fatal(err)
	}
	var held [2][]HeadendDesired
	if _, err := p.pruneOutOfScopeHeadendsLocked(&held); err != nil {
		t.Fatal(err)
	}
	if err := p.restoreHeadendsLocked(held, nil); err != nil {
		t.Fatal(err)
	}
	p.quotas.MaxECMPGroups = 1
	// The map still names the original group. The deferred view is the
	// one the other family's declaration must share.
	a.Paths[0].Segments[0] = "fd00:5::1"
	if err := commitPaths(p, AFv4, a); err != nil {
		t.Fatal(err)
	}
	v6 := pathDeclaration("fd00:12::/64", "fd00:2::1")
	if err := commitPaths(p, AFv6, v6); err == nil {
		t.Fatal("held group counted instead of the accepted view")
	}
	v6.Paths[0].Segments[0] = "fd00:5::1"
	if err := commitPaths(p, AFv6, v6); err != nil {
		t.Fatal(err)
	}
	if err := commitPaths(p, AFv6); err != nil {
		t.Fatal(err)
	}
	next := f.plugin(p.paths, "chain")
	next.headendHolds = p.headendHolds
	next.guard.scope.ProbeDestinations = nil
	if _, err := next.PruneOutOfScope(context.Background()); err != nil || len(f.groups)+len(f.probes) != 0 {
		t.Fatal("removed scope left a deferred group or a probe behind", err)
	}
}

func TestHeadendPathsCompositionMatch(t *testing.T) {
	p, services := compositionOps(t)
	f := newPathFixture(t, services.fakeHeadendOps)
	p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
	p.paths = &pathPool{maps: f, prober: f}
	f.watch(p)
	a := pathDeclaration("10.0.0.3/32", "fd00:2::1")
	m := &v1.PluginApplyChunk{DesiredRevision: 1, ForwardingHeadends: []*v1.PluginForwardingHeadend{{Context: "mobile", Entry: a}}}
	if err := putComposition(p, m); err != nil {
		t.Fatal(err)
	}
	for _, changed := range []bool{false, true} {
		if changed {
			a.Paths[0].Weight++
		}
		d, err := p.normalizeComposition(m)
		if err != nil {
			t.Fatal(err)
		}
		goal := &forwardingGoal{desired: d}
		if err := p.checkForwardingLocked(goal); err != nil || goal.destructive != changed {
			t.Fatalf("changed %t, destructive %t: %v", changed, goal.destructive, err)
		}
		if matched := len(p.matchingHeadendsLocked(d, nil)) == 1; matched == changed {
			t.Fatalf("changed %t, matched %t", changed, matched)
		}
	}
}

func TestHeadendPathsCapacityStatus(t *testing.T) {
	for _, kind := range []string{"groups", "composition"} {
		t.Run(kind, func(t *testing.T) {
			p, services := compositionOps(t)
			f := newPathFixture(t, services.fakeHeadendOps)
			p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
			p.paths = &pathPool{maps: f, prober: f, used: pluginGroupLimit}
			f.watch(p)
			p.observations = &observations{}
			a := pathDeclaration("10.0.0.3/32", "fd00:2::1")
			if kind == "groups" {
				g := grp("chains")
				g.Headends = []*v1.PluginHeadendEntry{a}
				putGroupsKept(t, p, g)
			} else {
				err := putComposition(p, &v1.PluginApplyChunk{DesiredRevision: 1, ForwardingHeadends: []*v1.PluginForwardingHeadend{{Context: "mobile", Entry: a}}})
				if !errors.Is(err, errPathCapacity) {
					t.Fatal(err)
				}
			}
			p.observeKinds(false)
			if got := p.observations.kinds[kind]; got != v1.PluginItemStatus_REASON_CAPACITY {
				t.Fatalf("%s: %v", kind, got)
			}
		})
	}
}

func TestHeadendPathsStoredGrant(t *testing.T) {
	scope, err := ParseScope(ScopeSpec{ProbeDestinations: []string{"fd00:4::1/64"}})
	if err != nil || !slices.Equal(scope.ProbePrefixes(), []string{"fd00:4::/64"}) {
		t.Fatal(scope, err)
	}
	if _, err := ParseScope(ScopeSpec{ProbeDestinations: []string{"10.0.0.0/8"}}); err == nil {
		t.Fatal("IPv4 probe grant")
	}
	s := newTestStore(t)
	reg := storedRegistration(t)
	reg.Scope.ProbeDestinations = scope.ProbeDestinations
	if err := s.Save(reg); err != nil {
		t.Fatal(err)
	}
	got, err := s.List()
	if err != nil || len(got) != 1 || !slices.Equal(got[0].Scope.ProbeDestinations, scope.ProbeDestinations) {
		t.Fatal("lost probe grant", err)
	}
	m := manifestForSave(reg, "guest.wasm")
	if m.Version != probeManifestVersion {
		t.Fatal(m.Version)
	}
	m.Version = storeManifestVersion
	if err := validateManifestVersion(reg.Name, m); err == nil {
		t.Fatal("accepted grant from a pre-probe manifest")
	}
	reg.Scope.Observe = []string{"link:svc0"}
	if err := s.Save(reg); err != nil {
		t.Fatal(err)
	}
	got, err = s.List()
	if err != nil || len(got) != 1 || !slices.Equal(got[0].Scope.ProbeDestinations, scope.ProbeDestinations) || !slices.Equal(got[0].Scope.Observe, reg.Scope.Observe) {
		t.Fatal("lost probe or host grant in a mixed registration", err)
	}
}

func TestHeadendPathsUnregisteredInventory(t *testing.T) {
	// The daemon stopped after creating the group but before publishing
	// the headend or the plugin's registration manifest.
	s := newServiceFake()
	f := newPathFixture(t, s.fakeHeadendOps)
	id := bpf.PluginGroupBase
	f.owners[id] = bpf.OwnerPluginBundle("chain")
	f.groups[id] = &bpf.EcmpGroupInfo{NumPaths: 1}
	m, err := NewManager(ManagerConfig{
		Claims: newFakeClaims(), Headend: s, EncapSource: testEncapSource,
		Store: newTestStore(t), ForwardingMaps: s, PathMaps: f,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(context.Background())
	if !m.isUnrestored("chain") {
		t.Fatal("no way to clean up a group without a manifest")
	}
	if err := m.Forget("chain"); !errors.Is(err, ErrPluginInUse) {
		t.Fatalf("forget: %v", err)
	}
	if err := m.Unregister(context.Background(), "chain"); err != nil || f.groups[id] != nil || len(f.owners) != 0 {
		t.Fatal("leaked inventory", err)
	}
}

func TestHeadendPathsPendingCompositionQuota(t *testing.T) {
	for _, what := range []string{"groups", "probes"} {
		t.Run(what, func(t *testing.T) {
			p, services := compositionOps(t)
			f := newPathFixture(t, services.fakeHeadendOps)
			p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
			p.paths = &pathPool{maps: f, prober: f, used: pluginGroupLimit}
			f.watch(p)
			if what == "groups" {
				p.quotas.MaxECMPGroups = 1
			} else {
				p.quotas.MaxProbeTargets = 1
			}
			a := pathDeclaration("10.0.0.1/32", "fd00:2::1")
			err := putComposition(p, &v1.PluginApplyChunk{DesiredRevision: 1, ForwardingHeadends: []*v1.PluginForwardingHeadend{{Context: "mobile", Entry: a}}})
			if !errors.Is(err, errPathCapacity) || !p.forwardPending.Load() {
				t.Fatal("composition must be pending", err)
			}
			p.paths.used = 0
			g := grp("another")
			b := pathDeclaration("10.0.0.2/32", "fd00:3::1")
			g.Headends = []*v1.PluginHeadendEntry{b}
			if failure := putGroupsKept(t, p, g); failure == "" || f.v4[b.TriggerPrefix] != nil {
				t.Fatal("keyed group used the pending composition's quota")
			}
			p.RetryPending()
			if f.v4[a.TriggerPrefix] == nil || p.forwardPending.Load() {
				t.Fatal("pending composition cannot complete")
			}
			b.Paths[0].Segments[0] = "fd00:2::1"
			if err := putGroups(p, g); err != nil || len(f.v4) != 2 || f.puts != 1 {
				t.Fatal("equivalent paths should fit the quota", err)
			}
		})
	}
}

func holdOnePath(t *testing.T) (*PluginOps, *pathFixture, *ownerDeleteFailureOps, uint32) {
	t.Helper()
	maps := &ownerDeleteFailureOps{serviceFake: newServiceFake()}
	f := newPathFixture(t, maps.fakeHeadendOps)
	p := f.plugin(&pathPool{maps: f, prober: f}, "chain")
	r, err := headend.NewReconciler(maps, p.leases)
	if err != nil {
		t.Fatal(err)
	}
	p.headend = r
	a := pathDeclaration("10.0.0.0/24", "fd00:2::1")
	if err := commitPaths(p, AFv4, a); err != nil {
		t.Fatal(err)
	}
	var held [2][]HeadendDesired
	if _, err := p.pruneOutOfScopeHeadendsLocked(&held); err != nil {
		t.Fatal(err)
	}
	if err := p.restoreHeadendsLocked(held, nil); err != nil {
		t.Fatal(err)
	}
	return p, f, maps, f.v4[a.TriggerPrefix].GroupId
}

func TestHeadendPathsPartialSIDRemoval(t *testing.T) {
	p, f, maps, id := holdOnePath(t)
	prefixes := map[int]map[netip.Addr]bool{128: {netip.MustParseAddr("fd00:2::1"): true}}
	maps.fail = true
	if err := p.dropSIDHeadendsLocked(p.headendHolds[p.owner], prefixes); err == nil || len(f.v4) != 0 {
		t.Fatal("expected trigger deletion with a surviving owner", err)
	}
	if f.groups[id] == nil {
		t.Fatal("rollback lost the group still needed by the hold")
	}
	maps.fail = false
	if err := commitPaths(p, AFv4); err != nil || len(f.v4) != 1 || f.groups[id] == nil {
		t.Fatal("incomplete set did not preserve the held headend", err)
	}
	if err := p.dropSIDHeadendsLocked(p.headendHolds[p.owner], prefixes); err != nil || len(f.groups)+len(f.v4) != 0 {
		t.Fatal("could not release the group after rollback", err)
	}
}

func TestHeadendPathsExpireCleanup(t *testing.T) {
	p, f, _, id := holdOnePath(t)
	p.restoredState.decided = true
	f.failRemove = true
	if d := p.expireRestored(); d != 0 || p.PendingDeclarations() != 1 || f.groups[id] == nil || len(f.v4) != 0 || p.headendHolds[p.owner] != nil {
		t.Fatalf("expected a failed delete after the last hold, retry %s", d)
	}
	f.failRemove = false
	p.pathRetry.Store(1)
	if d := p.expireRestored(); d != 0 || f.groups[id] != nil || p.paths.used != 0 {
		t.Fatal("sweep ended without removing the group", d)
	}
}

func TestHeadendPathsKeptReplacement(t *testing.T) {
	for _, gate := range []bool{false, true} {
		t.Run(fmt.Sprint("gate=", gate), func(t *testing.T) {
			old, s := compositionOps(t)
			f := newPathFixture(t, s.fakeHeadendOps)
			old.paths = &pathPool{maps: f, prober: f}
			f.watch(old)
			old.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
			a := pathDeclaration("10.0.0.1/32", "fd00:2::1")
			if gate {
				h, err := headend.NewReconciler(fullGateMap{s}, nil)
				if err != nil {
					t.Fatal(err)
				}
				old.headend = h
				g := grp("old")
				g.Headends = []*v1.PluginHeadendEntry{a}
				if err := putGroups(old, g); err != nil {
					t.Fatal(err)
				}
			} else {
				m := &v1.PluginApplyChunk{DesiredRevision: 1, ForwardingHeadends: []*v1.PluginForwardingHeadend{{Context: "mobile", Entry: a}}}
				if err := putComposition(old, m); err != nil {
					t.Fatal(err)
				}
			}
			id := f.v4[a.TriggerPrefix].GroupId
			p := compositionOpsOn(t, s)
			p.guard.scope.ProbeDestinations = old.guard.scope.ProbeDestinations
			p.paths, p.headend, p.services.headend = old.paths, old.headend, old.headend
			f.watch(p)
			p.quotas.MaxECMPGroups, p.quotas.MaxProbeTargets = 1, 1
			p.groups.sources = newSourceTracker(p.policy, p.logger)
			if _, err := p.keepOutputs(context.Background(), old, time.Now()); err != nil {
				t.Fatal(err)
			}
			publishComposition(t, p)
			m := &v1.PluginApplyChunk{DesiredRevision: 1}
			if gate {
				m.MupUplinks = desiredComposition(1).MupUplinks
			} else {
				m.ForwardingHeadends = []*v1.PluginForwardingHeadend{{Context: "mobile", Entry: pathDeclaration("10.0.0.2/32", "fd00:3::1")}}
			}
			if err := putComposition(p, m); err != nil || len(f.v4) != 1 || f.groups[id] != nil || f.probes[id] != nil {
				t.Fatalf("replacement failed or leaked a group: %v %v", err, f.groups)
			}
		})
	}
}

func TestHeadendPathsUnprobedHandoff(t *testing.T) {
	old, s := compositionOps(t)
	f := newPathFixture(t, s.fakeHeadendOps)
	old.paths = &pathPool{maps: f}
	f.watch(old)
	old.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
	g := grp("chain")
	g.Headends = []*v1.PluginHeadendEntry{pathDeclaration("10.0.0.1/32", "fd00:2::1")}
	if err := putGroups(old, g); err != nil || !old.unprobed[0] {
		t.Fatal("missing initial status", err)
	}
	next := compositionOpsOn(t, s)
	next.paths, next.headend = old.paths, old.headend
	f.watch(next)
	next.observations = &observations{}
	next.guard.scope.ProbeDestinations = old.guard.scope.ProbeDestinations
	if _, err := old.matchInheritedGroups(); err != nil {
		t.Fatal(err)
	}
	next.inheritGroups(old)
	next.observeKinds(false)
	if got := next.observations.kinds["headend_v4"]; got != v1.PluginItemStatus_REASON_UNPROBED {
		t.Fatal("lost status at handoff", got)
	}
}

func TestHeadendPathsOrphanTrigger(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	store := newTestStore(t)
	first := f.plugin(&pathPool{maps: f, store: store}, "chain")
	a := pathDeclaration("10.0.0.1/32", "fd00:2::1")
	if err := commitPaths(first, AFv4, a); err != nil {
		t.Fatal(err)
	}
	delete(f.owner4, a.TriggerPrefix)
	id := f.v4[a.TriggerPrefix].GroupId
	p := f.plugin(&pathPool{maps: f, store: store}, "chain")
	if _, err := p.PruneOutOfScope(context.Background()); err != nil || f.groups[id] == nil || f.v4[a.TriggerPrefix] == nil {
		t.Fatal("orphan trigger lost its group", err)
	}
	if f.owner4[a.TriggerPrefix] != p.owner {
		t.Fatal("missing owner was not repaired")
	}
	if err := p.Flush(); err != nil || len(f.groups)+len(f.v4) != 0 {
		t.Fatal("stale orphan reference", err)
	}
}

func TestHeadendPathsExpireStrict(t *testing.T) {
	old, s := compositionOps(t)
	f := newPathFixture(t, s.fakeHeadendOps)
	old.paths = &pathPool{maps: f, prober: f}
	f.watch(old)
	old.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
	g := grp("chain")
	g.Headends = []*v1.PluginHeadendEntry{pathDeclaration("10.0.0.1/32", "fd00:2::1")}
	if err := putGroups(old, g); err != nil || len(f.groups) != 1 {
		t.Fatal("group not installed", err)
	}
	p := compositionOpsOn(t, s)
	p.headend, p.paths = old.headend, old.paths
	f.watch(p)
	p.guard.scope.ProbeDestinations = old.guard.scope.ProbeDestinations
	p.groups.sources = newSourceTracker(p.policy, p.logger)
	if err := p.holdHeadendsLocked(func(headendOutput) keptGroup { return keptGroup{} }, nil); err != nil {
		t.Fatal(err)
	}
	publishComposition(t, p)
	p.restoredState.decided = true
	f.failRemove = true
	if wait := p.expireRestored(); wait != 0 || p.PendingDeclarations() != 1 || len(f.v4) != 0 || len(f.groups) != 1 {
		t.Fatal("missing strict expiry retry", wait, len(f.v4), len(f.groups))
	}
	f.failRemove = false
	p.pathRetry.Store(1)
	if wait := p.expireRestored(); wait != 0 || len(f.groups) != 0 {
		t.Fatal("lost final strict cleanup", wait)
	}
}

func TestHeadendPathsNoHoldForOtherFamily(t *testing.T) {
	p, f, _, _ := holdOnePath(t)
	v6 := pathDeclaration("fd00:12::/64", "fd00:5::1")
	if err := commitPaths(p, AFv6, v6); err != nil {
		t.Fatal(err)
	}
	id := f.v6[v6.TriggerPrefix].GroupId
	next := f.plugin(p.paths, "chain")
	next.headendHolds = p.headendHolds
	var held [2][]HeadendDesired
	if _, err := next.pruneOutOfScopeHeadendsLocked(&held); err != nil {
		t.Fatal(err)
	}
	if err := next.restoreHeadendsLocked(held, nil); err != nil {
		t.Fatal(err)
	}
	if err := commitPaths(next, AFv6); err != nil || f.groups[id] != nil || f.probes[id] != nil {
		t.Fatal("family without a hold retained withdrawn group", err)
	}
}

func TestHeadendPathsQuotaRemovesOmissions(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	p := f.plugin(&pathPool{maps: f, prober: f}, "chain")
	a, b, c := pathDeclaration("10.0.0.1/32", "fd00:1::1"), pathDeclaration("10.0.0.2/32", "fd00:2::1"), pathDeclaration("10.0.0.3/32", "fd00:3::1")
	if err := commitPaths(p, AFv4, a, b, c); err != nil {
		t.Fatal(err)
	}
	p.quotas.MaxECMPGroups = 1
	if err := commitPaths(p, AFv4, b, b); err == nil || len(f.v4) != 3 {
		t.Fatal("malformed set pruned keys")
	}
	if err := commitPaths(p, AFv4, b, c); err != nil || len(f.groups) != 2 || f.v4[a.TriggerPrefix] != nil {
		t.Fatal("shrink above lowered quota", err)
	}
	if err := commitPaths(p, AFv4, a, c); err == nil || len(f.groups) != 1 || f.v4[c.TriggerPrefix] == nil {
		t.Fatal("refusal should prune only omissions", err)
	}
	p.paths.used = pluginGroupLimit
	if err := commitPaths(p, AFv4, a); !errors.Is(err, errPathCapacity) || len(f.v4) != 0 || p.paths.used != pluginGroupLimit-1 {
		t.Fatal("full pool could not release omitted path", err)
	}
	p.RetryPending()
	if f.v4[a.TriggerPrefix] == nil || p.paths.used != pluginGroupLimit {
		t.Fatal("capacity retry failed")
	}
}

func TestHeadendPathsFailedKeyedWrites(t *testing.T) {
	p, s := compositionOps(t)
	f := newPathFixture(t, s.fakeHeadendOps)
	p.paths = &pathPool{maps: f, prober: f}
	f.watch(p)
	p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
	p.quotas.MaxECMPGroups, p.quotas.MaxProbeTargets = 1, 1
	f.failOn = "10.0.0.1/32"
	for _, via := range []string{"fd00:1::1", "fd00:2::1", "fd00:3::1"} {
		g := grp("chain")
		g.Headends = []*v1.PluginHeadendEntry{pathDeclaration(f.failOn, via)}
		if failure := putGroupsKept(t, p, g); failure == "" || p.paths.used != 0 || len(f.probes) != 0 {
			t.Fatalf("failed write kept groups %v, probes %v", f.groups, f.probes)
		}
	}
}

func TestHeadendPathsImpossibleGroupDoesNotExtendHold(t *testing.T) {
	p, s := compositionOps(t)
	f := newPathFixture(t, s.fakeHeadendOps)
	p.paths = &pathPool{maps: f, prober: f}
	f.watch(p)
	p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
	g := grp("chain")
	g.Headends = []*v1.PluginHeadendEntry{pathDeclaration("10.0.0.1/32", "fd00:1::1")}
	if err := putGroups(p, g); err != nil {
		t.Fatal(err)
	}
	g.Sources = nil
	pending := []*pendingGroup{{g: g}}
	p.admitted = map[string]*pendingGroup{g.Key: pending[0]}
	if len(p.matchingHeadendsLocked(compositionDesired{}, pending)) != 1 {
		t.Fatal("missing matching path")
	}
	g.Headends = append(g.Headends, pathDeclaration("10.0.0.2/32", "fd00:2::1"))
	p.admitted = nil // the new commit has no quota decision yet
	p.quotas.MaxProbeTargets = 1
	if len(p.matchingHeadendsLocked(compositionDesired{}, pending)) != 0 {
		t.Fatal("impossible group keeps path")
	}
}

// Exercise the manager's actual map wiring with the same registration as
// the example. The packet tests cover selection once the trigger exists.
func TestHeadendPathsServiceChainBPF(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to load the BPF maps")
	}
	objects, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer objects.Close()
	maps := bpf.NewMapOperations(objects)
	m, err := NewManager(ManagerConfig{
		AllowNative: true, Source: newFakeSource(), Claims: newFakeClaims(), EncapSource: testEncapSource,
		Headend: maps, ForwardingMaps: maps, PathMaps: maps, Store: newTestStore(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	defer m.Close(ctx)
	raw, err := os.ReadFile("../../sdk/examples/cplane-service-chain/config.json")
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "192.0.2.0/24"
	scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{prefix}, ProbeDestinations: []string{"2001:db8:4::1/128"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Register(ctx, Registration{
		Name: native.ServiceChain, Backend: BackendNative, NativeID: native.ServiceChain, NativeVersion: native.ImplementationVersion,
		Config: raw, Capabilities: wasm.Capabilities{wasm.CapHeadend: {}}, Scope: scope,
	}); err != nil {
		t.Fatal(err)
	}
	if !m.WaitIdle(native.ServiceChain, 5*time.Second) {
		t.Fatal("service chain did not settle")
	}
	checkPathCounters(t, m.plugins[native.ServiceChain].ops)
	e, err := maps.GetHeadendV4Exact(0, prefix)
	if err != nil || e == nil || e.GroupId < bpf.PluginGroupBase || e.GroupId >= bpf.PluginGroupEnd || e.NumSegments != 0 {
		t.Fatal("missing group reference", err, e)
	}
	info, entries, err := maps.GetEcmpGroup(e.GroupId)
	if err != nil || len(entries) != 2 || info.Flags != 1 || info.Primary == 0 || info.Primary == 3 {
		t.Fatal("invalid service chain policy", err, info)
	}
	if err := m.Unregister(ctx, native.ServiceChain); err != nil {
		t.Fatal(err)
	}
	if groups, err := maps.ListEcmpGroups(); err != nil || len(groups) != 0 {
		t.Fatal("group survived unregister", err, groups)
	}
}

func TestHeadendPathsAcceptedShrinkAtExpiry(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	p := f.plugin(&pathPool{maps: f}, "chain")
	a := pathDeclaration("10.0.0.1/32", "fd00:1::1")
	b := pathDeclaration("10.0.0.2/32", "fd00:2::1")
	c := pathDeclaration("10.0.0.3/32", "fd00:3::1")
	if err := commitPaths(p, AFv4, a, b); err != nil {
		t.Fatal(err)
	}
	var held [2][]HeadendDesired
	if _, err := p.pruneOutOfScopeHeadendsLocked(&held); err != nil {
		t.Fatal(err)
	}
	if err := p.restoreHeadendsLocked(held, nil); err != nil {
		t.Fatal(err)
	}
	if err := commitPaths(p, AFv4, a, b, c); err != nil {
		t.Fatal(err)
	}
	p.quotas.MaxECMPGroups = 1 // a and b already belong to the accepted view
	h := p.headendHolds[p.owner]
	seq := h.seq[AFv4]
	if err := commitPaths(p, AFv4, a, b); err != nil {
		t.Fatal(err)
	}
	if h.seq[AFv4] <= seq || len(h.view[AFv4]) != 2 || f.v4[c.TriggerPrefix] != nil {
		t.Fatalf("shrink did not replace the accepted view: %+v", h)
	}
	if retry := p.expireHeadendsLocked(h); retry != 0 || len(f.groups) != 2 || f.v4[a.TriggerPrefix] == nil || f.v4[b.TriggerPrefix] == nil {
		t.Fatalf("accepted routes lost at expiry: %v, retry %v", f.v4, retry)
	}
}

func TestHeadendPathsRestartUnregister(t *testing.T) {
	for _, gap := range []string{"owner only", "trigger", "foreign"} {
		t.Run(gap, func(t *testing.T) {
			s := newServiceFake()
			f := newPathFixture(t, s.fakeHeadendOps)
			id, prefix := bpf.PluginGroupBase, "10.0.0.1/32"
			f.owners[id] = bpf.OwnerPluginBundle("chain")
			if gap != "owner only" {
				f.groups[id] = &bpf.EcmpGroupInfo{NumPaths: 1}
				f.v4[prefix] = &bpf.HeadendEntry{GroupId: id}
			}
			if gap == "foreign" {
				f.owner4[prefix] = bpf.OwnerRPC
			}
			m, err := NewManager(ManagerConfig{Claims: newFakeClaims(), Headend: s, EncapSource: testEncapSource,
				Store: newTestStore(t), ForwardingMaps: s, PathMaps: f})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			defer m.Close(ctx)
			if gap == "foreign" {
				if err := m.Unregister(ctx, "chain"); !errors.Is(err, bpf.ErrEntryOwnerMismatch) || f.groups[id] == nil || f.owner4[prefix] != bpf.OwnerRPC {
					t.Fatal("unregister did not protect a foreign reference", err)
				}
				delete(f.owner4, prefix)
				delete(f.v4, prefix)
			}
			if err := m.Unregister(ctx, "chain"); err != nil || len(f.groups)+len(f.owners)+len(f.v4)+len(f.owner4)+m.paths.used != 0 {
				t.Fatal("incomplete cleanup after restart", err)
			}
		})
	}
}

func TestHeadendPathsRevokeProbeOnFailedPrune(t *testing.T) {
	s := newServiceFake()
	f := newPathFixture(t, s.fakeHeadendOps)
	m, err := NewManager(ManagerConfig{AllowNative: true, Claims: newFakeClaims(), Source: newFakeSource(),
		EncapSource: testEncapSource, Headend: s, ForwardingMaps: s, PathMaps: f, PathProber: f, Store: newTestStore(t)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	defer m.Close(ctx)
	raw, err := os.ReadFile("../../sdk/examples/cplane-service-chain/config.json")
	if err != nil {
		t.Fatal(err)
	}
	const prefix = "192.0.2.0/24"
	scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{prefix}, ProbeDestinations: []string{"2001:db8:4::1/128"}})
	if err != nil {
		t.Fatal(err)
	}
	reg := Registration{Name: native.ServiceChain, Backend: BackendNative, NativeID: native.ServiceChain,
		NativeVersion: native.ImplementationVersion, Config: raw, Capabilities: wasm.Capabilities{wasm.CapHeadend: {}}, Scope: scope}
	if err := m.Register(ctx, reg); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "service chain probe", func() bool {
		m.applyMu.Lock()
		defer m.applyMu.Unlock()
		return len(f.probes) == 1 && f.v4[prefix] != nil
	})
	checkPathCounters(t, m.plugins[reg.Name].ops)
	f.failDelete(prefix)
	reg.Scope.ProbeDestinations = nil
	if err := m.Register(ctx, reg); err == nil || !m.isUnrestored(reg.Name) {
		t.Fatal("expected a stopped registration after the failed delete", err)
	}
	if len(f.probes) != 0 || f.v4[prefix] == nil {
		t.Fatalf("probe grant was revoked while the trigger survived: %v", f.probes)
	}
	f.failDelete("")
	if err := m.Unregister(ctx, reg.Name); err != nil {
		t.Fatal(err)
	}
}

func TestHeadendPathsUnregisterAfterFailedEdit(t *testing.T) {
	for _, failRemove := range []bool{false, true} {
		t.Run(fmt.Sprint("retry=", failRemove), func(t *testing.T) {
			p, s := compositionOps(t)
			f := newPathFixture(t, s.fakeHeadendOps)
			m, err := NewManager(ManagerConfig{Claims: newFakeClaims(), Headend: s, EncapSource: testEncapSource, ForwardingMaps: s, PathMaps: f, PathProber: f})
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.Background()
			defer m.Close(ctx)
			p.paths = m.paths
			f.watch(p)
			p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
			m.plugins["compose"] = &plugin{name: "compose", ops: p, inst: fakeInstance{}}
			g := grp("chain")
			g.Headends = []*v1.PluginHeadendEntry{pathDeclaration("10.0.0.1/32", "fd00:2::1")}
			if err := putGroups(p, g); err != nil {
				t.Fatal(err)
			}
			f.failOn = g.Headends[0].TriggerPrefix
			g.Headends[0].Paths[0].Weight++
			if putGroupsKept(t, p, g) == "" || !p.groups.unsure {
				t.Fatal("expected a failed replacement with a pending replay")
			}
			f.failOn = ""
			if failRemove {
				f.failRemove = true
				if err := m.Unregister(ctx, "compose"); err == nil || m.paths.used != 1 {
					t.Fatal("group cleanup failure was lost", err)
				}
				f.failRemove = false
				// A second Unregister must succeed after the group can be removed.
			}
			if err := m.Unregister(ctx, "compose"); err != nil || len(f.v4)+len(f.groups)+len(f.probes)+m.paths.used != 0 {
				t.Fatalf("unregister: %v, triggers=%d groups=%d probes=%d used=%d", err, len(f.v4), len(f.groups), len(f.probes), m.paths.used)
			}
		})
	}
}

func TestHeadendPathsKeyedEditCost(t *testing.T) {
	for _, withPaths := range []bool{true, false} {
		t.Run(fmt.Sprint("paths=", withPaths), func(t *testing.T) {
			small, calls := pathEditCost(t, 1, withPaths)
			large, more := pathEditCost(t, 256, withPaths)
			t.Logf("allocations per edit with 1 and 256 groups: %.0f, %.0f; map calls: %d, %d", small, large, calls, more)
			if calls != more || large > small*1.2+8 {
				t.Fatal("the cost of one edit grew with the owner's inventory")
			}
		})
	}
}

func pathEditCost(t *testing.T, n int, withPaths bool) (float64, int) {
	t.Helper()
	p, s := compositionOps(t)
	f := newPathFixture(t, s.fakeHeadendOps)
	p.paths = &pathPool{maps: f, prober: f}
	f.watch(p)
	p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
	p.quotas.MaxECMPGroups, p.quotas.MaxProbeTargets, p.quotas.MaxHeadendEntries = n, n, 512
	normalize := func(g *v1.PluginGroupReplace) groupDeclared {
		d, err := p.normalizeGroup(g)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	chain := func(i int, weight uint32) groupDeclared {
		g := grp(fmt.Sprint(i))
		h := pathDeclaration(fmt.Sprintf("10.0.0.%d/32", i), fmt.Sprintf("fd00:2::%x", i+1))
		h.Paths[0].Weight = weight
		g.Headends = []*v1.PluginHeadendEntry{h}
		return normalize(g)
	}
	var initial []groupDeclared
	for i := range n {
		initial = append(initial, chain(i, 1))
	}
	edits := []groupDeclared{initial[0], chain(0, 2)}
	if !withPaths {
		plain := func(seg byte) groupDeclared {
			g := grp("plain", [2]byte{1, seg})
			g.Headends[0].TriggerPrefix = "10.0.1.1/32"
			return normalize(g)
		}
		edits = []groupDeclared{plain(1), plain(2)}
		initial = append(initial, edits[0])
	}
	if err := p.applyHeadendGroups(initial); err != nil {
		t.Fatal(err)
	}
	f.takeWrites()
	f.resetLists()
	f.puts, f.deletes = 0, 0
	i := 0
	const runs = 8
	allocs := testing.AllocsPerRun(runs, func() {
		i = 1 - i
		if err := p.applyHeadendGroups(edits[i : i+1]); err != nil {
			t.Fatal(err)
		}
	})
	if len(f.groups) != n || f.lists() != 0 || !withPaths && f.puts+f.deletes != 0 {
		t.Fatalf("unexpected map work: groups=%d lists=%d puts=%d deletes=%d", len(f.groups), f.lists(), f.puts, f.deletes)
	}
	calls := len(f.takeWrites()) + f.puts + f.deletes
	if calls%(runs+1) != 0 {
		t.Fatalf("unexpected number of map calls: %d", calls)
	}
	return allocs, calls / (runs + 1)
}

func TestHeadendPathsPartialEditQuota(t *testing.T) {
	for _, quota := range []string{"sets", "targets"} {
		t.Run(quota, func(t *testing.T) {
			p, s := compositionOps(t)
			f := newPathFixture(t, s.fakeHeadendOps)
			p.paths = &pathPool{maps: f, prober: f}
			f.watch(p)
			p.guard.scope.ProbeDestinations = []netip.Prefix{netip.MustParsePrefix("fd00:4::/64")}
			if quota == "sets" {
				p.quotas.MaxECMPGroups = 1
			} else {
				p.quotas.MaxProbeTargets = 1
			}
			edit := func(key, via string, prefixes ...string) error {
				g := grp(key)
				for _, prefix := range prefixes {
					g.Headends = append(g.Headends, pathDeclaration(prefix, via))
				}
				d, err := p.normalizeGroup(g)
				if err != nil {
					t.Fatal(err)
				}
				return p.applyHeadendGroups([]groupDeclared{d})
			}
			const a, b, c = "10.0.0.1/32", "10.0.0.2/32", "10.0.0.3/32"
			if err := edit("chain", "fd00:1::1", a); err != nil {
				t.Fatal(err)
			}
			old := f.v4[a].GroupId
			f.failOn = b
			if err := edit("chain", "fd00:2::1", a, b); !headend.ChangedMaps(err) || f.v4[a].GroupId == old {
				t.Fatal("expected a partial replacement", err)
			}
			f.failOn = ""
			// The next edit must replay the original chain. Sharing the
			// partially written group would leave two distinct sets.
			if err := edit("other", "fd00:2::1", c); !errors.As(err, new(*QuotaError)) || f.v4[c] != nil {
				t.Fatal("partial write bypassed the replay quota", err)
			}
			if err := edit("other", "fd00:1::1", c); err != nil || f.v4[a].GroupId != old || f.v4[c].GroupId != old || len(f.groups) != 1 {
				t.Fatal("sharing the replayed group should fit", err)
			}
		})
	}
}

func TestHeadendPathsProbeOnAbortedTakeover(t *testing.T) {
	s := newServiceFake()
	f := newPathFixture(t, s.fakeHeadendOps)
	m, err := NewManager(ManagerConfig{Claims: newFakeClaims(), Headend: s, EncapSource: testEncapSource, ForwardingMaps: s, PathMaps: f, PathProber: f})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	defer m.Close(ctx)
	p := f.plugin(m.paths, "chain")
	if err := commitPaths(p, AFv4, pathDeclaration("10.0.0.1/32", "fd00:2::1")); err != nil || len(f.probes) != 1 {
		t.Fatal(err)
	}
	next, err := NewPluginOps(PluginOpsConfig{Owner: p.owner, HeadendReconciler: m.headend, Guard: NewGuard(testScope(), nil, nil), Capabilities: p.caps, takingOver: true})
	if err != nil {
		t.Fatal(err)
	}
	next.paths = m.paths
	succ := &plugin{ops: next, name: "chain", inst: fakeInstance{}}
	if next.die("") != deathRecorded {
		t.Fatal("successor did not die during takeover")
	}
	f.listErr = errors.New("cannot list triggers")
	if err := m.handOver(ctx, Registration{Name: succ.name}, succ, nil, false); err == nil || len(f.probes) != 0 || len(f.v4) != 1 {
		t.Fatal("aborted takeover did not revoke probes before inventory failure", err)
	}
}

type failedOwnerRepair struct {
	*pathFixture
	failed bool
}

func (f *failedOwnerRepair) RestoreHeadendOwner(id bpf.HeadendID, group uint32, owner bpf.OwnerTag) error {
	if !f.failed {
		f.failed = true
		return errors.New("owner map full")
	}
	return f.pathFixture.RestoreHeadendOwner(id, group, owner)
}

func TestHeadendPathsRepairBeforeScopePrune(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	store := newTestStore(t)
	old := f.plugin(&pathPool{maps: f, store: store}, "chain")
	a := pathDeclaration("10.0.0.1/32", "fd00:2::1")
	if err := commitPaths(old, AFv4, a); err != nil {
		t.Fatal(err)
	}
	delete(f.owner4, a.TriggerPrefix)
	next := f.plugin(&pathPool{maps: &failedOwnerRepair{pathFixture: f}, store: store}, "chain")
	next.guard.scope.ProbeDestinations = nil
	if _, err := next.PruneOutOfScope(context.Background()); err != nil || len(f.v4)+len(f.owner4)+len(f.groups) != 0 {
		t.Fatal("scope prune missed a trigger whose first repair failed", err)
	}
}

func TestHeadendPathsReindexAfterRestart(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	p := f.plugin(&pathPool{maps: f}, "chain")
	if err := p.paths.seed(); err != nil {
		t.Fatal(err)
	}
	a := pathDeclaration("10.0.0.1/32", "fd00:2::1")
	d, err := decodeHeadend(a, AFv4, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	// A crash before retrying a failed deletion leaves a second ID for
	// the same set. The inventory can return the unused ID last.
	o := p.paths.owner(p.owner)
	live, err := p.paths.install(p.owner, d.paths)
	if err != nil {
		t.Fatal(err)
	}
	orphan, err := p.paths.install(p.owner, d.paths)
	if err != nil {
		t.Fatal(err)
	}
	p.paths.seedTrigger(AFv4, d.ID(), live, p.owner)
	if err := p.sweepPathsLocked(); err != nil || o.groups[orphan] != nil || o.ids[d.paths.key] != live || len(p.usage.targets) != 0 {
		t.Fatalf("restored path spent quota or lost its group ID: %v, %v", o.ids, err)
	}
	// The startup scan precedes the registration's adoption.
	p.rebuildPaths()
	checkPathUsage(t, p, a)
}

// A failed owner write can leave the trigger behind if rollback fails too.
type interruptedTrigger struct{ *fakeHeadendOps }

func (m interruptedTrigger) CreateHeadendV4(prefix string, e *bpf.HeadendEntry, _ bpf.OwnerTag) error {
	m.v4[prefix] = e
	return errors.New("owner write and rollback failed")
}

func TestHeadendPathsRepairBeforeEmptySet(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	p := f.plugin(&pathPool{maps: &failedOwnerRepair{pathFixture: f}}, "chain")
	r, err := headend.NewReconciler(interruptedTrigger{f.fakeHeadendOps}, p.leases)
	if err != nil {
		t.Fatal(err)
	}
	p.headend = r
	a := pathDeclaration("10.0.0.1/32", "fd00:2::1")
	if err := commitPaths(p, AFv4, a); err == nil || len(f.v4) != 1 || len(f.owner4) != 0 || !p.pathOwner().repair {
		t.Fatal("expected a surviving trigger with its owner still missing", err)
	}
	if err := commitPaths(p, AFv4); err != nil || len(f.v4)+len(f.owner4)+len(f.groups) != 0 {
		t.Fatal("empty declaration left the repaired trigger forwarding", err)
	}
}

func TestHeadendPathsOtherFamilyAfterRefusal(t *testing.T) {
	p, f, _, _ := holdOnePath(t)
	p.quotas.MaxECMPGroups = 1
	a := pathDeclaration("10.0.0.0/24", "fd00:2::1")
	b := pathDeclaration("10.0.1.0/24", "fd00:3::1")
	if err := commitPaths(p, AFv4, a, b); !errors.As(err, new(*QuotaError)) {
		t.Fatal("expected growth to be refused", err)
	}
	c := pathDeclaration("fd00:12::/64", "fd00:5::1")
	if err := commitPaths(p, AFv6, c); err != nil {
		t.Fatal("a restart hold consumed the other family's quota", err)
	}
	p.restoredState.decided = true
	if retry := p.expireRestored(); retry != 0 || len(f.v4) != 0 || f.v6[c.TriggerPrefix] == nil || len(f.groups) != 1 {
		t.Fatalf("expected only the accepted IPv6 path after expiry, retry %s", retry)
	}
}

func TestHeadendPathsExpiryDuringCleanup(t *testing.T) {
	p, f, _, _ := holdOnePath(t)
	b := pathDeclaration("10.0.1.0/24", "fd00:3::1")
	if err := commitPaths(p, AFv4, b); err != nil {
		t.Fatal(err)
	}
	f.failRemove = true
	if err := commitPaths(p, AFv4); err != nil || len(f.v4) != 1 || p.pathRetry.Load() == 0 {
		t.Fatal("expected a pending group deletion", err)
	}
	p.restoredState.decided = true
	if wait := p.expireRestored(); wait != 0 || p.pathRetry.Load() == 0 || len(f.v4) != 0 {
		t.Fatalf("failed deletion extended an unrelated restart hold, triggers %v, retry %s", f.v4, wait)
	}
	f.failRemove = false
	p.pathRetry.Store(1)
	if wait := p.expireRestored(); wait != 0 || len(f.groups)+len(f.probes)+p.paths.used != 0 {
		t.Fatalf("cleanup did not finish, retry %s", wait)
	}
}

// The first put survives the second one's failure outside the held view.
// Exercise the same withdrawal with an ECMP member and a plain segment.
func TestHeadendPathPartialSIDWithdrawal(t *testing.T) {
	for _, plain := range []bool{false, true} {
		for _, staged := range []bool{false, true} {
			t.Run(fmt.Sprintf("plain=%t/staged=%t", plain, staged), func(t *testing.T) {
				m := newPathModel(t, false)
				p := m.p
				if err := commitPaths(p, AFv4, m.entry(2, 1)); err != nil {
					t.Fatal(err)
				}
				m.takeover(true, false)
				a, b := m.entry(0, localPath), m.entry(1, localPath)
				if plain {
					for _, d := range []*v1.PluginHeadendEntry{a, b} {
						d.SrcAddr, d.Segments, d.Paths, d.FailClosed = d.Paths[0].SrcAddr, d.Paths[0].Segments, nil, false
					}
				}
				if staged {
					p.BeginInstance()
				}
				m.failOn = b.TriggerPrefix
				err := commitPaths(p, AFv4, a, b)
				if staged && err == nil {
					err = p.Publish()
				}
				m.failOn = ""
				if err == nil || m.v4[a.TriggerPrefix] == nil || m.v4[b.TriggerPrefix] != nil {
					t.Fatal("second write did not fail", err)
				}
				m.failDel = a.TriggerPrefix
				if err := commitLocalSIDs(t, p); err == nil || !p.localSIDs.OwnsSID(p.owner, m.sid) {
					t.Fatal("released SID before trigger deletion", err)
				}
				m.failDel = ""
				p.RetryPending()
				if p.localSIDs.OwnsSID(p.owner, m.sid) || m.v4[a.TriggerPrefix] != nil || m.v4[b.TriggerPrefix] != nil {
					t.Fatal("withdrawal did not finish on retry")
				}
				m.settle()
			})
		}
	}
}

// A live atomic declaration cannot lose just the entry that names a
// departing SID. Withdrawal must wait for its replacement, even when the
// old declaration has yet to reach the maps.
func TestHeadendPathGroupSIDWithdrawal(t *testing.T) {
	for _, kind := range []string{"key", "composition", "missing VRF", "waiting composition"} {
		t.Run(kind, func(t *testing.T) {
			m := newPathModel(t, true)
			p := m.p
			p.caps[wasm.CapLocalSID] = struct{}{}
			p.localSIDs = NewLocalSIDSet(&fakeAllocator{}, newFakeSIDOps(), nil, nil)
			live, _, err := p.localSIDs.Apply(p.owner, []LocalSID{{Name: "self", Locator: "main", Slot: 33}}, unlimited)
			if err != nil {
				t.Fatal(err)
			}
			m.sid = live[0].SID
			h := pathDeclaration(modelPrefixes[0], "fd00:2::1")
			h.Paths[1].Segments[0] = m.sid.String()
			switch kind {
			case "missing VRF":
				h = m.entry(0, localPlain)
				h.Vrf, m.vrfs.ids = testVRF, nil
			case "waiting composition":
				m.step(14, 0, 0)
			}
			declare := func(add bool) {
				t.Helper()
				if kind == "key" || kind == "missing VRF" {
					g := grp("chain")
					if add {
						g.Headends = []*v1.PluginHeadendEntry{h}
					}
					if err := putGroups(p, g); err != nil {
						t.Fatal(err)
					}
					return
				}
				m.revision++
				c := &v1.PluginApplyChunk{DesiredRevision: m.revision}
				if add {
					c.ForwardingHeadends = []*v1.PluginForwardingHeadend{{Context: "mobile", Entry: h}}
				}
				if err := putComposition(p, c); err != nil && !acceptedWaiting(err) {
					t.Fatal(err)
				}
			}
			declare(true)
			waiting := kind == "missing VRF" || kind == "waiting composition"
			if (m.v4[h.TriggerPrefix] == nil) != waiting || (p.PendingDeclarations() != 0) != waiting {
				t.Fatal("unexpected setup", m.v4, p.PendingDeclarations())
			}
			if err := commitLocalSIDs(t, p); err == nil || !p.localSIDs.OwnsSID(p.owner, m.sid) {
				t.Fatal("released SID while still referenced", err)
			}
			declare(false)
			m.settle()
			if p.localSIDs.OwnsSID(p.owner, m.sid) {
				t.Fatal("withdrawal did not complete after replacement")
			}
		})
	}
}
