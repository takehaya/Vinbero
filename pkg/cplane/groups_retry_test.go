package cplane

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
)

// lookupCountingMaps counts the owner lookups of v4 headends: a full apply
// of an owner's headends checks the owner of every entry it writes, a
// delta only of the entries it changes.
type lookupCountingMaps struct {
	*serviceFake
	mu       sync.Mutex
	lookups  int
	byPrefix map[string]int
}

func (m *lookupCountingMaps) GetHeadendV4OwnerIn(v uint32, prefix string) (bpf.OwnerTag, bool, error) {
	m.mu.Lock()
	m.lookups++
	if m.byPrefix == nil {
		m.byPrefix = map[string]int{}
	}
	m.byPrefix[prefix]++
	m.mu.Unlock()
	return m.serviceFake.GetHeadendV4OwnerIn(v, prefix)
}

// takeLookups returns the lookups since the last call, in all and by
// prefix.
func (m *lookupCountingMaps) takeLookups() (int, map[string]int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, byPrefix := m.lookups, m.byPrefix
	m.lookups, m.byPrefix = 0, nil
	return n, byPrefix
}

// lookupCountedOps is compositionOps whose headend reconciler reads the
// maps through a lookup counter.
func lookupCountedOps(t *testing.T) (*PluginOps, *serviceFake, *lookupCountingMaps) {
	t.Helper()
	f := newServiceFake()
	counted := &lookupCountingMaps{serviceFake: f}
	r, err := headend.NewReconciler(counted, nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := newCompositionMaps(f, r)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := parseInputPolicy(compositionPolicy(), nil)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8"}})
	if err != nil {
		t.Fatal(err)
	}
	caps, _ := wasm.ParseCapabilities([]string{"headend", "mup", "evpn"})
	p, err := NewPluginOps(PluginOpsConfig{Owner: bpf.OwnerPluginBundle("compose"), HeadendReconciler: r, Services: s, Policy: policy, StrictInputs: true, Capabilities: caps, Guard: NewGuard(scope, nil, nil), ResolveMUPInstance: func(string) (uint32, error) { return 7, nil }})
	if err != nil {
		t.Fatal(err)
	}
	publishComposition(t, p)
	return p, f, counted
}

// oneEach is n groups prefix<i> of one headend each, 10.0.0.<first+i>.
func oneEach(prefix string, first, n int) []*v1.PluginGroupReplace {
	out := make([]*v1.PluginGroupReplace, 0, n)
	for i := range n {
		out = append(out, grp(fmt.Sprintf("%s%02d", prefix, i), [2]byte{byte(first + i), 1}))
	}
	return out
}

// A group the reconciler refuses before writing -- here for an entry
// another owner holds -- keeps the store's stamp: the groups tried after
// it are applied as differences, not as the owner's whole set each. When
// the reconciler's record of the owner is gone (expired, or dropped by an
// apply outside the store), the whole set is applied once for the retry,
// not once per refused group.
func TestGroupsRefusedRetryLooksUpTheHeldEntriesOnce(t *testing.T) {
	p, f, counted := lookupCountedOps(t)
	const held, refused = 40, 20
	if err := putGroups(p, oneEach("h", 1, held)...); err != nil {
		t.Fatal(err)
	}
	// Every refused group claims an entry another owner holds, in
	// 10.0.1.0/24: after the held ones, so a full apply checks every held
	// entry before it finds the refusal.
	refusedGroups := oneEach("r", 0, refused)
	for i, g := range refusedGroups {
		g.Headends[0].TriggerPrefix = fmt.Sprintf("10.0.1.%d/32", i)
		if err := f.CreateHeadendV4(g.Headends[0].TriggerPrefix, groupEntry(9), bpf.OwnerRPC); err != nil {
			t.Fatal(err)
		}
	}
	stamp := p.groups.stamp
	if failure := putGroupsKept(t, p, refusedGroups...); !strings.Contains(failure, `group "r19"`) {
		t.Fatalf("failure = %q, want r19 named", failure)
	}
	if p.groups.stamp != stamp || stamp == 0 {
		t.Fatalf("store stamp %d after refusals that wrote nothing, was %d", p.groups.stamp, stamp)
	}

	p.headend.ForgetApplied(p.owner)
	counted.takeLookups()
	f.takeWrites()
	p.RetryPending()
	// The apply of all of them and the record's rebuild check the whole
	// set once each; then every refused group checks its own entry.
	n, byPrefix := counted.takeLookups()
	if least, most := held+refused, 2*(held+refused); n < least || n > most {
		t.Errorf("one retry of %d refused groups over %d held entries made %d owner lookups, want %d to %d", refused, held, n, least, most)
	}
	// The apply of all of them stops at the first refused entry; each
	// group's own try checks its entry once more.
	tried := 0
	for _, g := range refusedGroups {
		n := byPrefix[g.Headends[0].TriggerPrefix]
		if n == 0 {
			t.Errorf("the retry did not try %s on its own", g.Key)
		}
		tried += n
	}
	if tried < refused+1 {
		t.Errorf("the refused entries were looked up %d times, want at least %d", tried, refused+1)
	}
	if writes := f.takeWrites(); len(writes) != held {
		t.Errorf("the rebuild wrote %d entries, want the %d held", len(writes), held)
	}
	if len(p.groupDecl) != refused || p.groups.stamp == 0 || p.groups.stamp == stamp {
		t.Errorf("after the retry: %d pending, stamp %d (was %d)", len(p.groupDecl), p.groups.stamp, stamp)
	}
	if got := len(owned(p, f)); got != held {
		t.Errorf("owner holds %d entries, want %d", got, held)
	}
}

// A cleanup that removes the owner's headends leaves the store sure of
// the maps again: the full apply before applying groups apart is back.
func TestGroupsCleanupEndsTheDoubtAboutTheMaps(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	failDelete(f, "10.0.0.2/32")
	if failure := putGroupsKept(t, p, &v1.PluginGroupReplace{Key: "b"}); failure == "" || !p.groups.unsure {
		t.Fatalf("failure %q, unsure %t after a delete that failed", failure, p.groups.unsure)
	}
	failDelete(f, "")
	if err := p.failInput("lost input"); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f)
	if p.groups.unsure {
		t.Error("the store is still unsure of the maps after a cleanup that removed every entry")
	}
}

// Removing groups one by one after their removal together failed partway
// does not first apply the store in full: that would write back the
// entries the failed removal had already taken out.
func TestGroupsPartlyFailedRemovalIsNotWrittenBack(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	failDelete(f, "10.0.0.2/32")
	f.takeWrites()
	p.applyMu.Lock()
	p.groups.condemned = map[string]uint64{"a": 1, "b": 1}
	err := p.removeCondemnedLocked()
	p.applyMu.Unlock()
	if err == nil {
		t.Fatal("the injected delete failure was not reported")
	}
	if got := f.takeWrites(); slices.Contains(got, "create v4 10.0.0.1/32") {
		t.Errorf("writes = %v: the removed entry of a was written back", got)
	}
	wantOwned(t, p, f, "10.0.0.2/32/2")
}

// A successor that takes over the groups of an instance unsure of the maps
// is unsure too: the sweeper can apply the groups before the handoff makes
// the maps what they record, and must not write back what the failed
// apply removed. Its next successful apply ends the doubt.
func TestGroupsHandoffCarriesTheDoubtAboutTheMaps(t *testing.T) {
	old, f := compositionOps(t)
	if err := putGroups(old, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	failDelete(f, "10.0.0.2/32")
	if failure := putGroupsKept(t, old, &v1.PluginGroupReplace{Key: "b"}); failure == "" || !old.groups.unsure {
		t.Fatalf("failure %q, unsure %t after a delete that failed", failure, old.groups.unsure)
	}
	failDelete(f, "")
	next, err := NewPluginOps(PluginOpsConfig{Owner: old.owner, HeadendReconciler: old.headend, Services: old.services, Policy: old.policy, StrictInputs: true, Capabilities: old.caps, Guard: old.guard, ApplyMutex: old.applyMu, ResolveMUPInstance: func(string) (uint32, error) { return 7, nil }})
	if err != nil {
		t.Fatal(err)
	}
	old.retire()
	next.inheritGroups(old)
	if !next.groups.unsure || old.groups.unsure {
		t.Fatalf("after the handoff: successor unsure %t, old unsure %t", next.groups.unsure, old.groups.unsure)
	}
	next.beginInputReplay()
	if err := completeGroups(next, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	publishReplay(t, next)
	wantOwned(t, next, f, "10.0.0.1/32/1")
	if next.groups.unsure {
		t.Error("the successor is still unsure of the maps after a successful apply")
	}
}
