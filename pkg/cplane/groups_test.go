package cplane

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
)

func groupEntry(seg byte) *bpf.HeadendEntry {
	e := &bpf.HeadendEntry{Mode: 1, NumSegments: 1}
	e.Segments[0][15] = seg
	return e
}

// v4Group is a group of /32 headends 10.0.0.<host>, each with segment seg.
func v4Group(key string, hostSeg ...[2]byte) groupReplace {
	g := groupReplace{key: key}
	for _, hs := range hostSeg {
		g.v4 = append(g.v4, HeadendDesired{TriggerPrefix: fmt.Sprintf("10.0.0.%d/32", hs[0]), Entry: groupEntry(hs[1])})
	}
	return g
}

func mustCommit(t *testing.T, s *groupStore, replaces ...groupReplace) *groupTxn {
	t.Helper()
	txn, err := s.begin(replaces)
	if err != nil {
		t.Fatal(err)
	}
	txn.commit(1)
	return txn
}

// changeList renders changes as "+prefix/seg" and "-prefix", sorted.
func changeList(changes []headend.Change) []string {
	out := make([]string, 0, len(changes))
	for _, c := range changes {
		if c.Remove {
			out = append(out, "-"+c.Desired.TriggerPrefix)
			continue
		}
		out = append(out, fmt.Sprintf("+%s/%d", c.Desired.TriggerPrefix, c.Desired.Entry.Segments[0][15]))
	}
	sort.Strings(out)
	return out
}

func wantChanges(t *testing.T, txn *groupTxn, want ...string) {
	t.Helper()
	sort.Strings(want)
	if got := changeList(txn.changes); !slices.Equal(got, want) {
		t.Errorf("changes = %v, want %v", got, want)
	}
}

// Replacing a group yields only what differs from what it held: outputs it
// no longer names are removed, new and changed ones written, unchanged ones
// left out. A group the declaration does not name is not looked at.
func TestGroupStoreDiffsReplacedGroups(t *testing.T) {
	var s groupStore
	txn := mustCommit(t, &s, v4Group("a", [2]byte{1, 1}, [2]byte{2, 2}), v4Group("b", [2]byte{9, 9}))
	wantChanges(t, txn, "+10.0.0.1/32/1", "+10.0.0.2/32/2", "+10.0.0.9/32/9")

	txn, err := s.begin([]groupReplace{v4Group("a", [2]byte{1, 7}, [2]byte{3, 3})})
	if err != nil {
		t.Fatal(err)
	}
	wantChanges(t, txn, "+10.0.0.1/32/7", "+10.0.0.3/32/3", "-10.0.0.2/32")

	txn, err = s.begin([]groupReplace{v4Group("a", [2]byte{1, 1}, [2]byte{2, 2})})
	if err != nil {
		t.Fatal(err)
	}
	wantChanges(t, txn)
}

// One declaration may move an output from one group to another: the move
// itself writes nothing unless the value changes, and the group left with
// nothing is deleted.
func TestGroupStoreMovesAnOutputBetweenGroups(t *testing.T) {
	var s groupStore
	mustCommit(t, &s, v4Group("a", [2]byte{1, 1}), v4Group("b", [2]byte{2, 2}))

	txn, err := s.begin([]groupReplace{{key: "a"}, v4Group("b", [2]byte{1, 1}, [2]byte{2, 2})})
	if err != nil {
		t.Fatal(err)
	}
	wantChanges(t, txn)
	txn.commit(2)
	if _, ok := s.groups["a"]; ok || s.byOutput[headendOutput{af: AFv4, id: headend.ID{Prefix: "10.0.0.1/32"}}] != "b" {
		t.Errorf("after the move: groups %v, byOutput %v", s.groups, s.byOutput)
	}

	txn, err = s.begin([]groupReplace{v4Group("a", [2]byte{1, 5}), v4Group("b", [2]byte{2, 2})})
	if err != nil {
		t.Fatal(err)
	}
	wantChanges(t, txn, "+10.0.0.1/32/5")
}

// An output belongs to one group. A declaration naming an output another
// group keeps, naming one output in two groups, naming one group twice, or
// naming one output twice in a group is refused, and leaves the store as it
// was.
func TestGroupStoreRefusesASecondClaim(t *testing.T) {
	var s groupStore
	mustCommit(t, &s, v4Group("a", [2]byte{1, 1}))
	for _, tc := range []struct {
		name     string
		replaces []groupReplace
		want     string
	}{
		{"held by a kept group", []groupReplace{v4Group("b", [2]byte{1, 1})}, `held by group "a"`},
		{"two groups", []groupReplace{v4Group("a", [2]byte{1, 1}), v4Group("b", [2]byte{1, 1})}, "declared by groups"},
		{"group twice", []groupReplace{v4Group("b", [2]byte{2, 2}), v4Group("b", [2]byte{3, 3})}, `group "b" declared twice`},
		{"output twice", []groupReplace{v4Group("b", [2]byte{2, 2}, [2]byte{2, 3})}, "declared twice"},
		{"same key spelled twice", []groupReplace{{key: "b", v4: []HeadendDesired{
			{TriggerPrefix: "10.0.1.0/24", Entry: groupEntry(1)}, {TriggerPrefix: "10.0.1.7/24", Entry: groupEntry(1)},
		}}}, "declared twice"},
		{"nil entry", []groupReplace{{key: "b", v4: []HeadendDesired{{TriggerPrefix: "10.0.0.2/32"}}}}, "nil entry"},
		{"wrong family", []groupReplace{{key: "b", v4: []HeadendDesired{{TriggerPrefix: "fd00::1/128", Entry: groupEntry(1)}}}}, "family mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.begin(tc.replaces); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if len(s.groups) != 1 || len(s.byOutput) != 1 || s.byOutput[headendOutput{af: AFv4, id: headend.ID{Prefix: "10.0.0.1/32"}}] != "a" {
				t.Errorf("a refusal changed the store: %v %v", s.groups, s.byOutput)
			}
		})
	}
}

// The same prefix in two VRFs, or in the same VRF of the two families, is
// two outputs.
func TestGroupStoreKeysByFamilyAndVRF(t *testing.T) {
	var s groupStore
	mustCommit(t, &s, groupReplace{key: "a", v4: []HeadendDesired{{TriggerPrefix: "10.0.0.1/32", Entry: groupEntry(1)}}, v6: []HeadendDesired{{TriggerPrefix: "fd00::1/128", Entry: groupEntry(1)}}})
	txn, err := s.begin([]groupReplace{{key: "b", v4: []HeadendDesired{{VRF: 5, TriggerPrefix: "10.0.0.1/32", Entry: groupEntry(2)}}}})
	if err != nil {
		t.Fatal(err)
	}
	wantChanges(t, txn, "+10.0.0.1/32/2")
}

// full is the union of every group after the declaration, which is what
// an apply in full declares.
func TestGroupStoreFullIsTheUnionAfterTheDeclaration(t *testing.T) {
	var s groupStore
	mustCommit(t, &s, v4Group("a", [2]byte{1, 1}), v4Group("b", [2]byte{2, 2}),
		groupReplace{key: "c", v6: []HeadendDesired{{TriggerPrefix: "fd00::1/128", Entry: groupEntry(4)}}})
	txn, err := s.begin([]groupReplace{v4Group("b", [2]byte{3, 3}), {key: "c"}})
	if err != nil {
		t.Fatal(err)
	}
	v4, v6 := txn.full()
	var got []string
	for _, d := range v4 {
		got = append(got, d.TriggerPrefix)
	}
	sort.Strings(got)
	if !slices.Equal(got, []string{"10.0.0.1/32", "10.0.0.3/32"}) || len(v6) != 0 {
		t.Errorf("full = %v / %v", got, v6)
	}
	// An uncommitted declaration leaves the store as it was.
	if _, ok := s.groups["c"]; !ok || len(s.byOutput) != 3 {
		t.Errorf("begin changed the store: %v", s.groups)
	}
}

func forwardingComposition(rev uint64, hostSeg ...[2]byte) *v1.PluginApplyChunk {
	m := &v1.PluginApplyChunk{DesiredRevision: rev}
	for _, hs := range hostSeg {
		m.ForwardingHeadends = append(m.ForwardingHeadends, &v1.PluginForwardingHeadend{Context: "mobile", Entry: &v1.PluginHeadendEntry{
			TriggerPrefix: fmt.Sprintf("10.0.0.%d/32", hs[0]), Segments: []string{fmt.Sprintf("fd00:a::%d", hs[1])}, SrcAddr: "fd00:feed::1",
		}})
	}
	return m
}

// A composition that changes some headends writes only those: the removed
// one is deleted, the changed and added ones written, and the rest left
// alone.
func TestCompositionHeadendChangeWritesOnlyTheChange(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, forwardingComposition(1, [2]byte{1, 1}, [2]byte{2, 2}, [2]byte{3, 3})); err != nil {
		t.Fatal(err)
	}
	if got := f.takeWrites(); len(got) != 3 {
		t.Fatalf("first composition wrote %v", got)
	}
	if err := putComposition(p, forwardingComposition(2, [2]byte{1, 1}, [2]byte{2, 9}, [2]byte{4, 4})); err != nil {
		t.Fatal(err)
	}
	if got, want := f.takeWrites(), []string{"delete v4 10.0.0.3/32", "create v4 10.0.0.2/32", "create v4 10.0.0.4/32"}; !slices.Equal(got, want) {
		t.Errorf("writes = %v, want %v", got, want)
	}
}

// Input loss removes the plugin's headends outside the composition path.
// The replay's identical composition must still put them back: the
// reconciler's records moved, so it is applied in full.
func TestCompositionRedeclaredAfterInputLossIsReinstalled(t *testing.T) {
	p, f := compositionOps(t)
	desired := forwardingComposition(1, [2]byte{1, 1}, [2]byte{2, 2})
	if err := putComposition(p, desired); err != nil {
		t.Fatal(err)
	}
	if err := p.failInput("lost input"); err != nil {
		t.Fatal(err)
	}
	if n := len(f.v4); n != 0 {
		t.Fatalf("input loss left %d headends", n)
	}
	p.beginInputReplay()
	desired.DesiredRevision = 2
	if err := putComposition(p, desired); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"10.0.0.1/32", "10.0.0.2/32"} {
		if f.owner4[prefix] != p.owner {
			t.Errorf("%s not reinstalled: owner %q", prefix, f.owner4[prefix])
		}
	}
}

// A composition refused at the apply -- here for a key another owner
// holds -- writes nothing and keeps the store and its stamp, and the next
// composition is applied as its difference.
func TestCompositionRefusedHeadendApplyKeepsTheStore(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, forwardingComposition(1, [2]byte{1, 1}, [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	if err := f.CreateHeadendV4("10.0.0.5/32", groupEntry(5), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	stamp := p.groups.stamp
	f.takeWrites()
	if err := putComposition(p, forwardingComposition(2, [2]byte{1, 1}, [2]byte{5, 5})); err == nil {
		t.Fatal("a composition claiming another owner's key was applied")
	}
	if got := f.takeWrites(); len(got) != 0 {
		t.Fatalf("refused composition wrote %v", got)
	}
	if got := p.groups.groups[""]; got == nil || len(got.headends) != 2 || p.groups.stamp != stamp || stamp == 0 {
		t.Fatalf("store after the refusal: %+v stamp %d, was %d", got, p.groups.stamp, stamp)
	}
	if err := putComposition(p, forwardingComposition(3, [2]byte{1, 1}, [2]byte{3, 3})); err != nil {
		t.Fatal(err)
	}
	if got := f.takeWrites(); !slices.Equal(got, []string{"delete v4 10.0.0.2/32", "create v4 10.0.0.3/32"}) {
		t.Errorf("writes after the refusal = %v, want only the difference", got)
	}
	if f.owner4["10.0.0.2/32"] != "" || f.owner4["10.0.0.3/32"] != p.owner || f.owner4["10.0.0.5/32"] != bpf.OwnerRPC {
		t.Errorf("owners after the retry: %v", f.owner4)
	}
}

// A composition whose headend apply fails after it began to write leaves
// the store at the last applied declaration with no stamp, so the next
// composition is applied in full and converges.
func TestCompositionPartialHeadendFailureRetriesInFull(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, forwardingComposition(1, [2]byte{1, 1}, [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.failOn = "10.0.0.3/32"
	f.mu.Unlock()
	if err := putComposition(p, forwardingComposition(2, [2]byte{1, 1}, [2]byte{2, 9}, [2]byte{3, 3})); err == nil {
		t.Fatal("the injected write failure was not reported")
	}
	if g := p.groups.groups[""]; g == nil || len(g.headends) != 2 || p.groups.stamp != 0 {
		t.Fatalf("store after the failure: %+v stamp %d", g, p.groups.stamp)
	}
	f.mu.Lock()
	f.failOn = ""
	f.mu.Unlock()
	f.takeWrites()
	if err := putComposition(p, forwardingComposition(3, [2]byte{1, 1}, [2]byte{2, 9}, [2]byte{3, 3})); err != nil {
		t.Fatal(err)
	}
	if got := f.takeWrites(); len(got) != 3 {
		t.Errorf("retry writes = %v, want the full set rewritten", got)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := f.v4["10.0.0.2/32"]; e == nil || f.owner4["10.0.0.3/32"] != p.owner {
		t.Errorf("after the retry: 10.0.0.2 = %v, owners %v", e, f.owner4)
	}
}

func TestRepairScheduleChecksForKeysWithoutAllocating(t *testing.T) {
	p, _ := compositionOps(t)
	now := time.Now()
	p.groups.groups = map[string]*outputGroup{"": {}}
	p.groupsRepairAt = now.Add(time.Minute)
	if wait := p.repairGroups(now); wait != 0 {
		t.Fatalf("composition alone scheduled repair in %v", wait)
	}
	p.groups.groups["g"] = &outputGroup{}
	p.groupsRepairAt = now.Add(time.Minute)
	if allocs := testing.AllocsPerRun(10, func() {
		if p.repairGroups(now) != time.Minute {
			t.Fatal("missed the keyed group")
		}
	}); allocs != 0 {
		t.Errorf("checking the repair deadline made %v allocations", allocs)
	}
}
