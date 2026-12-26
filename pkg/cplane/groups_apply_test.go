package cplane

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/proto"
)

// grp is a group of /32 headends 10.0.0.<host> in context "mobile", each
// with segment fd00:a::<seg>.
func grp(key string, hostSeg ...[2]byte) *v1.PluginGroupReplace {
	g := &v1.PluginGroupReplace{Key: key, Context: "mobile", Sources: []uint64{uint64(len(key))}}
	for _, hs := range hostSeg {
		g.Headends = append(g.Headends, &v1.PluginHeadendEntry{
			TriggerPrefix: fmt.Sprintf("10.0.0.%d/32", hs[0]), Segments: []string{fmt.Sprintf("fd00:a::%d", hs[1])}, SrcAddr: "fd00:feed::1",
		})
	}
	return g
}

func putGroups(p *PluginOps, groups ...*v1.PluginGroupReplace) error {
	return commitGroups(p, false, groups...)
}

// completeGroups commits groups with the statement that the plugin has
// declared every group it wants since its last replay began.
func completeGroups(p *PluginOps, groups ...*v1.PluginGroupReplace) error {
	return commitGroups(p, true, groups...)
}

func commitGroups(p *PluginOps, complete bool, groups ...*v1.PluginGroupReplace) error {
	g, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS))
	if err != nil {
		return err
	}
	b, err := proto.Marshal(&v1.PluginApplyChunk{GroupReplaces: groups, GroupsComplete: complete})
	if err != nil {
		return err
	}
	if err = p.ApplyPut(g, b); err != nil {
		p.ApplyAbort(g)
		return err
	}
	return p.ApplyCommit(g)
}

// putGroupsKept commits groups the host accepts and reports what it keeps
// for retry: the commit succeeds, and the failure is in the output state.
func putGroupsKept(t *testing.T, p *PluginOps, groups ...*v1.PluginGroupReplace) string {
	t.Helper()
	if err := putGroups(p, groups...); err != nil {
		t.Fatalf("an accepted declaration failed its commit: %v", err)
	}
	_, _, failure := p.OutputState()
	return failure
}

// owned lists the v4 prefixes the plugin holds, with their segment's last
// byte, sorted.
func owned(p *PluginOps, f *serviceFake) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for prefix, owner := range f.owner4 {
		if owner == p.owner {
			out = append(out, fmt.Sprintf("%s/%d", prefix, f.v4[prefix].Segments[0][15]))
		}
	}
	slices.Sort(out)
	return out
}

func wantOwned(t *testing.T, p *PluginOps, f *serviceFake, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := owned(p, f); !slices.Equal(got, want) {
		t.Errorf("owned = %v, want %v", got, want)
	}
}

// A GROUPS declaration replaces only the groups it names, writing only
// what changed in them; a group with no headends is deleted.
func TestGroupsDeclarationReplacesOnlyTheNamedGroups(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("a", [2]byte{1, 1}, [2]byte{2, 2}), grp("b", [2]byte{3, 3})); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/2", "10.0.0.3/32/3")
	f.takeWrites()

	if err := putGroups(p, grp("a", [2]byte{1, 1}, [2]byte{2, 9})); err != nil {
		t.Fatal(err)
	}
	if got := f.takeWrites(); !slices.Equal(got, []string{"create v4 10.0.0.2/32"}) {
		t.Errorf("writes = %v, want only the changed entry", got)
	}
	if err := putGroups(p, &v1.PluginGroupReplace{Key: "b"}); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/9")
	if g := p.groups.groups["a"]; g == nil || g.context != "mobile" || !slices.Equal(g.sources, []uint64{1}) {
		t.Errorf("group a = %+v", g)
	}
}

// The kind is for a plugin with an input policy and the headend
// capability; its chunks carry group replaces and nothing else, and other
// kinds cannot carry them.
func TestGroupsKindAdmission(t *testing.T) {
	p, _ := compositionOps(t)
	gen, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS))
	if err != nil {
		t.Fatal(err)
	}
	mixed, _ := proto.Marshal(&v1.PluginApplyChunk{GroupReplaces: []*v1.PluginGroupReplace{grp("a", [2]byte{1, 1})}, ForwardingHeadends: []*v1.PluginForwardingHeadend{{Context: "mobile"}}})
	if err := p.ApplyPut(gen, mixed); err == nil || !strings.Contains(err.Error(), "composition outputs") {
		t.Errorf("groups chunk with composition outputs: %v", err)
	}
	gen, err = p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION))
	if err != nil {
		t.Fatal(err)
	}
	groups, _ := proto.Marshal(&v1.PluginApplyChunk{DesiredRevision: 1, GroupReplaces: []*v1.PluginGroupReplace{grp("a", [2]byte{1, 1})}})
	if err := p.ApplyPut(gen, groups); err == nil || !strings.Contains(err.Error(), "group replaces") {
		t.Errorf("composition chunk with group replaces: %v", err)
	}

	caps, _ := wasm.ParseCapabilities([]string{"headend"})
	plain, err := NewPluginOps(PluginOpsConfig{Owner: bpf.OwnerPluginBundle("plain"), Headend: newFakeHeadendOps(), Capabilities: caps})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plain.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS)); err == nil {
		t.Error("a plugin without an input policy opened a groups transaction")
	}
	noHeadend, _ := compositionOps(t)
	noHeadend.caps, _ = wasm.ParseCapabilities([]string{"mup"})
	if _, err := noHeadend.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS)); err == nil {
		t.Error("a plugin without the headend capability opened a groups transaction")
	}
}

// Keys are checked per transaction: the empty key is the composition's, a
// key named twice in one transaction is ambiguous, and keys are bounded.
// A refused transaction changes nothing.
func TestGroupsRefusesBadKeys(t *testing.T) {
	p, f := compositionOps(t)
	for name, groups := range map[string][]*v1.PluginGroupReplace{
		"empty key": {grp("", [2]byte{1, 1})},
		"twice":     {grp("a", [2]byte{1, 1}), grp("a", [2]byte{2, 2})},
		"long key":  {grp(strings.Repeat("k", maxGroupKeyBytes+1), [2]byte{1, 1})},
	} {
		if err := putGroups(p, groups...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	wantOwned(t, p, f)
	if len(p.groupDecl) != 0 {
		t.Errorf("refused transactions left %d groups pending", len(p.groupDecl))
	}
}

// One group the host cannot apply -- outside the scope, or claiming an
// entry another group holds -- stays pending and is retried; the others in
// the same declaration are applied. Replacing it with a valid group clears
// it.
func TestGroupsFailureIsKeptPerGroup(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	outOfScope := grp("c", [2]byte{9, 9})
	outOfScope.Headends[0].TriggerPrefix = "172.16.0.0/16"
	failure := putGroupsKept(t, p, grp("b", [2]byte{1, 5}, [2]byte{2, 2}), outOfScope, grp("d", [2]byte{4, 4}))
	if !strings.Contains(failure, `group "b"`) || !strings.Contains(failure, `group "c"`) {
		t.Errorf("failure = %q, want b and c named", failure)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.4/32/4")
	// A pending group does not stop a successor from taking the groups
	// over: its replay restates them.
	if keys := slices.Sorted(mapsKeys(p.groupDecl)); !slices.Equal(keys, []string{"b", "c"}) || !p.inputHandoffClean() {
		t.Errorf("pending = %v, handoff clean %t", keys, p.inputHandoffClean())
	}

	// Group a lets go of 10.0.0.1; the retry applies b. c is replaced by a
	// valid declaration.
	if err := putGroups(p, &v1.PluginGroupReplace{Key: "a"}, grp("c", [2]byte{3, 3})); err != nil {
		t.Fatal(err)
	}
	p.RetryPending()
	wantOwned(t, p, f, "10.0.0.1/32/5", "10.0.0.2/32/2", "10.0.0.3/32/3", "10.0.0.4/32/4")
	if len(p.groupDecl) != 0 || p.groupFailure != "" || !p.inputHandoffClean() {
		t.Errorf("after the retry: pending %v failure %q", p.groupDecl, p.groupFailure)
	}
}

func mapsKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// A replay restates the plugin's state. What it declares is held until the
// publication barrier and applied there, and once the plugin states its
// declaration complete the keyed groups it did not declare are removed;
// the composition's headends are not a keyed group and stay.
func TestGroupsReplayIsAnEpoch(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, forwardingComposition(1, [2]byte{7, 7})); err != nil {
		t.Fatal(err)
	}
	if err := putGroups(p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	p.beginInputReplay()
	if err := completeGroups(p, grp("a", [2]byte{1, 3})); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/2", "10.0.0.7/32/7")
	if err := putComposition(p, forwardingComposition(2, [2]byte{7, 7})); err != nil {
		t.Fatal(err)
	}
	publishReplay(t, p)
	wantOwned(t, p, f, "10.0.0.1/32/3", "10.0.0.7/32/7")
	if _, ok := p.groups.groups["b"]; ok || p.groupEpoch {
		t.Errorf("after the epoch: groups %v, epoch pending %t", p.groups.groups, p.groupEpoch)
	}
	// A replay that declares no group removes them all.
	p.beginInputReplay()
	if err := completeGroups(p); err != nil {
		t.Fatal(err)
	}
	publishReplay(t, p)
	wantOwned(t, p, f, "10.0.0.7/32/7")
}

// Lost input removes every output, the groups' included; the store forgets
// them, so the replay's declarations are applied from nothing, and an
// identical group comes back.
func TestGroupsInputLossRemovesAndReplayReinstalls(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	if err := p.failInput("lost input"); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f)
	if len(p.groups.groups) != 0 {
		t.Errorf("store after input loss: %v", p.groups.groups)
	}
	if err := putGroups(p, grp("a", [2]byte{1, 1})); err == nil {
		t.Error("a declaration was accepted while the input is incomplete")
	}
	p.beginInputReplay()
	if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	publishReplay(t, p)
	wantOwned(t, p, f, "10.0.0.1/32/1")
}

// The composition's headends and the keyed groups are one set of outputs:
// an entry in both is refused until one lets go.
func TestGroupsShareOwnershipWithTheComposition(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, forwardingComposition(1, [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	if failure := putGroupsKept(t, p, grp("a", [2]byte{1, 1})); !strings.Contains(failure, `held by group ""`) {
		t.Fatalf("group claiming the composition's entry: %q", failure)
	}
	if err := putComposition(p, forwardingComposition(2)); err != nil {
		t.Fatal(err)
	}
	p.RetryPending()
	wantOwned(t, p, f, "10.0.0.1/32/1")
	if holder := p.groups.byOutput[headendOutput{af: AFv4, id: bpf.HeadendID{Prefix: "10.0.0.1/32"}}]; holder != "a" {
		t.Errorf("10.0.0.1 held by group %q", holder)
	}
}

// A path's handle is derived from its identity: the same in its update and
// its withdrawal, different for another peer or path id, and never zero.
func TestSourceHandleNamesThePath(t *testing.T) {
	d := &inputDelivery{policy: &inputPolicy{maxPaths: 8}}
	route := &v1.PluginRoute{Family: "vpnv4", Peer: "192.0.2.1", PathId: 1, BgpPath: &v1.PluginBGPPath{Codec: sdk.BGPPathCodec, Afi: 1, Safi: 128, RouteKey: []byte("rd:1/10.0.0.0/24")}}
	ev := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Route: route}
	key, ok := inputSDKRoute(route).BGPKey()
	if !ok {
		t.Fatal("no path key")
	}
	held, err := d.holdRoute(ev, key, []string{"mobile"}, false)
	if err != nil {
		t.Fatal(err)
	}
	withdrawn := d.releaseRoute(ev, key)
	if h := held.Route.SourceHandle; h == 0 || h != withdrawn.Route.SourceHandle {
		t.Errorf("update handle %d, withdrawal handle %d", h, withdrawn.Route.SourceHandle)
	}
	other := key
	other.Peer = "192.0.2.2"
	another := key
	another.PathID = 2
	if sourceHandle(other) == sourceHandle(key) || sourceHandle(another) == sourceHandle(key) {
		t.Error("two paths share a handle")
	}
}

func failDelete(f *serviceFake, prefix string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failDel = prefix
}

func failCreate(f *serviceFake, prefix string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failOn = prefix
}

// An epoch whose removal fails keeps the groups its replay declared: the
// retry removes only the undeclared one.
func TestGroupsEpochRemovalFailureKeepsDeclaredGroups(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("x", [2]byte{9, 9})); err != nil {
		t.Fatal(err)
	}
	p.beginInputReplay()
	if err := completeGroups(p, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	failDelete(f, "10.0.0.9/32")
	if err := p.Publish(); err == nil {
		t.Fatal("the failed removal was not reported")
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.9/32/9")
	if !p.groupEpoch || p.PendingDeclarations() != 1 {
		t.Fatalf("epoch pending %t, pending declarations %d", p.groupEpoch, p.PendingDeclarations())
	}
	failDelete(f, "")
	p.RetryPending()
	wantOwned(t, p, f, "10.0.0.1/32/1")
	if p.groupEpoch || p.PendingDeclarations() != 0 {
		t.Errorf("after the retry: epoch pending %t, pending %d", p.groupEpoch, p.PendingDeclarations())
	}
}

// Two groups that swap entries are applied together even when another
// group of the same declaration is refused.
func TestGroupsSwapSurvivesAnUnrelatedRefusal(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	if err := f.CreateHeadendV4("10.0.0.5/32", groupEntry(5), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if failure := putGroupsKept(t, p, grp("a", [2]byte{2, 2}), grp("b", [2]byte{1, 1}), grp("c", [2]byte{5, 5})); !strings.Contains(failure, `group "c"`) {
		t.Fatalf("failure = %q, want group c refused", failure)
	}
	if holder := p.groups.byOutput[headendOutput{af: AFv4, id: bpf.HeadendID{Prefix: "10.0.0.1/32"}}]; holder != "b" {
		t.Errorf("10.0.0.1 held by %q after the swap", holder)
	}
	if keys := slices.Sorted(mapsKeys(p.groupDecl)); !slices.Equal(keys, []string{"c"}) || p.PendingDeclarations() != 1 {
		t.Errorf("pending = %v (%d)", keys, p.PendingDeclarations())
	}
	if _, _, failure := p.OutputState(); !strings.Contains(failure, `group "c"`) {
		t.Errorf("output state failure = %q", failure)
	}
}

// A write that fails partway leaves the group pending; the retry applies
// the full set and converges.
func TestGroupsPartialWriteFailureConverges(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	failCreate(f, "10.0.0.4/32")
	if failure := putGroupsKept(t, p, grp("a", [2]byte{1, 7}, [2]byte{3, 3}, [2]byte{4, 4})); failure == "" {
		t.Fatal("the injected failure was not reported")
	}
	failCreate(f, "")
	p.RetryPending()
	wantOwned(t, p, f, "10.0.0.1/32/7", "10.0.0.2/32/2", "10.0.0.3/32/3", "10.0.0.4/32/4")
	if p.PendingDeclarations() != 0 {
		t.Errorf("pending after the retry: %d", p.PendingDeclarations())
	}
}

// A flush forgets what is pending: a group refused before it does not come
// back afterwards when its key becomes free.
func TestGroupsFlushDropsPendingGroups(t *testing.T) {
	p, f := compositionOps(t)
	if err := f.CreateHeadendV4("10.0.0.5/32", groupEntry(5), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if failure := putGroupsKept(t, p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{5, 5})); failure == "" {
		t.Fatal("group b was applied over another owner's entry")
	}
	if err := p.Flush(); err != nil {
		t.Fatal(err)
	}
	if err := f.DeleteHeadendV4("10.0.0.5/32", bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	p.RetryPending()
	wantOwned(t, p, f)
	if len(p.groupDecl) != 0 || len(p.groups.groups) != 0 {
		t.Errorf("after the flush: pending %v, groups %v", p.groupDecl, p.groups.groups)
	}
}

// What is pending is bounded by the GROUPS kind's entry and byte limits
// across transactions, a replaced key counting once; a refused transaction
// adds nothing.
func TestGroupsPendingLimits(t *testing.T) {
	p, _ := compositionOps(t)
	p.beginInputReplay()
	p.maxEntries = 3
	if err := putGroups(p, grp("a", [2]byte{1, 1}, [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	if err := putGroups(p, grp("a", [2]byte{1, 1}, [2]byte{2, 2}, [2]byte{3, 3})); err != nil {
		t.Fatalf("replacing a pending key within the limit: %v", err)
	}
	if err := putGroups(p, grp("b", [2]byte{4, 4})); err == nil {
		t.Fatal("a fourth pending entry under a limit of 3 was accepted")
	}
	if len(p.groupDecl) != 1 || p.groupEntries != 3 {
		t.Errorf("pending %d groups, %d entries", len(p.groupDecl), p.groupEntries)
	}
	p.maxEntries = 0
	p.maxBytes = p.groupBytes + 10
	if err := putGroups(p, grp("b", [2]byte{4, 4})); err == nil {
		t.Fatal("pending bytes over the limit were accepted")
	}
	many := grp("c", [2]byte{5, 5})
	many.Sources = make([]uint64, maxGroupSources+1)
	p.maxBytes = 0
	if err := putGroups(p, many); err == nil {
		t.Fatal("a group with too many sources was accepted")
	}
}

// A preserved generation takes over the groups of the instance it
// replaces, so its first epoch removes the ones it does not declare again.
func TestGroupsPreservedHandoffRemovesUndeclaredGroups(t *testing.T) {
	old, f := compositionOps(t)
	if err := putGroups(old, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	next, err := NewPluginOps(PluginOpsConfig{Owner: old.owner, HeadendReconciler: old.headend, Services: old.services, Policy: old.policy, StrictInputs: true, Capabilities: old.caps, Guard: old.guard, ApplyMutex: old.applyMu, ResolveMUPInstance: func(string) (uint32, error) { return 7, nil }})
	if err != nil {
		t.Fatal(err)
	}
	old.retire()
	next.inheritGroups(old)
	next.beginInputReplay()
	if err := completeGroups(next, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	publishReplay(t, next)
	wantOwned(t, next, f, "10.0.0.1/32/1")
	if len(old.groups.groups) != 0 {
		t.Error("the old instance kept its groups")
	}
}

// A group claiming an entry its holder keeps in the same declaration is
// refused on its own; the holder's change is applied.
func TestGroupsClaimOnAKeptEntryDoesNotBlockItsHolder(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	if failure := putGroupsKept(t, p, grp("a", [2]byte{1, 5}), grp("b", [2]byte{1, 1})); !strings.HasPrefix(failure, `groups: group "b"`) || strings.Contains(failure, "\n") {
		t.Fatalf("failure = %q, want only group b refused", failure)
	}
	wantOwned(t, p, f, "10.0.0.1/32/5")
	if keys := slices.Sorted(mapsKeys(p.groupDecl)); !slices.Equal(keys, []string{"b"}) {
		t.Errorf("pending = %v", keys)
	}
}

// Retiring an instance keeps its group state, and a failed or pending group
// leaves the handoff clean: the successor takes the installed groups over,
// its replay restates the group the host could not apply, and nothing it
// still wants is flushed.
func TestGroupsRetireKeepsTheHandoffClean(t *testing.T) {
	p, f := compositionOps(t)
	if err := f.CreateHeadendV4("10.0.0.5/32", groupEntry(5), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	if !p.inputHandoffClean() {
		t.Fatal("clean plugin reported unclean")
	}
	if failure := putGroupsKept(t, p, grp("a", [2]byte{5, 5})); failure == "" {
		t.Fatal("group a was applied over another owner's entry")
	}
	p.retire()
	if _, pending := p.groupDecl["a"]; !pending || !p.inputHandoffClean() {
		t.Errorf("after retirement: pending %t, handoff clean %t", pending, p.inputHandoffClean())
	}
}

// A single group that cannot fit in any transaction does not trigger a
// replay. Its last applied entries survive, and its siblings still apply.
func TestGroupsOverLimitAlone(t *testing.T) {
	for _, unit := range []string{"entries", "bytes"} {
		t.Run(unit, func(t *testing.T) {
			p, f := compositionOps(t)
			if err := putGroups(p, grp("big", [2]byte{9, 9}), grp("old", [2]byte{8, 8})); err != nil {
				t.Fatal(err)
			}
			p.beginInputReplay()
			big := grp("big", [2]byte{2, 2}, [2]byte{3, 3}, [2]byte{4, 4}, [2]byte{5, 5})
			small := grp("small", [2]byte{1, 1})
			count, limit := 4, 1
			if unit == "entries" {
				p.maxEntries = limit
			} else {
				count, limit = groupBytes(big), groupBytes(small)+2
				p.maxBytes = limit
			}
			if err := completeGroups(p, big, small); err != nil {
				t.Fatal(err)
			}
			publishReplay(t, p)
			wantOwned(t, p, f, "10.0.0.9/32/9", "10.0.0.1/32/1")
			want := fmt.Sprintf("group %q alone holds %d %s, limit %d", "big", count, unit, limit)
			if _, _, failure := p.OutputState(); !strings.Contains(failure, want) {
				t.Fatalf("output state %q, want %q", failure, want)
			}
			if reason, refused := p.takeGroupsRefusal(); refused || p.PendingDeclarations() != 0 {
				t.Fatalf("unexpected replay or pending retry: %q, pending %d", reason, p.PendingDeclarations())
			}
			if err := putGroups(p, grp("big", [2]byte{2, 2})); err != nil {
				t.Fatal(err)
			}
			wantOwned(t, p, f, "10.0.0.2/32/2", "10.0.0.1/32/1")
			if _, _, failure := p.OutputState(); failure != "" {
				t.Errorf("after replacement: %q", failure)
			}
		})
	}
}

func TestGroupsLimitAcrossChunks(t *testing.T) {
	p, f := compositionOps(t)
	p.maxEntries = 2
	g, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS))
	if err != nil {
		t.Fatal(err)
	}
	for _, group := range []*v1.PluginGroupReplace{
		grp("full", [2]byte{6, 6}, [2]byte{7, 7}),
		grp("big", [2]byte{1, 1}, [2]byte{2, 2}, [2]byte{3, 3}),
	} {
		raw, err := proto.Marshal(&v1.PluginApplyChunk{GroupReplaces: []*v1.PluginGroupReplace{group}})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.ApplyPut(g, raw); err != nil {
			t.Fatal(err)
		}
	}
	p.ApplyAbort(g)
	wantOwned(t, p, f)
	if _, _, failure := p.OutputState(); failure != "" {
		t.Fatalf("abort left %q", failure)
	}
	if err := putGroups(p, grp("full", [2]byte{6, 6}, [2]byte{7, 7})); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, "10.0.0.6/32/6", "10.0.0.7/32/7")
	if err := putGroups(p, grp("a", [2]byte{3, 3}), grp("b", [2]byte{4, 4}, [2]byte{5, 5})); err == nil {
		t.Fatal("accepted an aggregate overflow")
	}
	wantOwned(t, p, f, "10.0.0.6/32/6", "10.0.0.7/32/7")
}

func TestGroupsOversizedReplacementSupersedesPending(t *testing.T) {
	p, f := compositionOps(t)
	p.beginInputReplay()
	p.maxEntries = 1
	if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	if err := completeGroups(p, grp("a", [2]byte{2, 2}, [2]byte{3, 3}), grp("b", [2]byte{4, 4})); err != nil {
		t.Fatal(err)
	}
	publishReplay(t, p)
	wantOwned(t, p, f, "10.0.0.4/32/4")
	p.beginInputReplay()
	if err := completeGroups(p); err != nil {
		t.Fatal(err)
	}
	publishReplay(t, p)
	wantOwned(t, p, f)
	if _, _, failure := p.OutputState(); failure != "" {
		t.Fatalf("after replay: %q", failure)
	}
}

func TestGroupsOversizedInvalidDeclaration(t *testing.T) {
	p, f := compositionOps(t)
	p.maxEntries = 1
	big := grp("a", [2]byte{1, 1}, [2]byte{2, 2})
	if err := putGroups(p, big, grp("a", [2]byte{3, 3})); err == nil || !strings.Contains(err.Error(), "declared twice") {
		t.Fatalf("duplicate key: %v", err)
	}
	g, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(&v1.PluginApplyChunk{GroupReplaces: []*v1.PluginGroupReplace{big, grp("b", [2]byte{3, 3})}})
	if err != nil {
		t.Fatal(err)
	}
	raw[bytes.Index(raw, []byte("10.0.0.1"))] = 0xff
	if err := p.ApplyPut(g, raw); err == nil {
		t.Fatal("accepted invalid UTF-8 in an oversized group")
	}
	p.ApplyAbort(g)
	wantOwned(t, p, f)
}

// Pending bytes count each group as a transaction charges a chunk
// carrying it alone, what decoding it costs included.
func TestGroupsPendingBytesCountFraming(t *testing.T) {
	p, _ := compositionOps(t)
	p.beginInputReplay()
	raw, err := proto.Marshal(&v1.PluginApplyChunk{GroupReplaces: []*v1.PluginGroupReplace{{Key: "x"}}})
	if err != nil {
		t.Fatal(err)
	}
	one, err := chunkCost(raw)
	if err != nil {
		t.Fatal(err)
	}
	if one <= len(raw) {
		t.Fatalf("a group costs %d, no more than its %d wire bytes", one, len(raw))
	}
	p.maxBytes = 2 * one
	for _, key := range []string{"x", "y"} {
		if err := putGroups(p, &v1.PluginGroupReplace{Key: key}); err != nil {
			t.Fatalf("%s within the limit: %v", key, err)
		}
	}
	var denied interface{ Denied() bool }
	if err := putGroups(p, &v1.PluginGroupReplace{Key: "z"}); err == nil || !strings.Contains(err.Error(), "pending groups would hold") || !errors.As(err, &denied) {
		t.Fatalf("a third group over %d pending bytes: %v, want a denial", p.maxBytes, err)
	}
}

// A newer declaration of a key merged while an apply of the older one is
// in progress is not lost when that apply finishes: it stays pending, and
// the apply its own commit runs installs it.
func TestGroupsNewerDeclarationDuringAnApplyStaysPending(t *testing.T) {
	p, f := compositionOps(t)
	merged := false
	f.beforeCreate = func(prefix string) {
		if prefix != "10.0.0.1/32" || merged {
			return
		}
		merged = true
		// What a concurrent commit does before it waits for applyMu.
		p.mu.Lock()
		defer p.mu.Unlock()
		if err := p.mergeGroupsLocked(&applyTxn{inputEpoch: p.inputEpoch, groups: []*v1.PluginGroupReplace{grp("a", [2]byte{1, 9})}}); err != nil {
			t.Error(err)
		}
	}
	if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	f.beforeCreate = nil
	if !merged {
		t.Fatal("the hook did not run during the apply")
	}
	wantOwned(t, p, f, "10.0.0.1/32/1")
	if pending := p.groupDecl["a"]; pending == nil || pending.g.Headends[0].Segments[0] != "fd00:a::9" {
		t.Fatalf("the newer declaration was dropped: %v", p.groupDecl)
	}
	if err := p.applyPendingGroups(); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, "10.0.0.1/32/9")
	if p.PendingDeclarations() != 0 {
		t.Errorf("pending after the second apply: %d", p.PendingDeclarations())
	}
}

// An epoch that removes several groups and fails on one of them removes
// the others, keeps the group the replay declared, and retries only the
// failed removal, which then succeeds.
func TestGroupsEpochRemovalFailingPartwayRetriesOnlyWhatFailed(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("x", [2]byte{9, 9}), grp("y", [2]byte{8, 8}), grp("z", [2]byte{7, 7})); err != nil {
		t.Fatal(err)
	}
	p.beginInputReplay()
	if err := completeGroups(p, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	failDelete(f, "10.0.0.8/32")
	err := p.Publish()
	if err == nil || !strings.Contains(err.Error(), `group "y"`) || strings.Contains(err.Error(), `group "x"`) || strings.Contains(err.Error(), `group "z"`) {
		t.Fatalf("err = %v, want only the removal of y reported", err)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.8/32/8")
	if keys := slices.Sorted(mapsKeys(p.groups.groups)); !slices.Equal(keys, []string{"a", "y"}) || !p.groupEpoch {
		t.Fatalf("groups %v, epoch pending %t", keys, p.groupEpoch)
	}
	failDelete(f, "")
	p.RetryPending()
	wantOwned(t, p, f, "10.0.0.1/32/1")
	if p.groupEpoch || p.PendingDeclarations() != 0 {
		t.Errorf("after the retry: epoch %t, pending %d", p.groupEpoch, p.PendingDeclarations())
	}
}

func TestGroupsOversizedDiagnosticsBoundedByBytes(t *testing.T) {
	p, _ := compositionOps(t)
	p.maxBytes = 4096
	big := grp(strings.Repeat("k", maxGroupKeyBytes), [2]byte{1, 1})
	big.Headends[0].Segments = []string{strings.Repeat("x", 4096)}
	g, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_GROUPS))
	if err != nil {
		t.Fatal(err)
	}
	defer p.ApplyAbort(g)
	for i := range 10 {
		big.Key = fmt.Sprintf("%d%s", i, big.Key[1:])
		raw, err := proto.Marshal(&v1.PluginApplyChunk{GroupReplaces: []*v1.PluginGroupReplace{big}})
		if err != nil {
			t.Fatal(err)
		}
		if err := p.ApplyPut(g, raw); err != nil {
			if i == 0 || !strings.Contains(err.Error(), "too many oversized groups") {
				t.Fatalf("put %d: %v", i, err)
			}
			return
		}
	}
	t.Fatal("the diagnostic keys alone exceed the byte limit")
}

func TestGroupsOversizedInvalidSourceDoesNotDeclareKey(t *testing.T) {
	p, f, _ := trackedOps(t)
	if err := putGroups(p, withSources(grp("a", [2]byte{1, 1}))); err != nil {
		t.Fatal(err)
	}
	p.beginInputReplay()
	p.maxEntries = 1
	if err := completeGroups(p, grp("a", [2]byte{2, 2}, [2]byte{3, 3})); err != nil {
		t.Fatal(err)
	}
	publishReplay(t, p)
	wantOwned(t, p, f)
	if _, _, failure := p.OutputState(); failure != "" {
		t.Errorf("an invalid source left a diagnostic: %q", failure)
	}
}

func TestGroupsOversizedReplacementClearsPriorFailure(t *testing.T) {
	p, f := compositionOps(t)
	p.maxEntries = 1
	if err := f.CreateHeadendV4("10.0.0.5/32", groupEntry(5), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if failure := putGroupsKept(t, p, grp("a", [2]byte{5, 5})); !strings.Contains(failure, "10.0.0.5") {
		t.Fatalf("initial failure: %q", failure)
	}
	if err := putGroups(p, grp("a", [2]byte{2, 2}, [2]byte{3, 3})); err != nil {
		t.Fatal(err)
	}
	p.RetryPending()
	if _, _, failure := p.OutputState(); strings.Contains(failure, "10.0.0.5") || !strings.Contains(failure, "limit 1") {
		t.Errorf("after replacement: %q", failure)
	}
}
