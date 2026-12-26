package cplane

import (
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// A replay's new group refused for an entry another owner holds keeps the
// undeclared old group it takes an entry from only to the entries it
// claims: the old group's other entries, which no group declares, go.
func TestGroupsRefusedGroupKeepsOnlyWhatItClaimsOfARemovedGroup(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("old", [2]byte{1, 1}, [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	if err := f.CreateHeadendV4("10.0.0.5/32", groupEntry(5), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	p.beginInputReplay()
	if err := completeGroups(p, grp("new", [2]byte{1, 7}, [2]byte{5, 5})); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err == nil || !strings.Contains(err.Error(), `group "new"`) {
		t.Fatalf("publish error = %v, want group new refused", err)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1")
	if !p.groupEpoch || p.PendingDeclarations() != 2 {
		t.Fatalf("epoch open %t, pending %d", p.groupEpoch, p.PendingDeclarations())
	}
	// Once the key is free, the new group takes the entry it claims and
	// the old group goes.
	if err := f.DeleteHeadendV4("10.0.0.5/32", bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	p.RetryPending()
	wantOwned(t, p, f, "10.0.0.1/32/7", "10.0.0.5/32/5")
	if _, held := p.groups.groups["old"]; held || p.groupEpoch || p.PendingDeclarations() != 0 {
		t.Errorf("old held %t, epoch open %t, pending %d", held, p.groupEpoch, p.PendingDeclarations())
	}
}

// A declared group handing an entry to a refused one is not applied in
// part: it stays as it was until both can be applied.
func TestGroupsRefusedGroupHoldsBackADeclaredGiverWhole(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("a", [2]byte{1, 1}, [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	if err := f.CreateHeadendV4("10.0.0.5/32", groupEntry(5), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	f.takeWrites()
	failure := putGroupsKept(t, p, grp("a", [2]byte{3, 3}), grp("b", [2]byte{1, 7}, [2]byte{5, 5}))
	if !strings.Contains(failure, `group "b"`) {
		t.Fatalf("failure = %q, want group b refused", failure)
	}
	if got := f.takeWrites(); len(got) != 0 {
		t.Errorf("writes = %v, want none", got)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/2")
	if keys := slices.Sorted(mapsKeys(p.groupDecl)); !slices.Equal(keys, []string{"a", "b"}) {
		t.Errorf("pending = %v, want [a b]", keys)
	}
	if err := f.DeleteHeadendV4("10.0.0.5/32", bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	p.RetryPending()
	wantOwned(t, p, f, "10.0.0.1/32/7", "10.0.0.3/32/3", "10.0.0.5/32/5")
	if len(p.groupDecl) != 0 {
		t.Errorf("pending after the retry: %v", p.groupDecl)
	}
}

// The removal kept to what a refused group takes is the old group with
// fewer entries: its sources and stamp stay, so a condemnation of it still
// removes it.
func TestGroupsShrunkRemovalKeepsItsSourcesAndStamp(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("old", [2]byte{1, 1}, [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	before := *p.groups.groups["old"]
	if err := f.CreateHeadendV4("10.0.0.5/32", groupEntry(5), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	p.beginInputReplay()
	if err := completeGroups(p, grp("new", [2]byte{1, 7}, [2]byte{5, 5})); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	_ = p.Publish()
	after := p.groups.groups["old"]
	if after == nil || len(after.headends) != 1 || after.gen != before.gen || after.context != before.context || !slices.Equal(after.sources, before.sources) {
		t.Fatalf("old after the shrink = %+v, before %+v", after, before)
	}
	p.applyMu.Lock()
	p.groups.condemned = map[string]uint64{"old": before.gen + 1}
	err := p.removeCondemnedLocked()
	p.applyMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f)
}

// After a write that failed partway the removal is not shrunk: its apply
// would be a full one, removing what the failed apply wrote for the new
// group, which every retry would write again.
func TestGroupsRemovalIsNotShrunkAfterAFailedWrite(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("old", [2]byte{1, 1}, [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	failCreate(f, "10.0.0.6/32")
	p.beginInputReplay()
	if err := completeGroups(p, grp("new", [2]byte{1, 7}, [2]byte{5, 5}, [2]byte{6, 6})); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err == nil {
		t.Fatal("the injected write failure was not reported")
	}
	wantOwned(t, p, f, "10.0.0.1/32/7", "10.0.0.5/32/5")
	for range 2 {
		f.takeWrites()
		p.RetryPending()
		if got := f.takeWrites(); slices.Contains(got, "delete v4 10.0.0.5/32") {
			t.Errorf("retry writes = %v: what the failed apply wrote was removed again", got)
		}
		wantOwned(t, p, f, "10.0.0.1/32/7", "10.0.0.5/32/5")
	}
	failCreate(f, "")
	p.RetryPending()
	wantOwned(t, p, f, "10.0.0.1/32/7", "10.0.0.5/32/5", "10.0.0.6/32/6")
	if p.groupEpoch || p.PendingDeclarations() != 0 {
		t.Errorf("epoch open %t, pending %d", p.groupEpoch, p.PendingDeclarations())
	}
}

// Two groups that swap entries both claim: neither is applied on its own
// while one of them is refused.
func TestGroupsRefusedSwapAppliesNeitherHalf(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	if err := f.CreateHeadendV4("10.0.0.5/32", groupEntry(5), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	f.takeWrites()
	failure := putGroupsKept(t, p, grp("a", [2]byte{2, 8}, [2]byte{5, 5}), grp("b", [2]byte{1, 9}))
	if !strings.Contains(failure, `group "a"`) || !strings.Contains(failure, `group "b"`) {
		t.Fatalf("failure = %q, want both halves pending", failure)
	}
	if got := f.takeWrites(); len(got) != 0 {
		t.Errorf("writes = %v, want none", got)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/2")
}

// A shrunk removal stays indexed by its source: a withdrawal of that
// source condemns it and removes what it kept.
func TestGroupsShrunkRemovalGoesWithItsSource(t *testing.T) {
	p, f, tracker := trackedOps(t)
	w1, h1 := pathKeyOf("one")
	_, h2 := pathKeyOf("two")
	handPath(tracker, "one", 1, "mobile")
	handPath(tracker, "two", 2, "mobile")
	if err := putGroups(p, withSources(grp("old", [2]byte{1, 1}, [2]byte{2, 2}), h1)); err != nil {
		t.Fatal(err)
	}
	if err := f.CreateHeadendV4("10.0.0.5/32", groupEntry(5), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	p.beginInputReplay()
	tracker.beginReplay(3)
	handPath(tracker, "one", 4, "mobile")
	handPath(tracker, "two", 5, "mobile")
	if err := completeGroups(p, withSources(grp("new", [2]byte{1, 7}, [2]byte{5, 5}), h2)); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	_ = p.Publish()
	wantOwned(t, p, f, "10.0.0.1/32/1")
	tracker.see(w1, 6)
	p.sweepCondemned(true, false)
	wantOwned(t, p, f)
	if _, held := p.groups.groups["old"]; held {
		t.Error("the shrunk group is still held after its source was withdrawn")
	}
}

// A failed handoff can still free space for the next component.
func TestGroupsShrunkRemovalFreesQuotaBeforeTheNextGroup(t *testing.T) {
	checkShrunkQuota(t, [2]byte{1, 7}, [2]byte{5, 5})
}

// If the handoff would have grown the group, another set may already
// have been refused at the quota before the failed handoff freed space.
func TestGroupsShrunkRemovalFreesQuotaForAnEarlierGroup(t *testing.T) {
	checkShrunkQuota(t, [2]byte{1, 7}, [2]byte{5, 5}, [2]byte{6, 6})
}

func checkShrunkQuota(t *testing.T, replacement ...[2]byte) {
	t.Helper()
	p, f := compositionOps(t)
	p.quotas.MaxHeadendEntries = 2
	if err := putGroups(p, grp("old", [2]byte{1, 1}, [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	if err := f.CreateHeadendV4("10.0.0.5/32", groupEntry(5), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	p.beginInputReplay()
	if err := completeGroups(p, grp("new", replacement...), grp("independent", [2]byte{3, 3})); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err == nil || !strings.Contains(err.Error(), `group "new"`) {
		t.Fatalf("publish: %v", err)
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.3/32/3")
}

func TestGroupsShrunkRemovalsTogetherMeetLoweredQuota(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("a", [2]byte{1, 1}, [2]byte{2, 2}), grp("b", [2]byte{3, 3}, [2]byte{4, 4})); err != nil {
		t.Fatal(err)
	}
	p.quotas.MaxHeadendEntries = 2
	p.beginInputReplay()
	if err := completeGroups(p, grp("new", [2]byte{1, 7}, [2]byte{3, 7}, [2]byte{5, 5})); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err == nil {
		t.Fatal("expected quota refusal")
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.3/32/3")
}
