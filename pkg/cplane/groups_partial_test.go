package cplane

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
)

// A group whose apply removed an entry and then failed to write does not
// keep the removed entry in its record: once another owner takes the key,
// the full apply of the store that the next declaration goes through must
// not try to write it back, which would refuse every later group.
func TestGroupsPartlyWrittenGroupDoesNotHoldAFreedKey(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	failCreate(f, "10.0.0.3/32")
	if failure := putGroupsKept(t, p, grp("a", [2]byte{3, 3})); failure == "" {
		t.Fatal("the injected write failure was not reported")
	}
	wantOwned(t, p, f)
	failCreate(f, "")
	if err := f.CreateHeadendV4("10.0.0.1/32", groupEntry(9), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	// a goes back to the key another owner holds now and is refused; b
	// names nothing of anybody's.
	failure := putGroupsKept(t, p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2}))
	if !strings.Contains(failure, `group "a"`) || strings.Contains(failure, `group "b"`) {
		t.Fatalf("failure = %q, want only group a refused", failure)
	}
	wantOwned(t, p, f, "10.0.0.2/32/2")
	if keys := slices.Sorted(mapsKeys(p.groupDecl)); !slices.Equal(keys, []string{"a"}) {
		t.Errorf("pending = %v, want [a]", keys)
	}
}

// A removal that failed partway leaves the entries it removed out of the
// store's record, so an unrelated declaration applied in full afterwards
// does not write them back. What it did not remove stays recorded, and the
// retry of the removal takes it out.
func TestGroupsPartlyRemovedGroupIsNotWrittenBackByAnotherApply(t *testing.T) {
	p, f := compositionOps(t)
	if err := putGroups(p, grp("r", [2]byte{7, 7}, [2]byte{8, 8})); err != nil {
		t.Fatal(err)
	}
	failDelete(f, "10.0.0.8/32")
	p.applyMu.Lock()
	p.groups.condemned = map[string]uint64{"r": 1}
	err := p.removeCondemnedLocked()
	p.applyMu.Unlock()
	if err == nil {
		t.Fatal("the injected delete failure was not reported")
	}
	wantOwned(t, p, f, "10.0.0.8/32/8")
	failDelete(f, "")
	f.takeWrites()
	if err := putGroups(p, grp("x", [2]byte{9, 9})); err != nil {
		t.Fatal(err)
	}
	if got := f.takeWrites(); slices.Contains(got, "create v4 10.0.0.7/32") {
		t.Errorf("writes = %v: the entry the removal took out was written back", got)
	}
	wantOwned(t, p, f, "10.0.0.8/32/8", "10.0.0.9/32/9")
	p.applyMu.Lock()
	err = p.removeCondemnedLocked()
	p.applyMu.Unlock()
	if err != nil {
		t.Fatalf("the retried removal failed: %v", err)
	}
	wantOwned(t, p, f, "10.0.0.9/32/9")
}

// The first group of a plugin whose apply wrote one entry and failed on
// the next leaves nothing in the store's record. When the declaration goes
// (here a replay that declares no group), the entry it wrote is removed:
// nothing else would remove it.
func TestGroupsPartlyWrittenFirstGroupIsRemovedWithItsDeclaration(t *testing.T) {
	p, f := compositionOps(t)
	failCreate(f, "10.0.0.2/32")
	if failure := putGroupsKept(t, p, grp("g", [2]byte{1, 1}, [2]byte{2, 2})); failure == "" {
		t.Fatal("the injected write failure was not reported")
	}
	wantOwned(t, p, f, "10.0.0.1/32/1")
	failCreate(f, "")
	p.beginInputReplay()
	if err := completeGroups(p); err != nil {
		t.Fatal(err)
	}
	publishReplay(t, p)
	wantOwned(t, p, f)
	if p.groups.unsure || p.PendingDeclarations() != 0 {
		t.Errorf("unsure %t, pending %d after the replay", p.groups.unsure, p.PendingDeclarations())
	}
}

// The same entry is removed by the worker's retry when the group's
// source is withdrawn: the pending declaration is dropped at apply and no
// other group is applied.
func TestGroupsPartlyWrittenGroupIsRemovedWhenItsSourceGoes(t *testing.T) {
	p, f, tracker := trackedOps(t)
	w1, h1 := pathKeyOf("one")
	handPath(tracker, "one", 1, "mobile")
	failCreate(f, "10.0.0.2/32")
	if failure := putGroupsKept(t, p, withSources(grp("g", [2]byte{1, 1}, [2]byte{2, 2}), h1)); failure == "" {
		t.Fatal("the injected write failure was not reported")
	}
	wantOwned(t, p, f, "10.0.0.1/32/1")
	failCreate(f, "")
	tracker.see(w1, 2)
	p.RetryPending()
	wantOwned(t, p, f)
	if p.groups.unsure || len(p.groupDecl) != 0 {
		t.Errorf("unsure %t, pending %v after the retry", p.groups.unsure, p.groupDecl)
	}
}

// A composition held for retry after its headend apply failed partway
// keeps what that apply wrote while its retry keeps failing: the full
// apply that removes what a failed apply left is not made for it, as the
// retry would write it again each time.
func TestGroupsHeldCompositionKeepsItsPartialWrites(t *testing.T) {
	p, f := compositionOps(t)
	if err := putComposition(p, forwardingComposition(1, [2]byte{1, 1}, [2]byte{2, 2})); err != nil {
		t.Fatal(err)
	}
	failCreate(f, "10.0.0.3/32")
	if err := putComposition(p, forwardingComposition(2, [2]byte{1, 1}, [2]byte{2, 9}, [2]byte{3, 3})); err == nil {
		t.Fatal("the injected write failure was not reported")
	}
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/9")
	for range 2 {
		p.RetryPending()
		wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/9")
	}
	failCreate(f, "")
	p.RetryPending()
	wantOwned(t, p, f, "10.0.0.1/32/1", "10.0.0.2/32/9", "10.0.0.3/32/3")
	if p.groups.unsure || p.PendingDeclarations() != 0 {
		t.Errorf("unsure %t, pending %d after the retry", p.groups.unsure, p.PendingDeclarations())
	}
}

// The full apply that removes what a failed apply left does not keep a
// replay's epoch open when it fails, and is not tried again on every pass.
func TestGroupsFailingSettleBacksOffAndEndsTheEpoch(t *testing.T) {
	p, f := compositionOps(t)
	failCreate(f, "10.0.0.2/32")
	if failure := putGroupsKept(t, p, grp("g", [2]byte{1, 1}, [2]byte{2, 2})); failure == "" {
		t.Fatal("the injected write failure was not reported")
	}
	failCreate(f, "")
	failDelete(f, "10.0.0.1/32")
	deletes := 0
	f.mu.Lock()
	f.beforeDelete = func(prefix string) {
		if prefix == "10.0.0.1/32" {
			deletes++
		}
	}
	f.mu.Unlock()
	p.beginInputReplay()
	if err := completeGroups(p); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err == nil {
		t.Fatal("the failed removal of the leftover entry was not reported")
	}
	if p.groupEpoch || deletes != 1 {
		t.Fatalf("epoch open %t, %d delete attempts", p.groupEpoch, deletes)
	}
	p.RetryPending()
	if _, _, failure := p.OutputState(); deletes != 1 || failure == "" {
		t.Errorf("after an immediate retry: %d delete attempts, failure %q", deletes, failure)
	}
	failDelete(f, "")
	p.applyMu.Lock()
	p.groups.settleAfter = time.Time{}
	p.applyMu.Unlock()
	p.RetryPending()
	wantOwned(t, p, f)
	if _, _, failure := p.OutputState(); p.groups.unsure || failure != "" {
		t.Errorf("unsure %t, failure %q after the retry", p.groups.unsure, failure)
	}
}

// A composition held for a reason that wrote nothing (here a prefix out of
// scope) does not stop the full apply that removes what a failed group
// apply left: its retry would not write it again.
func TestGroupsCompositionHeldWithoutAWriteDoesNotKeepLeftovers(t *testing.T) {
	p, f, tracker := trackedOps(t)
	w1, h1 := pathKeyOf("one")
	handPath(tracker, "one", 1, "mobile")
	failCreate(f, "10.0.0.2/32")
	if failure := putGroupsKept(t, p, withSources(grp("g", [2]byte{1, 1}, [2]byte{2, 2}), h1)); failure == "" {
		t.Fatal("the injected write failure was not reported")
	}
	failCreate(f, "")
	refused := forwardingComposition(1, [2]byte{3, 3})
	refused.ForwardingHeadends[0].Entry.TriggerPrefix = "172.16.0.1/32"
	if err := putComposition(p, refused); err == nil {
		t.Fatal("a composition out of scope was applied")
	}
	p.mu.Lock()
	held := p.pending[v1.PluginApplyKind_PLUGIN_APPLY_KIND_COMPOSITION] != nil
	p.mu.Unlock()
	if !held {
		t.Fatal("the refused composition is not held for retry")
	}
	tracker.see(w1, 2)
	p.RetryPending()
	wantOwned(t, p, f)
	if p.groups.unsure {
		t.Error("still unsure after the retry removed what the failed apply wrote")
	}
}

func TestGroupsSupersededCompositionDoesNotKeepPartialWrites(t *testing.T) {
	p, f := compositionOps(t)
	failCreate(f, "10.0.0.2/32")
	if err := putComposition(p, forwardingComposition(1, [2]byte{1, 1}, [2]byte{2, 2})); err == nil {
		t.Fatal("expected a partial write")
	}
	wantOwned(t, p, f, "10.0.0.1/32/1")
	failCreate(f, "")
	refused := forwardingComposition(2, [2]byte{3, 3})
	refused.ForwardingHeadends[0].Entry.TriggerPrefix = "172.16.0.1/32"
	if err := putComposition(p, refused); err == nil {
		t.Fatal("expected the newer composition to be refused")
	}
	p.RetryPending()
	wantOwned(t, p, f)
}

func TestGroupsCompositionClearsFailedCleanup(t *testing.T) {
	p, f := compositionOps(t)
	failCreate(f, "10.0.0.2/32")
	putGroupsKept(t, p, grp("g", [2]byte{1, 1}, [2]byte{2, 2}))
	failCreate(f, "")
	failDelete(f, "10.0.0.1/32")
	p.beginInputReplay()
	if err := completeGroups(p); err != nil {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	if err := p.Publish(); err == nil {
		t.Fatal("expected cleanup to fail")
	}
	failDelete(f, "")
	if err := putComposition(p, forwardingComposition(1, [2]byte{3, 3})); err != nil {
		t.Fatal(err)
	}
	wantOwned(t, p, f, "10.0.0.3/32/3")
	if _, _, failure := p.OutputState(); failure != "" {
		t.Errorf("after cleanup: %q", failure)
	}
}

type unreadableRemoval struct {
	*serviceFake
	fail bool
}

func (m *unreadableRemoval) GetHeadendV4OwnerIn(v uint32, prefix string) (bpf.OwnerTag, bool, error) {
	owner, held, err := m.serviceFake.GetHeadendV4OwnerIn(v, prefix)
	if m.fail && prefix == "10.0.0.1/32" && !held {
		return "", false, errors.New("owner lookup failed")
	}
	return owner, held, err
}

func unreadableAfterRemoval(t *testing.T) (*PluginOps, *unreadableRemoval) {
	t.Helper()
	p, f := compositionOps(t)
	m := &unreadableRemoval{serviceFake: f}
	r, err := headend.NewReconciler(m, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.headend = r
	if err := putGroups(p, grp("a", [2]byte{1, 1})); err != nil {
		t.Fatal(err)
	}
	m.fail = true
	failCreate(f, "10.0.0.3/32")
	if failure := putGroupsKept(t, p, grp("a", [2]byte{3, 3})); failure == "" {
		t.Fatal("expected a partial write")
	}
	wantOwned(t, p, f)
	return p, m
}

func failedRemovalLookup(t *testing.T) (*PluginOps, *serviceFake) {
	t.Helper()
	p, m := unreadableAfterRemoval(t)
	f := m.serviceFake
	m.fail = false
	failCreate(f, "")
	if err := f.CreateHeadendV4("10.0.0.1/32", groupEntry(9), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	return p, f
}

func TestGroupsRecheckBeforeSparingCleanup(t *testing.T) {
	p, f := failedRemovalLookup(t)
	p.applyMu.Lock()
	errs := p.pruneHeadendsExceptLocked(false, false)
	p.applyMu.Unlock()
	if len(errs) > 0 {
		t.Fatalf("cleanup after ownership changed: %v", errs)
	}
	wantOwned(t, p, f)
}

func TestGroupsRecheckAfterFailedOwnerLookup(t *testing.T) {
	p, f := failedRemovalLookup(t)
	putGroupsKept(t, p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2}))
	wantOwned(t, p, f, "10.0.0.2/32/2")
}

func TestGroupsUnreadableRemovalDoesNotBlockOtherFamilyCleanup(t *testing.T) {
	p, m := unreadableAfterRemoval(t)
	const prefix = "2001:db8::1/128"
	if err := m.CreateHeadendV6(prefix, groupEntry(1), p.owner); err != nil {
		t.Fatal(err)
	}
	p.applyMu.Lock()
	errs := p.pruneHeadendsExceptLocked(false, false)
	p.applyMu.Unlock()
	if len(errs) == 0 {
		t.Fatal("the v4 owner is still unreadable")
	}
	if _, found, _ := m.GetHeadendV6Owner(prefix); found {
		t.Fatal("v4 owner read failure blocked v6 cleanup")
	}
	m.fail = false
	if err := m.CreateHeadendV4("10.0.0.1/32", groupEntry(9), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	p.applyMu.Lock()
	errs = p.pruneHeadendsExceptLocked(false, false)
	p.applyMu.Unlock()
	if len(errs) > 0 {
		t.Fatalf("retry after lookup recovered: %v", errs)
	}
}
