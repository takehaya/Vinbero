package cplane

import (
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// A replay that swaps every group of a plugin at its quota for new ones,
// one of them refused for its own reason (another owner's key), applies
// the removals before the additions: the additions that fit go in with
// the removals, instead of all of them being refused against the old
// entries and nothing being left until the retry.
func TestGroupsSwapAtTheQuotaRemovesBeforeItAdds(t *testing.T) {
	p, f := compositionOps(t)
	p.quotas.MaxHeadendEntries = 3
	if err := putGroups(p, grp("a", [2]byte{1, 1}), grp("b", [2]byte{2, 2}), grp("c", [2]byte{3, 3})); err != nil {
		t.Fatal(err)
	}
	if err := f.CreateHeadendV4("10.0.0.9/32", groupEntry(9), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	p.beginInputReplay()
	if err := completeGroups(p, grp("d", [2]byte{4, 4}), grp("e", [2]byte{5, 5}), grp("x", [2]byte{9, 9})); err != nil && !strings.Contains(err.Error(), `group "x"`) {
		t.Fatal(err)
	}
	if err := p.finishInputReplay(); err != nil {
		t.Fatal(err)
	}
	// Publish reports what it could not apply: here group x alone.
	err := p.Publish()
	if err == nil || !strings.Contains(err.Error(), `group "x"`) || strings.Contains(err.Error(), `group "d"`) || strings.Contains(err.Error(), `group "e"`) {
		t.Errorf("publish = %v, want only group x refused", err)
	}
	wantOwned(t, p, f, "10.0.0.4/32/4", "10.0.0.5/32/5")
	if _, _, failure := p.OutputState(); !strings.Contains(failure, `group "x"`) || strings.Contains(failure, `group "d"`) || strings.Contains(failure, `group "e"`) {
		t.Errorf("failure = %q, want only group x refused", failure)
	}
}

// The order counts what a set changes in what the plugin holds: entries a
// set takes from a group outside it (a restored group it takes over) add
// nothing, and those its groups stop naming are freed. A group that moves
// onto held entries and frees its own goes before a group that adds one.
func TestGroupsApartOrderCountsTakenEntriesAsHeld(t *testing.T) {
	p, _ := compositionOps(t)
	if err := putGroups(p, grp("g", [2]byte{1, 1}, [2]byte{2, 2}), grp("r1", [2]byte{3, 3}), grp("r2", [2]byte{4, 4}), grp("r3", [2]byte{5, 5})); err != nil {
		t.Fatal(err)
	}
	add, err := p.normalizeGroup(grp("a", [2]byte{9, 9}))
	if err != nil {
		t.Fatal(err)
	}
	move, err := p.normalizeGroup(grp("g", [2]byte{3, 3}, [2]byte{4, 4}, [2]byte{5, 5}))
	if err != nil {
		t.Fatal(err)
	}
	sets := [][]groupDeclared{{add}, {move}}
	p.shrinkingFirst(sets)
	if sets[0][0].key != "g" || sets[1][0].key != "a" {
		t.Errorf("order = %q, %q; want g (frees two) before a (adds one)", sets[0][0].key, sets[1][0].key)
	}
}
