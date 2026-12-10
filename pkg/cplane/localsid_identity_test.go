package cplane

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// A plugin's local SID is installed for the plugin, the name it was declared
// under and the VRF it may decapsulate into, so two declarations differing in
// any of these are told apart.
func TestLocalSIDInstallsForItsDeclaration(t *testing.T) {
	alloc := &fakeAllocator{}
	sids := newFakeSIDOps()
	grants := newFakeGrantOps()
	sids.grants = grants
	resolve := func(string) (uint32, error) { return 42, nil }
	set := NewLocalSIDSet(alloc, sids, grants, resolve)
	owner := bpf.OwnerTag("plugin:demo")

	out, _, err := set.Apply(owner, []LocalSID{
		{Name: "a", Locator: "main", Slot: 32},
		{Name: "b", Locator: "main", Slot: 32, DecapVRF: "vrf-cust"},
	}, -1)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	want := map[string]sidhold.Identity{
		"a": sidhold.Plugin("plugin:demo", "a", ""),
		"b": sidhold.Plugin("plugin:demo", "b", "vrf-cust"),
	}
	if len(out) != len(want) {
		t.Fatalf("allocated %d SIDs, want %d", len(out), len(want))
	}
	for _, got := range out {
		prefix := got.SID.String() + "/128"
		sids.mu.Lock()
		id := sids.ids[prefix]
		sids.mu.Unlock()
		if id != want[got.Name] {
			t.Errorf("SID %q at %s installed for %q, want %q", got.Name, prefix, id, want[got.Name])
		}
	}
}
