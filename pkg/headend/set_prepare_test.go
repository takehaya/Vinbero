package headend

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/ownership"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// prepareHeldSpy records the families prepareFamilySets asks about and
// answers with its counts map, or fails every call with err.
type prepareHeldSpy struct {
	calls  []Family
	counts map[Family]int
	err    error
}

func (h *prepareHeldSpy) held(af Family) (int, error) {
	h.calls = append(h.calls, af)
	if h.err != nil {
		return 0, h.err
	}
	return h.counts[af], nil
}

func TestPrepareFamilySetsRejectsInvalidFamily(t *testing.T) {
	h := &prepareHeldSpy{}
	sets := []familySet{{
		af:      Family(9),
		desired: []Desired{{TriggerPrefix: "10.0.0.0/24", Entry: entry(1)}},
	}}
	err := prepareFamilySets(newGlobalMaps(), sets, 100, h.held)
	if err == nil || err.Error() != "invalid headend family 9" {
		t.Fatalf("err = %v, want invalid headend family 9", err)
	}
	if sets[0].byID != nil || len(sets[0].keys) != 0 {
		t.Fatalf("invalid family filled the set: byID %v keys %v", sets[0].byID, sets[0].keys)
	}
	if len(h.calls) != 0 {
		t.Fatalf("held called for an invalid family: %v", h.calls)
	}
}

func TestPrepareFamilySetsRejectsNilEntry(t *testing.T) {
	sets := []familySet{{
		af:      AFv4,
		desired: []Desired{{TriggerPrefix: "10.0.0.5/24"}},
	}}
	err := prepareFamilySets(newGlobalMaps(), sets, -1, nil)
	want := `apply headend_v4 set: nil entry for "10.0.0.5/24"`
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if sets[0].byID == nil || len(sets[0].byID) != 0 || len(sets[0].keys) != 0 {
		t.Fatalf("nil entry left byID %v keys %v, want empty", sets[0].byID, sets[0].keys)
	}
}

// The prefix is canonicalized before the entry is checked, so a bad prefix
// is reported even when the entry is also nil.
func TestPrepareFamilySetsChecksPrefixBeforeEntry(t *testing.T) {
	sets := []familySet{{
		af:      AFv6,
		desired: []Desired{{TriggerPrefix: "10.0.0.0/24"}},
	}}
	err := prepareFamilySets(newGlobalMaps(), sets, -1, nil)
	want := `headend_v6 prefix "10.0.0.0/24": address family mismatch`
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
}

func TestPrepareFamilySetsCountsUndeclaredFamilies(t *testing.T) {
	cases := []struct {
		name string
		sets []familySet
		want []Family
	}{
		{"none declared", nil, []Family{AFv4, AFv6}},
		{"v4 only", []familySet{{af: AFv4}}, []Family{AFv6}},
		{"v6 only", []familySet{{af: AFv6}}, []Family{AFv4}},
		{"both declared", []familySet{{af: AFv4}, {af: AFv6}}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &prepareHeldSpy{counts: map[Family]int{AFv4: 3, AFv6: 4}}
			if err := prepareFamilySets(newGlobalMaps(), tc.sets, 100, h.held); err != nil {
				t.Fatalf("err = %v", err)
			}
			if !slices.Equal(h.calls, tc.want) {
				t.Fatalf("held calls = %v, want %v", h.calls, tc.want)
			}
		})
	}
}

func TestPrepareFamilySetsSkipsHeldForNegativeQuota(t *testing.T) {
	sets := []familySet{{
		af:      AFv4,
		desired: []Desired{{TriggerPrefix: "10.0.0.0/24", Entry: entry(1)}},
	}}
	// A nil held panics if called; the set is still prepared.
	if err := prepareFamilySets(newGlobalMaps(), sets, -1, nil); err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(sets[0].byID) != 1 {
		t.Fatalf("byID has %d entries, want 1", len(sets[0].byID))
	}
}

func TestPrepareFamilySetsReturnsHeldErrorUnwrapped(t *testing.T) {
	sentinel := errors.New("held scan failed")
	h := &prepareHeldSpy{err: sentinel}
	err := prepareFamilySets(newGlobalMaps(), nil, 100, h.held)
	if err != sentinel {
		t.Fatalf("err = %v, want the sentinel unchanged", err)
	}
	if !slices.Equal(h.calls, []Family{AFv4}) {
		t.Fatalf("held calls = %v, want [AFv4]", h.calls)
	}
}

func TestPrepareFamilySetsCountsRetainedAndDeclaredKeys(t *testing.T) {
	retained := ID{VRF: vrf.GlobalVRFID, Prefix: "192.0.2.0/24"}
	newSets := func() []familySet {
		return []familySet{{
			af:      AFv4,
			keys:    []ID{retained},
			desired: []Desired{{TriggerPrefix: "10.0.0.0/24", Entry: entry(1)}},
		}}
	}
	h := &prepareHeldSpy{counts: map[Family]int{AFv6: 1}}

	sets := newSets()
	if err := prepareFamilySets(newGlobalMaps(), sets, 3, h.held); err != nil {
		t.Fatalf("err = %v at the exact quota", err)
	}
	wantKeys := []ID{retained, {VRF: vrf.GlobalVRFID, Prefix: "10.0.0.0/24"}}
	if !slices.Equal(sets[0].keys, wantKeys) {
		t.Fatalf("keys = %v, want the retained key followed by the declared one", sets[0].keys)
	}
	if _, ok := sets[0].byID[retained]; ok || len(sets[0].byID) != 1 {
		t.Fatalf("byID = %v, want only the declared key", sets[0].byID)
	}

	sets = newSets()
	err := prepareFamilySets(newGlobalMaps(), sets, 2, h.held)
	var quotaErr *ownership.QuotaError
	if !errors.As(err, &quotaErr) {
		t.Fatalf("err = %v, want *ownership.QuotaError", err)
	}
	if quotaErr.What != "headend entries" || quotaErr.Declared != 3 || quotaErr.Quota != 2 {
		t.Fatalf("quota error = %+v, want headend entries: 3 declared, quota 2", quotaErr)
	}
}

// A failure leaves the sets already processed and the part of the failing
// set processed so far in place.
func TestPrepareFamilySetsKeepsPartialStateOnError(t *testing.T) {
	sets := []familySet{
		{af: AFv4, desired: []Desired{{TriggerPrefix: "10.0.0.0/24", Entry: entry(1)}}},
		{af: AFv6, desired: []Desired{
			{TriggerPrefix: "2001:db8::/32", Entry: entry(2)},
			{TriggerPrefix: "nope", Entry: entry(3)},
		}},
	}
	err := prepareFamilySets(newGlobalMaps(), sets, -1, nil)
	if err == nil || !strings.HasPrefix(err.Error(), `headend_v6 prefix "nope": `) {
		t.Fatalf("err = %v, want the v6 prefix error", err)
	}
	v4Key := ID{VRF: vrf.GlobalVRFID, Prefix: "10.0.0.0/24"}
	if _, ok := sets[0].byID[v4Key]; !ok || !slices.Equal(sets[0].keys, []ID{v4Key}) {
		t.Fatalf("processed set lost: byID %v keys %v", sets[0].byID, sets[0].keys)
	}
	v6Key := ID{VRF: vrf.GlobalVRFID, Prefix: "2001:db8::/32"}
	if _, ok := sets[1].byID[v6Key]; !ok || !slices.Equal(sets[1].keys, []ID{v6Key}) {
		t.Fatalf("partial set lost: byID %v keys %v", sets[1].byID, sets[1].keys)
	}
}
