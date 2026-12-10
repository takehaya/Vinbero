package bpf

import (
	"errors"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/takehaya/vinbero/pkg/sidhold"
)

// R18: the SID readers do not show a held address as a SID. The list
// leaves it out, a lookup whose longest match is the held key finds no SID
// even under a covering live SID (the data plane drops there), and
// ListSidHolds still shows it.
func TestSidHold_ReadersSkipHeldKeys(t *testing.T) {
	m := holdOps(t, time.Minute, 0)
	const covering, held, beside = "fd00:7::/64", "fd00:7::1/128", "fd00:7::2/128"
	id := sidhold.Operator("aa")
	mustCreateAs(t, m, covering, OwnerRPC, id)
	mustCreateAs(t, m, held, OwnerRPC, id)
	if err := m.DeleteSidFunction(held, OwnerRPC); err != nil {
		t.Fatal(err)
	}

	entries, err := m.ListSidFunctions()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := entries[held]; ok || len(entries) != 1 || entries[covering] == nil {
		t.Errorf("ListSidFunctions = %v, want the covering SID only", entries)
	}
	if e, err := m.GetSidFunction(held); !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("GetSidFunction(%s) = %+v, %v; want no SID (ErrKeyNotExist)", held, e, err)
	}
	if e, err := m.GetSidFunction(beside); err != nil || e.Action != actionEnd {
		t.Errorf("GetSidFunction(%s) = %+v, %v; want the covering SID", beside, e, err)
	}
	if holds, err := m.ListSidHolds(); err != nil || len(holds) != 1 || holds[0].Prefix != held {
		t.Errorf("ListSidHolds = %+v, %v; want %s", holds, err, held)
	}
}

// R10 on a timer: EndExpiredSidHolds ends only the holds whose time has
// passed, and each ended key is gone from the map with its identity row.
func TestSidHold_SweepEndsExpiredHolds(t *testing.T) {
	m := holdOps(t, time.Minute, 0)
	now := holdNow
	m.sidClock = func() time.Time { return now }
	id := sidhold.Operator("aa")
	const first, second = "fd00:8::1/128", "fd00:8::2/128"
	mustCreateAs(t, m, first, OwnerRPC, id)
	mustCreateAs(t, m, second, OwnerRPC, id)
	if err := m.DeleteSidFunction(first, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	now = now.Add(30 * time.Second)
	if err := m.DeleteSidFunction(second, OwnerRPC); err != nil {
		t.Fatal(err)
	}

	sweep := func(at time.Duration, wantEnded int, wantLeft ...string) {
		t.Helper()
		now = holdNow.Add(at)
		n, err := m.EndExpiredSidHolds()
		if err != nil || n != wantEnded {
			t.Fatalf("sweep at %v: ended %d, %v; want %d", at, n, err, wantEnded)
		}
		holds, err := m.ListSidHolds()
		if err != nil {
			t.Fatal(err)
		}
		var left []string
		for _, h := range holds {
			left = append(left, h.Prefix)
		}
		if len(left) != len(wantLeft) || (len(left) == 1 && left[0] != wantLeft[0]) {
			t.Fatalf("sweep at %v: held %v, want %v", at, left, wantLeft)
		}
	}
	sweep(59*time.Second, 0, first, second)
	sweep(time.Minute, 1, second)
	if _, exists, err := m.exactSidFunctionEntry(mustKey(t, first)); err != nil || exists {
		t.Errorf("%s after its hold: exists %v, %v", first, exists, err)
	}
	if row, ok, _ := m.sidIdentRow(mustKey(t, first)); ok {
		t.Errorf("%s keeps its identity row %+v", first, row)
	}
	sweep(90*time.Second, 1)
}

// S2's retry: an identity-row delete that fails leaves the hold known, so
// the next sweep ends it; the entry is already gone after the first.
func TestSidHold_SweepRetriesAFailedRowDelete(t *testing.T) {
	m := holdOps(t, time.Minute, 0)
	now := holdNow
	m.sidClock = func() time.Time { return now }
	const prefix = "fd00:9::1/128"
	mustCreateAs(t, m, prefix, OwnerRPC, sidhold.Operator("aa"))
	if err := m.DeleteSidFunction(prefix, OwnerRPC); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	m.identDeleteFault = func() error { return errors.New("injected identity-row delete failure") }
	if n, err := m.EndExpiredSidHolds(); err == nil || n != 0 {
		t.Fatalf("first sweep: ended %d, %v; want the injected failure", n, err)
	}
	m.identDeleteFault = nil
	if n, err := m.EndExpiredSidHolds(); err != nil || n != 1 {
		t.Fatalf("second sweep: ended %d, %v; want 1", n, err)
	}
	if _, ok, _ := m.sidIdentRow(mustKey(t, prefix)); ok {
		t.Errorf("the identity row of %s is still there", prefix)
	}
}
