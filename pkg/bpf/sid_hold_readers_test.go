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
