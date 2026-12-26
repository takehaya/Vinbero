package server

import (
	"net/netip"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
)

type countedSIDIndex struct {
	*bpf.MapOperations
	lookups int
}

func (c *countedSIDIndex) SIDAtAddress(sid netip.Addr) (bool, bool, bool, error) {
	c.lookups++
	return c.MapOperations.SIDAtAddress(sid)
}

func (c *countedSIDIndex) BusySIDCount(p netip.Prefix, width int, checkHolds bool) (uint64, error) {
	c.lookups++
	return c.MapOperations.BusySIDCount(p, width, checkHolds)
}

func TestSidRules_FragmentedPool(t *testing.T) {
	idx := &countedSIDIndex{MapOperations: sidRuleMapOps(t)}
	idx.SetSidHoldTime(time.Hour)
	m := classicLocatorManager(t)
	loc, _ := m.Get("loc1")
	for fn := uint32(16); fn < 528; fn++ {
		if fn%2 == 0 {
			if _, _, err := m.AllocateSID(loc.Name, &fn); err != nil {
				t.Fatal(err)
			}
			continue
		}
		addr, _ := loc.BuildSID(fn)
		p := addr.String() + "/128"
		if err := idx.CreateSidFunction(p, &bpf.SidFunctionEntry{Action: 1}, nil, bpf.OwnerRPC); err != nil {
			t.Fatal(err)
		}
		if fn%4 == 1 {
			if err := idx.DeleteSidFunction(p, bpf.OwnerRPC); err != nil {
				t.Fatal(err)
			}
		}
	}
	m.SetSIDIndex(idx)
	_, got, err := m.AllocateSID(loc.Name, nil)
	t.Logf("%d probes", idx.lookups)
	if err != nil || got.Function != 528 || idx.lookups > 100 {
		t.Fatalf("allocation %v, %v after %d probes", got, err, idx.lookups)
	}
}
