package main

import (
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

type leftoverSIDOps struct {
	owners  map[string]bpf.OwnerTag
	deleted []string
}

func (f *leftoverSIDOps) ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error) {
	out := map[string]*bpf.SidFunctionEntry{}
	for p := range f.owners {
		out[p] = &bpf.SidFunctionEntry{}
	}
	return out, nil
}

func (f *leftoverSIDOps) GetSidFunctionOwner(p string) (bpf.OwnerTag, bool, error) {
	o, ok := f.owners[p]
	return o, ok, nil
}

func (f *leftoverSIDOps) DeleteSidFunction(p string, _ bpf.OwnerTag) error {
	f.deleted = append(f.deleted, p)
	delete(f.owners, p)
	return nil
}

// Rows 8 and 9 of R1's failure table at the start wiring: without graceful
// restart an earlier run's exporter SID is removed and its function freed at
// start; with it, the SID stays installed and its function in use until the
// restart sweep.
func TestMarkInstalledSIDsSweepTiming(t *testing.T) {
	for _, gr := range []bool{false, true} {
		locs := locator.NewManager()
		if err := locs.Add(&locator.Locator{
			Name: "LOC1", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
			BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
			Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
		}); err != nil {
			t.Fatal(err)
		}
		ops := &leftoverSIDOps{owners: map[string]bpf.OwnerTag{"fd00:1:1:10::/128": bpf.OwnerBuiltin}}
		installed := markInstalledSIDs(ops, locs, gr, zap.NewNop())
		fn := uint32(0x10)
		_, _, err := locs.AllocateSID("LOC1", &fn)
		if gr != (err != nil) || gr == (len(ops.deleted) == 1) {
			t.Fatalf("graceful restart %v: deleted %v, function free %v", gr, ops.deleted, err == nil)
		}
		if gr && (installed.SweepStale() != 1 || len(ops.deleted) != 1) {
			t.Fatalf("the restart sweep did not remove the earlier run's SID: %v", ops.deleted)
		}
	}
}
