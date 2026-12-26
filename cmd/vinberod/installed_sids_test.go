package main

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

type leftoverSIDOps struct {
	owners  map[string]bpf.OwnerTag
	deleted []string
	// failDeletes fails that many deletes before the next one succeeds.
	failDeletes int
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
	if f.failDeletes > 0 {
		f.failDeletes--
		return errors.New("injected delete failure")
	}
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
		installed, retry := markInstalledSIDs(ops, locs, true, gr, zap.NewNop())
		if retry != nil {
			t.Fatalf("graceful restart %v: a retrier with nothing pending", gr)
		}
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

// An earlier run's exporter SID that no registered locator has as its own is
// removed at start only with BGP on and graceful restart off. Under graceful
// restart RetainSIDs' sweep decides on it, and a start without BGP registers
// none of the config's locators, so the SID may well be one of theirs.
func TestMarkInstalledSIDsSweepsAnUnboundSIDOnlyWithBGPAndWithoutGracefulRestart(t *testing.T) {
	for _, tc := range []struct {
		bgp, gr bool
		swept   bool
	}{
		{bgp: true, gr: false, swept: true},
		{bgp: true, gr: true, swept: false},
		{bgp: false, gr: false, swept: false},
	} {
		ops := &leftoverSIDOps{owners: map[string]bpf.OwnerTag{"fd00:9::/128": bpf.OwnerBuiltin}}
		installed, _ := markInstalledSIDs(ops, locator.NewManager(), tc.bgp, tc.gr, zap.NewNop())
		if got := len(ops.deleted) == 1; got != tc.swept {
			t.Fatalf("bgp %v, graceful restart %v: deleted %v, want swept %v", tc.bgp, tc.gr, ops.deleted, tc.swept)
		}
		if tc.gr && (installed.SweepStale() != 0 || len(ops.deleted) != 0) {
			t.Fatalf("the restart sweep of the installed SIDs removed %v, which RetainSIDs decides on", ops.deleted)
		}
	}
}

// Without graceful restart, an earlier run's exporter SID whose delete fails
// at start is tried again until it is removed; it would otherwise decap into
// the device it was made for until the next start.
func TestMarkInstalledSIDsRetriesAFailedSweepWithoutGracefulRestart(t *testing.T) {
	ops := &leftoverSIDOps{owners: map[string]bpf.OwnerTag{"fd00:9::/128": bpf.OwnerBuiltin}, failDeletes: 1}
	installed, retry := markInstalledSIDs(ops, locator.NewManager(), true, false, zap.NewNop())
	if retry == nil {
		t.Fatal("a SID the start could not remove has no retrier")
	}
	defer retry.Stop()
	if installed.Pending() != 1 {
		t.Fatalf("pending %d after the failed start sweep, want 1", installed.Pending())
	}
	deadline := time.Now().Add(10 * time.Second)
	for installed.Pending() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the SID the start could not remove was never removed")
		}
		time.Sleep(50 * time.Millisecond)
	}
	retry.Stop() // waits for the retry, so ops is read after it
	if len(ops.deleted) != 1 || ops.deleted[0] != "fd00:9::/128" {
		t.Fatalf("deleted %v", ops.deleted)
	}
}

func (f *leftoverSIDOps) SIDAtAddress(sid netip.Addr) (bool, bool, bool, error) {
	for prefix := range f.owners {
		if p, err := netip.ParsePrefix(prefix); err == nil && p.Masked().Addr() == sid {
			return true, false, false, nil
		}
	}
	return false, false, false, nil
}
