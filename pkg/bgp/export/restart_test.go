package export

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// inventorySidOps is fakeSidOps with the sid_function_map an earlier run
// left: each SID's entry, owner and aux.
type inventorySidOps struct {
	*fakeSidOps
	entries map[string]*bpf.SidFunctionEntry
	owners  map[string]bpf.OwnerTag
	aux     map[uint32]*bpf.SidAuxEntry
}

func (f *inventorySidOps) ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error) {
	return f.entries, nil
}

func (f *inventorySidOps) GetSidFunctionOwner(p string) (bpf.OwnerTag, bool, error) {
	o, ok := f.owners[p]
	return o, ok, nil
}

func (f *inventorySidOps) GetSidAux(i uint32) (*bpf.SidAuxEntry, error) {
	a, ok := f.aux[i]
	if !ok {
		return nil, errors.New("no aux")
	}
	return a, nil
}

func (f *inventorySidOps) add(sid string, action uint8, ifindex uint32, owner bpf.OwnerTag) {
	idx := uint32(len(f.aux) + 1)
	f.entries[sid] = &bpf.SidFunctionEntry{Action: action, AuxIndex: uint16(idx)}
	f.owners[sid] = owner
	f.aux[idx] = bpf.NewSidAuxL3Vrf(ifindex)
}

// earlierRunSIDs replaces the exporter's SID ops with an inventory holding
// what an earlier run left in LOC1 (fd00:1:1::/48, functions from 0x10):
// the vrf1 (ifindex 10) End.DT4 and End.DT6, the End.DT4 of a VRF that is
// gone (ifindex 99), an operator's End.DT4 and an End.DT2U of the EVPN
// exporter.
func earlierRunSIDs(e *Exporter, base *fakeSidOps) *inventorySidOps {
	inv := &inventorySidOps{fakeSidOps: base, entries: map[string]*bpf.SidFunctionEntry{},
		owners: map[string]bpf.OwnerTag{}, aux: map[uint32]*bpf.SidAuxEntry{}}
	inv.add("fd00:1:1:10::/128", endpointActionDT4, 10, bpf.OwnerBuiltin)
	inv.add("fd00:1:1:11::/128", endpointActionDT6, 10, bpf.OwnerBuiltin)
	inv.add("fd00:1:1:12::/128", endpointActionDT4, 99, bpf.OwnerBuiltin)
	inv.add("fd00:1:1:13::/128", endpointActionDT4, 10, bpf.OwnerRPC)
	inv.add("fd00:1:1:14::/128", 17 /* End.DT2U */, 0, bpf.OwnerBuiltin)
	e.sidOps = inv
	return inv
}

// A graceful restart hands each VRF the SIDs the earlier run installed for
// it, mints nothing, keeps the earlier SIDs from being allocated to anything
// else meanwhile, and the sweep removes the one no VRF took.
func TestRetainEarlierRunAdoptsServiceSIDs(t *testing.T) {
	e, adv, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	if n := e.RetainEarlierRun(); n != 3 {
		t.Fatalf("RetainEarlierRun kept %d SIDs, want 3", n)
	}
	// Auto allocation starts at 0x10: the reservation must keep the earlier
	// run's functions away from anyone else.
	other, _, err := e.locators.AllocateSID("LOC1", nil)
	if err != nil {
		t.Fatalf("AllocateSID: %v", err)
	}
	if b := other.As16(); b[6] == 0 && b[7] >= 0x10 && b[7] <= 0x12 {
		t.Fatalf("allocation got an earlier run's SID %s", other)
	}

	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if len(inv.created) != 0 {
		t.Errorf("EnableVRF minted %v, want the earlier SIDs taken back", inv.created)
	}
	e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
	e.OnRoute(testTable, netip.MustParsePrefix("2001:db8::/64"), true)
	sids := []string{}
	for _, r := range adv.advertised {
		sids = append(sids, r.SRv6SID)
	}
	slices.Sort(sids)
	if !slices.Equal(sids, []string{"fd00:1:1:10::", "fd00:1:1:11::"}) {
		t.Errorf("advertised SIDs %v, want the earlier run's fd00:1:1:10:: and fd00:1:1:11::", sids)
	}

	if n := e.SweepRetainedSIDs(); n != 1 {
		t.Fatalf("SweepRetainedSIDs removed %d, want 1", n)
	}
	if !slices.Equal(inv.deleted, []string{"fd00:1:1:12::/128"}) {
		t.Errorf("deleted %v, want only the gone VRF's SID", inv.deleted)
	}
	fn := uint32(0x12)
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err != nil {
		t.Errorf("the swept SID's function was not released: %v", err)
	}
	if n := e.SweepRetainedSIDs(); n != 0 {
		t.Errorf("second sweep removed %d", n)
	}
}

// Without RetainEarlierRun the exporter mints its SIDs, as it always has.
func TestEnableVRFWithoutRetainMints(t *testing.T) {
	e, _, base := newTestExporter(t)
	inv := earlierRunSIDs(e, base)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	if len(inv.created) != 2 {
		t.Errorf("EnableVRF installed %v, want two new SIDs", inv.created)
	}
}

// Detach leaves the routes and SIDs in place; Stop withdraws and removes
// them, as before.
func TestDetachKeepsRoutesAndSIDs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		stop     func(*Exporter)
		withdraw bool
	}{
		{"detach", (*Exporter).Detach, false},
		{"stop", (*Exporter).Stop, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, adv, sid := newTestExporter(t)
			if _, err := e.EnableVRF(testBinding()); err != nil {
				t.Fatalf("EnableVRF: %v", err)
			}
			e.OnRoute(testTable, netip.MustParsePrefix("10.0.0.0/24"), true)
			tc.stop(e)
			if got := len(adv.withdrawn) > 0; got != tc.withdraw {
				t.Errorf("withdrawn %v, want withdraw=%v", adv.withdrawn, tc.withdraw)
			}
			if got := len(sid.deleted) > 0; got != tc.withdraw {
				t.Errorf("SIDs deleted %v, want deletion=%v", sid.deleted, tc.withdraw)
			}
		})
	}
}
