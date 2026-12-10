package export

import (
	"errors"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// listingSidOps is fakeSidOps that can list its entries. A delete of a
// prefix in partial removes the entry and then fails, as a delete whose
// owner-row cleanup fails does; one in stuck fails and keeps it.
type listingSidOps struct {
	*fakeSidOps
	entries map[string]bool
	partial map[string]bool
	stuck   map[string]bool
}

func newListingSidOps() *listingSidOps {
	return &listingSidOps{fakeSidOps: &fakeSidOps{}, entries: map[string]bool{},
		partial: map[string]bool{}, stuck: map[string]bool{}}
}

func (f *listingSidOps) CreateSidFunctionAs(p string, entry *bpf.SidFunctionEntry, aux *bpf.SidAuxEntry, o bpf.OwnerTag, id sidhold.Identity) error {
	if err := f.fakeSidOps.CreateSidFunctionAs(p, entry, aux, o, id); err != nil {
		return err
	}
	f.entries[p] = true
	return nil
}

func (f *listingSidOps) DeleteSidFunction(p string, o bpf.OwnerTag) error {
	switch {
	case f.stuck[p]:
		return errors.New("map busy")
	case f.partial[p]:
		delete(f.entries, p)
		return errors.New("delete owner row failed")
	}
	delete(f.entries, p)
	return f.fakeSidOps.DeleteSidFunction(p, o)
}

func (f *listingSidOps) ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error) {
	out := make(map[string]*bpf.SidFunctionEntry, len(f.entries))
	for p := range f.entries {
		out[p] = &bpf.SidFunctionEntry{}
	}
	return out, nil
}

// A VRF disable whose delete failed after removing the entry releases the
// function; one whose entry is still installed keeps it.
func TestDisableVRFReleasesTheFunctionOfAPartialDelete(t *testing.T) {
	e, _, _ := newTestExporter(t)
	ops := newListingSidOps()
	e.sidOps = ops
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	ops.partial["fd00:1:1:10::/128"] = true
	ops.stuck["fd00:1:1:11::/128"] = true
	e.DisableVRF("vrf1")
	fn := uint32(0x10)
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err != nil {
		t.Errorf("function 0x10 of a removed entry is still allocated: %v", err)
	}
	fn = 0x11
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err == nil {
		t.Error("function 0x11 of an entry still installed was released")
	}
}

// A partial delete with another prefix still installed at the address
// keeps the function: that entry still decaps there.
func TestDisableVRFPartialDeleteKeepsTheFunctionOfASharedAddress(t *testing.T) {
	e, _, _ := newTestExporter(t)
	ops := newListingSidOps()
	e.sidOps = ops
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	ops.entries["fd00:1:1:10::/64"] = true
	ops.partial["fd00:1:1:10::/128"] = true
	e.DisableVRF("vrf1")
	fn := uint32(0x10)
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err == nil {
		t.Error("function 0x10 released while another entry is installed at its address")
	}
}

// The same for a bridge domain's End.DT2U / End.DT2M SIDs.
func TestDisableBDReleasesTheFunctionOfAPartialDelete(t *testing.T) {
	e, _, _ := newTestEVPNExporter(t)
	ops := newListingSidOps()
	e.sidOps = ops
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	ops.partial["fd00:1:1:10::/128"] = true
	ops.stuck["fd00:1:1:11::/128"] = true
	e.DisableBD(100)
	fn := uint32(0x10)
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err != nil {
		t.Errorf("function 0x10 of a removed entry is still allocated: %v", err)
	}
	fn = 0x11
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err == nil {
		t.Error("function 0x11 of an entry still installed was released")
	}
}

// An EnableBD rollback whose delete failed after removing the entry is not
// reported as a stranded SID.
func TestEnableBDRollbackPartialDeleteIsNotStranded(t *testing.T) {
	e, _, _ := newTestEVPNExporter(t)
	ops := newListingSidOps()
	ops.failOnCall = 2 // the DT2M install fails
	ops.partial["fd00:1:1:10::/128"] = true
	e.sidOps = ops
	err := e.EnableBD(evpnTestBinding(), 100, 10)
	if err == nil {
		t.Fatal("EnableBD should fail when the DT2M install fails")
	}
	if strings.Contains(err.Error(), "stranded") {
		t.Errorf("rollback that removed the entry reported as stranded: %v", err)
	}
	fn := uint32(0x10)
	if _, _, err := e.locators.AllocateSID("LOC1", &fn); err != nil {
		t.Errorf("function 0x10 of the rolled-back SID is still allocated: %v", err)
	}
}

// The daemon's SidOps can list the map, so removedDespiteError looks.
var _ interface {
	ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error)
} = (*bpf.MapOperations)(nil)
