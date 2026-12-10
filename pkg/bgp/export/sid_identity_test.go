package export

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/sidhold"
)

// Each service SID is installed for its VRF object and behavior, so the
// address of one VRF's SID can be told from another VRF's, including a VRF
// made again under the same name.
func TestServiceSIDsInstallForTheirVRF(t *testing.T) {
	e, _, sid := newTestExporter(t)
	vrfs := e.vrfBindings.VRF()
	e.SetVRFIDs(vrfs)
	v, err := vrfs.Ensure("vrf1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	ref := sidhold.VRFRef{Name: "vrf1", ID: v.ID}
	assertCreatedIdentities(t, sid.created, map[uint8]sidhold.Identity{
		endpointActionDT4: sidhold.VRF(ref, endpointActionDT4),
		endpointActionDT6: sidhold.VRF(ref, endpointActionDT6),
	})

	// Unbinding keeps the VRF object; binding again installs for the same one.
	e.DisableVRF("vrf1")
	sid.created = nil
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF again: %v", err)
	}
	assertCreatedIdentities(t, sid.created, map[uint8]sidhold.Identity{
		endpointActionDT4: sidhold.VRF(ref, endpointActionDT4),
		endpointActionDT6: sidhold.VRF(ref, endpointActionDT6),
	})

	// A VRF deleted and made again under the same name is another VRF.
	e.DisableVRF("vrf1")
	vrfs.Delete("vrf1")
	again, err := vrfs.Ensure("vrf1")
	if err != nil {
		t.Fatal(err)
	}
	if again.ID == v.ID {
		t.Fatalf("the VRF made again kept vrf_id %d", v.ID)
	}
	sid.created = nil
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF for the new VRF: %v", err)
	}
	ref = sidhold.VRFRef{Name: "vrf1", ID: again.ID}
	assertCreatedIdentities(t, sid.created, map[uint8]sidhold.Identity{
		endpointActionDT4: sidhold.VRF(ref, endpointActionDT4),
		endpointActionDT6: sidhold.VRF(ref, endpointActionDT6),
	})
}

// A service SID for a VRF that has no VRF object is not installed: its
// identity could not tell that VRF from a later one of the same name.
func TestServiceSIDNeedsAVRFObject(t *testing.T) {
	e, _, sid := newTestExporter(t)
	e.SetVRFIDs(e.vrfBindings.VRF())
	if _, err := e.EnableVRF(testBinding()); err == nil {
		t.Fatal("EnableVRF for a VRF with no object succeeded")
	}
	if len(sid.created) != 0 {
		t.Fatalf("installed %+v", sid.created)
	}
}

// Each EVPN SID is installed for its VRF, bridge domain and behavior.
func TestL2SIDsInstallForTheirBridgeDomain(t *testing.T) {
	e, _, sid := newTestEVPNExporter(t)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	ref := sidhold.VRFRef{Name: "evi100", ID: 7}
	want := map[uint8]sidhold.Identity{
		endpointActionDT2U: sidhold.EVPN(ref, 100, endpointActionDT2U),
		endpointActionDT2M: sidhold.EVPN(ref, 100, endpointActionDT2M),
	}
	assertCreatedIdentities(t, sid.created, want)
}

func assertCreatedIdentities(t *testing.T, created []sidCreate, want map[uint8]sidhold.Identity) {
	t.Helper()
	if len(created) != len(want) {
		t.Fatalf("installed %d SIDs, want %d: %+v", len(created), len(want), created)
	}
	for _, c := range created {
		if c.id != want[c.action] {
			t.Errorf("SID %s (action %d) installed for %q, want %q", c.prefix, c.action, c.id, want[c.action])
		}
	}
}

// testVRFIDs gives each VRF name the id it maps to, and 7 to any other.
type testVRFIDs map[string]uint32

func (v testVRFIDs) LookupID(name string) (uint32, error) {
	if id, ok := v[name]; ok {
		return id, nil
	}
	return 7, nil
}
