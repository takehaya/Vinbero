package export

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/sidhold"
)

// Each service SID is installed for its VRF object and behavior, so the
// address of one VRF's SID can be told from another VRF's, including a VRF
// made again under the same name (another vrf_id).
func TestServiceSIDsInstallForTheirVRF(t *testing.T) {
	for _, id := range []uint32{3, 9} {
		e, _, sid := newTestExporter(t)
		b := testBinding()
		b.VRFID = id
		if _, err := e.EnableVRF(b); err != nil {
			t.Fatalf("EnableVRF: %v", err)
		}
		ref := sidhold.VRFRef{Name: "vrf1", ID: id}
		assertCreatedIdentities(t, sid.created, map[uint8]sidhold.Identity{
			endpointActionDT4: sidhold.VRF(ref, endpointActionDT4),
			endpointActionDT6: sidhold.VRF(ref, endpointActionDT6),
		})
	}
}

// A binding that names no VRF object (a named VRF with vrf_id 0) gets no
// SID: its identity could not tell that VRF from a later one of the same
// name.
func TestServiceSIDNeedsAVRFObject(t *testing.T) {
	e, _, sid := newTestExporter(t)
	b := testBinding()
	b.VRFID = 0
	if _, err := e.EnableVRF(b); err == nil {
		t.Fatal("EnableVRF of a binding with no VRF object succeeded")
	}
	if len(sid.created) != 0 {
		t.Fatalf("installed %+v", sid.created)
	}
}

// Each EVPN SID is installed for its VRF object, bridge domain and behavior;
// a binding with no VRF object changes nothing.
func TestL2SIDsInstallForTheirBridgeDomain(t *testing.T) {
	e, _, sid := newTestEVPNExporter(t)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	ref := sidhold.VRFRef{Name: "evi100", ID: 3}
	assertCreatedIdentities(t, sid.created, map[uint8]sidhold.Identity{
		endpointActionDT2U: sidhold.EVPN(ref, 100, endpointActionDT2U),
		endpointActionDT2M: sidhold.EVPN(ref, 100, endpointActionDT2M),
	})
	b := evpnTestBinding()
	b.VRFID = 0
	b.DefaultLocator = "other"
	if err := e.EnableBD(b, 100, 10); err == nil {
		t.Fatal("EnableBD of a binding with no VRF object succeeded")
	}
	if len(sid.deleted) != 0 || len(sid.created) != 2 {
		t.Fatalf("a refused enable changed SIDs: created %d, deleted %v", len(sid.created), sid.deleted)
	}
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
