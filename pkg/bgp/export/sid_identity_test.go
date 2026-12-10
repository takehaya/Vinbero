package export

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/sidhold"
)

// Each service SID is installed for its VRF object and behavior, so the
// address of one VRF's SID can be told from another VRF's, including a VRF
// made again under the same name (another vrf_id); a VRF whose id is not on
// disk, or a binding naming no object, installs as Unknown.
func TestServiceSIDsInstallForTheirVRF(t *testing.T) {
	for _, tc := range []struct {
		id    uint32
		saved bool
		want  func(action uint8) sidhold.Identity
	}{
		{3, true, func(a uint8) sidhold.Identity {
			return sidhold.VRF(sidhold.VRFRef{Name: "vrf1", ID: 3, Saved: true}, a)
		}},
		{9, true, func(a uint8) sidhold.Identity {
			return sidhold.VRF(sidhold.VRFRef{Name: "vrf1", ID: 9, Saved: true}, a)
		}},
		{9, false, func(uint8) sidhold.Identity { return sidhold.Unknown }},
		{0, false, func(uint8) sidhold.Identity { return sidhold.Unknown }},
	} {
		e, _, sid := newTestExporter(t)
		b := testBinding()
		b.VRFID, b.VRFSaved = tc.id, tc.saved
		if _, err := e.EnableVRF(b); err != nil {
			t.Fatalf("EnableVRF(id %d, saved %v): %v", tc.id, tc.saved, err)
		}
		assertCreatedIdentities(t, sid.created, map[uint8]sidhold.Identity{
			endpointActionDT4: tc.want(endpointActionDT4),
			endpointActionDT6: tc.want(endpointActionDT6),
		})
	}
}

// A binding for another VRF object under the same name is not "unchanged":
// re-adding it reinstalls the SIDs for the new object.
func TestVRFAdvertiseUnchangedComparesTheVRFObject(t *testing.T) {
	e, _, _ := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatal(err)
	}
	if !e.vrfAdvertiseUnchanged(testBinding()) {
		t.Fatal("the same binding is not unchanged")
	}
	for _, id := range []uint32{4, 0} {
		b := testBinding()
		b.VRFID = id
		if e.vrfAdvertiseUnchanged(b) {
			t.Errorf("a binding with vrf_id %d is unchanged from vrf_id 3", id)
		}
	}
}

// Each EVPN SID is installed for its VRF object, bridge domain and behavior;
// enabling the bridge domain again for another VRF object reinstalls them.
func TestL2SIDsInstallForTheirBridgeDomain(t *testing.T) {
	e, _, sid := newTestEVPNExporter(t)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	ref := sidhold.VRFRef{Name: "evi100", ID: 3, Saved: true}
	assertCreatedIdentities(t, sid.created, map[uint8]sidhold.Identity{
		endpointActionDT2U: sidhold.EVPN(ref, 100, endpointActionDT2U),
		endpointActionDT2M: sidhold.EVPN(ref, 100, endpointActionDT2M),
	})
	b := evpnTestBinding()
	b.VRFID = 4
	sid.created = nil
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD for another VRF object: %v", err)
	}
	ref.ID = 4
	assertCreatedIdentities(t, sid.created, map[uint8]sidhold.Identity{
		endpointActionDT2U: sidhold.EVPN(ref, 100, endpointActionDT2U),
		endpointActionDT2M: sidhold.EVPN(ref, 100, endpointActionDT2M),
	})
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
