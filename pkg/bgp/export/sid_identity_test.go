package export

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/sidhold"
)

// Each service SID is installed for its VRF and behavior, so the address of
// one VRF's SID can be told from another VRF's.
func TestServiceSIDsInstallForTheirVRF(t *testing.T) {
	e, _, sid := newTestExporter(t)
	if _, err := e.EnableVRF(testBinding()); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	want := map[uint8]sidhold.Identity{
		endpointActionDT4: sidhold.VRF("vrf1", endpointActionDT4),
		endpointActionDT6: sidhold.VRF("vrf1", endpointActionDT6),
	}
	assertCreatedIdentities(t, sid.created, want)
}

// Each EVPN SID is installed for its VRF, bridge domain and behavior.
func TestL2SIDsInstallForTheirBridgeDomain(t *testing.T) {
	e, _, sid := newTestEVPNExporter(t)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	want := map[uint8]sidhold.Identity{
		endpointActionDT2U: sidhold.EVPN("evi100", 100, endpointActionDT2U),
		endpointActionDT2M: sidhold.EVPN("evi100", 100, endpointActionDT2M),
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
