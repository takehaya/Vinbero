package export

import "testing"

// AdvertisedIfindex names the device of an enabled VRF and 0 for one the
// exporter does not hold.
func TestAdvertisedIfindex(t *testing.T) {
	e, _, _ := newTestExporter(t)
	if got := e.AdvertisedIfindex("vrf1"); got != 0 {
		t.Errorf("before the bind: %d, want 0", got)
	}
	if err := e.AddVRF(vrfFullBinding()); err != nil {
		t.Fatalf("AddVRF: %v", err)
	}
	if got := e.AdvertisedIfindex("vrf1"); got != 10 {
		t.Errorf("after the bind: %d, want the resolver's 10", got)
	}
	e.RemoveVRF("vrf1")
	if got := e.AdvertisedIfindex("vrf1"); got != 0 {
		t.Errorf("after the unbind: %d, want 0", got)
	}
}
