package native

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/sdk/go/cplane"
)

// The native host reports the same bitmap as the WASM host, and the SDK
// client sees the headend VRF bit through it.
func TestNativeHostReportsHeadendVRF(t *testing.T) {
	var h cplane.Host = &host{}
	fh, ok := h.(cplane.FeatureHost)
	if !ok {
		t.Fatal("the native host reports no features")
	}
	if fh.Features() != wasm.HostFeatures ||
		fh.Features()&cplane.FeatureHeadendVRF == 0 ||
		fh.Features()&cplane.FeatureLocalSIDArgument == 0 ||
		fh.Features()&cplane.FeatureScopedBGPMetadata == 0 ||
		fh.Features()&cplane.FeatureOpaqueFamilies == 0 {
		t.Errorf("features = %#x, want %#x with headend VRF, local SID argument, and scoped BGP metadata bits", fh.Features(), wasm.HostFeatures)
	}
}

func TestObservationLegacyNativeController(t *testing.T) {
	i, err := Instantiate(t.Context(), config(&recorder{}, true))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = i.Close(t.Context()) }()
	if i.GuestFeatures() != 0 || (&host{}).Features()&cplane.FeatureObservation == 0 {
		t.Fatal("a host feature alone must not opt in a controller")
	}
	if _, err := i.HandleEvents(t.Context(), replay()); err != nil {
		t.Fatal(err)
	}
}
