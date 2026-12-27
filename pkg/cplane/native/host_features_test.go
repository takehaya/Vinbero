package native

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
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

type callbackController struct {
	input, observations int
}

func (*callbackController) Tick(int64) {}
func (c *callbackController) Update(events []cplane.Event) []cplane.EventResult {
	c.input += len(events)
	return nil
}
func (c *callbackController) Observe(events []cplane.Event) {
	c.observations += len(events)
}

func TestObservationNativeCallbacks(t *testing.T) {
	c := &callbackController{}
	i := &Instance{controller: c, host: &host{}, timeout: time.Second, limit: 4096}
	if i.GuestFeatures() != wasm.FeatureObservation {
		t.Fatal("Observe did not opt in")
	}
	start := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY, ReplaySource: "self"}
	marker := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY, ReplaySource: "future", Observation: &v1.PluginObservation{Topic: "future"}}
	value := &v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_OBSERVATION, Observation: &v1.PluginObservation{Topic: "future", Key: "a"}}
	deliver := func(events ...*v1.PluginEvent) error {
		raw, err := proto.Marshal(&v1.PluginEventBatch{Events: events})
		if err != nil {
			t.Fatal(err)
		}
		_, err = i.HandleEvents(t.Context(), raw)
		return err
	}
	for _, ev := range []*v1.PluginEvent{start, value, marker} {
		if err := deliver(ev); err != nil {
			t.Fatal(err)
		}
	}
	if err := deliver(start, value); err == nil {
		t.Fatal("accepted a mixed batch")
	}
	if c.input != 1 || c.observations != 2 {
		t.Fatalf("Update got %d events, Observe got %d", c.input, c.observations)
	}
}
