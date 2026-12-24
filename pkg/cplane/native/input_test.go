package native

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/proto"
)

// A native controller keeps the work bound it has without a call timeout,
// even when the bytes it is configured with carry one: they can only come
// from a configuration passed through without an input policy.
func TestNativeInputDropsTheCallTimeout(t *testing.T) {
	blob, err := proto.Marshal(&v1.PluginInputConfig{Version: 1, Codec: cplane.BGPPathCodec, MaxPaths: 8192, CallTimeoutMs: 500,
		Contexts: []*v1.PluginInputContext{{Name: "mobile", Families: []string{"mup_ipv4"}}}})
	if err != nil {
		t.Fatal(err)
	}
	input, err := decodeInput(blob)
	if err != nil {
		t.Fatal(err)
	}
	if input.CallTimeoutMs != 0 || input.MaxPaths != 8192 || len(input.Contexts) != 1 {
		t.Fatalf("input %+v, want max_paths and contexts kept and no call timeout", input)
	}
}
