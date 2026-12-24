package native

import (
	"context"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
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

// withCallTimeout appends a call timeout of ms milliseconds to an envelope.
func withCallTimeout(blob []byte, ms uint64) []byte {
	var e wire.Encoder
	e.Uint(6, ms)
	return append(append([]byte(nil), blob...), e...)
}

// The MUP and EVPN controllers ignore a call timeout in their envelope. One
// millisecond would allow 262 units of work; each replay below needs several
// hundred, and is accepted with the bound a native controller has without one.
func TestNativeControllersIgnoreAnEnvelopeCallTimeout(t *testing.T) {
	ctx := context.Background()
	t.Run("mup", func(t *testing.T) {
		cfg := config(&recorder{}, false)
		cfg.ConfigBlob = withCallTimeout(cfg.ConfigBlob, 1)
		if input, err := cplane.DecodeInputConfig(cfg.ConfigBlob, inputFeatures()); err != nil || input.CallTimeoutMs != 1 {
			t.Fatalf("envelope %+v %v, want a call timeout of 1 ms", input, err)
		}
		i, err := Instantiate(ctx, cfg)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = i.Close(ctx) })
		// 100 sessions and their ISD: 7 * 100 + 4 = 704 units.
		if out, err := i.HandleEvents(ctx, newScaleFixture(t, 100, 1, "st1", "shared").replay); err != nil || len(out) != 0 {
			t.Fatalf("status=%x err=%v, want the replay accepted", out, err)
		}
	})
	t.Run("evpn", func(t *testing.T) {
		cfg := wasm.Config{Name: EVPNIMET, Ops: &sharedOps{}, ConfigBlob: withCallTimeout(evpnConfiguration(`{"context":"l2","source":"fd00:feed::1","observe_only":false}`), 1),
			Capabilities: wasm.Capabilities{wasm.CapEVPN: {}}}
		i, err := Instantiate(ctx, Config{Config: cfg, Implementation: EVPNIMET, Version: ImplementationVersion})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = i.Close(ctx) })
		// 100 MAC routes and one IMET route: over 300 units.
		events := []*v1.PluginEvent{{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY, ReplaySource: cplane.BGPSource}}
		for n := uint32(0); n < 100; n++ {
			events = append(events, evpnRoute(t, false, 100+n, "2001:db8::1", "fd00:2::1"))
		}
		events = append(events, evpnRoute(t, true, 8, "2001:db8::1", "fd00:3::1"),
			&v1.PluginEvent{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY, ReplaySource: cplane.BGPSource})
		raw, err := proto.Marshal(&v1.PluginEventBatch{Events: events})
		if err != nil {
			t.Fatal(err)
		}
		if out, err := i.HandleEvents(ctx, raw); err != nil || len(out) != 0 {
			t.Fatalf("status=%x err=%v, want the replay accepted", out, err)
		}
	})
}
