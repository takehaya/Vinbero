package cplane

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"google.golang.org/protobuf/proto"
)

func TestSnapshotBatchingRespectsMaxBatchAndBoundaries(t *testing.T) {
	var (
		mu      sync.Mutex
		batches [][]v1.PluginEventKind
	)
	w := newWorker("snap-batch", nil,
		func(_ context.Context, raw []byte) ([]byte, error) {
			var msg v1.PluginEventBatch
			if err := proto.Unmarshal(raw, &msg); err != nil {
				t.Errorf("unmarshal batch: %v", err)
				return nil, err
			}
			kinds := make([]v1.PluginEventKind, len(msg.Events))
			for i, ev := range msg.Events {
				kinds[i] = ev.Kind
			}
			mu.Lock()
			batches = append(batches, kinds)
			mu.Unlock()
			return nil, nil
		},
		func(err error) { t.Errorf("unexpected worker fail: %v", err) },
		func(*v1.PluginEventStatus) {},
		nil, 0, nil,
	)
	defer w.close()
	w.maxBatchEvents = 4
	w.maxBatchBytes = 1 << 20

	w.submitBlocking(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY}}})
	b := newSnapshotBatcher(w)
	for i := range 10 {
		b.add(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{
			Kind:  v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE,
			Route: &v1.PluginRoute{Family: "vpnv4", Prefix: fmt.Sprintf("10.0.%d.0/24", i)},
		}}})
	}
	if got := b.flush(); got != 10 {
		t.Fatalf("flush count = %d, want 10", got)
	}
	done := make(chan struct{})
	w.submitCompletion(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY}}}, func() {
		close(done)
	})
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for replay completion")
	}

	mu.Lock()
	defer mu.Unlock()
	wantLens := []int{1, 4, 4, 2, 1}
	if len(batches) != len(wantLens) {
		t.Fatalf("batch count = %d (%v), want %d", len(batches), batches, len(wantLens))
	}
	for i, want := range wantLens {
		if len(batches[i]) != want {
			t.Fatalf("batch[%d] len = %d, want %d", i, len(batches[i]), want)
		}
	}
	if batches[0][0] != v1.PluginEventKind_PLUGIN_EVENT_KIND_START_OF_REPLAY ||
		batches[4][0] != v1.PluginEventKind_PLUGIN_EVENT_KIND_END_OF_REPLAY {
		t.Fatalf("unexpected boundary kinds: %v", batches)
	}
}

func TestSnapshotReplay4096WASMDuration(t *testing.T) {
	const totalRoutes = 4096
	routes := make([]bgp.RouteEvent, 0, totalRoutes)
	for i := range totalRoutes {
		b1 := byte(128 + (i / 256))
		b2 := byte(i % 256)
		routes = append(routes, customInputRoute(t, fmt.Sprintf("10.%d.%d.0/24", b1, b2), "fd00:200::1", "65000:1", false))
	}
	for _, maxBatch := range []uint32{1, 16} {
		t.Run(fmt.Sprintf("maxBatch=%d", maxBatch), func(t *testing.T) {
			pol := customInputPolicy(maxBatch, 8192)
			pol.OnInputLoss = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP
			pol.StaleSeconds = 5
			cfg := `{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","headend_groups":true}}`
			src, ops, sids := newFakeSource(), newFakeHeadendOps(), newFakeSIDOps()
			src.rib = routes
			m, err := NewManager(ManagerConfig{
				AllowNative: true, Source: src, Claims: newFakeClaims(), Headend: ops,
				EncapSource: testEncapSource, LocatorInfo: testLocators(), VRFBindings: testBindings(),
				Locators: &fakeAllocator{}, SIDFunctions: sids,
				Quotas: Quotas{MaxHeadendEntries: 8192},
			})
			if err != nil {
				t.Fatalf("NewManager: %v", err)
			}
			defer m.Close(context.Background())
			scope := testScope()
			scope.HeadendPrefixes = []netip.Prefix{netip.MustParsePrefix("10.128.0.0/12")}
			t0 := time.Now()
			err = m.Register(context.Background(), Registration{
				Name: "custom-behavior", Module: examplePlugin(t), Config: []byte(cfg),
				Input: pol, Families: []bgp.Family{bgp.FamilyVPNv4}, Behaviors: []uint16{0x8001},
				Capabilities: testCaps(), Scope: scope,
			})
			if err != nil {
				t.Fatalf("Register: %v", err)
			}
			deadline := time.Now().Add(30 * time.Second)
			for time.Now().Before(deadline) {
				if len(sortedV4(ops)) == totalRoutes {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			elapsed := time.Since(t0)
			got := len(sortedV4(ops))
			t.Logf("maxBatch=%d initial register+replay elapsed=%v installed=%d", maxBatch, elapsed, got)
			if got != totalRoutes {
				t.Fatalf("installed=%d, want %d (elapsed=%v)", got, totalRoutes, elapsed)
			}
			// Measure warm recovery snapshot replay via Manager.snapshot (excluding one-time WASM JIT compile).
			t1 := time.Now()
			p := m.plugins["custom-behavior"]
			m.snapshot(p)
			done := make(chan struct{})
			p.worker.submitBarrier(func() { close(done) })
			<-done
			t.Logf("maxBatch=%d warm 4096-route recovery replay elapsed=%v", maxBatch, time.Since(t1))
		})
	}
}
