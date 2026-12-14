package cplane

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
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
			if !p.worker.submitBarrier(func() { close(done) }) {
				t.Fatal("submitBarrier returned false: worker stopped during warm recovery replay")
			}
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Fatal("timed out waiting for warm recovery replay")
			}
			if got := len(sortedV4(ops)); got != totalRoutes {
				t.Fatalf("after warm recovery installed=%d, want %d", got, totalRoutes)
			}
			t.Logf("maxBatch=%d warm 4096-route recovery replay elapsed=%v", maxBatch, time.Since(t1))
		})
	}
}

func TestSnapshotBatchingInputLossRecoveryPreservesKeepGroups(t *testing.T) {
	const totalRoutes = 512
	routes := make([]bgp.RouteEvent, 0, totalRoutes)
	for i := range totalRoutes {
		b1 := byte(128 + (i / 256))
		b2 := byte(i % 256)
		routes = append(routes, customInputRoute(t, fmt.Sprintf("10.%d.%d.0/24", b1, b2), "fd00:200::1", "65000:1", false))
	}
	pol := customInputPolicy(16, 2048)
	pol.OnInputLoss = v1.CplaneInputLoss_CPLANE_INPUT_LOSS_KEEP
	pol.StaleSeconds = 5
	cfg := `{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","headend_groups":true}}`
	src, ops, sids := newFakeSource(), newFakeHeadendOps(), newFakeSIDOps()
	src.rib = routes
	m, err := NewManager(ManagerConfig{
		AllowNative: true, Source: src, Claims: newFakeClaims(), Headend: ops,
		EncapSource: testEncapSource, LocatorInfo: testLocators(), VRFBindings: testBindings(),
		Locators: &fakeAllocator{}, SIDFunctions: sids,
		Quotas: Quotas{MaxHeadendEntries: 2048},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer m.Close(context.Background())

	scope := testScope()
	scope.HeadendPrefixes = []netip.Prefix{netip.MustParsePrefix("10.128.0.0/12")}
	if err := m.Register(context.Background(), Registration{
		Name: "custom-behavior", Module: examplePlugin(t), Config: []byte(cfg),
		Input: pol, Families: []bgp.Family{bgp.FamilyVPNv4}, Behaviors: []uint16{0x8001},
		Capabilities: testCaps(), Scope: scope,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	if !m.WaitIdle("custom-behavior", 30*time.Second) {
		t.Fatal("initial replay did not become idle")
	}
	if got := len(sortedV4(ops)); got != totalRoutes {
		t.Fatalf("initial installed=%d, want %d", got, totalRoutes)
	}

	// Track any headend deletion during input-loss recovery.
	var deletesDuringRecovery atomic.Int64
	ops.beforeDelete = func(string) {
		deletesDuringRecovery.Add(1)
	}

	// Pause the worker, overflow its queue to force a real input drop and owed
	// snapshot replay, then release and verify batched recovery finishes without
	// stale-expiry deletions and preserves all installed routes.
	p := m.plugins["custom-behavior"]
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unpause := func() { once.Do(func() { close(release) }) }
	defer unpause()
	if !p.worker.submitBarrier(func() {
		close(entered)
		<-release
	}) {
		t.Fatal("submitBarrier returned false before input-loss test")
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not reach pause barrier")
	}
	beforeDrop := p.worker.droppedCount()
	for i := 0; i <= deliveryQueueDepth; i++ {
		if !src.emit("custom-behavior", routes[0]) {
			t.Fatal("missing plugin subscription during queue overflow")
		}
	}
	if p.worker.droppedCount() <= beforeDrop {
		t.Fatalf("expected input drop on queue overflow (before=%d after=%d)", beforeDrop, p.worker.droppedCount())
	}
	unpause()

	if !m.WaitIdle("custom-behavior", 30*time.Second) {
		t.Fatal("plugin did not become idle after batched input-loss recovery")
	}
	if dels := deletesDuringRecovery.Load(); dels != 0 {
		ops.mu.Lock()
		var delWrites []string
		for _, w := range ops.writes {
			if strings.HasPrefix(w, "delete ") {
				delWrites = append(delWrites, w)
			}
		}
		ops.mu.Unlock()
		t.Fatalf("unexpected %d headend deletions during batched KEEP recovery (sample=%v)", dels, delWrites[:min(len(delWrites), 5)])
	}
	if got := len(sortedV4(ops)); got != totalRoutes {
		t.Fatalf("post-recovery installed=%d, want %d", got, totalRoutes)
	}
}
