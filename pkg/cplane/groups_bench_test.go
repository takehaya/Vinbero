package cplane

import (
	"fmt"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// BenchmarkCustomBehaviorRouteChange is the cost of one route change once
// the plugin holds n routes: the input policy, the plugin's call and its
// declaration, and the host's apply into fake maps, measured from the
// event to the end of its delivery. It compares the composition, which
// restates every entry, with headend_groups, which declares the prefix
// that changed. The maps are fakes, so it shows how the cost grows with n,
// not what a data plane costs. The full-apply interval is lengthened so
// every change is measured in the steady state; the full apply that runs
// once per interval restates the whole set either way.
func BenchmarkCustomBehaviorRouteChange(b *testing.B) {
	for _, backend := range []string{BackendNative, BackendWASM} {
		for _, declare := range []struct{ name, config string }{{"composition", customInputConfig}, {"groups", customGroupsConfig}} {
			for _, n := range []int{512, 2048} {
				b.Run(fmt.Sprintf("%s/%s/n=%d", backend, declare.name, n), func(b *testing.B) {
					benchmarkRouteChange(b, backend, declare.config, n)
				})
			}
		}
	}
}

func benchmarkRouteChange(b *testing.B, backend, config string, n int) {
	m, src, ops, _ := customInputManagerWith(b, backend, customInputPolicy(1, uint32(n+16)), config)
	for i := range n {
		src.seedRib(customInputRoute(b, benchPrefix(i), "fd00:2::1", "65000:1", false))
	}
	m.snapshot(m.plugins["custom-behavior"])
	waitDelivered(b, m, "custom-behavior")
	if got := ops.countV4(); got != n {
		b.Fatalf("%d entries after the replay, want %d", got, n)
	}
	p := m.plugins["custom-behavior"]
	p.ops.headend.SetFullApplyInterval(time.Hour)
	moves := [2]bgp.RouteEvent{
		customInputRoute(b, benchPrefix(0), "fd00:3::1", "65000:1", false),
		customInputRoute(b, benchPrefix(0), "fd00:2::1", "65000:1", false),
	}
	done := make(chan struct{})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		src.emit("custom-behavior", moves[i&1])
		if !p.worker.submitBarrier(func() { done <- struct{}{} }) {
			b.Fatal("the worker stopped")
		}
		<-done
	}
	b.StopTimer()
	waitDelivered(b, m, "custom-behavior")
	if st, _ := m.StatsFor("custom-behavior"); st.OutputFailure != "" || st.DroppedEvents != 0 || ops.countV4() != n {
		b.Fatalf("after the run: failure %q, dropped %d, %d entries", st.OutputFailure, st.DroppedEvents, ops.countV4())
	}
}

func benchPrefix(i int) string { return fmt.Sprintf("10.%d.%d.0/24", 64+i/256, i%256) }
