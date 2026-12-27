package server

import (
	"fmt"
	"net/netip"
	"testing"
	"time"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
)

// BenchmarkSIDLifecycle measures a batch of direct uA installs, startup
// inventory on the populated maps, and a batch deletion. Free an unrelated
// plugin slot while the table is full to measure its reference check too.
func BenchmarkSIDLifecycle(b *testing.B) {
	for _, n := range []int{1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			cfg := &config.Config{}
			cfg.Setting.Entries.SidFunction.Capacity = n + 16
			objs, err := bpf.ReadCollection(nil, cfg)
			if err != nil {
				b.Fatal(err)
			}
			defer objs.Close()
			ops := bpf.NewMapOperations(objs)
			log := zap.NewNop()
			if err := ops.OpenSidIdentities("", log); err != nil {
				b.Fatal(err)
			}
			defer func() { _ = ops.CloseSidIdentities() }()
			manager := func() *locator.Manager {
				m := locator.NewManager()
				loc := locator.Locator{Name: "u", Prefix: netip.MustParsePrefix("fd00:1:1::/48"),
					BlockLen: 32, NodeLen: 16, FunctionLen: 16, Behavior: locator.BehaviorUSID,
					FunctionAutoStart: 1, FunctionAutoEnd: 0xffff}
				if err := m.Add(&loc); err != nil {
					b.Fatal(err)
				}
				return m
			}
			s := NewSidFunctionServer(ops, nil, manager(), log)
			prefixes := make([]string, n)
			funcs := make([]*v1.SidFunction, n)
			for i := range n {
				prefixes[i] = fmt.Sprintf("fd00:1:1:%x::/64", i+1)
				funcs[i] = uaSidFunction(prefixes[i])
			}
			tag := bpf.AuxOwnerPluginTag(bpf.MapTypeEndpoint, bpf.EndpointPluginBase)
			var create, restore, del, free time.Duration
			for b.Loop() {
				start := time.Now()
				res, err := s.createSidFunctions(funcs)
				if err != nil || len(res.Created) != n {
					b.Fatalf("create: %v, %v", err, res.GetErrors())
				}
				create += time.Since(start)
				slot, err := ops.AllocPluginAux(tag)
				if err != nil {
					b.Fatal(err)
				}
				start = time.Now()
				if err := ops.FreePluginAux(slot, tag); err != nil {
					b.Fatal(err)
				}
				free += time.Since(start)
				start = time.Now()
				reopened := bpf.NewMapOperations(objs)
				if err := reopened.RecoverAuxIndices(); err != nil {
					b.Fatal(err)
				}
				m := manager()
				export.MarkInstalledSIDs(reopened, m, log)
				restore += time.Since(start)
				if _, ok := m.BindingOf(netip.MustParsePrefix(prefixes[n-1]).Addr()); !ok {
					b.Fatal("last SID missing after restore")
				}
				start = time.Now()
				if res := s.deleteSidFunctions(prefixes); len(res.DeletedTriggerPrefixes) != n {
					b.Fatal(res.Errors)
				}
				del += time.Since(start)
			}
			for name, d := range map[string]time.Duration{"create": create, "restore": restore, "delete": del, "free": free} {
				b.ReportMetric(float64(d.Nanoseconds())/float64(b.N), "ns/"+name)
			}
		})
	}
}
