package cplane

import (
	"fmt"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
)

// BenchmarkHeadendCommitBPF is what the host spends on one plugin commit of
// an IPv4 headend desired set against the kernel's maps: decoding the
// chunks, the scope check, and the reconcile. The SDK client encodes and
// chunks each set once, outside the timer, so none of the guest's work is
// in it. Each iteration commits the other of two sets of n entries that
// differ in one entry (changed=one) or in every entry (changed=all).
//
// It creates anonymous BPF maps, so it needs root:
//
//	go test -c ./pkg/cplane && sudo ./cplane.test -test.run '^$' -test.bench HeadendCommitBPF
func BenchmarkHeadendCommitBPF(b *testing.B) {
	for _, n := range []int{64, 512, 2048} {
		for _, changed := range []string{"one", "all"} {
			b.Run(fmt.Sprintf("n=%d/changed=%s", n, changed), func(b *testing.B) {
				p := benchHeadendOps(b, n)
				sets := [2][][]byte{benchChunks(b, benchHeadendSet(n, 0, changed)), benchChunks(b, benchHeadendSet(n, 1, changed))}
				// The first commit is the cold, full apply.
				benchCommit(b, p, sets[0])
				benchCommit(b, p, sets[1])
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					benchCommit(b, p, sets[i%2])
				}
			})
		}
	}
}

func benchHeadendOps(b *testing.B, n int) *PluginOps {
	b.Helper()
	if os.Geteuid() != 0 {
		b.Skip("creating BPF maps needs root")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		b.Fatal(err)
	}
	spec, err := bpf.LoadBpf()
	if err != nil {
		b.Fatal(err)
	}
	objs := &bpf.BpfObjects{}
	for name, dst := range map[string]**ebpf.Map{
		"headend_v4_map": &objs.HeadendV4Map, "headend_v6_map": &objs.HeadendV6Map,
		"headend_v4_owner_map": &objs.HeadendV4OwnerMap, "headend_v6_owner_map": &objs.HeadendV6OwnerMap,
		"sid_aux_map": &objs.SidAuxMap,
	} {
		ms := spec.Maps[name].Copy()
		ms.Pinning = ebpf.PinNone
		if name != "sid_aux_map" {
			ms.MaxEntries = uint32(2 * n)
		}
		m, err := ebpf.NewMap(ms)
		if err != nil {
			b.Fatalf("create %s: %v", name, err)
		}
		b.Cleanup(func() { _ = m.Close() })
		*dst = m
	}
	scope, err := ParseScope(ScopeSpec{HeadendPrefixes: []string{"10.0.0.0/8"}})
	if err != nil {
		b.Fatal(err)
	}
	p, err := NewPluginOps(PluginOpsConfig{
		Owner: "plugin:bench", Headend: bpf.NewMapOperations(objs),
		Capabilities: wasm.Capabilities{wasm.CapHeadend: {}}, Guard: NewGuard(scope, nil, nil),
	})
	if err != nil {
		b.Fatal(err)
	}
	if err := p.Publish(); err != nil {
		b.Fatal(err)
	}
	return p
}

// benchHeadendSet is variant v of a set of n /32s. Variants differ in the
// first entry's segment, or in every entry's.
func benchHeadendSet(n, v int, changed string) []sdk.HeadendEntry {
	out := make([]sdk.HeadendEntry, n)
	for i := range out {
		set := 0xa
		if changed == "all" || i == 0 {
			set += v
		}
		out[i] = sdk.HeadendEntry{
			TriggerPrefix: fmt.Sprintf("10.%d.%d.1/32", i>>8, i&0xff),
			Segments:      []string{fmt.Sprintf("fd00:%x::%x", set, i+1)},
			SrcAddr:       "fd00::1",
		}
	}
	return out
}

// chunkRecorder is an SDK host that keeps the chunks a declaration puts.
type chunkRecorder struct{ chunks [][]byte }

func (r *chunkRecorder) Begin(sdk.Kind) uint64 { return 1 }
func (r *chunkRecorder) Put(_ uint64, b []byte) sdk.Status {
	r.chunks = append(r.chunks, append([]byte(nil), b...))
	return sdk.StatusOK
}
func (r *chunkRecorder) Commit(uint64) sdk.Status { return sdk.StatusOK }
func (r *chunkRecorder) Abort(uint64)             {}

func benchChunks(b *testing.B, set []sdk.HeadendEntry) [][]byte {
	b.Helper()
	rec := &chunkRecorder{}
	if err := (&sdk.Client{Host: rec}).ApplyHeadendV4(set); err != nil {
		b.Fatal(err)
	}
	return rec.chunks
}

func benchCommit(b *testing.B, p *PluginOps, chunks [][]byte) {
	g, err := p.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4))
	if err != nil {
		b.Fatal(err)
	}
	for _, c := range chunks {
		if err := p.ApplyPut(g, c); err != nil {
			b.Fatal(err)
		}
	}
	if err := p.ApplyCommit(g); err != nil {
		b.Fatal(err)
	}
}
