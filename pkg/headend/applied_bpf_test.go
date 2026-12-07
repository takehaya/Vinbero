package headend

import (
	"fmt"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// newHeadendBPFMaps creates the four headend maps from the embedded spec as
// anonymous maps -- nothing is pinned or attached -- and returns map
// operations over them.
func newHeadendBPFMaps(tb testing.TB, maxEntries uint32) *bpf.MapOperations {
	tb.Helper()
	if os.Geteuid() != 0 {
		tb.Skip("creating BPF maps needs root")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		tb.Fatal(err)
	}
	spec, err := bpf.LoadBpf()
	if err != nil {
		tb.Fatal(err)
	}
	objs := &bpf.BpfObjects{}
	for name, dst := range map[string]**ebpf.Map{
		"headend_v4_map": &objs.HeadendV4Map, "headend_v6_map": &objs.HeadendV6Map,
		"headend_v4_owner_map": &objs.HeadendV4OwnerMap, "headend_v6_owner_map": &objs.HeadendV6OwnerMap,
		"sid_aux_map": &objs.SidAuxMap, // sizes the map operations' aux allocator
	} {
		ms := spec.Maps[name].Copy()
		ms.Pinning = ebpf.PinNone
		if name != "sid_aux_map" {
			ms.MaxEntries = maxEntries
		}
		m, err := ebpf.NewMap(ms)
		if err != nil {
			tb.Fatalf("create %s: %v", name, err)
		}
		tb.Cleanup(func() { _ = m.Close() })
		*dst = m
	}
	return bpf.NewMapOperations(objs)
}

// countedBPF counts the entry writes and deletes that reach the maps.
type countedBPF struct {
	*bpf.MapOperations
	mu             sync.Mutex
	writes, prunes int
}

func (c *countedBPF) CreateHeadendV4In(v uint32, p string, e *bpf.HeadendEntry, o bpf.OwnerTag) error {
	c.mu.Lock()
	c.writes++
	c.mu.Unlock()
	return c.MapOperations.CreateHeadendV4In(v, p, e, o)
}

func (c *countedBPF) DeleteHeadendV4In(v uint32, p string, o bpf.OwnerTag) error {
	c.mu.Lock()
	c.prunes++
	c.mu.Unlock()
	return c.MapOperations.DeleteHeadendV4In(v, p, o)
}

func (c *countedBPF) take() (writes, prunes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	writes, prunes = c.writes, c.prunes
	c.writes, c.prunes = 0, 0
	return writes, prunes
}

func bpfSet(n int, seg func(i int) byte) []Desired {
	out := make([]Desired, n)
	for i := range n {
		e := &bpf.HeadendEntry{Mode: 1, NumSegments: 1}
		e.Segments[0] = netip.MustParseAddr("fd00:a::").As16()
		e.Segments[0][15] = seg(i)
		out[i] = Desired{TriggerPrefix: fmt.Sprintf("10.0.%d.%d/32", i/256, i%256), Entry: e}
	}
	return out
}

// Against the kernel's maps: a diff writes only what changed, and the first
// declaration after the full-apply interval repairs entries deleted or
// rewritten with the map operations directly, behind the reconciler.
func TestReconcilerDiffAndRepairOnBPFMaps(t *testing.T) {
	ops := newHeadendBPFMaps(t, 1024)
	maps := &countedBPF{MapOperations: ops}
	r, clock := newRecordingReconciler(t, maps)
	r.SetFullApplyInterval(time.Minute)
	set := bpfSet(300, func(int) byte { return 1 })

	if res := mustApply(t, r, ownerA, set, -1); res.Created != 300 {
		t.Fatalf("first apply = %+v", res)
	}
	if w, p := maps.take(); w != 300 || p != 0 {
		t.Fatalf("first apply wrote %d and pruned %d", w, p)
	}
	if res := mustApply(t, r, ownerA, set, -1); res != (Result{Unchanged: 300}) {
		t.Fatalf("same set = %+v", res)
	}
	changed := bpfSet(299, func(i int) byte {
		if i == 7 {
			return 2
		}
		return 1
	})
	if res := mustApply(t, r, ownerA, changed, -1); res != (Result{Updated: 1, Pruned: 1, Unchanged: 298}) {
		t.Fatalf("one changed, one dropped = %+v", res)
	}
	if w, p := maps.take(); w != 1 || p != 1 {
		t.Fatalf("diff wrote %d and pruned %d, want 1 and 1", w, p)
	}

	if err := ops.ForceDeleteHeadendV4("10.0.0.3/32"); err != nil {
		t.Fatal(err)
	}
	rewritten := *changed[4].Entry
	rewritten.Segments[0][15] = 99
	if err := ops.CreateHeadendV4("10.0.0.4/32", &rewritten, ownerA); err != nil {
		t.Fatal(err)
	}
	clock.advance(time.Minute)
	if res := mustApply(t, r, ownerA, changed, -1); res.Created != 1 || res.Updated != 298 || res.Unchanged != 0 {
		t.Fatalf("full apply at the interval = %+v", res)
	}
	got, err := ops.ListHeadendV4IDs()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(changed) {
		t.Fatalf("map holds %d entries, want %d", len(got), len(changed))
	}
	for _, d := range changed {
		if e := got[d.ID()]; e == nil || *e != *d.Entry {
			t.Errorf("%s = %v, want %v", d.ID(), e, d.Entry)
		}
	}
}
