package bpf

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

func TestReadMapUsage(t *testing.T) {
	h := newXDPTestHelper(t)
	h.createSidFunction("fd00:1:300::1/128", actionEnd)
	h.createSidFunctionWithVRF("fd00:1:300::4/128", actionEndDT4, 1)

	usages, err := h.mapOps.ReadMapUsage()
	if err != nil {
		t.Fatalf("ReadMapUsage: %v", err)
	}
	byName := make(map[string]MapUsage, len(usages))
	for _, u := range usages {
		byName[u.Name] = u
	}
	sidUsage, ok := byName["sid_function_map"]
	if !ok {
		t.Fatal("sid_function_map missing from ReadMapUsage")
	}
	if sidUsage.Entries < 2 {
		t.Errorf("sid_function_map entries = %d, want >= 2", sidUsage.Entries)
	}
	if sidUsage.MaxEntries == 0 {
		t.Error("sid_function_map max_entries = 0, want > 0")
	}
	auxUsage, ok := byName["sid_aux_map"]
	if !ok {
		t.Fatal("sid_aux_map missing from ReadMapUsage")
	}
	if auxUsage.Entries < 1 {
		t.Errorf("sid_aux_map entries = %d, want >= 1", auxUsage.Entries)
	}
	if auxUsage.MaxEntries == 0 {
		t.Error("sid_aux_map max_entries = 0, want > 0")
	}
}

func BenchmarkReadMapUsage8192(b *testing.B) {
	objs, err := ReadCollection(nil, nil)
	if err != nil {
		b.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	b.Cleanup(func() { _ = objs.Close() })

	const entryCount = 8192
	val := BpfFdbEntry{BdId: 1, IsStatic: 1}
	for i := range entryCount {
		key := BpfFdbKey{
			BdId: 1,
			Mac:  [6]uint8{0x02, 0x00, 0x00, 0x00, uint8(i >> 8), uint8(i & 0xff)},
		}
		if err := objs.FdbMap.Put(key, val); err != nil {
			b.Fatalf("populate fdb_map[%d]: %v", i, err)
		}
	}

	ops := NewMapOperations(objs)
	b.ResetTimer()
	start := time.Now()
	for range b.N {
		usages, err := ops.ReadMapUsage()
		if err != nil {
			b.Fatalf("ReadMapUsage: %v", err)
		}
		found := false
		for _, u := range usages {
			if u.Name == "fdb_map" {
				if u.Entries != entryCount {
					b.Fatalf("fdb_map entries = %d, want %d", u.Entries, entryCount)
				}
				found = true
				break
			}
		}
		if !found {
			b.Fatal("fdb_map missing from ReadMapUsage")
		}
	}
	b.StopTimer()
	if avg := time.Since(start) / time.Duration(b.N); avg > 50*time.Millisecond {
		b.Fatalf("ReadMapUsage average %v exceeded 50ms budget for %d entries", avg, entryCount)
	}
}

// A count goes on through a walk that the kernel starts over from the first
// key, because the key a step started from was deleted: each key counts
// once, so a map that never holds more than n keys is never read above n.
// Before, the walk counted every step and could report anything up to
// max_entries.
func TestMeasureMapUsageCountsAKeyOnce(t *testing.T) {
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 4096})
	if err != nil {
		t.Skipf("create a hash map (needs sudo): %v", err)
	}
	defer m.Close()
	const n = 1000
	for i := uint32(0); i < n; i++ {
		if err := m.Put(i, i); err != nil {
			t.Fatal(err)
		}
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := uint32(0); ; i = (i + 1) % n {
			select {
			case <-stop:
				return
			default:
			}
			_ = m.Delete(i)
			_ = m.Put(i, i)
		}
	}()
	reads, failed, highest := 0, 0, 0
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); reads++ {
		u, err := measureMapUsage("test_map", m)
		if err != nil {
			if !errors.Is(err, errMapChurn) {
				t.Errorf("reading %d: %v", reads, err)
			}
			failed++
			continue
		}
		highest = max(highest, u.Entries)
	}
	close(stop)
	wg.Wait()
	t.Logf("%d readings, %d given up, highest %d", reads, failed, highest)
	if highest > n {
		t.Errorf("a map that never held more than %d keys was read as %d", n, highest)
	}
	if failed == reads {
		t.Error("every reading was given up")
	}
	if u, err := measureMapUsage("test_map", m); err != nil || u.Entries != n {
		t.Errorf("quiet map: %+v, %v; want %d entries", u, err, n)
	}
}
