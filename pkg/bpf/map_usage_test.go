package bpf

import (
	"testing"
	"time"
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
