package bpf

import "testing"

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
