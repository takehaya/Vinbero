package bpf

import (
	"bytes"
	"testing"
)

// An aux index a plugin allocated and never bound to a SID survives a restart
// onto the same maps: RecoverAuxIndices gives it back to its slot with its
// bytes, PluginAuxList shows it, and a new allocation takes another index. A
// controller that allocated again at every start without listing first would
// therefore keep taking indices (sdk/go/plugin/doc.go, "Persistence").
func TestRecoverAuxIndices_KeepsStandalonePluginAux(t *testing.T) {
	h := newXDPTestHelper(t)
	owner := AuxOwnerPluginTag(MapTypeEndpoint, EndpointPluginBase)
	idx, err := h.mapOps.AllocPluginAux(owner)
	if err != nil {
		t.Fatalf("AllocPluginAux: %v", err)
	}
	raw := []byte{1, 0, 0, 0, 100, 0, 0, 0}
	if err := h.mapOps.PutPluginAux(idx, raw, owner); err != nil {
		t.Fatalf("PutPluginAux: %v", err)
	}

	restarted := NewMapOperations(h.objs)
	if err := restarted.RecoverAuxIndices(); err != nil {
		t.Fatalf("RecoverAuxIndices: %v", err)
	}
	got, err := restarted.GetPluginAux(idx, owner)
	if err != nil {
		t.Fatalf("GetPluginAux after restart: %v", err)
	}
	if !bytes.Equal(got[:len(raw)], raw) {
		t.Errorf("aux bytes after restart = %v, want %v", got[:len(raw)], raw)
	}
	listed := restarted.ListAuxByOwner(MapTypeEndpoint, EndpointPluginBase, true)
	if len(listed) != 1 || listed[0] != (AuxIndexInfo{Index: idx, Owner: owner}) {
		t.Errorf("ListAuxByOwner after restart = %+v, want [{%d %s}]", listed, idx, owner)
	}
	again, err := restarted.AllocPluginAux(owner)
	if err != nil {
		t.Fatalf("AllocPluginAux after restart: %v", err)
	}
	if again == idx {
		t.Errorf("allocation after restart reused index %d, which the slot still owns", idx)
	}
}
