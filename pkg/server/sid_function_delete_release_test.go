package server

import (
	"errors"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// sidRuleMapOps loads the SID maps the way vinberod does: with the identity
// rows open, which decide whether an address belongs to the request.
func sidRuleMapOps(t *testing.T) *bpf.MapOperations {
	t.Helper()
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	if err := ops.OpenSidIdentities("", zap.NewNop()); err != nil {
		t.Fatalf("open the SID identity rows: %v", err)
	}
	t.Cleanup(func() { _ = ops.CloseSidIdentities() })
	return ops
}


// A delete that removed nothing must not release the function of an
// allocation whose SID entry is not written yet: the exporter allocates an
// address before it installs it, and a repeated delete of an old prefix at
// that address finds no entry.
func TestSidRules_DeleteOfAnAbsentSIDKeepsAJustAllocatedBinding(t *testing.T) {
	s := NewSidFunctionServer(sidRuleMapOps(t), nil, classicLocatorManager(t), zap.NewNop())
	sid, b, err := s.locatorMgr.AllocateSID("loc1", nil)
	if err != nil {
		t.Fatalf("allocate: %v", err)
	}
	t.Cleanup(func() { s.locatorMgr.ReleaseSID(sid) })

	if err := s.deleteOneSidFunction(sid.String() + "/128"); err != nil {
		t.Fatalf("delete the absent SID: %v", err)
	}
	if _, ok := s.locatorMgr.BindingOf(sid); !ok {
		t.Fatalf("the delete of an absent SID released the binding of %s (function %#x)", sid, b.Function)
	}
	fn := b.Function
	if _, _, err := s.locatorMgr.AllocateSID("loc1", &fn); !errors.Is(err, locator.ErrFunctionInUse) {
		t.Fatalf("the function of %s is free again: err = %v, want ErrFunctionInUse", sid, err)
	}
}
