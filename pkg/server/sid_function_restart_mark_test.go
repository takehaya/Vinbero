package server

import (
	"errors"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

func classicLocatorManager(t *testing.T) *locator.Manager {
	t.Helper()
	mgr := locator.NewManager()
	if err := mgr.Add(&locator.Locator{
		Name: "loc1", Prefix: netip.MustParsePrefix("fd00:aaaa:c001::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatal(err)
	}
	return mgr
}

// Row 7 of R1's failure table through the operator's own paths: an operator
// SID allocated from a locator survives a restart in the pinned map; the
// next run marks its function at start, so the next locator_ref SID does
// not get its address (and replace it), and the operator's sid delete
// releases the function again.
func TestOperatorSIDAcrossARestartKeepsItsFunction(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	mk := func() *v1.SidFunction {
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, LocatorRef: &v1.LocatorRef{Name: "loc1"}}
	}

	before := NewSidFunctionServer(ops, nil, classicLocatorManager(t), zap.NewNop())
	first := mk()
	if err := before.createOneSidFunction(first); err != nil {
		t.Fatalf("create before the restart: %v", err)
	}
	t.Cleanup(func() { _ = ops.DeleteSidFunction(first.TriggerPrefix, bpf.OwnerRPC) })

	// The next run: a fresh allocator over the same pinned map.
	mgr := classicLocatorManager(t)
	export.MarkInstalledSIDs(ops, mgr, zap.NewNop())
	after := NewSidFunctionServer(ops, nil, mgr, zap.NewNop())
	second := mk()
	if err := after.createOneSidFunction(second); err != nil {
		t.Fatalf("create after the restart: %v", err)
	}
	t.Cleanup(func() { _ = ops.DeleteSidFunction(second.TriggerPrefix, bpf.OwnerRPC) })
	if second.TriggerPrefix == first.TriggerPrefix {
		t.Fatalf("the next locator_ref SID was given %s, the address of the SID kept from before the restart", first.TriggerPrefix)
	}

	if err := after.deleteOneSidFunction(first.TriggerPrefix); err != nil {
		t.Fatalf("delete: %v", err)
	}
	fn := uint32(0x10)
	if _, _, err := mgr.AllocateSID("loc1", &fn); err != nil {
		if errors.Is(err, locator.ErrFunctionInUse) {
			t.Fatal("sid delete did not release the function marked at start")
		}
		t.Fatal(err)
	}
}

// Deleting an operator /128 releases its function only when no other entry
// (a shorter prefix at the same address) is still installed there.
func TestOperatorDeleteKeepsASharedFunction(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	mgr := classicLocatorManager(t)
	s := NewSidFunctionServer(ops, nil, mgr, zap.NewNop())
	sf := &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, LocatorRef: &v1.LocatorRef{Name: "loc1"}}
	if err := s.createOneSidFunction(sf); err != nil {
		t.Fatal(err)
	}
	shorter := netip.MustParsePrefix(sf.TriggerPrefix).Addr().String() + "/64"
	if err := ops.CreateSidFunction(shorter, &bpf.SidFunctionEntry{Action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END)}, nil, bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ops.DeleteSidFunction(shorter, bpf.OwnerRPC) })
	if err := s.deleteOneSidFunction(sf.TriggerPrefix); err != nil {
		t.Fatal(err)
	}
	fn := uint32(0x10)
	if _, _, err := mgr.AllocateSID("loc1", &fn); err == nil {
		t.Fatalf("the function was released while %s is still installed", shorter)
	}
}
