package server

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// R16, RPC locator_ref: once a SID made from a locator is removed and its
// address held, another request's automatic allocation after a restart
// passes over it, a request that names its function is refused with the
// hold, and the same request made again takes it back. Within one run the
// allocator's cursor reaches a released function last; after a restart it
// starts over and offers the held one first, so without the check the
// automatic request is refused instead of moving on.
func TestSidHold_LocatorRefSkipsAHeldAddress(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Fatalf("BPF collection load failed (run with sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	if err := ops.OpenSidIdentities("", zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ops.CloseSidIdentities() })
	ops.SetSidHoldTime(time.Minute)
	start := func() *SidFunctionServer {
		mgr := locator.NewManager()
		if err := mgr.Add(&locator.Locator{
			Name: "L", Prefix: netip.MustParsePrefix("fd00:3:1::/48"),
			BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
			Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
		}); err != nil {
			t.Fatal(err)
		}
		return NewSidFunctionServer(ops, nil, mgr, zap.NewNop())
	}
	s := start()
	ctx := context.Background()
	const held = "fd00:3:1:10::/128"
	end := v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END
	u32 := func(v uint32) *uint32 { return &v }
	reqA := func() *v1.SidFunction { return lref(end, "L", u32(0x10)) }
	reqB := func(fn *uint32) *v1.SidFunction {
		sf := lref(end, "L", fn)
		sf.Flavor = v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_PSP // another request: another identity
		return sf
	}
	create := func(sf *v1.SidFunction) (string, string) {
		t.Helper()
		resp, err := s.SidFunctionCreate(ctx, connect.NewRequest(&v1.SidFunctionCreateRequest{SidFunctions: []*v1.SidFunction{sf}}))
		if err != nil {
			t.Fatal(err)
		}
		if len(resp.Msg.Errors) != 0 {
			return "", resp.Msg.Errors[0].Reason
		}
		return resp.Msg.Created[0].TriggerPrefix, ""
	}

	if p, reason := create(reqA()); p != held {
		t.Fatalf("first create: %q %s", p, reason)
	}
	if _, err := s.SidFunctionDelete(ctx, connect.NewRequest(&v1.SidFunctionDeleteRequest{TriggerPrefixes: []string{held}})); err != nil {
		t.Fatal(err)
	}
	if holds, _, err := ops.RecoverSidHolds(); err != nil || holds != 1 {
		t.Fatalf("restart: %d holds, %v", holds, err)
	}
	s = start()
	if p, reason := create(reqB(nil)); p == "" || p == held {
		t.Errorf("another request, automatic: %q %s, want an address other than %s", p, reason, held)
	}
	idA, err := operatorIdentity(reqA())
	if err != nil {
		t.Fatal(err)
	}
	if _, reason := create(reqB(u32(0x10))); !strings.Contains(reason, "is held for "+string(idA)) {
		t.Errorf("another request, pinned: %q, want the hold for %s named", reason, idA)
	}
	if p, reason := create(reqA()); p != held {
		t.Errorf("the same request again: %q %s, want %s back", p, reason, held)
	}
	if _, err := ops.GetSidFunction(held); err != nil {
		t.Errorf("after the take-back: %v", err)
	}
	if err := ops.SidAddressUsable(netip.MustParsePrefix("fd00:3:1:10::/64"), bpf.OwnerRPC, idA); errors.Is(err, bpf.ErrSIDHeld) {
		t.Errorf("the taken-back range is refused to its identity: %v", err)
	}
}
