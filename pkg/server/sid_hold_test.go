package server

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// SidHoldList shows each held address with who may take it back; a flush
// with release_holds ends the operator's holds only; SidHoldRelease ends
// the named ones and reports a prefix that is not held.
func TestSidHoldRPCs(t *testing.T) {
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
	s := NewSidFunctionServer(ops, nil, nil, zap.NewNop())
	ctx := context.Background()

	const operator, service, free, unknown = "fd00:1:20::1/128", "fd00:1:20::2/128", "fd00:1:20::3/128", "fd00:1:20::4/128"
	end := v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END
	created, err := s.SidFunctionCreate(ctx, connect.NewRequest(&v1.SidFunctionCreateRequest{
		SidFunctions: []*v1.SidFunction{{TriggerPrefix: operator, Action: end}},
	}))
	if err != nil || len(created.Msg.Errors) != 0 {
		t.Fatalf("SidFunctionCreate: %v %v", err, created)
	}
	vrf := sidhold.VRF(sidhold.VRFRef{Name: "blue", ID: 3, Saved: true}, uint8(end))
	if err := ops.CreateSidFunctionAs(service, &bpf.SidFunctionEntry{Action: uint8(end)}, nil, bpf.OwnerBuiltin, vrf); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SidFunctionDelete(ctx, connect.NewRequest(&v1.SidFunctionDeleteRequest{TriggerPrefixes: []string{operator}})); err != nil {
		t.Fatal(err)
	}
	if err := ops.DeleteSidFunction(service, bpf.OwnerBuiltin); err != nil {
		t.Fatal(err)
	}
	if err := ops.CreateSidFunctionAs(unknown, &bpf.SidFunctionEntry{Action: uint8(end)}, nil, bpf.OwnerBuiltin, sidhold.Unknown); err != nil {
		t.Fatal(err)
	}
	if err := ops.DeleteSidFunction(unknown, bpf.OwnerBuiltin); err != nil {
		t.Fatal(err)
	}

	listed, err := s.SidHoldList(ctx, connect.NewRequest(&v1.SidHoldListRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	byPrefix := map[string]*v1.SidHold{}
	for _, h := range listed.Msg.Holds {
		byPrefix[h.TriggerPrefix] = h
	}
	if h := byPrefix[operator]; h == nil || h.Owner != string(bpf.OwnerRPC) || h.HeldUntil == nil {
		t.Errorf("operator hold: %+v", h)
	}
	if h := byPrefix[service]; h == nil || h.Identity != string(vrf) || h.Owner != string(bpf.OwnerBuiltin) {
		t.Errorf("service hold: %+v", h)
	}
	if h := byPrefix[unknown]; h == nil || h.Identity != "unknown" {
		t.Errorf("unknown hold: %+v", h)
	}

	flushed, err := s.SidFunctionFlush(ctx, connect.NewRequest(&v1.SidFunctionFlushRequest{ReleaseHolds: true}))
	if err != nil || flushed.Msg.ReleasedHoldCount != 1 {
		t.Fatalf("flush with release_holds: %v %+v", err, flushed)
	}
	if left, _ := ops.ListSidHolds(); len(left) != 2 {
		t.Errorf("after the flush: %+v, want the service and unknown holds only", left)
	}

	released, err := s.SidHoldRelease(ctx, connect.NewRequest(&v1.SidHoldReleaseRequest{TriggerPrefixes: []string{service, free, unknown}}))
	if err != nil || len(released.Msg.ReleasedTriggerPrefixes) != 2 || len(released.Msg.Errors) != 1 || released.Msg.Errors[0].TriggerPrefix != free {
		t.Fatalf("SidHoldRelease: %v %+v", err, released)
	}
	if left, _ := ops.ListSidHolds(); len(left) != 0 {
		t.Errorf("holds left: %+v", left)
	}
}
