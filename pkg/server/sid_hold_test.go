package server

import (
	"context"
	stdmaps "maps"
	"strings"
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
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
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

	const (
		operator = "fd00:1:20::1/128" // removed through the API: an operator hold
		service  = "fd00:1:20::2/128" // a built-in service SID's hold
		free     = "fd00:1:20::3/128" // never held
		unknown  = "fd00:1:20::4/128" // installed for sidhold.Unknown
		noRow    = "fd00:1:20::5/128" // installed with no identity: no row
		live     = "fd00:1:20::6/128" // an operator SID still installed at the flush
	)
	end := v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END
	start := time.Now()
	createRPC := func(prefix string) {
		t.Helper()
		created, err := s.SidFunctionCreate(ctx, connect.NewRequest(&v1.SidFunctionCreateRequest{
			SidFunctions: []*v1.SidFunction{{TriggerPrefix: prefix, Action: end}},
		}))
		if err != nil || len(created.Msg.Errors) != 0 {
			t.Fatalf("SidFunctionCreate %s: %v %v", prefix, err, created)
		}
	}
	createRPC(operator)
	createRPC(live)
	if _, err := s.SidFunctionDelete(ctx, connect.NewRequest(&v1.SidFunctionDeleteRequest{TriggerPrefixes: []string{operator}})); err != nil {
		t.Fatal(err)
	}
	vrf := sidhold.VRF(sidhold.VRFRef{Name: "blue", ID: 3, Saved: true}, uint8(end))
	for prefix, id := range map[string]sidhold.Identity{service: vrf, unknown: sidhold.Unknown, noRow: sidhold.Anonymous} {
		var err error
		if id == sidhold.Anonymous {
			err = ops.CreateSidFunction(prefix, &bpf.SidFunctionEntry{Action: uint8(end)}, nil, bpf.OwnerBuiltin)
		} else {
			err = ops.CreateSidFunctionAs(prefix, &bpf.SidFunctionEntry{Action: uint8(end)}, nil, bpf.OwnerBuiltin, id)
		}
		if err != nil {
			t.Fatal(err)
		}
		if err := ops.DeleteSidFunction(prefix, bpf.OwnerBuiltin); err != nil {
			t.Fatal(err)
		}
	}

	// P1: owner, identity and end of each hold; an unknown installer is
	// either the identity "unknown" or no row at all (both empty).
	before := time.Now()
	listed, err := s.SidHoldList(ctx, connect.NewRequest(&v1.SidHoldListRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	byPrefix := map[string]*v1.SidHold{}
	for _, h := range listed.Msg.Holds {
		byPrefix[h.TriggerPrefix] = h
	}
	if len(byPrefix) != 4 || byPrefix[live] != nil || byPrefix[free] != nil {
		t.Fatalf("listed %v, want the four holds", byPrefix)
	}
	for prefix, want := range map[string][2]string{
		operator: {string(bpf.OwnerRPC), ""}, // identity checked below
		service:  {string(bpf.OwnerBuiltin), string(vrf)},
		unknown:  {string(bpf.OwnerBuiltin), "unknown"},
		noRow:    {"", ""},
	} {
		h := byPrefix[prefix]
		if h.Owner != want[0] || (want[1] != "" && h.Identity != want[1]) || (prefix == noRow && h.Identity != "") {
			t.Errorf("%s: owner %q identity %q, want %q %q", prefix, h.Owner, h.Identity, want[0], want[1])
		}
		if h.HeldUntil == nil || h.HeldUntil.AsTime().Before(start.Add(time.Minute)) || h.HeldUntil.AsTime().After(before.Add(time.Minute)) {
			t.Errorf("%s: held until %v, want a minute after its removal", prefix, h.HeldUntil)
		}
	}
	if !strings.HasPrefix(byPrefix[operator].Identity, "rpc:") {
		t.Errorf("operator hold identity %q", byPrefix[operator].Identity)
	}

	// P3: the flush deletes the live operator SID (now held too), counts no
	// hold as a deleted SID, and ends the operator's holds only.
	flushed, err := s.SidFunctionFlush(ctx, connect.NewRequest(&v1.SidFunctionFlushRequest{ReleaseHolds: true}))
	if err != nil || flushed.Msg.DeletedCount != 1 || flushed.Msg.ReleasedHoldCount != 2 {
		t.Fatalf("flush with release_holds: %v %+v, want 1 deleted and 2 released", err, flushed)
	}
	left, err := ops.ListSidHolds()
	got := map[string]bpf.OwnerTag{}
	for _, h := range left {
		got[h.Prefix] = h.Owner
	}
	want := map[string]bpf.OwnerTag{service: bpf.OwnerBuiltin, unknown: bpf.OwnerBuiltin, noRow: ""}
	if err != nil || !stdmaps.Equal(got, want) {
		t.Errorf("after the flush: %v (%v), want %v", got, err, want)
	}
	if e, err := ops.GetSidFunction(live); err == nil {
		t.Errorf("%s after the flush: %+v, want gone (removed, its hold then released)", live, e)
	}

	// P2: each named address; one not held is an item error.
	released, err := s.SidHoldRelease(ctx, connect.NewRequest(&v1.SidHoldReleaseRequest{TriggerPrefixes: []string{service, free, unknown, noRow}}))
	if err != nil || len(released.Msg.ReleasedTriggerPrefixes) != 3 || len(released.Msg.Errors) != 1 || released.Msg.Errors[0].TriggerPrefix != free {
		t.Fatalf("SidHoldRelease: %v %+v", err, released)
	}
	if left, _ := ops.ListSidHolds(); len(left) != 0 {
		t.Errorf("holds left: %+v", left)
	}
}

// P3 with a zero hold time (production today): the flush counts the
// operator SIDs it deleted, leaves another owner's SID, and makes no hold.
func TestSidFunctionFlushCountsWithoutHolds(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	if err := ops.OpenSidIdentities("", zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ops.CloseSidIdentities() })
	s := NewSidFunctionServer(ops, nil, nil, zap.NewNop())
	ctx := context.Background()
	end := v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END
	created, err := s.SidFunctionCreate(ctx, connect.NewRequest(&v1.SidFunctionCreateRequest{SidFunctions: []*v1.SidFunction{
		{TriggerPrefix: "fd00:1:21::1/128", Action: end}, {TriggerPrefix: "fd00:1:21::2/128", Action: end},
	}}))
	if err != nil || len(created.Msg.Errors) != 0 {
		t.Fatalf("SidFunctionCreate: %v %v", err, created)
	}
	if err := ops.CreateSidFunctionAs("fd00:1:21::3/128", &bpf.SidFunctionEntry{Action: uint8(end)}, nil, bpf.OwnerBuiltin, sidhold.Unknown); err != nil {
		t.Fatal(err)
	}
	flushed, err := s.SidFunctionFlush(ctx, connect.NewRequest(&v1.SidFunctionFlushRequest{ReleaseHolds: true}))
	if err != nil || flushed.Msg.DeletedCount != 2 || flushed.Msg.ReleasedHoldCount != 0 {
		t.Fatalf("flush: %v %+v, want 2 deleted, 0 released", err, flushed)
	}
	entries, err := ops.ListSidFunctions()
	if err != nil || len(entries) != 1 || entries["fd00:1:21::3/128"] == nil {
		t.Errorf("left %v (%v), want the built-in SID only", entries, err)
	}
	if holds, _ := ops.ListSidHolds(); len(holds) != 0 {
		t.Errorf("holds %+v, want none", holds)
	}
}

// A flush asked to release the operator's holds releases them even when one
// SID cannot be removed, and the error says how many it released. Before, the
// failure returned first, so no retry could release a hold while that SID
// kept failing.
func TestSidFunctionFlushReleasesHoldsPastAFailure(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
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

	const held, other = "fd00:1:21::1/128", "fd00:1:21::2/128"
	for _, p := range []string{held, other} {
		createSid(t, s, &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: p})
	}
	if _, err := s.SidFunctionDelete(ctx, connect.NewRequest(&v1.SidFunctionDeleteRequest{TriggerPrefixes: []string{held}})); err != nil {
		t.Fatal(err)
	}
	// A prefix that does not parse stands for a SID whose removal fails.
	entries := map[string]*bpf.SidFunctionEntry{other: nil, "stuck": nil}
	if _, err := s.flushAndReleaseLocked(entries, true); err == nil ||
		!strings.Contains(err.Error(), "stuck: ") || !strings.Contains(err.Error(), "released 2 holds") {
		t.Fatalf("flush with release_holds: %v, want the failed SID and the two holds released", err)
	}
	if left, err := ops.ListSidHolds(); err != nil || len(left) != 0 {
		t.Errorf("holds after the flush: %+v (%v), want none", left, err)
	}
}
