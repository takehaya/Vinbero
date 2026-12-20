package server

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

func getSid(s *SidFunctionServer, prefix string) (*v1.SidFunction, error) {
	resp, err := s.SidFunctionGet(context.Background(), connect.NewRequest(&v1.SidFunctionGetRequest{TriggerPrefix: prefix}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.SidFunction, nil
}

// Get answers for the SID at exactly the prefix asked. A covering SID is
// another SID (it used to come back under the requested prefix), and a held
// address is no SID.
func TestSidFunctionGetIsExact(t *testing.T) {
	s, mapOps := newLiveSidServer(t)
	if err := mapOps.OpenSidIdentities("", zap.NewNop()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mapOps.CloseSidIdentities() })
	mapOps.SetSidHoldTime(time.Minute)

	createSid(t, s, &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: "fd00:1:1::/48"})
	if got, err := getSid(s, "fd00:1:1::/48"); err != nil || got.Action != v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END {
		t.Fatalf("Get of the SID itself: %v, %v", got, err)
	}
	if got, err := getSid(s, "fd00:1:1:5::/128"); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("Get of an uninstalled prefix under the /48: %v, %v, want NotFound", got, err)
	}

	const held = "fd00:1:1:6::/128"
	createSid(t, s, &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: held})
	if err := s.deleteOneSidFunction(held); err != nil {
		t.Fatal(err)
	}
	if got, err := getSid(s, held); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("Get of a held address: %v, %v, want NotFound", got, err)
	}
}

// NotFound means that no SID is there, so a Get that could not tell does not
// answer it.
func TestSidFunctionGetFailureIsNotNotFound(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, nil, nil)
	if _, err := getSid(s, "nope"); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("Get of a malformed prefix: %v, want InvalidArgument", err)
	}
	_ = objs.Close() // every map read fails from here on
	if _, err := getSid(s, "fd00::1/128"); connect.CodeOf(err) != connect.CodeInternal {
		t.Errorf("Get with unreadable maps: %v, want Internal", err)
	}
}
