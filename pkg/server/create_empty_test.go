package server

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestEmptyCreatesWarnAndSucceed(t *testing.T) {
	ctx := context.Background()
	core, logs := observer.New(zap.WarnLevel)
	l2 := NewHeadendL2Server(nil)
	l2.logger = zap.New(core)
	sid := NewSidFunctionServer(nil, nil, nil, zap.New(core))
	check := func(rpc string) {
		t.Helper()
		got := logs.TakeAll()
		if len(got) != 1 || got[0].Level != zap.WarnLevel || got[0].Message != "create request without entries; nothing done" || got[0].ContextMap()["rpc"] != rpc {
			t.Errorf("%s warnings = %v", rpc, got)
		}
	}
	for _, entries := range [][]*v1.HeadendL2{nil, {}} {
		resp, err := l2.HeadendL2Create(ctx, connect.NewRequest(&v1.HeadendL2CreateRequest{HeadendL2S: entries}))
		if err != nil || len(resp.Msg.Created)+len(resp.Msg.Errors) != 0 {
			t.Errorf("empty HeadendL2Create: %v, %v", resp, err)
		}
		check("HeadendL2Create")
	}
	for _, entries := range [][]*v1.SidFunction{nil, {}} {
		resp, err := sid.SidFunctionCreate(ctx, connect.NewRequest(&v1.SidFunctionCreateRequest{SidFunctions: entries}))
		if err != nil || len(resp.Msg.Created)+len(resp.Msg.Errors) != 0 {
			t.Errorf("empty SidFunctionCreate: %v, %v", resp, err)
		}
		check("SidFunctionCreate")
	}
}
