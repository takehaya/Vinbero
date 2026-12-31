package server

import (
	"context"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

func TestCreateRequiresEntries(t *testing.T) {
	ctx := context.Background()
	_, err := new(HeadendL2Server).HeadendL2Create(ctx, connect.NewRequest(&v1.HeadendL2CreateRequest{}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "headend_l2s") {
		t.Errorf("empty HeadendL2Create: %v", err)
	}
	_, err = NewSidFunctionServer(nil, nil, nil, nil).SidFunctionCreate(ctx, connect.NewRequest(&v1.SidFunctionCreateRequest{}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "sid_functions") {
		t.Errorf("empty SidFunctionCreate: %v", err)
	}
}
