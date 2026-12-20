package server

import (
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// A registration goes through the loader that checks the declared sizes, and
// its refusal is the caller's mistake.
func TestPrepareChecksELFSize(t *testing.T) {
	s := NewPluginServer(nil, nil, bpf.ROEnforceWarn, zap.NewNop())
	_, err := s.prepare(&v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: 32, Program: "prog",
		BpfElf: make([]byte, bpf.MaxPluginELFSize+1)})
	if connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "the limit is") {
		t.Errorf("got %v", err)
	}
}
