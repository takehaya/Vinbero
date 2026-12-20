package server

import (
	"context"
	"strings"
	"testing"
	"time"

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

// A registration that is being parsed or waits for its turn holds up neither
// an unregister nor anything else that takes slotMu.
func TestRegisterWaitsWithoutTheSlotLock(t *testing.T) {
	s := NewPluginServer(nil, nil, bpf.ROEnforceWarn, zap.NewNop())
	s.registerMu.Lock() // another registration is being parsed
	done := make(chan error, 1)
	go func() {
		_, err := s.PluginRegister(context.Background(), connect.NewRequest(&v1.PluginRegisterRequest{
			MapType: bpf.MapTypeEndpoint, Index: 32, Program: "prog", BpfElf: []byte("x")}))
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("parsed beside another registration: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	if !s.slotMu.TryLock() {
		t.Error("a waiting registration holds slotMu")
	} else {
		s.slotMu.Unlock()
	}
	s.registerMu.Unlock()
	if err := <-done; connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("got %v", err)
	}

	// The parsing itself goes ahead while slotMu is held elsewhere: an ELF
	// it refuses is refused without waiting for slotMu.
	s.slotMu.Lock()
	defer s.slotMu.Unlock()
	go func() {
		_, err := s.PluginRegister(context.Background(), connect.NewRequest(&v1.PluginRegisterRequest{
			MapType: bpf.MapTypeEndpoint, Index: 32, Program: "prog", BpfElf: []byte("x")}))
		done <- err
	}()
	select {
	case err := <-done:
		if connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("parsing waited for slotMu")
	}
}
