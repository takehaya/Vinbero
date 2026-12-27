package server

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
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

// registerMu also covers the loading, which keeps the parsed spec in memory:
// a second registration is not parsed until the first has been loaded.
func TestRegisterParsesAfterTheLoadBeforeIt(t *testing.T) {
	elf, err := os.ReadFile(recordFixture)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("build the plugin fixture: make -C sdk/examples/plugin-end")
	}
	if err != nil {
		t.Fatal(err)
	}
	s := NewPluginServer(nil, nil, bpf.ROEnforceEnforce, zap.NewNop())
	s.SetRecordDir(t.TempDir())
	loading, release := make(chan struct{}), make(chan struct{})
	s.loadFn = func(*v1.PluginRegisterRequest, *preparedPlugin) error {
		close(loading)
		<-release
		return nil
	}
	register := func(req *v1.PluginRegisterRequest, done chan<- error) {
		_, err := s.PluginRegister(context.Background(), connect.NewRequest(req))
		done <- err
	}
	first, second := make(chan error, 1), make(chan error, 1)
	go register(&v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: 33, Program: "plugin_end", BpfElf: elf}, first)
	<-loading
	go register(&v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: 34, Program: "prog", BpfElf: []byte("x")}, second)
	select {
	case err := <-second:
		t.Fatalf("parsed while another registration was loading: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatalf("first registration: %v", err)
	}
	if err := <-second; connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("second registration: %v", err)
	}
}

// A daemon constant that does not fit the variable of that name in the ELF is
// a variable the plugin declares with another size, so the registration is
// refused as the caller's to fix. plugin-end declares enable_stats as one byte.
func TestPrepareRefusesAConstantOfAnotherSizeAsInvalid(t *testing.T) {
	elf, err := os.ReadFile(recordFixture)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("build the plugin fixture: make -C sdk/examples/plugin-end")
	}
	if err != nil {
		t.Fatal(err)
	}
	req := &v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: 33, Program: "plugin_end", BpfElf: elf}
	s := NewPluginServer(nil, map[string]any{"enable_stats": uint8(1)}, bpf.ROEnforceEnforce, zap.NewNop())
	if _, err := s.prepare(req); err != nil {
		t.Fatalf("the daemon's own constant: %v", err)
	}
	s = NewPluginServer(nil, map[string]any{"enable_stats": uint64(1)}, bpf.ROEnforceEnforce, zap.NewNop())
	_, err = s.prepare(req)
	if connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "enable_stats") {
		t.Fatalf("a constant of another size: %v", err)
	}
}

// plugin-end includes the SDK's map declarations, but only uses a subset.
// Give it the policy map ABI from before weighted segment lists.
func TestRegisterPluginWithOldPolicyMap(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires BPF_PROG_LOAD")
	}
	elf, err := os.ReadFile(recordFixture)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("build the plugin fixture: make -C sdk/examples/plugin-end")
	}
	if err != nil {
		t.Fatal(err)
	}
	spec, err := bpf.LoadPluginCollectionSpec(elf)
	if err != nil {
		t.Fatal(err)
	}
	const name = "sr_policy_map"
	spec.Maps[name] = &ebpf.MapSpec{Name: name, Type: ebpf.Hash, KeySize: 4, ValueSize: 164, MaxEntries: 1024,
		Key: &btf.Typedef{Name: "__u32", Type: &btf.Int{Size: 4}}, Value: &btf.Struct{Name: "sr_policy_value", Size: 164}}
	req := &v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: 33, Program: "plugin_end", BpfElf: elf}

	used := spec.Copy()
	used.Programs["other"] = &ebpf.ProgramSpec{Instructions: asm.Instructions{asm.LoadMapPtr(asm.R1, 0).WithReference(name)}}
	if _, err := bpf.ValidatePluginWithMaps(used, req.Program, req.MapType); err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "rebuild") {
		t.Fatalf("old policy map in use: %v", err)
	}

	layouts, err := bpf.ValidatePluginWithMaps(spec, req.Program, req.MapType)
	if err != nil {
		t.Fatal(err)
	}
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer objs.Close()
	s := NewPluginServer(bpf.NewMapOperations(objs), nil, bpf.ROEnforceEnforce, zap.NewNop())
	if err := s.load(req, &preparedPlugin{spec, layouts}); err != nil {
		t.Fatal(err)
	}
	if id, err := slotProgram(objs, req.Index); err != nil || id == 0 {
		t.Fatal(id, err)
	}
}
