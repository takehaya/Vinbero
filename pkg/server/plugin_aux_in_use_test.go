package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// PluginAuxFree refuses an index a SID refers to with FailedPrecondition;
// PluginAuxPurge keeps it, frees the rest and reports it.
func TestPluginAux_FreeAndPurgeKeepAnIndexInUse(t *testing.T) {
	ctx := context.Background()
	m := headendRPCMapOps(t)
	s := NewPluginServer(m, nil, bpf.ROEnforceWarn, zap.NewNop())
	const slot = bpf.EndpointPluginBase
	var idx [2]uint32
	for i := range idx {
		resp, err := s.PluginAuxAlloc(ctx, connect.NewRequest(&v1.PluginAuxAllocRequest{
			MapType: bpf.MapTypeEndpoint, Slot: slot, Payload: &v1.PluginAuxAllocRequest_Raw{Raw: []byte{1}}}))
		if err != nil {
			t.Fatal(err)
		}
		idx[i] = resp.Msg.Index
	}
	const prefix = "fd00:1:a13::1/128"
	if err := m.CreateSidFunctionWithAuxIndex(prefix, &bpf.SidFunctionEntry{Action: slot, AuxIndex: uint16(idx[0])},
		bpf.AuxOwnerPluginTag(bpf.MapTypeEndpoint, slot), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	free := func() error {
		_, err := s.PluginAuxFree(ctx, connect.NewRequest(&v1.PluginAuxFreeRequest{
			MapType: bpf.MapTypeEndpoint, Slot: slot, Index: idx[0]}))
		return err
	}
	if err := free(); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("free of an index in use: %v, want FailedPrecondition", err)
	}
	resp, err := s.PluginAuxPurge(ctx, connect.NewRequest(&v1.PluginAuxPurgeRequest{MapType: bpf.MapTypeEndpoint, Slot: slot}))
	if err != nil || resp.Msg.PurgedCount != 1 || !slices.Equal(resp.Msg.InUseIndices, idx[:1]) {
		t.Fatalf("purge = %v, %v; want 1 purged and index %d kept", resp, err, idx[0])
	}
	if err := m.DeleteSidFunction(prefix, bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if err := free(); err != nil {
		t.Fatalf("free once the SID is gone: %v", err)
	}
}

// A register puts the program into its slot and only then adds it to the
// registry. A purge of that slot in between waits for the register and then
// refuses, instead of zeroing the aux of the plugin that just went in.
func TestPluginAuxPurge_WaitsForARegister(t *testing.T) {
	elf, err := os.ReadFile(recordFixture)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("build the plugin fixture: make -C sdk/examples/plugin-end")
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	m := headendRPCMapOps(t)
	s := NewPluginServer(m, nil, bpf.ROEnforceWarn, zap.NewNop())
	const slot = bpf.EndpointPluginBase
	owner := bpf.AuxOwnerPluginTag(bpf.MapTypeEndpoint, slot)
	if _, err := m.AllocPluginAux(owner); err != nil {
		t.Fatal(err)
	}
	inSlot, finish := make(chan struct{}), make(chan struct{})
	s.loadFn = func(msg *v1.PluginRegisterRequest, _ *ebpf.CollectionSpec) error {
		close(inSlot) // the program is in its slot, the registry does not say so yet
		<-finish
		s.mu.Lock()
		defer s.mu.Unlock()
		s.registry[pluginSlotKey{MapType: msg.MapType, Slot: msg.Index}] = &pluginEntry{program: msg.Program}
		return nil
	}
	registered, purged := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := s.PluginRegister(ctx, connect.NewRequest(&v1.PluginRegisterRequest{
			MapType: bpf.MapTypeEndpoint, Index: slot, Program: "plugin_end", BpfElf: elf}))
		registered <- err
	}()
	select {
	case <-inSlot:
	case err := <-registered:
		t.Fatalf("register did not reach its load: %v", err)
	}
	go func() {
		_, err := s.PluginAuxPurge(ctx, connect.NewRequest(&v1.PluginAuxPurgeRequest{MapType: bpf.MapTypeEndpoint, Slot: slot}))
		purged <- err
	}()
	select {
	case err := <-purged:
		t.Errorf("the purge ran while the register was between slot and registry: %v", err)
		purged <- err
	case <-time.After(100 * time.Millisecond):
	}
	close(finish)
	if err := <-registered; err != nil {
		t.Fatal(err)
	}
	if err := <-purged; connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("purge after the register: %v, want FailedPrecondition", err)
	}
	if n := m.CountAuxByOwner(owner); n != 1 {
		t.Errorf("%d aux indices left to the registered plugin, want 1", n)
	}
}

// An allocation reserves its index and then writes the payload. A purge
// cannot run in between: it and the allocation take the same lock.
func TestPluginAuxAlloc_WaitsForThePurgeLock(t *testing.T) {
	m := headendRPCMapOps(t)
	s := NewPluginServer(m, nil, bpf.ROEnforceWarn, zap.NewNop())
	const slot = bpf.EndpointPluginBase
	owner := bpf.AuxOwnerPluginTag(bpf.MapTypeEndpoint, slot)
	s.slotMu.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := s.PluginAuxAlloc(context.Background(), connect.NewRequest(&v1.PluginAuxAllocRequest{
			MapType: bpf.MapTypeEndpoint, Slot: slot, Payload: &v1.PluginAuxAllocRequest_Raw{Raw: []byte{1}}}))
		done <- err
	}()
	time.Sleep(100 * time.Millisecond)
	if n := m.CountAuxByOwner(owner); n != 0 {
		t.Errorf("%d indices allocated under a running purge, want 0", n)
	}
	s.slotMu.Unlock()
	if err := <-done; err != nil || m.CountAuxByOwner(owner) != 1 {
		t.Fatalf("allocation after the purge: %v, %d indices", err, m.CountAuxByOwner(owner))
	}
}

// A purge that cannot free every index still names the ones it kept because
// a SID refers to them: they need the SID removed, the others a retry.
func TestPluginAuxPurge_FailureNamesTheIndicesInUse(t *testing.T) {
	ctx := context.Background()
	m := headendRPCMapOps(t)
	s := NewPluginServer(m, nil, bpf.ROEnforceWarn, zap.NewNop())
	const slot = bpf.EndpointPluginBase
	var idx [3]uint32
	for i := range idx {
		resp, err := s.PluginAuxAlloc(ctx, connect.NewRequest(&v1.PluginAuxAllocRequest{
			MapType: bpf.MapTypeEndpoint, Slot: slot, Payload: &v1.PluginAuxAllocRequest_Raw{Raw: []byte{1}}}))
		if err != nil {
			t.Fatal(err)
		}
		idx[i] = resp.Msg.Index
	}
	if err := m.CreateSidFunctionWithAuxIndex("fd00:1:a13::2/128", &bpf.SidFunctionEntry{Action: slot, AuxIndex: uint16(idx[0])},
		bpf.AuxOwnerPluginTag(bpf.MapTypeEndpoint, slot), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	m.FailPluginAuxZeroForTest(errors.New("injected"), func(i uint32) bool { return i == idx[2] })
	t.Cleanup(func() { m.FailPluginAuxZeroForTest(nil, nil) })
	_, err := s.PluginAuxPurge(ctx, connect.NewRequest(&v1.PluginAuxPurgeRequest{MapType: bpf.MapTypeEndpoint, Slot: slot}))
	if connect.CodeOf(err) != connect.CodeInternal || !strings.Contains(err.Error(), fmt.Sprintf("kept [%d]", idx[0])) ||
		!strings.Contains(err.Error(), fmt.Sprintf("entry %d:", idx[2])) {
		t.Fatalf("purge with a failing zero-write = %v; want Internal naming kept index %d and failed index %d", err, idx[0], idx[2])
	}
	owner := bpf.AuxOwnerPluginTag(bpf.MapTypeEndpoint, slot)
	for _, i := range []uint32{idx[0], idx[2]} {
		if aux, err := m.GetSidAux(i); m.AuxIndexOwner(i) != owner || err != nil || !bpf.SidAuxPluginRawEqual(aux, []byte{1}) {
			t.Fatalf("index %d after the failed purge: owner %q, aux %v (%v); want it kept with its aux", i, m.AuxIndexOwner(i), aux, err)
		}
	}
	if got := m.AuxIndexOwner(idx[1]); got != "" {
		t.Fatalf("index %d after the failed purge: owner %q, want it free", idx[1], got)
	}
	m.FailPluginAuxZeroForTest(nil, nil)
	resp, err := s.PluginAuxPurge(ctx, connect.NewRequest(&v1.PluginAuxPurgeRequest{MapType: bpf.MapTypeEndpoint, Slot: slot}))
	if err != nil || resp.Msg.PurgedCount != 1 || !slices.Equal(resp.Msg.InUseIndices, idx[:1]) || m.AuxIndexOwner(idx[2]) != "" {
		t.Fatalf("purge again = %v, %v, owner of %d %q; want it freed and %d kept", resp, err, idx[2], m.AuxIndexOwner(idx[2]), idx[0])
	}
}
