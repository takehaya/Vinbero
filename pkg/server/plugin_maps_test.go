package server

import (
	"context"
	"errors"
	"os"
	"testing"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"go.uber.org/zap"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// A plugin ELF built against headers from before a shared map gained
// BPF_F_RDONLY_PROG still links to the live map: its declaration takes the
// live flags and capacity. A devmap keeps its declared flags, which the
// loader already reconciles with the BPF_F_RDONLY_PROG the kernel adds.
func TestAdoptLiveMapShape(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root to create BPF maps")
	}
	live, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 64,
		Flags: unix.BPF_F_RDONLY_PROG | unix.BPF_F_NO_PREALLOC})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = live.Close() }()
	declared := &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 8, Flags: unix.BPF_F_NO_PREALLOC}
	adoptLiveMapShape(declared, live)
	if declared.Flags != live.Flags() || declared.MaxEntries != 64 {
		t.Fatalf("declaration flags=%#x max=%d, want %#x and 64", declared.Flags, declared.MaxEntries, live.Flags())
	}
	if err := declared.Compatible(live); err != nil {
		t.Fatalf("the adopted declaration does not link to the live map: %v", err)
	}

	devmap, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.DevMapHash, KeySize: 4, ValueSize: 4, MaxEntries: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = devmap.Close() }()
	declaredDev := &ebpf.MapSpec{Type: ebpf.DevMapHash, KeySize: 4, ValueSize: 4, MaxEntries: 4}
	adoptLiveMapShape(declaredDev, devmap)
	if declaredDev.Flags != 0 {
		t.Fatalf("a devmap declaration took flags %#x", declaredDev.Flags)
	}
	if err := declaredDev.Compatible(devmap); err != nil {
		t.Fatalf("a devmap declaration no longer links: %v", err)
	}
}

// xdpReturn is a program that returns action.
func xdpReturn(action int32) *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{Type: ebpf.XDP, License: "GPL", Instructions: asm.Instructions{
		asm.Mov.Imm(asm.R0, action), asm.Return(),
	}}
}

// endpointSlots is a plugin server over a live sid_endpoint_progs, and a
// reader of the program id in one of its slots (0 for an empty slot).
func endpointSlots(t *testing.T) (*PluginServer, *ebpf.Map, func(uint32) uint32) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root to load BPF programs")
	}
	daemon, err := bpf.LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	objs := &bpf.BpfObjects{}
	for name, dst := range map[string]**ebpf.Map{
		bpf.MapNameSidEndpointProgs: &objs.SidEndpointProgs,
		"sid_aux_map":               &objs.SidAuxMap, // sizes the map operations' aux allocator
	} {
		ms := daemon.Maps[name].Copy()
		ms.Pinning = ebpf.PinNone
		ms.Contents = nil
		m, err := ebpf.NewMap(ms)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		t.Cleanup(func() { _ = m.Close() })
		*dst = m
	}
	s := NewPluginServer(bpf.NewMapOperations(objs), nil, bpf.ROEnforceEnforce, zap.NewNop())
	return s, objs.SidEndpointProgs, func(slot uint32) uint32 {
		t.Helper()
		var id uint32
		if err := objs.SidEndpointProgs.Lookup(slot, &id); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			t.Fatal(err)
		}
		return id
	}
}

// endpointProgsDeclaration is how a plugin ELF declares sid_endpoint_progs.
func endpointProgsDeclaration(contents ...ebpf.MapKV) *ebpf.MapSpec {
	return &ebpf.MapSpec{Name: bpf.MapNameSidEndpointProgs, Type: ebpf.ProgramArray,
		KeySize: 4, ValueSize: 4, MaxEntries: bpf.EndpointProgMax, Contents: contents}
}

// Loading a plugin changes the slot it is registered in and no other: what
// its ELF declares as the contents of a shared PROG_ARRAY never reaches the
// live map, even for a spec the validator did not see.
func TestLoadWritesNoDeclaredContentsIntoSharedMaps(t *testing.T) {
	s, live, slotProgram := endpointSlots(t)
	builtin, err := ebpf.NewProgram(xdpReturn(1))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = builtin.Close() }()
	if err := live.Put(uint32(1), builtin); err != nil {
		t.Fatal(err)
	}
	before := slotProgram(1)

	spec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{"good": xdpReturn(2), "other": xdpReturn(2)},
		Maps: map[string]*ebpf.MapSpec{bpf.MapNameSidEndpointProgs: endpointProgsDeclaration(
			ebpf.MapKV{Key: uint32(1), Value: "other"}, ebpf.MapKV{Key: uint32(2), Value: "other"})},
	}
	msg := &v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: 32, Program: "good"}
	if err := s.load(msg, &preparedPlugin{CollectionSpec: spec}); err != nil {
		t.Fatal(err)
	}
	if slotProgram(32) == 0 {
		t.Fatal("the plugin is not in its slot")
	}
	if got := slotProgram(1); got != before {
		t.Fatalf("slot 1 holds program %d, want the built-in %d", got, before)
	}
	if got := slotProgram(2); got != 0 {
		t.Fatalf("slot 2 holds program %d, want none", got)
	}
}

// An ELF may hold several programs, each registered by name. The validator
// checks the named one, so that is the only one the kernel gets: a program
// it would refuse does not stop the load.
func TestLoadLoadsOnlyTheRegisteredProgram(t *testing.T) {
	s, _, slotProgram := endpointSlots(t)
	unchecked := xdpReturn(2)
	unchecked.Instructions = asm.Instructions{asm.Return()} // R0 is not set
	if prog, err := ebpf.NewProgram(unchecked); err == nil {
		_ = prog.Close()
		t.Fatal("the kernel accepts the program that must not be loaded")
	}
	spec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{"good": xdpReturn(2), "unchecked": unchecked},
		Maps:     map[string]*ebpf.MapSpec{bpf.MapNameSidEndpointProgs: endpointProgsDeclaration()},
	}
	msg := &v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: 32, Program: "good"}
	if err := s.load(msg, &preparedPlugin{CollectionSpec: spec}); err != nil {
		t.Fatalf("a program that is not registered stopped the load: %v", err)
	}
	if slotProgram(32) == 0 {
		t.Fatal("the plugin is not in its slot")
	}
}

// A map the ELF names in bytes that are not UTF-8 is listed under a valid
// name, so PluginList, which lists every plugin in one message, stays
// encodable.
func TestPluginListEncodesAMapNameThatIsNotUTF8(t *testing.T) {
	s, _, _ := endpointSlots(t)
	spec := &ebpf.CollectionSpec{
		Programs: map[string]*ebpf.ProgramSpec{"good": xdpReturn(2)},
		Maps:     map[string]*ebpf.MapSpec{"m\xff": {Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1}},
	}
	if err := s.load(&v1.PluginRegisterRequest{MapType: bpf.MapTypeEndpoint, Index: 32, Program: "good"}, &preparedPlugin{CollectionSpec: spec}); err != nil {
		t.Fatal(err)
	}
	resp, err := s.PluginList(context.Background(), connect.NewRequest(&v1.PluginListRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := proto.Marshal(resp.Msg); err != nil {
		t.Fatalf("PluginList does not encode: %v", err)
	}
	if got := resp.Msg.GetPlugins()[0].GetOwnedMapNames(); len(got) != 1 || got[0] != "m\uFFFD" {
		t.Fatalf("owned maps %q", got)
	}
}
