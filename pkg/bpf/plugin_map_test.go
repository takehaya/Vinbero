package bpf

import (
	"encoding/binary"
	"fmt"
	"maps"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
)

func TestControllerMapWrites(t *testing.T) {
	program := roSpec("test", asm.Instructions{
		asm.LoadMapPtr(asm.R1, 0).WithReference("pool"), asm.FnMapLookupElem.Call(),
		asm.LoadMapPtr(asm.R1, 0).WithReference("cache"), asm.FnMapLookupElem.Call(),
		asm.LoadMapPtr(asm.R1, 0).WithReference("counter"), asm.FnMapDeleteElem.Call(),
	})
	spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{"test": program}, Maps: map[string]*ebpf.MapSpec{
		"unused": {Type: ebpf.Hash}, "counter": {Type: ebpf.Hash}, "cache": {Type: ebpf.LRUHash}, "pool": {Type: ebpf.Array}}}
	allowed, err := ValidatePluginWithMaps(spec, "test", MapTypeEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	if len(allowed) != 2 || allowed["pool"].Type != ebpf.Array || allowed["counter"].Type != ebpf.Hash {
		t.Fatal(allowed)
	}
	if allowed["pool"].ProgramWrites || !allowed["counter"].ProgramWrites {
		t.Fatalf("wrong write diagnostics: %v", allowed)
	}
}

func TestControllerMapKernel(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires BPF maps")
	}
	for _, typ := range []ebpf.MapType{ebpf.Hash, ebpf.Array, ebpf.PerCPUHash, ebpf.PerCPUArray, ebpf.LPMTrie} {
		t.Run(typ.String(), func(t *testing.T) {
			spec := &ebpf.MapSpec{Type: typ, KeySize: 4, ValueSize: 6, MaxEntries: 16}
			if typ == ebpf.LPMTrie {
				spec.Flags = unix.BPF_F_NO_PREALLOC
				spec.KeySize = 8
			}
			raw, err := ebpf.NewMap(spec)
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			m := &ControllerMap{Map: raw, Layout: PluginMapShape{Type: typ, KeySize: spec.KeySize, ValueSize: 6, MaxEntries: 16}}
			add := map[string]string{}
			var remove []string
			for i := range uint32(8) {
				var key []byte
				if typ == ebpf.LPMTrie {
					key = binary.LittleEndian.AppendUint32(key, 32)
				}
				key = binary.LittleEndian.AppendUint32(key, i)
				if !m.Layout.ValidEntry(key, []byte("123456")) {
					t.Fatal("invalid", key)
				}
				add[string(key)] = "123456"
				remove = append(remove, string(key))
			}
			if err = m.Write(add, nil); err != nil {
				t.Fatal(err)
			}
			got, err := m.Snapshot()
			if err != nil || !maps.Equal(got, add) {
				t.Fatalf("readback %v %v", got, err)
			}
			if typ == ebpf.PerCPUArray || typ == ebpf.PerCPUHash {
				var values [][6]byte
				if err = raw.Lookup([]byte(remove[0]), &values); err != nil {
					t.Fatal(err)
				}
				for _, v := range values {
					if string(v[:]) != "123456" {
						t.Fatal(v)
					}
				}
				// Read-back compares CPU 0, even when other copies differ.
				if len(values) > 1 {
					values[1][0]++
					if err := raw.Put([]byte(remove[0]), values); err != nil {
						t.Fatal(err)
					}
					got, err := m.Snapshot()
					if err != nil || !maps.Equal(got, add) {
						t.Fatalf("per-CPU comparison %v %v", got, err)
					}
				}
			}
			if err = m.Write(nil, remove); err != nil {
				t.Fatal(err)
			}
			got, err = m.Snapshot()
			if err != nil || len(got) > 0 {
				t.Fatalf("removed %v %v", got, err)
			}
		})
	}
}
func TestControllerMapKeys(t *testing.T) {
	layout := PluginMapShape{Type: ebpf.LPMTrie, KeySize: 8, ValueSize: 1}
	for _, k := range [][]byte{{33, 0, 0, 0, 0, 0, 0, 0}, {9, 0, 0, 0, 1, 1, 0, 0}, {24, 0, 0, 0, 1, 2, 3, 4}} {
		if layout.ValidEntry(k, []byte{1}) {
			t.Fatal(k)
		}
	}
	if !layout.ValidEntry([]byte{9, 0, 0, 0, 1, 128, 0, 0}, []byte{1}) {
		t.Fatal("valid /9")
	}
}

// A directly referenced private map can also be an inner map.
func TestControllerMapInner(t *testing.T) {
	inner := &ebpf.MapSpec{Name: "counter", Type: ebpf.Array, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	outer := &ebpf.MapSpec{Name: "family", Type: ebpf.ArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	spec := collectionWithMaps(map[string]*ebpf.MapSpec{"family": outer, "counter": inner})
	spec.Programs["xdp_entry"] = roSpec("xdp_entry", asm.Instructions{
		asm.LoadMapPtr(asm.R1, 0).WithReference("counter"), asm.FnMapLookupElem.Call(),
		asm.LoadMapPtr(asm.R1, 0).WithReference("family"), asm.FnMapLookupElem.Call(),
	})
	for _, initializer := range []bool{true, false} {
		outer.InnerMap = inner.Copy()
		outer.Contents = nil
		if initializer {
			outer.InnerMap.Name = "template"
			outer.Contents = []ebpf.MapKV{{Key: uint32(0), Value: "counter"}}
		}
		allowed, err := ValidatePluginWithMaps(spec, "xdp_entry", MapTypeEndpoint)
		if err != nil {
			t.Fatal(err)
		}
		if len(allowed) != 1 || allowed["counter"].Type != ebpf.Array {
			t.Fatalf("initializer=%t: want only the inner map: %v", initializer, allowed)
		}
	}
}

func checkROWrites(spec *ebpf.ProgramSpec, coll *ebpf.CollectionSpec, roMaps map[string]struct{}) error {
	if len(roMaps) == 0 {
		return nil
	}
	flow, err := analyzePluginFlow(spec.Instructions, coll)
	if err != nil {
		return fmt.Errorf("plugin program %q cannot be checked: %w", spec.Name, err)
	}
	return (&roCheck{flow: flow, coll: coll, roMaps: roMaps}).checkROWrites(spec.Name)
}

// LPM compares only the prefix. Treating the host bits as part of the
// key would remove the new entry immediately after updating it.
func TestControllerMapProgramPrefix(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires BPF maps")
	}
	raw, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.LPMTrie, KeySize: 8, ValueSize: 1, MaxEntries: 8, Flags: unix.BPF_F_NO_PREALLOC})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	m := &ControllerMap{Map: raw, Layout: PluginMapShape{Type: ebpf.LPMTrie, KeySize: 8, ValueSize: 1, MaxEntries: 8}}
	want := map[string]string{
		"\x00\x00\x00\x00\x00\x00\x00\x00": "\x00",
		"\x17\x00\x00\x00\x0a\x00\x00\x00": "\x17",
		"\x18\x00\x00\x00\x0a\x00\x01\x00": "\x18",
		"\x20\x00\x00\x00\x0a\x00\x01\x07": "\x20",
	}
	for _, bits := range []byte{0, 23, 24, 32} {
		k := []byte{bits, 0, 0, 0, 10, 0, 1, 7}
		if err := raw.Put(k, []byte{bits}); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := m.Snapshot(); err != nil || !maps.Equal(got, want) {
		t.Fatalf("read back %x, %v, want %x", got, err, want)
	}
}

// A zero CPU 0 is still a populated array slot if another CPU wrote it.
// Compare against zero for a declared key, but clear it on withdrawal.
func TestControllerMapPerCPUZero(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires BPF maps")
	}
	raw, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 4, MaxEntries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	var values []uint32
	if err := raw.Lookup(uint32(0), &values); err != nil {
		t.Fatal(err)
	}
	if len(values) < 2 {
		t.Skip("requires two possible CPUs")
	}
	values[1] = 7
	if err := raw.Put(uint32(0), values); err != nil {
		t.Fatal(err)
	}
	m := &ControllerMap{Map: raw, Layout: PluginMapShape{Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 4, MaxEntries: 1}}
	const zero = "\x00\x00\x00\x00"
	if got, err := m.Snapshot(); err != nil || got[zero] != zero {
		t.Fatalf("missing nonempty slot %x (%v)", got, err)
	}
}

func TestQuerySlotCounters(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires BPF maps")
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: 16, MaxEntries: 32})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	n, err := ebpf.PossibleCPU()
	if err != nil {
		t.Fatal(err)
	}
	counts := make([]BpfStatsEntry, n)
	for i := range counts {
		counts[i].Packets = 1
		counts[i].Bytes = 100
	}
	if err := m.Put(uint32(16), counts); err != nil {
		t.Fatal(err)
	}
	objs := &BpfObjects{}
	objs.SlotStatsHeadendV4 = m
	ops := &MapOperations{objs: objs}
	got, err := ops.ReadSlot(MapTypeHeadendV4, 16)
	if err != nil || got.Packets != uint64(n) || got.Bytes != uint64(100*n) {
		t.Fatal(got, err)
	}
}
