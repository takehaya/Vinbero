package cplane

import (
	"encoding/binary"
	"maps"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// Each run increments the first backend's counter and writes a third
// row of its own. That row fills the hash, forcing a real write failure.
func TestMapProgramCounterBPF(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires BPF maps and XDP test runs")
	}
	raw, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 8, MaxEntries: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.XDP, License: "GPL", Instructions: asm.Instructions{
		asm.LoadMapPtr(asm.R6, raw.FD()),
		asm.StoreImm(asm.RFP, -4, 1, asm.Word),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "exit"),
		asm.Add.Imm(asm.R0, 4), asm.Mov.Imm(asm.R1, 1),
		asm.StoreXAdd(asm.R0, asm.R1, asm.Word),
		asm.StoreImm(asm.RFP, -4, 3, asm.Word),
		asm.Mov.Imm(asm.R1, 9), asm.StoreMem(asm.RFP, -16, asm.R1, asm.DWord),
		asm.Mov.Reg(asm.R1, asm.R6),
		asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, -4),
		asm.Mov.Reg(asm.R3, asm.RFP), asm.Add.Imm(asm.R3, -16),
		asm.Mov.Imm(asm.R4, 0), asm.FnMapUpdateElem.Call(),
		asm.Mov.Imm(asm.R0, 2).WithSymbol("exit"), asm.Return(),
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer prog.Close()
	table := &bpf.ControllerMap{Map: raw, Layout: bpf.PluginMapShape{Type: ebpf.Hash, KeySize: 4, ValueSize: 8, MaxEntries: 3}}
	state := &mapState{table: table}
	owner := mapOwner{order: []string{backends}, tables: map[string]*mapState{backends: state}}
	word := func(n uint32) string { return string(binary.LittleEndian.AppendUint32(nil, n)) }
	apply := func(set rows) error {
		state.declared, state.clean = set, false
		_, err := owner.apply(map[string]mapDiff{})
		return err
	}
	check := func(backend, other, count uint32) {
		t.Helper()
		if err := apply(rows{word(1): word(backend) + word(0), word(2): word(other) + word(0)}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := prog.Test(make([]byte, 64)); err != nil {
			t.Fatal(err)
		}
		live, err := table.Snapshot()
		if err != nil || live[word(1)] != word(backend)+word(count) || live[word(3)] != word(9)+word(0) {
			t.Fatalf("want backend %d count %d and program row, got %x (%v)", backend, count, live, err)
		}
	}
	check(10, 20, 1)
	check(10, 20, 2)
	check(10, 21, 3)
	check(11, 21, 1)
	want := state.declared
	full := maps.Clone(want)
	full[word(4)] = word(40) + word(0)
	if err := apply(full); err == nil {
		t.Fatal("insert into full hash succeeded")
	}
	if err := apply(want); err != nil {
		t.Fatal(err)
	}
	if live, err := table.Snapshot(); err != nil || !maps.Equal(live, want) {
		t.Fatalf("read-back left %x (%v), want %x", live, err, want)
	}
}
