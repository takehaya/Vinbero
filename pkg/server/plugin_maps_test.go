package server

import (
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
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
