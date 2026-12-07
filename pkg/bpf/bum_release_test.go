package bpf

import (
	"errors"
	"os"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

// BumFloodCycle builds the reference cycle xdp BUM mode leaves: an inner
// flood devmap in objs' bum_flood_map whose entry carries bum_remote_egress,
// which uses bum_flood_map. It returns the ids the cycle keeps alive: the
// egress program's and bum_flood_map's.
func bumFloodCycle(t *testing.T, objs *BpfObjects) (ebpf.ProgramID, ebpf.MapID) {
	t.Helper()
	inner, err := ebpf.NewMap(&ebpf.MapSpec{Type: ebpf.DevMapHash, KeySize: 4, ValueSize: 8, MaxEntries: bumDevmapMaxEntries})
	if err != nil {
		t.Fatalf("create inner devmap: %v", err)
	}
	defer func() { _ = inner.Close() }()
	if err := inner.Put(BumSlotKeyBase, devmapVal{Ifindex: 1, ProgFD: uint32(objs.BumRemoteEgress.FD())}); err != nil {
		t.Fatalf("add a remote slot with bum_remote_egress: %v", err)
	}
	if err := objs.BumFloodMap.Put(uint32(bumTestBD), inner); err != nil {
		t.Fatalf("install the flood devmap: %v", err)
	}
	pinfo, err := objs.BumRemoteEgress.Info()
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := pinfo.ID()
	minfo, err := objs.BumFloodMap.Info()
	if err != nil {
		t.Fatal(err)
	}
	mid, _ := minfo.ID()
	return pid, mid
}

// waitGone waits until neither id exists: the kernel frees programs and maps
// after an RCU grace period, off the closing thread.
func waitGone(t *testing.T, prog ebpf.ProgramID, m ebpf.MapID) bool {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		p, perr := ebpf.NewProgramFromID(prog)
		if perr == nil {
			_ = p.Close()
		}
		mm, merr := ebpf.NewMapFromID(m)
		if merr == nil {
			_ = mm.Close()
		}
		if errors.Is(perr, os.ErrNotExist) && errors.Is(merr, os.ErrNotExist) {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// With the flood devmaps emptied, closing the collection frees the egress
// program and bum_flood_map; without, the cycle keeps both (and the maps the
// program uses) for good. Needs root.
func TestReleaseBumFloodBreaksTheCycle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (BPF collection load)")
	}
	objs, err := ReadCollection(xdpBumConstants, nil)
	if err != nil {
		t.Fatalf("load collection: %v", err)
	}
	prog, m := bumFloodCycle(t, objs)
	n, err := ReleaseBumFlood(objs.BumFloodMap)
	if err != nil || n != 1 {
		t.Fatalf("ReleaseBumFlood = %d, %v; want 1 bridge domain", n, err)
	}
	if err := objs.Close(); err != nil {
		t.Fatal(err)
	}
	if !waitGone(t, prog, m) {
		t.Fatalf("bum_remote_egress (id %d) or bum_flood_map (id %d) outlived the collection", prog, m)
	}
}

// A sync released for shutdown installs no devmap again, whatever rebuild
// runs after: one would close the cycle once more.
func TestBumDevmapSyncReleaseStopsRebuilds(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (BPF collection load)")
	}
	objs, err := ReadCollection(xdpBumConstants, nil)
	if err != nil {
		t.Fatalf("load collection: %v", err)
	}
	defer func() { _ = objs.Close() }()
	s := NewBumDevmapSync(objs, func(uint16) uint8 { return BumModeXDP }, func(UplinkQuery) (BumUplink, error) { return BumUplink{Ifindex: 1}, nil }, nil)
	bumFloodCycle(t, objs)
	if err := s.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if got := devmapEntries(t, objs.BumFloodMap, bumTestBD); got != nil {
		t.Fatalf("flood devmap left after Release: %v", got)
	}
	spec := &ebpf.MapSpec{Type: ebpf.DevMapHash, KeySize: 4, ValueSize: 8, MaxEntries: bumDevmapMaxEntries}
	flood, err := ebpf.NewMap(spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := flood.Put(BumSlotKeyBase, devmapVal{Ifindex: 1, ProgFD: uint32(objs.BumRemoteEgress.FD())}); err != nil {
		t.Fatal(err)
	}
	local, err := ebpf.NewMap(spec)
	if err != nil {
		t.Fatal(err)
	}
	b := &bdBuild{bd: bumTestBD, flood: flood, local: local}
	if err := s.installLocked([]*bdBuild{b}, map[string]struct{}{}); err != nil {
		t.Fatalf("installLocked after Release: %v", err)
	}
	if got := devmapEntries(t, objs.BumFloodMap, bumTestBD); got != nil {
		t.Errorf("a rebuild after Release installed %v", got)
	}
}
