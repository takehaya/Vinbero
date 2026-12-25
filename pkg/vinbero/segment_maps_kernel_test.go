package vinbero

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/takehaya/vinbero/pkg/bpf"
)

var keptPeer = bpf.EsiPeer{Esi: esi2, Source: netip.MustParseAddr("fd00:2:2::").As16()}

func esiPeers(t *testing.T, v *Vinbero) []bpf.EsiPeer {
	t.Helper()
	peers, err := v.mapOps.ListEsiPeers()
	if err != nil {
		t.Fatalf("ListEsiPeers: %v", err)
	}
	return peers
}

// esi_map and esi_peer_map are pinned, and a graceful restart keeps what
// the programs it takes over forward with: the members the earlier run
// wrote are still there. A start whose earlier programs do not use these
// pins (a start without graceful restart, or after a build whose load did
// not pin them, as a downgrade leaves) starts with new, empty maps instead,
// as when they were not pinned, and leaves the earlier programs' maps as
// they were. Needs root.
func TestGracefulRestart_KernelKeepsSegmentMaps(t *testing.T) {
	withKernelNetns(t)
	addVeth(t, "kes0", "kes0p")
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-es-test-")
	if err != nil {
		t.Skipf("bpffs not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })

	v1 := newRestartVinbero(t, pinDir, true, "kes0")
	if err := v1.mapOps.CreateEsiPeer(keptPeer.Esi, keptPeer.Source); err != nil {
		t.Fatal(err)
	}
	if err := v1.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for _, name := range []string{"esi_map", "esi_peer_map"} {
		if _, err := os.Stat(filepath.Join(pinDir, name)); err != nil {
			t.Errorf("%s is not pinned: %v", name, err)
		}
	}

	v2 := newRestartVinbero(t, pinDir, true, "kes0")
	if !v2.keepSegments {
		t.Error("a graceful restart over the earlier programs' pins does not keep the segment maps")
	}
	if got := esiPeers(t, v2); len(got) != 1 || got[0] != keptPeer {
		t.Errorf("esi_peer_map after a graceful restart = %v, want [%v]", got, keptPeer)
	}
	if err := v2.TakeOverPrograms(); err != nil {
		t.Fatalf("TakeOverPrograms: %v", err)
	}
	gen2, err := v2.generation()
	if err != nil {
		t.Fatal(err)
	}
	if err := v2.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// The running load did not pin the segment maps, as a build before
	// this one does not: the pins hold what nothing forwards with.
	for _, name := range []string{esiMapPin, esiPeerMapPin} {
		if err := os.Remove(filepath.Join(pinDir, "links", progArrayDir, gen2, name)); err != nil {
			t.Fatal(err)
		}
	}
	earlier, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, "esi_peer_map"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = earlier.Close() }()
	v3 := newRestartVinbero(t, pinDir, true, "kes0")
	if v3.keepSegments {
		t.Error("a graceful restart keeps segment maps the running programs do not use")
	}
	if got := esiPeers(t, v3); len(got) != 0 {
		t.Errorf("esi_peer_map = %v, want a new, empty one", got)
	}
	// The programs still attached keep the map they had, as it was.
	key := bpf.BpfEsiPeerKey{Esi: keptPeer.Esi, SrcAddr: keptPeer.Source}
	var present uint8
	if err := earlier.Lookup(&key, &present); err != nil {
		t.Errorf("the earlier programs' esi_peer_map lost its member: %v", err)
	}
	if err := v3.mapOps.CreateEsiPeer(keptPeer.Esi, keptPeer.Source); err != nil {
		t.Fatal(err)
	}
	if err := v3.TakeOverPrograms(); err != nil {
		t.Fatalf("TakeOverPrograms: %v", err)
	}
	if err := v3.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	v4 := newRestartVinbero(t, pinDir, false, "kes0")
	defer func() { _ = v4.Close() }()
	if v4.keepSegments {
		t.Error("a start without graceful restart keeps the segment maps")
	}
	if got := esiPeers(t, v4); len(got) != 0 {
		t.Errorf("esi_peer_map after a start without graceful restart = %v, want it emptied", got)
	}
}
