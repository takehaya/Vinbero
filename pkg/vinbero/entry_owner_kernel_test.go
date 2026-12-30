package vinbero

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// v0.2.0 and v0.2.1 removed the peer owner pin before the peer maps on
// a start with pin_maps off. Stop at each step, then enable pinning again.
func TestInterruptedPinRemovalKeepsOperatorPeer_Kernel(t *testing.T) {
	t.Run("live peer", func(t *testing.T) { checkInterruptedPeerPins(t) })
	t.Run("reverse and ESI", func(t *testing.T) { checkInterruptedPeerPins(t, "bd_peer_map") })
	t.Run("ESI only", func(t *testing.T) { checkInterruptedPeerPins(t, "bd_peer_map", "bd_peer_reverse_map") })
}

func checkInterruptedPeerPins(t *testing.T, removed ...string) {
	t.Helper()
	dir, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-peer-owners-")
	if err != nil {
		t.Skipf("bpffs not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	first, err := startWithPinDir(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	const bd = 17
	entry := &bpf.HeadendEntry{NumSegments: 1}
	src := [16]byte{0xfd, 1}
	err = first.GetMapOperations().CreateBdPeer(bd, 0, entry, [10]byte{1}, src, true)
	if err := errors.Join(err, first.Close()); err != nil {
		t.Fatal(err)
	}
	// RemoveControlPins followed pinnedControlMaps in this order.
	pins := []string{
		"sid_function_map", "sid_function_owner_map", "sid_aux_map", "aux_owner_map",
		"headend_v4_map", "headend_v4_owner_map", "headend_v6_map", "headend_v6_owner_map",
		"headend_l2_map", "fdb_map", "fdb_owner_map", "bd_peer_owner_map",
	}
	for _, name := range append(pins, removed...) {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	next, err := startWithPinDir(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = next.Close() }()
	m := next.GetMapOperations()
	if len(removed) != 0 {
		index, err := m.CreateBdPeerAtFreeIndexOwned(bd, entry, [10]byte{}, src, true, bpf.OwnerPluginBundle("next"))
		if err != nil || index != 0 {
			t.Fatalf("orphaned peer state blocked reuse of slot 0: index %d, %v", index, err)
		}
		return
	}
	exts, err := m.ListBdPeerL2Ext()
	if err != nil || exts[bpf.BdPeerKey{BdId: bd, Index: 0}].Esi != [10]byte{1} {
		t.Fatalf("live peer lost its ESI: %v, %v", exts, err)
	}
	evpn := bpf.OwnerBGPEVPN(65000)
	unicast := &bpf.HeadendEntry{NumSegments: 1, Flags: bpf.HeadendFlagFloodExclude}
	if _, err := m.CreateBdPeerAtFreeIndexOwned(bd, unicast, [10]byte{}, src, true, evpn); !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		t.Errorf("EVPN took the reverse entry: %v", err)
	}
	if _, err := m.DeleteBdPeerOwned(bd, 0, evpn); !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		t.Errorf("EVPN removed the flood peer: %v", err)
	}
	if err := m.CreateBdPeerOwned(bd, 0, entry, [10]byte{}, src, false, evpn); !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		t.Errorf("EVPN took the flood slot: %v", err)
	}
	if removed, err := m.DeleteBdPeer(bd, 0); err != nil || !removed {
		t.Fatalf("operator delete = %v, %v", removed, err)
	}
}

// Reopen actual pins through daemon startup. The child lost its entry
// before its owner could be removed. Its operator-owned parent survives.
func TestRecoverEntryOwners_Kernel(t *testing.T) {
	dir, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-entry-owners-")
	if err != nil {
		t.Skipf("bpffs not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	const parent, child = "2001:db8::/32", "2001:db8:7::/48"
	first, err := startWithPinDir(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if err := first.Close(); err != nil {
				t.Fatal(err)
			}
		}()
		m := first.GetMapOperations()
		if err := m.CreateHeadendV6(parent, &bpf.HeadendEntry{Mode: 2}, bpf.OwnerRPC); err != nil {
			t.Fatal(err)
		}
		if err := m.CreateHeadendV6(child, &bpf.HeadendEntry{Mode: 1}, bpf.OwnerPluginBundle("gone")); err != nil {
			t.Fatal(err)
		}
	}()
	main, err := ebpf.LoadPinnedMap(filepath.Join(dir, "headend_v6_map"), nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := bpf.BuildHeadendV6Key(0, child)
	if err != nil {
		t.Fatal(err)
	}
	err = main.Delete(key)
	_ = main.Close()
	if err != nil {
		t.Fatal(err)
	}

	next, err := startWithPinDir(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = next.Close() }()
	m := next.GetMapOperations()
	if tag, ok, err := m.GetHeadendV6Owner(parent); err != nil || !ok || tag != bpf.OwnerRPC {
		t.Fatalf("parent owner = %q, %v, %v", tag, ok, err)
	}
	if tag, ok, err := m.GetHeadendV6Owner(child); err != nil || ok {
		t.Fatalf("child owner = %q, %v, %v", tag, ok, err)
	}
	if err := m.CreateHeadendV6(child, &bpf.HeadendEntry{Mode: 2}, bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
}
