package vinbero

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/takehaya/vinbero/pkg/bpf"
)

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
