package vinbero

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	apiv1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
)

func startWithPinDir(t *testing.T, pinDir string) (*Vinbero, error) {
	t.Helper()
	yaml := "internal:\n  bpf:\n    device_mode: generic\n" +
		"settings:\n  state_path: " + filepath.Join(t.TempDir(), "state.json") +
		"\n  pin_maps:\n    enabled: true\n    path: " + pinDir + "\n"
	cfg, err := config.Load(yaml)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	return NewVinbero(cfg, zap.NewNop())
}

// A pin dir whose aux_owner_map lost its tags while SID entries still refer
// to aux indices is refused at start, with the guidance for incompatible
// pins; the start does not run on an allocator that would hand those indices
// out again. Removing the pin directory lets the daemon start. Needs root.
func TestAuxOwnersMissingRefusesStart_Kernel(t *testing.T) {
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-auxowner-test-")
	if err != nil {
		t.Skipf("bpffs not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })

	v1, err := startWithPinDir(t, pinDir)
	if err != nil {
		t.Fatalf("first start: %v", err)
	}
	nh := [16]byte{0xfe, 0x80, 15: 1}
	if err := v1.GetMapOperations().CreateSidFunction("fc00:7::1/128",
		&bpf.SidFunctionEntry{Action: uint8(apiv1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X)}, bpf.NewSidAuxNexthop(nh), bpf.OwnerBuiltin); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := v1.Close(); err != nil {
		t.Fatal(err)
	}

	owners, err := ebpf.LoadPinnedMap(filepath.Join(pinDir, "aux_owner_map"), nil)
	if err != nil {
		t.Fatal(err)
	}
	zero := make([]byte, owners.ValueSize())
	for i := uint32(0); i < owners.MaxEntries(); i++ {
		if err := owners.Put(i, zero); err != nil {
			t.Fatal(err)
		}
	}
	_ = owners.Close()

	v2, err := startWithPinDir(t, pinDir)
	if err == nil {
		_ = v2.Close()
		t.Fatal("started with aux indices whose owners are unknown")
	}
	if !errors.Is(err, bpf.ErrAuxOwnersMissing) ||
		!strings.Contains(err.Error(), pinDir) || !strings.Contains(err.Error(), "forwarding interruption") ||
		!strings.Contains(err.Error(), "persistence.md#rebuilding-pinned-maps") {
		t.Fatalf("start error %q, want ErrAuxOwnersMissing naming %s and the pin directory guidance", err, pinDir)
	}

	if err := os.RemoveAll(pinDir); err != nil {
		t.Fatal(err)
	}
	v3, err := startWithPinDir(t, pinDir)
	if err != nil {
		t.Fatalf("start after removing the pin directory: %v", err)
	}
	_ = v3.Close()
}
