package vinbero

import (
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/zap"

	apiv1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
)

func startUnpinnedAt(t *testing.T, pinDir string) (*Vinbero, error) {
	t.Helper()
	yaml := "internal:\n  bpf:\n    device_mode: generic\n" +
		"settings:\n  state_path: " + filepath.Join(t.TempDir(), "state.json") +
		"\n  pin_maps:\n    enabled: false\n    path: " + pinDir + "\n"
	cfg, err := config.Load(yaml)
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	return NewVinbero(cfg, zap.NewNop())
}

// pin_maps on, then off, then on again: the third start begins with empty
// maps. The run with pin_maps off kept its maps unpinned, so a SID it
// deleted would otherwise come back from the first run's pins, with the
// first run's aux. A start with pin_maps off that ends before it is
// complete leaves the pins, so going back to pin_maps on after it keeps
// them. Needs root.
func TestPinMapsOffRemovesEarlierPins_Kernel(t *testing.T) {
	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "vinbero-pinoff-test-")
	if err != nil {
		t.Skipf("bpffs not writable: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(pinDir) })
	const sid = "fc00:7::1/128"

	v1, err := startWithPinDir(t, pinDir)
	if err != nil {
		t.Fatalf("first start (pin_maps on): %v", err)
	}
	nh := [16]byte{0xfe, 0x80, 15: 1}
	if err := v1.GetMapOperations().CreateSidFunction(sid,
		&bpf.SidFunctionEntry{Action: uint8(apiv1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X)}, bpf.NewSidAuxNexthop(nh), bpf.OwnerBuiltin); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := v1.Close(); err != nil {
		t.Fatal(err)
	}

	cut, err := startUnpinnedAt(t, pinDir)
	if err != nil {
		t.Fatalf("start with pin_maps off: %v", err)
	}
	if err := cut.Close(); err != nil {
		t.Fatal(err)
	}
	back, err := startWithPinDir(t, pinDir)
	if err != nil {
		t.Fatalf("pin_maps on again after an unfinished pin_maps off start: %v", err)
	}
	if _, ok, err := back.GetMapOperations().GetSidFunctionExact(sid); err != nil || !ok {
		t.Fatalf("%s lost after an unfinished pin_maps off start (ok %v, err %v)", sid, ok, err)
	}
	if err := back.Close(); err != nil {
		t.Fatal(err)
	}

	v2, err := startUnpinnedAt(t, pinDir)
	if err != nil {
		t.Fatalf("second start (pin_maps off): %v", err)
	}
	if _, ok, err := v2.GetMapOperations().GetSidFunctionExact(sid); err != nil || ok {
		t.Fatalf("pin_maps off start sees %s (ok %v, err %v)", sid, ok, err)
	}
	v2.RemoveStaleControlPins()
	if err := v2.Close(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sid_function_map", "aux_owner_map", bpf.SidIdentMapName} {
		if _, err := os.Stat(filepath.Join(pinDir, name)); !os.IsNotExist(err) {
			t.Errorf("%s still pinned after the pin_maps off run (stat: %v)", name, err)
		}
	}

	v3, err := startWithPinDir(t, pinDir)
	if err != nil {
		t.Fatalf("third start (pin_maps on): %v", err)
	}
	defer func() { _ = v3.Close() }()
	if _, ok, err := v3.GetMapOperations().GetSidFunctionExact(sid); err != nil || ok {
		t.Fatalf("%s of the first run came back (ok %v, err %v)", sid, ok, err)
	}
}
