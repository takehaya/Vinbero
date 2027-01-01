package bpf

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/rlimit"
)

// TestBpfLoad verifies that BPF objects can be loaded into the kernel.
// This test is used by the multi-kernel CI (vimto) to ensure compatibility
// across different kernel versions.
func TestBpfLoad(t *testing.T) {
	objs, err := ReadCollection(nil, nil)
	if err != nil {
		t.Fatalf("Failed to load BPF objects: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })

	if objs.VinberoMain == nil {
		t.Fatal("XDP program (VinberoMain) is nil")
	}
	if objs.VinberoTcIngress == nil {
		t.Fatal("TC program (VinberoTcIngress) is nil")
	}

	t.Log("BPF objects loaded successfully")
}

// TestBpfLoadXDPBum loads the collection with xdp BUM mode compiled in, so
// the multi-kernel CI also verifies the xdp-mode branches of vinbero_main
// and the endpoint programs (pruned when bum_xdp_enabled is 0) next to the
// devmap egress program.
func TestBpfLoadXDPBum(t *testing.T) {
	objs, err := ReadCollection(map[string]any{
		"bum_xdp_enabled":  uint8(1),
		"bum_mode_default": BumModeXDP,
	}, nil)
	if err != nil {
		t.Fatalf("Failed to load BPF objects with xdp BUM mode: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	if NewBumDevmapSync(objs, func(uint16) uint8 { return BumModeXDP }, nil, nil).egress == nil {
		t.Fatal("bum_remote_egress not loaded")
	}
}

// TestBpfLoadXDPBumNative also verifies the native-XDP variant: metadata
// handoff to the egress program and every redirect through bum_tx_map.
func TestBpfLoadXDPBumNative(t *testing.T) {
	objs, err := ReadCollection(map[string]any{
		"bum_xdp_enabled":  uint8(1),
		"bum_mode_default": BumModeXDP,
		"bum_xdp_native":   uint8(1),
	}, nil)
	if err != nil {
		t.Fatalf("Failed to load BPF objects with native xdp BUM mode: %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
}

// BPF_F_TEST_REG_INVARIANTS, since Linux 6.8: the verifier refuses the load
// when it reaches register bounds that no value satisfies. Without the flag
// it forgets the bounds and goes on, and since Linux 6.17 the kernel can also
// warn in its log and mark itself tainted.
const testRegInvariants = 1 << 7

// TestBpfLoadRegInvariants keeps the programs free of that message. It loads
// them with the flag because most kernels only write the message to the
// verifier log, which a successful load does not show. Of the kernels in CI
// only 6.12 refuses such a program: 7.0 works the bounds out better.
func TestBpfLoadRegInvariants(t *testing.T) {
	version, err := features.LinuxVersionCode()
	if err != nil {
		t.Fatal(err)
	}
	if version < 6<<16|8<<8 {
		t.Skip("BPF_F_TEST_REG_INVARIANTS needs Linux 6.8")
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name      string
		constants map[string]any
	}{
		{"default", nil},
		{"empty plugin slots and stats", emptySlotLoadConstants()},
		{"native xdp BUM mode and stats", map[string]any{
			"bum_xdp_enabled":  uint8(1),
			"bum_mode_default": BumModeXDP,
			"bum_xdp_native":   uint8(1),
			"enable_stats":     uint8(1),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec, err := LoadBpf()
			if err != nil {
				t.Fatal(err)
			}
			for name, value := range tc.constants {
				if err := spec.Variables[name].Set(value); err != nil {
					t.Fatal(err)
				}
			}
			strict := spec.Copy()
			for _, prog := range strict.Programs {
				prog.Flags |= testRegInvariants
			}
			coll, err := ebpf.NewCollection(strict)
			if err != nil {
				logRegInvariants(t, spec, err)
				t.Fatalf("load with BPF_F_TEST_REG_INVARIANTS: %v", err)
			}
			coll.Close()
		})
	}
}

// logRegInvariants prints the verifier log that leads to the message in the
// program a refused load names. That load has no log: the ebpf library drops
// it for EFAULT, which is what the kernel returns. So load the program again
// without the flag, at the only log level that keeps the message.
func logRegInvariants(t *testing.T, spec *ebpf.CollectionSpec, refused error) {
	t.Helper()
	one := spec.Copy()
	maps.DeleteFunc(one.Programs, func(name string, _ *ebpf.ProgramSpec) bool {
		return !strings.HasPrefix(refused.Error(), "program "+name+":")
	})
	coll, err := ebpf.NewCollectionWithOptions(one, ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelInstruction, LogSizeStart: 1 << 26},
	})
	if err != nil {
		t.Logf("load without the flag: %v", err)
		return
	}
	defer coll.Close()
	for name, prog := range coll.Programs {
		log := slices.DeleteFunc(strings.Split(prog.VerifierLog, "\n"), func(line string) bool {
			return strings.HasPrefix(line, "mark_precise:")
		})
		at := slices.IndexFunc(log, func(line string) bool { return strings.Contains(line, "REG INVARIANTS VIOLATION") })
		if at >= 0 {
			t.Logf("%s:\n%s", name, strings.Join(log[max(0, at-20):at+1], "\n"))
		}
	}
}

func emptySlotLoadConstants() map[string]any {
	return map[string]any{
		"enable_stats":           uint8(1),
		"empty_endpoint_slots":   uint64(1<<62 | 2),
		"empty_headend_v4_slots": uint64(1<<30 | 2),
		"empty_headend_v6_slots": uint64(2<<30 | 1),
	}
}

// Verify both overrides with counters enabled on every kernel in the load matrix.
func TestBpfLoadEmptyPluginSlots(t *testing.T) {
	// The kernel load VMs have the embedded object only.
	spec, err := LoadBpf()
	if err != nil {
		t.Fatal(err)
	}
	checkStackChain(t, "vinbero_main", spec.Programs["vinbero_main"].Instructions)
	objs, err := ReadCollection(emptySlotLoadConstants(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = objs.Close() })
}
