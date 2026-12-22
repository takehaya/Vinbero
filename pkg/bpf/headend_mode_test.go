package bpf

import (
	"errors"
	"slices"
	"testing"

	"github.com/cilium/ebpf"
)

// headendTestOps loads the real maps and programs; it skips where BPF
// cannot be loaded at all.
func headendTestOps(t *testing.T) *MapOperations {
	t.Helper()
	objs, err := ReadCollection(nil, nil)
	if err != nil {
		if canRunBPF() {
			t.Fatalf("load the BPF collection: %v", err)
		}
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	return NewMapOperations(objs)
}

// Each headend PROG_ARRAY takes its own built-in modes and the plugin
// slots, and nothing else: H.Insert has no IPv4 program, the L2 modes no
// L3 one, and a value past the uint8 the entry stores is not wrapped.
func TestValidateHeadendMode(t *testing.T) {
	for _, tc := range []struct {
		mapType string
		mode    uint32
		ok      bool
	}{
		{MapTypeHeadendV4, 2, true},   // H.Encaps
		{MapTypeHeadendV4, 8, true},   // H.M.GTP4.D F-TEID
		{MapTypeHeadendV4, 16, true},  // plugin slot
		{MapTypeHeadendV4, 31, true},  // last plugin slot
		{MapTypeHeadendV4, 0, false},  // UNSPECIFIED
		{MapTypeHeadendV4, 1, false},  // H.Insert: no IPv4 program
		{MapTypeHeadendV4, 3, false},  // H.Encaps.L2
		{MapTypeHeadendV4, 9, false},  // H.M.GTP6.D
		{MapTypeHeadendV4, 11, false}, // reserved
		{MapTypeHeadendV4, 32, false},
		{MapTypeHeadendV4, 258, false}, // 2 in a uint8
		{MapTypeHeadendV6, 1, true},    // H.Insert
		{MapTypeHeadendV6, 7, true},    // H.Insert.Red
		{MapTypeHeadendV6, 10, true},   // H.M.GTP6.D F-TEID
		{MapTypeHeadendV6, 4, false},   // H.M.GTP4.D
		{MapTypeHeadendV6, 6, false},   // H.Encaps.L2.Red
		{MapTypeHeadendL2, 3, true},
		{MapTypeHeadendL2, 6, true},
		{MapTypeHeadendL2, 16, true},
		{MapTypeHeadendL2, 2, false}, // H.Encaps
		{MapTypeHeadendL2, 0, false},
		{MapTypeEndpoint, 1, false}, // not a headend map
	} {
		err := ValidateHeadendMode(tc.mapType, tc.mode)
		if (err == nil) != tc.ok {
			t.Errorf("ValidateHeadendMode(%s, %d) = %v, want ok=%v", tc.mapType, tc.mode, err, tc.ok)
		}
		if err != nil && tc.mapType != MapTypeEndpoint && !errors.Is(err, ErrHeadendMode) {
			t.Errorf("ValidateHeadendMode(%s, %d) = %v, want ErrHeadendMode", tc.mapType, tc.mode, err)
		}
	}
}

// The modes the API accepts are the slots the loader fills: below the
// plugin base, a headend PROG_ARRAY holds a program at exactly the
// built-in modes.
func TestHeadendBuiltinModesMatchProgArrays(t *testing.T) {
	objs := headendTestOps(t).objs
	for _, tc := range []struct {
		mapType string
		m       *ebpf.Map
	}{
		{MapTypeHeadendV4, objs.HeadendV4Progs},
		{MapTypeHeadendV6, objs.HeadendV6Progs},
		{MapTypeHeadendL2, objs.HeadendL2Progs},
	} {
		var filled []uint32
		for i := uint32(0); i < HeadendPluginBase; i++ {
			var id uint32
			err := tc.m.Lookup(i, &id)
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue
			}
			if err != nil {
				t.Fatalf("%s[%d]: %v", tc.mapType, i, err)
			}
			filled = append(filled, i)
		}
		if want := HeadendBuiltinModes(tc.mapType); !slices.Equal(filled, want) {
			t.Errorf("%s: programs at %v, HeadendBuiltinModes = %v", tc.mapType, filled, want)
		}
	}
}
