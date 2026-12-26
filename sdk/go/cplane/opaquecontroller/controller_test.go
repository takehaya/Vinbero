package opaquecontroller

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

func TestEncodeDecodeSliceSessionNLRI(t *testing.T) {
	in := SliceSessionNLRI{
		Prefix:     netip.MustParsePrefix("10.200.1.7/24"),
		QFI:        9,
		SessionArg: 0x33334444,
	}
	raw, err := EncodeSliceSessionNLRI(in)
	if err != nil {
		t.Fatalf("EncodeSliceSessionNLRI: %v", err)
	}
	if len(raw) != MinSliceSessionNLRILen {
		t.Fatalf("len = %d, want %d", len(raw), MinSliceSessionNLRILen)
	}
	// RD placeholder [2:10) must be zeroed.
	for i := 2; i < 10; i++ {
		if raw[i] != 0 {
			t.Fatalf("RD placeholder byte %d = %d, want 0", i, raw[i])
		}
	}
	// Simulate host stamping RD into [2:10).
	binary.BigEndian.PutUint16(raw[4:6], 65000)
	binary.BigEndian.PutUint32(raw[6:10], 100)

	got, err := DecodeSliceSessionNLRI(raw)
	if err != nil {
		t.Fatalf("DecodeSliceSessionNLRI: %v", err)
	}
	wantPrefix := netip.MustParsePrefix("10.200.1.0/24")
	if got.Prefix != wantPrefix || got.QFI != 9 || got.SessionArg != 0x33334444 {
		t.Fatalf("decoded = %+v, want prefix=%v qfi=9 arg=0x33334444", got, wantPrefix)
	}
}

func TestSliceSessionHeadendArgumentSynthesis(t *testing.T) {
	raw, err := EncodeSliceSessionNLRI(SliceSessionNLRI{
		Prefix:     netip.MustParsePrefix("10.200.1.0/24"),
		QFI:        5,
		SessionArg: 0x11112222,
	})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	ctrl := &Controller{
		cfg: Config{
			Family:   "slice_session_v4",
			Behavior: 0xFF50,
			receive:  []netip.Prefix{netip.MustParsePrefix("10.200.0.0/16")},
		},
	}
	entry, ok := ctrl.buildHeadendEntry(cplane.Route{
		Family:           "slice_session_v4",
		EndpointBehavior: 0xFF50,
		SRv6SID:          "fd00:1:1:1::",
		SIDStructure: cplane.SIDStructure{
			LocatorBlockLen: 32,
			LocatorNodeLen:  16,
			FunctionLen:     16,
			ArgumentLen:     32,
		},
		OpaqueNLRI: raw,
	})
	if !ok {
		t.Fatal("expected buildHeadendEntry to succeed")
	}
	if entry.TriggerPrefix != "10.200.1.0/24" || len(entry.Segments) != 1 || entry.Segments[0] != "fd00:1:1:1:1111:2222::" {
		t.Fatalf("unexpected entry: %+v", entry)
	}
}

// A received SID that no node can have, as given or with the session
// argument written in, would make the host refuse the whole headend set;
// the route is left out and the others still go.
func TestBuildHeadendEntryLeavesOutSIDsNoNodeHas(t *testing.T) {
	raw, err := EncodeSliceSessionNLRI(SliceSessionNLRI{Prefix: netip.MustParsePrefix("10.200.1.0/24"), SessionArg: 1})
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	ctrl := &Controller{cfg: Config{Family: "slice_session_v4", receive: []netip.Prefix{netip.MustParsePrefix("10.200.0.0/16")}}}
	withArg := cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32}
	for _, tc := range []struct {
		sid string
		st  cplane.SIDStructure
	}{
		{"::ffff:10.0.0.1", cplane.SIDStructure{}},
		{"::1", cplane.SIDStructure{}},
		{"fe80::1", cplane.SIDStructure{}},
		{"ff0e::1", cplane.SIDStructure{}},
		{"fe80:1:1:1::", withArg},
		{"ff0e:1:1:1::", withArg},
	} {
		route := cplane.Route{Family: "slice_session_v4", SRv6SID: tc.sid, SIDStructure: tc.st, OpaqueNLRI: raw}
		if entry, ok := ctrl.buildHeadendEntry(route); ok {
			t.Errorf("SID %s built %+v", tc.sid, entry)
		}
	}
	if _, ok := ctrl.buildHeadendEntry(cplane.Route{Family: "slice_session_v4", SRv6SID: "fd00:1:1:1::", SIDStructure: withArg, OpaqueNLRI: raw}); !ok {
		t.Fatal("a SID a node can have built no entry")
	}
}
