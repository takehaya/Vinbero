package cplane_test

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/proto"
)

func TestWithSIDArgumentAndExtract(t *testing.T) {
	cases := []struct {
		name    string
		baseSID string
		st      cplane.SIDStructure
		argLen  uint8
		arg     uint64
		wantSID string
	}{
		{
			name:    "classic 32/16/16/32",
			baseSID: "fd00:1:0:1::",
			st:      cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32},
			argLen:  32,
			arg:     0x12345678,
			wantSID: "fd00:1:0:1:1234:5678::",
		},
		{
			name:    "classic 32/16/16/64 full 64-bit",
			baseSID: "fd00:1:0:1::",
			st:      cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 64},
			argLen:  64,
			arg:     0x0123456789abcdef,
			wantSID: "fd00:1:0:1:123:4567:89ab:cdef",
		},
		{
			name:    "classic 32/16/16/64 sub-width 16-bit at MSB of argument",
			baseSID: "fd00:1:0:1::",
			st:      cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 64},
			argLen:  16,
			arg:     0xabcd,
			wantSID: "fd00:1:0:1:abcd::",
		},
		{
			name:    "non-byte-aligned 28/12/12/20 offset 52",
			baseSID: "fd00:1:0:1000::",
			st:      cplane.SIDStructure{LocatorBlockLen: 28, LocatorNodeLen: 12, FunctionLen: 12, ArgumentLen: 20},
			argLen:  20,
			arg:     0xabcde,
			wantSID: "fd00:1:0:1abc:de00::",
		},
		{
			name:    "zero argument value is valid",
			baseSID: "fd00:1:0:1::",
			st:      cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32},
			argLen:  32,
			arg:     0,
			wantSID: "fd00:1:0:1::",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := netip.MustParseAddr(tc.baseSID)
			got, err := cplane.WithSIDArgument(base, tc.st, tc.argLen, tc.arg)
			if err != nil {
				t.Fatalf("WithSIDArgument failed: %v", err)
			}
			want := netip.MustParseAddr(tc.wantSID)
			if got != want {
				t.Fatalf("WithSIDArgument = %s, want %s", got, want)
			}
			extracted, err := cplane.ExtractSIDArgument(got, tc.st, tc.argLen)
			if err != nil {
				t.Fatalf("ExtractSIDArgument failed: %v", err)
			}
			if extracted != tc.arg {
				t.Fatalf("ExtractSIDArgument = 0x%x, want 0x%x", extracted, tc.arg)
			}
		})
	}
}

func TestWithSIDArgumentRejectsUnsafeLayouts(t *testing.T) {
	validBase := netip.MustParseAddr("fd00:1:0:1::")
	validSt := cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32}

	t.Run("missing SID structure returns ErrMissingSIDStructure", func(t *testing.T) {
		if _, err := cplane.WithSIDArgument(validBase, cplane.SIDStructure{}, 32, 1); !errors.Is(err, cplane.ErrMissingSIDStructure) {
			t.Fatalf("err = %v, want ErrMissingSIDStructure", err)
		}
		if _, err := cplane.ExtractSIDArgument(validBase, cplane.SIDStructure{}, 32); !errors.Is(err, cplane.ErrMissingSIDStructure) {
			t.Fatalf("extract err = %v, want ErrMissingSIDStructure", err)
		}
	})

	rejects := []struct {
		name   string
		base   netip.Addr
		st     cplane.SIDStructure
		argLen uint8
		arg    uint64
	}{
		{"invalid zero addr", netip.Addr{}, validSt, 32, 1},
		{"ipv4 addr", netip.MustParseAddr("192.0.2.1"), validSt, 32, 1},
		{"ipv4-in-ipv6 addr", netip.MustParseAddr("::ffff:192.0.2.1"), validSt, 32, 1},
		{"zoned ipv6 addr", netip.MustParseAddr("fe80::1%eth0"), validSt, 32, 1},
		{"zero argLen", validBase, validSt, 0, 0},
		{"argLen > 64", validBase, cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 64}, 65, 1},
		{"AL=0 argumentless /128 SID", validBase, cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 0}, 16, 1},
		{"AL smaller than argLen", validBase, cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 16}, 32, 1},
		{"zero locator length", validBase, cplane.SIDStructure{FunctionLen: 16, ArgumentLen: 32}, 16, 1},
		{"zero function length", validBase, cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, ArgumentLen: 32}, 16, 1},
		{"transposition len non-zero", validBase, cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32, TranspositionLen: 16}, 16, 1},
		{"transposition offset non-zero", validBase, cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32, TranspositionOffset: 64}, 16, 1},
		{"total bit length > 128", validBase, cplane.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 32, FunctionLen: 16, ArgumentLen: 40}, 32, 1},
		{"arg overflows argLen", validBase, validSt, 16, 1 << 16},
		{"base SID has non-zero tail bits", netip.MustParseAddr("fd00:1:0:1::1"), validSt, 32, 1},
	}
	for _, tc := range rejects {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := cplane.WithSIDArgument(tc.base, tc.st, tc.argLen, tc.arg); err == nil {
				t.Fatalf("expected error, got %s", got)
			}
		})
	}
}

func TestLocalSIDArgumentFeatureGateAndCodecRoundTrip(t *testing.T) {
	t.Run("refuses ArgumentLen > 0 without FeatureLocalSIDArgument", func(t *testing.T) {
		rec := &recordingHost{}
		client := &cplane.Client{Host: featureRecordingHost{recordingHost: rec, features: cplane.FeatureBGPPath}}
		err := client.ApplyLocalSIDs([]cplane.LocalSID{{
			Name: "arg", Locator: "main", Slot: 33, ArgumentLen: 32,
		}})
		if !errors.Is(err, cplane.ErrNoLocalSIDArgument) {
			t.Fatalf("err = %v, want ErrNoLocalSIDArgument", err)
		}
		if rec.begins != 0 {
			t.Fatalf("host Begin called %d times, want 0", rec.begins)
		}
	})

	t.Run("encodes ArgumentLen when FeatureLocalSIDArgument is advertised", func(t *testing.T) {
		rec := &recordingHost{}
		client := &cplane.Client{Host: featureRecordingHost{
			recordingHost: rec,
			features:      cplane.FeatureLocalSIDArgument,
		}}
		if err := client.ApplyLocalSIDs([]cplane.LocalSID{{
			Name: "arg", Locator: "main", Slot: 33, ArgumentLen: 32,
		}}); err != nil {
			t.Fatalf("ApplyLocalSIDs failed: %v", err)
		}
		if len(rec.chunks) != 1 {
			t.Fatalf("got %d chunks, want 1", len(rec.chunks))
		}
		var chunk v1.PluginApplyChunk
		if err := proto.Unmarshal(rec.chunks[0], &chunk); err != nil {
			t.Fatal(err)
		}
		want := &v1.PluginApplyChunk{
			LocalSids: []*v1.PluginLocalSid{{
				Name: "arg", Locator: "main", Slot: 33, ArgumentLen: 32,
			}},
		}
		if !proto.Equal(&chunk, want) {
			t.Fatalf("encoded chunk = %v, want %v", &chunk, want)
		}
	})

	t.Run("decodes SIDStructure on Route and LocalSIDAllocated", func(t *testing.T) {
		stProto := &v1.PluginSidStructure{
			LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32,
			TranspositionLen: 0, TranspositionOffset: 0,
		}
		batch := &v1.PluginEventBatch{Events: []*v1.PluginEvent{
			{
				Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE,
				Route: &v1.PluginRoute{
					Family: "vpnv4", Prefix: "10.0.0.0/24", Srv6Sid: "fd00:1:0:1::",
					EndpointBehavior: 0x8001, SidStructure: stProto,
				},
			},
			{
				Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_LOCAL_SID,
				LocalSid: &v1.PluginLocalSidAllocated{
					Name: "self", Sid: "fd00:1:0:1::", Locator: "main", SidStructure: stProto,
				},
			},
		}}
		raw, err := proto.Marshal(batch)
		if err != nil {
			t.Fatal(err)
		}
		events, err := cplane.DecodeEvents(raw)
		if err != nil {
			t.Fatalf("DecodeEvents: %v", err)
		}
		wantSt := cplane.SIDStructure{
			LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32,
		}
		if len(events) != 2 {
			t.Fatalf("got %d events, want 2", len(events))
		}
		if !reflect.DeepEqual(events[0].Route.SIDStructure, wantSt) {
			t.Fatalf("route SIDStructure = %+v, want %+v", events[0].Route.SIDStructure, wantSt)
		}
		if !reflect.DeepEqual(events[1].LocalSID.SIDStructure, wantSt) {
			t.Fatalf("local SID SIDStructure = %+v, want %+v", events[1].LocalSID.SIDStructure, wantSt)
		}
	})
}

func TestLocalSIDCSIDFeatureGateAndCodec(t *testing.T) {
	rec := &recordingHost{}
	c := &cplane.Client{Host: rec}
	plain := cplane.LocalSID{Name: "plain", Locator: "usid", Slot: 33}
	next := cplane.LocalSID{Name: "transit", Locator: "usid", Slot: 33, CSIDFlavor: cplane.CSIDFlavorNext}
	arg := cplane.LocalSID{Name: "arg", Locator: "main", Slot: 33, ArgumentLen: 32}
	if err := c.ApplyLocalSIDs([]cplane.LocalSID{plain, next}); !errors.Is(err, cplane.ErrNoLocalSIDCSID) {
		t.Fatalf("legacy host: %v", err)
	}
	c.Host = featureRecordingHost{rec, cplane.FeatureLocalSIDArgument}
	if err := c.ApplyLocalSIDs([]cplane.LocalSID{arg, next}); !errors.Is(err, cplane.ErrNoLocalSIDCSID) {
		t.Fatalf("argument-only host: %v", err)
	}
	c.Host = featureRecordingHost{rec, cplane.FeatureLocalSIDCSID}
	if err := c.ApplyLocalSIDs([]cplane.LocalSID{next, arg}); !errors.Is(err, cplane.ErrNoLocalSIDArgument) {
		t.Fatalf("NEXT-only host: %v", err)
	}
	if rec.begins != 0 {
		t.Fatal("opened a transaction before checking every SID")
	}
	if err := c.ApplyLocalSIDs([]cplane.LocalSID{plain, next}); err != nil {
		t.Fatal(err)
	}
	var chunk v1.PluginApplyChunk
	if err := proto.Unmarshal(rec.chunks[0], &chunk); err != nil {
		t.Fatal(err)
	}
	if len(chunk.LocalSids) != 2 || chunk.LocalSids[0].GetCsidFlavor() != 0 || chunk.LocalSids[1].GetCsidFlavor() != v1.PluginCSIDFlavor_PLUGIN_CSID_FLAVOR_NEXT {
		t.Fatalf("local SIDs: %v", chunk.LocalSids)
	}
}

func TestIsSRv6NodeAddr(t *testing.T) {
	for _, s := range []string{"fd00::1", "2001:db8::1", "fc00:1:2::"} {
		if !cplane.IsSRv6NodeAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s refused", s)
		}
	}
	for _, s := range []string{"10.0.0.1", "::ffff:10.0.0.1", "::", "::1", "fe80::1", "fe80::1%eth0", "ff02::1", "ff0e::1"} {
		if cplane.IsSRv6NodeAddr(netip.MustParseAddr(s)) {
			t.Errorf("%s taken", s)
		}
	}
	if cplane.IsSRv6NodeAddr(netip.Addr{}) {
		t.Error("the zero Addr taken")
	}
}
