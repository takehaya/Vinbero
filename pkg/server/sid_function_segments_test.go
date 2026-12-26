package server

import (
	"context"
	"net/netip"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// A segment after the first travels only in the SRH, where a packed
// REPLACE-C-SID container may read as an IPv4-mapped address. The first
// segment is the outer destination and keeps the full check.
func TestParseSIDSegmentsTakesAMappedLookingContainerAfterTheFirst(t *testing.T) {
	cases := []struct {
		name string
		segs []string
		ok   bool
	}{
		{"node then container", []string{"fc00::1", "::ffff:0.3.0.2"}, true},
		{"node then plain", []string{"fc00::1", "fc00::2"}, true},
		{"mapped first", []string{"::ffff:0.3.0.2", "fc00::2"}, false},
		{"IPv4 later", []string{"fc00::1", "192.0.2.1"}, false},
		{"unspecified later", []string{"fc00::1", "::"}, false},
		{"zone later", []string{"fc00::1", "fc00::2%eth0"}, false},
		{"empty later", []string{"fc00::1", ""}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			segs, n, err := parseSIDSegments(tc.segs)
			if (err == nil) != tc.ok {
				t.Fatalf("parseSIDSegments(%q) error = %v, want ok=%v", tc.segs, err, tc.ok)
			}
			if !tc.ok {
				return
			}
			if int(n) != len(tc.segs) {
				t.Fatalf("count = %d, want %d", n, len(tc.segs))
			}
			for i, s := range tc.segs {
				if want := netip.MustParseAddr(s).As16(); segs[i] != want {
					t.Fatalf("segment %d = %x, want %x", i, segs[i], want)
				}
			}
		})
	}
}

// Get writes the segments so that Create reads them back to the same bytes,
// a mapped-looking container included.
func TestFormatSIDSegmentsRoundTrips(t *testing.T) {
	in := []string{"fc00::1", "::ffff:0.3.0.2", "fc00:2::"}
	segs, n, err := parseSIDSegments(in)
	if err != nil {
		t.Fatal(err)
	}
	out := formatSIDSegments(segs, n)
	if len(out) != len(in) || out[1] != "::ffff:0.3.0.2" {
		t.Fatalf("formatSIDSegments = %q", out)
	}
	back, m, err := parseSIDSegments(out)
	if err != nil || m != n || back != segs {
		t.Fatalf("parseSIDSegments(%q) = %v, %d, %v; want the bytes it was formatted from", out, back, m, err)
	}
}

// End to end: Get returns a mapped-looking container of an End.B6.Encaps
// policy in that form, and the SID created again from Get's answer holds
// the same segments.
func TestSidFunctionGetReturnsSegmentsCreateTakesBack(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	s := NewSidFunctionServer(bpf.NewMapOperations(objs), nil, nil, zap.NewNop())
	ctx := context.Background()
	const prefix = "fc00:1::b6/128"
	create := func(f *v1.SidFunction) {
		t.Helper()
		resp, err := s.SidFunctionCreate(ctx, connect.NewRequest(&v1.SidFunctionCreateRequest{SidFunctions: []*v1.SidFunction{f}}))
		if err != nil || len(resp.Msg.Created) != 1 {
			t.Fatalf("create %v: %v %v", f, resp, err)
		}
	}
	get := func() *v1.SidFunction {
		t.Helper()
		resp, err := s.SidFunctionGet(ctx, connect.NewRequest(&v1.SidFunctionGetRequest{TriggerPrefix: prefix}))
		if err != nil {
			t.Fatalf("get: %v", err)
		}
		return resp.Msg.SidFunction
	}
	create(&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS, TriggerPrefix: prefix,
		SrcAddr: "fc00::1", Segments: []string{"fc00:2::1", "::ffff:0.3.0.2"},
		HeadendMode: v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS})
	got := get()
	if segs := got.GetSegments(); len(segs) != 2 || segs[1] != "::ffff:0.3.0.2" {
		t.Fatalf("Get segments = %q", segs)
	}
	if _, err := s.SidFunctionDelete(ctx, connect.NewRequest(&v1.SidFunctionDeleteRequest{TriggerPrefixes: []string{prefix}})); err != nil {
		t.Fatalf("delete: %v", err)
	}
	create(got)
	if again := get().GetSegments(); len(again) != 2 || again[1] != "::ffff:0.3.0.2" {
		t.Fatalf("segments after create from Get = %q", again)
	}
}

// Get writes a segment outside ::ffff:0:0/96 exactly as before, when
// bpf.FormatSegments wrote it: only a mapped-looking container changes
// form. Every pattern of zero and non-zero groups is tried, so the
// placement of "::" is compared too.
func TestFormatSIDSegmentsKeepsTheTextOfUnmappedSegments(t *testing.T) {
	values := []uint16{0x0001, 0x00ff, 0xabcd, 0xffff}
	for pattern := range 1 << 8 {
		var segs [bpf.MaxSegments][bpf.IPv6AddrLen]uint8
		for s := range bpf.MaxSegments {
			for g := range 8 {
				if pattern&(1<<g) == 0 {
					continue
				}
				v := values[(g+s+pattern)%len(values)]
				segs[s][2*g], segs[s][2*g+1] = byte(v>>8), byte(v)
			}
		}
		got := formatSIDSegments(segs, bpf.MaxSegments)
		old := bpf.FormatSegments(segs, bpf.MaxSegments)
		for s := range bpf.MaxSegments {
			if netip.AddrFrom16(segs[s]).Is4In6() {
				if want := netip.AddrFrom16(segs[s]).String(); got[s] != want {
					t.Fatalf("mapped segment %x = %q, want %q", segs[s], got[s], want)
				}
				continue
			}
			if got[s] != old[s] {
				t.Fatalf("segment %x = %q, bpf.FormatSegments wrote %q", segs[s], got[s], old[s])
			}
		}
	}
}
