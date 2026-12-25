package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

const (
	hEncaps     = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS
	hInsert     = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT
	hEncapsL2   = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2
	hEncapsL2R  = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED
	hGtp4Teid   = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID
	hGtp6Teid   = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID
	hUnspec     = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_UNSPECIFIED
	pluginSlot  = v1.Srv6HeadendBehavior(16)
	tenSegments = "fc00::1 fc00::2 fc00::3 fc00::4 fc00::5 fc00::6 fc00::7 fc00::8 fc00::9 fc00::a"
)

func segs(s string) []string { return strings.Fields(s) }

// An entry is refused at create time when headend_v4_progs or
// headend_v6_progs has no program for its mode, or when its segments are
// not what the mode encapsulates with: such an entry was written and then
// let its packets through unencapsulated, or dropped them all.
func TestHeadendL3EntryChecks(t *testing.T) {
	for _, tc := range []struct {
		name     string
		v6       bool
		mode     v1.Srv6HeadendBehavior
		segments []string
		src      string
		ok       bool
	}{
		{"v4 H.Encaps", false, hEncaps, segs("fc00::1"), "fc00::9", true},
		{"v4 mode omitted", false, hUnspec, segs("fc00::1"), "", false},
		{"v4 H.Insert", false, hInsert, segs("fc00::1"), "", false},
		{"v4 L2 mode", false, hEncapsL2, segs("fc00::1"), "", false},
		{"v4 mode 258 wraps to H.Encaps", false, 258, segs("fc00::1"), "", false},
		{"v4 negative mode", false, -1, segs("fc00::1"), "", false},
		{"v4 plugin slot", false, pluginSlot, nil, "", true},
		{"v4 slot past the array", false, 32, segs("fc00::1"), "", false},
		{"v4 H.Encaps without segments", false, hEncaps, nil, "", false},
		{"v4 F-TEID without segments", false, hGtp4Teid, nil, "", true},
		{"v4 IPv4 segment", false, hEncaps, segs("192.0.2.9"), "", false},
		{"v4 IPv4-mapped segment", false, hEncaps, segs("::ffff:192.0.2.9"), "", false},
		{"v4 empty segment", false, hEncaps, []string{""}, "", false},
		{"v4 unspecified segment", false, hEncaps, segs("::"), "", false},
		{"v4 multicast segment", false, hEncaps, segs("ff02::1"), "", false},
		{"v4 loopback segment", false, hEncaps, segs("::1"), "", false},
		{"v4 link-local segment", false, hEncaps, segs("fe80::1"), "", false},
		{"v4 segment with a zone", false, hEncaps, segs("fc00::1%eth0"), "", false},
		{"v4 multicast src", false, hEncaps, segs("fc00::1"), "ff02::1", false},
		{"v4 IPv4 src", false, hEncaps, segs("fc00::1"), "192.0.2.1", false},
		{"v6 H.Insert", true, hInsert, segs("fc00::1"), "", true},
		{"v6 H.Insert ignores its source", true, hInsert, segs("fc00::1"), "::1", true},
		{"v6 H.Encaps with a loopback source", true, hEncaps, segs("fc00::1"), "::1", false},
		{"v6 H.Insert.Red ignores its source", true, v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED, segs("fc00::1"), "::1", true},
		{"v6 F-TEID ignores its source", true, hGtp6Teid, nil, "::1", true},
		{"v4 F-TEID ignores its source", false, hGtp4Teid, nil, "::1", true},
		{"v4 plugin slot with a loopback source", false, pluginSlot, nil, "::1", false},
		{"v6 H.Insert with 10 segments", true, hInsert, segs(tenSegments), "", false},
		{"v6 H.Encaps with 10 segments", true, hEncaps, segs(tenSegments), "", true},
		{"v6 F-TEID without segments", true, hGtp6Teid, nil, "", true},
		{"v6 mode omitted", true, hUnspec, segs("fc00::1"), "", false},
		{"v6 L2 mode", true, hEncapsL2R, segs("fc00::1"), "", false},
		{"v6 H.Encaps without segments", true, hEncaps, nil, "", false},
		// RFC 9800 Section 4.2: after the outer destination, a segment may be a
		// packed REPLACE-C-SID container, which can read as any address.
		{"v6 container ::1 after the first", true, hEncaps, segs("fc00::1 ::1"), "", true},
		{"v6 container ff01:: after the first", true, hEncaps, segs("fc00::1 ff01:8:7:6:5:4:3:2"), "", true},
		{"v6 container fe80: after the first", true, hEncaps, segs("fc00::1 fe80:8:7:6:5:4:3:2"), "", true},
		{"v4 container ::ffff:x:y after the first", false, hEncaps, segs("fc00::1 ::ffff:0.3.0.2"), "", true},
		{"v6 H.Encaps.Red container after the first", true, v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED, segs("fc00::1 ::1"), "", true},
		{"v6 container as the first", true, hEncaps, segs("::1 fc00::1"), "", false},
		{"v6 IPv4 after the first", true, hEncaps, segs("fc00::1 192.0.2.9"), "", false},
		{"v6 unspecified after the first", true, hEncaps, segs("fc00::1 ::"), "", false},
		{"v6 zone after the first", true, hEncaps, segs("fc00::1 fc00::2%eth0"), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			if tc.v6 {
				_, err = (&Headendv6Server{}).protoToEntry(&v1.Headendv6{
					Mode: tc.mode, TriggerPrefix: "2001:db8::/32", SrcAddr: tc.src, Segments: tc.segments})
			} else {
				_, err = (&Headendv4Server{}).protoToEntry(&v1.Headendv4{
					Mode: tc.mode, TriggerPrefix: "10.0.0.0/8", SrcAddr: tc.src, Segments: tc.segments})
			}
			if (err == nil) != tc.ok {
				t.Errorf("protoToEntry = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// The create RPCs report a refused entry and write nothing (the server has
// no maps here, so a write would panic).
func TestHeadendCreateReportsRefusedMode(t *testing.T) {
	resp, err := NewHeadendv4Server(nil, nil).Headendv4Create(context.Background(),
		connect.NewRequest(&v1.Headendv4CreateRequest{Headendv4S: []*v1.Headendv4{
			{Mode: hInsert, TriggerPrefix: "10.0.0.0/8", Segments: segs("fc00::1")},
		}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Created) != 0 || len(resp.Msg.Errors) != 1 ||
		!strings.Contains(resp.Msg.Errors[0].Reason, "SRV6_HEADEND_BEHAVIOR_H_INSERT") {
		t.Errorf("got %+v, want one error naming H_INSERT", resp.Msg)
	}
}

// Only a prefix without an entry is NotFound. A failed map read is not: a
// caller checking before a create would take it for a missing entry.
func TestHeadendGetErrorCodes(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want connect.Code
	}{
		{bpf.ErrInvalidHeadendPrefix, connect.CodeInvalidArgument},
		{ebpf.ErrKeyNotExist, connect.CodeNotFound},
		{errors.New("bad file descriptor"), connect.CodeInternal},
	} {
		if got := connect.CodeOf(headendGetError(fmt.Errorf("get: %w", tc.err))); got != tc.want {
			t.Errorf("%v: code %v, want %v", tc.err, got, tc.want)
		}
	}
}
