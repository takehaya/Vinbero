package server

import (
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"google.golang.org/protobuf/proto"
)

// The 1-7 args_offset bound belongs to H.M.GTP4.D, the only v4 mode that
// writes Args.Mob.Session from this entry. The other modes take 0-15, and
// what Get returns for such an entry goes back through Create unchanged.
func TestHeadendv4ArgsOffsetByMode(t *testing.T) {
	const (
		encaps    = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS
		encapsRed = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED
		gtp4d     = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D
		gtp4dTEID = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID
	)
	s := NewHeadendv4Server(nil, nil)
	for _, tc := range []struct {
		name   string
		mode   v1.Srv6HeadendBehavior
		offset uint32
		errSub string // empty: accepted
	}{
		{"H_ENCAPS 12", encaps, 12, ""},
		{"H_ENCAPS 15", encaps, 15, ""},
		{"H_ENCAPS 16", encaps, 16, "args_offset must be 0-15"},
		{"H_ENCAPS 263", encaps, 263, "args_offset must be 0-15"},
		{"H_ENCAPS_RED 8", encapsRed, 8, ""},
		{"H_M_GTP4_D_TEID 12", gtp4dTEID, 12, ""},
		{"H_M_GTP4_D 7", gtp4d, 7, ""},
		{"H_M_GTP4_D 8", gtp4d, 8, "args_offset must be 1-7"},
		{"H_M_GTP4_D 263", gtp4d, 263, "args_offset must be 1-7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := &v1.Headendv4{
				Mode:          tc.mode,
				TriggerPrefix: "10.0.0.0/24",
				SrcAddr:       "fc00:1::1",
				DstAddr:       "::",
				Segments:      []string{"fc00:3::3"},
				ArgsOffset:    tc.offset,
			}
			entry, err := s.protoToEntry(in)
			if tc.errSub != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("want an error containing %q, got entry %+v, err %v", tc.errSub, entry, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if entry.ArgsOffset != uint8(tc.offset) {
				t.Fatalf("stored args_offset = %d, want %d", entry.ArgsOffset, tc.offset)
			}
			got := s.entryToProto(bpf.HeadendID{Prefix: in.TriggerPrefix}, entry)
			if !proto.Equal(got, in) {
				t.Fatalf("Get returned %v, want %v", got, in)
			}
			if _, err := s.protoToEntry(got); err != nil {
				t.Fatalf("Create of the entry Get returned: %v", err)
			}
		})
	}
}
