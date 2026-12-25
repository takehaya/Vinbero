package server

import (
	"slices"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// End.M.GTP6.D binds SR Policy B and its source S through segments and
// src_addr (RFC 9433 §6.3). The policy reaches the aux, and Get reports it
// back, so a Get→Create round trip keeps it. Without segments the SID is the
// one it was before: no policy, src_addr unused and not reported. End.M.GTP6.D.Di
// binds no policy.
func TestProtoToEntry_Gtp6dPolicy(t *testing.T) {
	s := newProtoToEntryServer()
	const (
		gtp6d  = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D
		gtp6di = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D_DI
	)
	segs := []string{"fd00:d1::100", "fd00:d2::200"}
	for _, tc := range []struct {
		name     string
		action   v1.Srv6LocalAction
		segments []string
		src      string
		mode     v1.Srv6HeadendBehavior
		wantSegs []string
		wantSrc  string
		wantErr  string
	}{
		{"policy", gtp6d, segs, "fd00:200::1", 0, segs, "fd00:200::1", ""},
		{"ten segments", gtp6d, slices.Repeat([]string{"fd00:d1::100"}, 10), "fd00:200::1", 0,
			slices.Repeat([]string{"fd00:d1::100"}, 10), "fd00:200::1", ""},
		{"no policy", gtp6d, nil, "", 0, nil, "", ""},
		{"no policy, src_addr unused", gtp6d, nil, "fd00:200::1", 0, nil, "", ""},
		{"policy without src_addr", gtp6d, segs, "", 0, nil, "", "requires src_addr"},
		{"policy with src_addr ::", gtp6d, segs, "::", 0, nil, "", "requires src_addr"},
		{"policy with headend_mode", gtp6d, segs, "fd00:200::1",
			v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS, nil, "", "takes no headend_mode"},
		{"eleven segments", gtp6d, slices.Repeat([]string{"fd00:d1::100"}, 11), "fd00:200::1", 0, nil, "", "too many segments"},
		{"bad segment", gtp6d, []string{"10.0.0.1"}, "fd00:200::1", 0, nil, "", "segment 0"},
		{"D.Di binds no policy", gtp6di, segs, "fd00:200::1", 0, nil, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sf := &v1.SidFunction{
				Action:        tc.action,
				TriggerPrefix: "fc00:1::d6/128",
				ArgsOffset:    8,
				Segments:      tc.segments,
				SrcAddr:       tc.src,
				HeadendMode:   tc.mode,
			}
			_, aux, err := s.protoToEntry(sf)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			got := &v1.SidFunction{}
			s.populateSidProtoFromAux(got, "fc00:1::d6/128", tc.action, aux)
			if got.ArgsOffset != 8 {
				t.Errorf("args_offset = %d, want 8", got.ArgsOffset)
			}
			if !slices.Equal(got.Segments, tc.wantSegs) || got.SrcAddr != tc.wantSrc {
				t.Errorf("reported segments %v, src_addr %q; want %v, %q", got.Segments, got.SrcAddr, tc.wantSegs, tc.wantSrc)
			}
		})
	}
}

// The aux written before End.M.GTP6.D had a policy holds only args_offset:
// it reads back as a SID with no policy.
func TestSidAuxGtp6dDataWithoutPolicy(t *testing.T) {
	off, _, _, n := bpf.SidAuxGtp6dData(bpf.NewSidAuxGtp6d(11))
	if off != 11 || n != 0 {
		t.Fatalf("args_offset %d, segments %d; want 11 and none", off, n)
	}
}
