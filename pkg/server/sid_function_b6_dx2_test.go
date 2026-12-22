package server

import (
	"fmt"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

func b6Segments(n int) []string {
	segs := make([]string, n)
	for i := range segs {
		segs[i] = fmt.Sprintf("fc00::%x", i+1)
	}
	return segs
}

// An End.B6 policy its program drops every packet of, or runs in another
// mode than asked, is refused; so is an End.DX2 without an oif.
func TestProtoToEntryRefusesInoperableB6AndDX2(t *testing.T) {
	s := newProtoToEntryServer()
	const (
		b6     = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6
		b6enc  = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS
		unspec = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_UNSPECIFIED
		ins    = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT
		insRed = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED
		enc    = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS
		encRed = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED
		encL2  = v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2
	)
	policy := func(a v1.Srv6LocalAction, n int, mode v1.Srv6HeadendBehavior) *v1.SidFunction {
		return &v1.SidFunction{Action: a, TriggerPrefix: "fc00:1::1/128", SrcAddr: "fc00:1::2", Segments: b6Segments(n), HeadendMode: mode}
	}
	for _, tc := range []struct {
		sf *v1.SidFunction
		ok bool
	}{
		{policy(b6, 0, ins), false},
		{policy(b6, 1, ins), true},
		{policy(b6, 9, insRed), true},
		{policy(b6, 10, ins), false},
		{policy(b6, 2, unspec), true},
		{policy(b6, 2, enc), false},
		{policy(b6, 2, encRed), false},
		{policy(b6enc, 0, enc), false},
		{policy(b6enc, 10, encRed), true},
		{policy(b6enc, 2, unspec), true},
		{policy(b6enc, 2, ins), false},
		{policy(b6enc, 2, encL2), false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2, TriggerPrefix: "fc00:1::1/128"}, false},
		{&v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2, TriggerPrefix: "fc00:1::1/128", Oif: 7}, true},
	} {
		_, _, err := s.protoToEntry(tc.sf)
		if (err == nil) != tc.ok {
			t.Errorf("%s with %d segments, mode %s, oif %d: err = %v, want ok=%v",
				tc.sf.Action, len(tc.sf.Segments), tc.sf.HeadendMode, tc.sf.Oif, err, tc.ok)
		}
	}
}
