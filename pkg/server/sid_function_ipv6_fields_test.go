package server

import (
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// An address the data plane forwards to or writes into a packet must be a
// real IPv6 address. The empty string used to become :: (End.X then
// forwarded by a FIB lookup of ::, End.M.GTP6.E sent GTP-U to ::) and an
// IPv4 literal ::ffff:a.b.c.d.
func TestProtoToEntryRefusesNonIPv6Addresses(t *testing.T) {
	s := newProtoToEntryServer()
	const p = "fc00:1::/64"
	gtp6e := func(src, dst string) *v1.SidFunction {
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_E, TriggerPrefix: p, ArgsOffset: 8, SrcAddr: src, DstAddr: dst}
	}
	b6 := func(segs ...string) *v1.SidFunction {
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6, TriggerPrefix: p, Segments: segs}
	}
	b6Src := func(src string) *v1.SidFunction {
		sf := b6("fc00::a")
		sf.SrcAddr = src
		return sf
	}
	b6Encaps := func(src string) *v1.SidFunction {
		sf := b6("fc00::a")
		sf.Action = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS
		sf.SrcAddr = src
		return sf
	}
	endX := func(nh string) *v1.SidFunction {
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X, TriggerPrefix: p, Nexthop: nh}
	}
	for name, sf := range map[string]*v1.SidFunction{
		"End.X without nexthop":      endX(""),
		"End.X IPv4 nexthop":         endX("192.0.2.1"),
		"End.X zoned :: nexthop":     endX("::%lo"),
		"End.X zoned nexthop":        endX("fe80::1%lo"),
		"End.B6 IPv4 src_addr":       b6Src("192.0.2.1"),
		"End.B6 mapped src_addr":     b6Src("::ffff:192.0.2.1"),
		"GTP6.E without dst_addr":    gtp6e("fc00:3::3", ""),
		"GTP6.E unspecified dst":     gtp6e("fc00:3::3", "::"),
		"GTP6.E IPv4 dst":            gtp6e("fc00:3::3", "192.0.2.1"),
		"GTP6.E without src_addr":    gtp6e("", "fc00:100::1"),
		"End.B6 trailing empty":      b6("fc00::a", ""),
		"End.B6 IPv4 segment":        b6("192.0.2.9"),
		"End.B6 unspecified segment": b6("fc00::a", "::"),
		// End.B6.Encaps writes src_addr into the outer header it builds.
		"End.B6.Encaps without src_addr": b6Encaps(""),
		"End.B6.Encaps src_addr ::":      b6Encaps("::"),
	} {
		if _, _, err := s.protoToEntry(sf); err == nil || !strings.Contains(err.Error(), "IPv6") {
			t.Errorf("%s: %v, want an IPv6 address error", name, err)
		}
	}
	for name, sf := range map[string]*v1.SidFunction{
		"End.X":  endX("fc00:23::1"),
		"GTP6.E": gtp6e("fc00:3::3", "fc00:100::1"),
		// An empty End.B6 src_addr stays accepted: Get reports it as "::",
		// and the insert program does not read it.
		"End.B6":                          b6("fc00::a", "fc00::b"),
		"End.B6 src_addr ::":              b6Src("::"),
		"End.B6 src_addr ::0":             b6Src("::0"),
		"End.B6 src_addr 0:0:0:0:0:0:0:0": b6Src("0:0:0:0:0:0:0:0"),
		"End.B6 IPv6 src_addr":            b6Src("fc00::1"),
		"End.B6.Encaps":                   b6Encaps("fc00::1"),
	} {
		if _, _, err := s.protoToEntry(sf); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// End.AS writes its static cache into the packets of the return direction.
func TestBuildServiceIngressRefusesNonIPv6Cache(t *testing.T) {
	s := newProtoToEntryServer()
	for _, tc := range []struct{ src, seg string }{
		{"192.0.2.1", "fc00::a"},
		{"fc00::1", "192.0.2.9"},
		{"fc00::1", "::"},
	} {
		sf := endASFunction("fc00:1::1/128", 5, tc.seg)
		sf.SrcAddr = tc.src
		if _, err := s.buildServiceIngress(sf); err == nil || !strings.Contains(err.Error(), "IPv6") {
			t.Errorf("End.AS src %q segment %q: %v, want an IPv6 address error", tc.src, tc.seg, err)
		}
	}
}
