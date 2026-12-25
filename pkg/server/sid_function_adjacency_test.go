package server

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// The nexthop of End.X, uA and End.X(REP) is an adjacency. bpf_fib_lookup
// never answers for a link-local address, so a link-local nexthop names its
// interface, by a zone or by oif, and the aux carries its ifindex: the data
// plane hands every packet for it to tc, which sends it with
// bpf_redirect_neigh. Before, the zone was refused and a bare link-local
// nexthop was accepted: End.X sent its packets the DA's way, and uA and
// End.X(REP) dropped every packet they forwarded. A bare link-local nexthop
// is still accepted, with a warning.
func TestProtoToEntryLinkLocalAdjacency(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("lo: %v", err)
	}
	loIdx := uint32(lo.Index)
	s := newProtoToEntryServer()
	blockLen := uint32(48)
	endX := func(nh string, oif uint32) *v1.SidFunction {
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X, TriggerPrefix: "fc00:1::a/128", Nexthop: nh, Oif: oif}
	}
	uA := func(nh string, oif uint32) *v1.SidFunction {
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA, TriggerPrefix: "fd00:aaaa:b002:c001::/64", Nexthop: nh, Oif: oif}
	}
	xRep := func(nh string, oif uint32) *v1.SidFunction {
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE,
			TriggerPrefix: "fd00:aabb:ccdd:1111:2222::/80", UsidBlockLen: &blockLen, Nexthop: nh, Oif: oif}
	}
	builders := map[string]func(string, uint32) *v1.SidFunction{"End.X": endX, "uA": uA, "End.X(REP)": xRep}

	for name, build := range builders {
		for _, c := range []struct {
			nh      string
			oif     uint32
			wantOif uint32
		}{
			{"fe80::1%lo", 0, loIdx},
			{"fe80::1%" + itoa(loIdx), 0, loIdx},
			{"fe80::1", loIdx, loIdx},
			{"fe80::1%lo", loIdx, loIdx},
			// oif with a nexthop the FIB resolves is ignored, as before.
			{"fc00:23::1", loIdx, 0},
			{"fc00:23::1", 0, 0},
		} {
			sf := build(c.nh, c.oif)
			_, aux, err := s.protoToEntry(sf)
			if err != nil {
				t.Errorf("%s %q oif %d: %v", name, c.nh, c.oif, err)
				continue
			}
			if got := bpf.SidAuxAdjacencyOif(aux); got != c.wantOif {
				t.Errorf("%s %q oif %d: aux oif %d, want %d", name, c.nh, c.oif, got, c.wantOif)
			}
			if got := aux.Nexthop.Nexthop; bpf.FormatIPv6(got) != strings.SplitN(c.nh, "%", 2)[0] {
				t.Errorf("%s %q: aux nexthop %s", name, c.nh, bpf.FormatIPv6(got))
			}
			back := &v1.SidFunction{}
			s.populateSidProtoFromAux(back, sf.TriggerPrefix, sf.Action, aux)
			if back.Oif != c.wantOif || back.Nexthop != strings.SplitN(c.nh, "%", 2)[0] {
				t.Errorf("%s %q: Get reports nexthop %q oif %d", name, c.nh, back.Nexthop, back.Oif)
			}
		}
		for _, c := range []struct {
			nh   string
			oif  uint32
			want string
		}{
			{"fc00:23::1%lo", 0, "only a link-local nexthop names its interface"},
			{"fe80::1%no-such-dev0", 0, "no interface is named"},
			{"fe80::1", 1 << 30, "no interface has ifindex"},
			{"fe80::1%lo", loIdx + 1000, "the zone names ifindex"},
		} {
			if _, _, err := s.protoToEntry(build(c.nh, c.oif)); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s %q oif %d: %v, want an error with %q", name, c.nh, c.oif, err, c.want)
			}
		}
	}

	// An address the data plane never forwards to is kept with a warning,
	// as it always was: End.X and a uA that ends its container hand its packets
	// to the kernel, which routes them by the DA. The unspecified address
	// and an IPv4 one stay refused.
	for _, nh := range []string{"fe80::1", "ff02::1", "::1"} {
		for name, build := range builders {
			core, logs := observer.New(zap.WarnLevel)
			ws := NewSidFunctionServer(nil, nil, nil, zap.New(core))
			_, aux, err := ws.protoToEntry(build(nh, 0))
			if err != nil {
				t.Errorf("%s %q: %v, want it kept", name, nh, err)
				continue
			}
			if bpf.SidAuxAdjacencyOif(aux) != 0 || bpf.FormatIPv6(aux.Nexthop.Nexthop) != nh {
				t.Errorf("%s %q: aux nexthop %s oif %d", name, nh, bpf.FormatIPv6(aux.Nexthop.Nexthop), bpf.SidAuxAdjacencyOif(aux))
			}
			if logs.FilterMessageSnippet("never forwards to it").Len() != 1 {
				t.Errorf("%s %q: no warning, logs %v", name, nh, logs.All())
			}
		}
	}
	for _, nh := range []string{"::", "192.0.2.1", "::ffff:192.0.2.1", "", "x"} {
		for name, build := range builders {
			if _, _, err := s.protoToEntry(build(nh, 0)); err == nil {
				t.Errorf("%s %q: accepted", name, nh)
			}
		}
	}
}

func itoa(v uint32) string { return strconv.FormatUint(uint64(v), 10) }

// A link-local adjacency written with a zone is the identity of the same
// adjacency written as Get reports it, the address and oif: a SID created
// one way and removed may be created again the other way while its address
// is held.
func TestOperatorIdentityUnzonesTheNexthop(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("lo: %v", err)
	}
	endX := func(nh string, oif uint32) *v1.SidFunction {
		return &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X, TriggerPrefix: "fc00:1::a/128", Nexthop: nh, Oif: oif}
	}
	id := func(sf *v1.SidFunction) string {
		got, err := operatorIdentity(sf)
		if err != nil {
			t.Fatalf("identity: %v", err)
		}
		return fmt.Sprint(got)
	}
	want := id(endX("fe80::1", uint32(lo.Index)))
	for _, sf := range []*v1.SidFunction{endX("fe80::1%lo", 0), endX("fe80::1%"+itoa(uint32(lo.Index)), 0), endX("fe80::1%lo", uint32(lo.Index))} {
		if got := id(sf); got != want {
			t.Errorf("%q oif %d: identity %s, want %s", sf.Nexthop, sf.Oif, got, want)
		}
	}
	if sf := endX("fe80::1%lo", 0); id(sf) == "" || sf.Nexthop != "fe80::1%lo" || sf.Oif != 0 {
		t.Errorf("the request was changed: %v", sf)
	}
	if id(endX("fe80::2%lo", 0)) == want {
		t.Error("another nexthop has the same identity")
	}
}

// End.DX4 and End.DX6 keep their nexthop, the adjacency they send the
// decapsulated packet to: an IPv4 one for End.DX4, an IPv6 one for End.DX6
// (a link-local one with its interface). Without one there is no aux and
// the inner packet is looked up on the ingress interface, as before, and so
// it is with the unspecified address, which says "no nexthop" as in Linux,
// and, with a warning, with a nexthop the data plane cannot forward to: a
// create that works today is not refused. Before, every nexthop was
// accepted and dropped.
func TestProtoToEntryEndDXNexthop(t *testing.T) {
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatalf("lo: %v", err)
	}
	s := newProtoToEntryServer()
	dx := func(action v1.Srv6LocalAction, nh string, oif uint32) *v1.SidFunction {
		return &v1.SidFunction{Action: action, TriggerPrefix: "fc00:1::d1/128", Nexthop: nh, Oif: oif}
	}
	const dx4, dx6 = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX4, v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX6
	loIdx := uint32(lo.Index)
	for _, c := range []struct {
		action  v1.Srv6LocalAction
		nh      string
		oif     uint32
		wantNh  string
		wantOif uint32
	}{
		{dx4, "192.0.2.1", 0, "192.0.2.1", 0},
		{dx4, "192.0.2.1", 1 << 30, "192.0.2.1", 0},
		{dx4, "::ffff:192.0.2.1", 0, "192.0.2.1", 0},
		{dx4, "::ffff:192.0.2.1%lo", 0, "192.0.2.1", 0},
		{dx6, "fc00:23::1", 0, "fc00:23::1", 0},
		{dx6, "fc00:23::1%lo", 0, "fc00:23::1", 0},
		{dx6, "fc00:23::1", 1 << 30, "fc00:23::1", 0},
		{dx6, "fe80::1%lo", 0, "fe80::1", loIdx},
		{dx6, "fe80::1", loIdx, "fe80::1", loIdx},
	} {
		sf := dx(c.action, c.nh, c.oif)
		_, aux, err := s.protoToEntry(sf)
		if err != nil || aux == nil {
			t.Errorf("%v %q oif %d: aux %v, %v", c.action, c.nh, c.oif, aux, err)
			continue
		}
		back := &v1.SidFunction{}
		s.populateSidProtoFromAux(back, sf.TriggerPrefix, c.action, aux)
		if back.Nexthop != c.wantNh || back.Oif != c.wantOif {
			t.Errorf("%v %q: Get reports nexthop %q oif %d, want %q %d", c.action, c.nh, back.Nexthop, back.Oif, c.wantNh, c.wantOif)
		}
	}
	for _, c := range []struct {
		action v1.Srv6LocalAction
		nh     string
		warn   bool
	}{
		{dx4, "", false}, {dx6, "", false},
		{dx4, "0.0.0.0", false}, {dx6, "::", false}, {dx4, "::", false}, {dx6, "::%lo", false},
		{dx4, "fc00:23::1", true}, {dx4, "fe80::1%lo", true}, {dx4, "0.1.2.3", true}, {dx4, "224.0.0.1", true},
		{dx4, "127.0.0.1", true}, {dx4, "240.0.0.1", true}, {dx4, "255.255.255.255", true},
		{dx6, "192.0.2.1", true}, {dx6, "::ffff:192.0.2.1", true}, {dx6, "fe80::1", true},
		{dx6, "ff02::1", true}, {dx6, "::1", true},
	} {
		core, logs := observer.New(zap.WarnLevel)
		ws := NewSidFunctionServer(nil, nil, nil, zap.New(core))
		_, aux, err := ws.protoToEntry(dx(c.action, c.nh, 0))
		if err != nil || aux != nil {
			t.Errorf("%v %q: aux %v, %v; want it accepted without one", c.action, c.nh, aux, err)
		}
		if got := logs.FilterMessageSnippet("is not kept").Len(); got != map[bool]int{true: 1}[c.warn] {
			t.Errorf("%v %q: %d warnings, want warn=%v", c.action, c.nh, got, c.warn)
		}
	}
	for _, c := range []struct {
		action v1.Srv6LocalAction
		nh     string
		oif    uint32
	}{
		{dx4, "x", 0}, {dx6, "x", 0}, {dx4, "192.0.2.1%lo", 0}, {dx6, "fe80::1%no-such-dev0", 0},
		{dx6, "fc00:23::1%no-such-dev0", 0}, {dx6, "fe80::1", 1 << 30}, {dx6, "fe80::1%lo", loIdx + 1000},
	} {
		if _, _, err := s.protoToEntry(dx(c.action, c.nh, c.oif)); err == nil {
			t.Errorf("%v %q oif %d: accepted", c.action, c.nh, c.oif)
		}
	}
}
