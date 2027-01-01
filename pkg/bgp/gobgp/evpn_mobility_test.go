package gobgp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	api "github.com/osrg/gobgp/v4/api"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

var autoESITestID = [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}

func autoESITestRoute(pe int, mac, ip string, esi [10]byte) bgp.EVPNRoute {
	return bgp.EVPNRoute{
		Type:          bgp.EVPNRouteTypeMACIP,
		RD:            fmt.Sprintf("10.0.0.%d:100", pe),
		MAC:           mac,
		IPAddr:        ip,
		RTs:           []string{"65000:100"},
		NextHop:       fmt.Sprintf("2001:db8::%d", pe),
		SRv6SID:       fmt.Sprintf("fd00:%d:1:10::", pe),
		ESI:           esi,
		AutoESIRoutes: esi != [10]byte{},
	}
}

func startAutoESISpeaker(t *testing.T, n int, listen bool) (*Session, int32) {
	t.Helper()
	ctx := context.Background()
	if !listen {
		s := NewSession(zap.NewNop())
		if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: uint32(65000 + n), RouterID: fmt.Sprintf("10.0.0.%d", n), ListenPort: -1}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Stop(context.Background()) })
		return s, -1
	}
	var lastErr error
	for range 8 {
		port := freePort(t)
		s := NewSession(zap.NewNop())
		err := s.Start(ctx, bgp.GlobalConfig{LocalASN: uint32(65000 + n), RouterID: fmt.Sprintf("10.0.0.%d", n), ListenPort: port})
		if err == nil {
			t.Cleanup(func() { _ = s.Stop(context.Background()) })
			return s, port
		}
		lastErr = err
		if !strings.Contains(err.Error(), "address already in use") {
			t.Fatal(err)
		}
	}
	t.Fatalf("bind test BGP speaker: %v", lastErr)
	return nil, 0
}

func localEVPNMacCount(t *testing.T, s *Session) int {
	t.Helper()
	return len(localEVPNNLRIs(t, s.bgpServer()))
}

func TestMobilityGeneration(t *testing.T) {
	s, _ := startAutoESISpeaker(t, 1, false)
	ctx := t.Context()
	exp := s.AsEVPNProducer(ProducerExport).(*evpnProducerSession)
	op := s.AsEVPNProducer(ProducerOperator).(*evpnProducerSession)
	r := autoESITestRoute(1, mobilityTestMAC, "", autoESITestID)
	k := bgp.EVPNMACKey{RD: r.RD, MAC: r.MAC}
	mobilityTestCheck(t, exp.PushEVPNMac(ctx, r))
	id, ok := exp.MACPublication(k, r.ESI)
	if !ok || id == uuid.Nil {
		t.Fatal("missing live claim")
	}
	if _, ok := op.MACPublication(k, r.ESI); ok {
		t.Fatal("wrong producer")
	}
	for _, tc := range []string{"ESI", "IP", "RD", "tag", "MAC"} {
		other, esi := k, r.ESI
		switch tc {
		case "ESI":
			esi[0]++
		case "IP":
			other.IPAddr = "192.0.2.7"
		case "tag":
			other.EthernetTag = 1
		case "MAC":
			other.MAC = "02:01:00:00:00:02"
		case "RD":
			other.RD = "10.0.0.1:200"
		}
		if got, live := exp.MACPublication(other, esi); got != uuid.Nil || live {
			t.Fatalf("other %s matched", tc)
		}
	}
	check := func(route bgp.EVPNRoute, missing uuid.UUID) {
		t.Helper()
		if _, added, err := exp.RestoreMAC(route, route.ESI, missing); added || err != nil {
			t.Fatalf("unexpected replacement %v %v", added, err)
		}
	}
	check(r, id)
	mobilityTestCheck(t, exp.PushEVPNMac(ctx, r))
	next, _ := exp.MACPublication(k, r.ESI)
	if next == uuid.Nil || next == id {
		t.Fatal("unchanged generation")
	}
	// Drop the actual path but leave the exporter's claim, as on suppression.
	mobilityTestCheck(t, s.deleteLocalPathLocked(s.bgpServer(), macAdvKey(k)))
	if got, live := exp.MACPublication(k, r.ESI); got != next || live {
		t.Fatal("lost suppressed generation")
	}
	check(r, id)
	other := r
	other.ESI[9]++
	check(other, next)
	check(r, uuid.Nil)
	if _, added, err := exp.RestoreMAC(r, r.ESI, next); err != nil || !added {
		t.Fatalf("valid restore: %v", err)
	}
	current, _ := exp.MACPublication(k, r.ESI)
	mobilityTestCheck(t, exp.WithdrawEVPNMac(ctx, k))
	check(r, current)
	mobilityTestCheck(t, op.PushEVPNMac(ctx, r))
	check(r, current)
	if got, live := exp.MACPublication(k, r.ESI); got != uuid.Nil || live || localEVPNMacCount(t, s) != 1 {
		t.Fatal("claimed an operator route")
	}
}

func TestAutoESISegmentPolicy(t *testing.T) {
	s, _ := startAutoESISpeaker(t, 1, false)
	ctx := t.Context()
	p := s.AsEVPNProducer(ProducerExport).(*evpnProducerSession)
	assign := &api.PolicyAssignment{Name: "global", Direction: api.PolicyDirection_POLICY_DIRECTION_IMPORT, DefaultAction: api.RouteAction_ROUTE_ACTION_REJECT}
	mobilityTestCheck(t, s.bgpServer().SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: assign}))
	for _, ip := range []string{"", "10.0.0.9"} {
		mac := autoESITestRoute(1, mobilityTestMAC, ip, [10]byte{})
		if err := p.PushUnclaimedMAC(mac); !errors.Is(err, bgp.ErrMACElsewhere) {
			t.Fatalf("filtered unclaimed RT2 %q: %v", ip, err)
		}
		mac.MobilitySeq = 1
		if seq, err := p.PushSegmentMAC(mac); err == nil || seq != 0 {
			t.Fatalf("filtered takeover %q: sequence %d, err %v", ip, seq, err)
		}
	}
	r := bgp.EVPNRoute{RD: "10.0.0.1:7", ESI: autoESITestID, NextHop: "2001:db8::1", ESImportRT: "01:02:03:04:05:06", IPAddr: "2001:db8::1", Type: bgp.EVPNRouteTypeEthernetSegment}
	if err := p.PushEVPNEthernetSegment(ctx, r); !errors.Is(err, bgp.ErrSegmentPolicy) {
		t.Fatalf("filtered RT4: %v", err)
	}
	ad := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetAD, ESI: r.ESI, RD: r.RD, RTs: []string{"65000:100"}, NextHop: r.NextHop, AutoESIRoutes: true, EthernetTag: bgp.EVPNMaxEthernetTag, SRv6SID: "::"}
	if err := p.PushEVPNEthernetAD(ctx, ad); !errors.Is(err, bgp.ErrSegmentPolicy) {
		t.Fatalf("filtered RT1: %v", err)
	}
	pol := &api.Policy{Name: "add-target", Statements: []*api.Statement{{Name: "target", Actions: &api.Actions{RouteAction: api.RouteAction_ROUTE_ACTION_ACCEPT, ExtCommunity: &api.CommunityAction{Type: api.CommunityAction_TYPE_ADD, Communities: []string{"rt:65000:2"}}}}}}
	mobilityTestCheck(t, s.bgpServer().AddPolicy(ctx, &api.AddPolicyRequest{Policy: pol}))
	assign.Policies = []*api.Policy{{Name: pol.Name}}
	mobilityTestCheck(t, s.bgpServer().SetPolicyAssignment(ctx, &api.SetPolicyAssignmentRequest{Assignment: assign}))
	if err := p.PushEVPNEthernetAD(ctx, ad); !errors.Is(err, bgp.ErrSegmentPolicy) {
		t.Fatalf("rewritten RT1: %v", err)
	}
	if len(s.advertised) != 0 || len(s.producers) != 0 {
		t.Fatal("unusable paths retained")
	}
}
