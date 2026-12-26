package gobgp

import (
	"context"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
)

const unroutableWarning = "an advertised route carries an address that peers cannot send to"

// resetUnroutableWarned forgets the addresses warned about, which the
// package keeps for the life of the process, so a test sees its warnings
// whatever ran before it (-count, -shuffle).
func resetUnroutableWarned() {
	unroutableWarned.Lock()
	defer unroutableWarned.Unlock()
	clear(unroutableWarned.seen)
}

// An EVPN route whose next hop is loopback, link-local or multicast is still
// advertised, with one warning per route kind, field and address, so a next
// hop many routes share is logged once. A usable address draws none.
func TestEVPNPushWarnsOnceAboutAnUnroutableAddress(t *testing.T) {
	resetUnroutableWarned()
	ctx := context.Background()
	core, logs := observer.New(zapcore.WarnLevel)
	s := NewSession(zap.New(core))
	startTestSession(t, s)

	mac := func(m, sid, nh string) bgp.EVPNRoute {
		return bgp.EVPNRoute{Type: bgp.EVPNRouteTypeMACIP, RD: "65000:71", RTs: []string{"65000:71"},
			MAC: m, SRv6SID: sid, NextHop: nh}
	}
	if err := s.PushEVPNMac(ctx, mac("02:00:00:00:71:01", "fd00:71::1", "2001:db8:71::1")); err != nil {
		t.Fatalf("PushEVPNMac: %v", err)
	}
	if n := len(logs.FilterMessageSnippet(unroutableWarning).All()); n != 0 {
		t.Fatalf("usable addresses drew %d warnings: %v", n, logs.All())
	}
	// Another spelling of the same next hop, and one with a zone, which does
	// not go on the wire, are the same address.
	for m, nh := range map[string]string{"02:00:00:00:71:02": "fe80::71:1", "02:00:00:00:71:03": "FE80:0::71:1",
		"02:00:00:00:71:04": "fe80::71:1%lo"} {
		if err := s.PushEVPNMac(ctx, mac(m, "fd00:71::1", nh)); err != nil {
			t.Fatalf("PushEVPNMac with a link-local next hop: %v", err)
		}
	}
	imet := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: "65000:71", RTs: []string{"65000:71"},
		SRv6SID: "fd00:71::2", NextHop: "::1"}
	if err := s.PushEVPNInclusiveMulticast(ctx, imet); err != nil {
		t.Fatalf("PushEVPNInclusiveMulticast with a loopback next hop: %v", err)
	}

	got := logs.FilterMessageSnippet(unroutableWarning).All()
	if len(got) != 2 {
		t.Fatalf("want two warnings, got %d: %v", len(got), logs.All())
	}
	for i, want := range []map[string]string{
		{"route": "EVPN RT2", "field": "next_hop", "reason": "link-local"},
		{"route": "EVPN RT3", "field": "next_hop", "address": "::1", "reason": "loopback"},
	} {
		ctxMap := got[i].ContextMap()
		for k, v := range want {
			if ctxMap[k] != v {
				t.Errorf("warning %d: %s = %v, want %q", i, k, ctxMap[k], v)
			}
		}
	}
}

// An SR Policy whose first segment, the outer destination at the headend,
// is no node address is still advertised, with a warning. A later segment
// may be a packed C-SID container whatever it reads as, so it draws none.
func TestPushPolicyWarnsAboutAFirstSegmentThatIsNoNode(t *testing.T) {
	resetUnroutableWarned()
	ctx := context.Background()
	core, logs := observer.New(zapcore.WarnLevel)
	s := NewSession(zap.New(core))
	startTestSession(t, s)

	ok := advSRPolicy(172, 1, 100, "2001:db8:72::2", "2001:db8:72::1", "fd00:72::1", "::ffff:0.3.0.2")
	if err := s.PushPolicy(ctx, ok); err != nil {
		t.Fatalf("PushPolicy: %v", err)
	}
	if n := len(logs.FilterMessageSnippet(unroutableWarning).All()); n != 0 {
		t.Fatalf("a node first segment drew %d warnings: %v", n, logs.All())
	}
	for _, first := range []string{"::ffff:192.0.2.72", "fe80::72:1"} {
		p := advSRPolicy(173, 1, 100, "2001:db8:72::3", "2001:db8:72::1", first, "fd00:72::2")
		if err := s.PushPolicy(ctx, p); err != nil {
			t.Fatalf("PushPolicy with first segment %s: %v", first, err)
		}
	}
	got := logs.FilterMessageSnippet(unroutableWarning).All()
	if len(got) != 2 {
		t.Fatalf("want two warnings, got %d: %v", len(got), logs.All())
	}
	for i, want := range []map[string]string{
		{"route": "SR Policy", "field": "segment 0", "address": "::ffff:192.0.2.72", "reason": "IPv4-mapped"},
		{"route": "SR Policy", "field": "segment 0", "address": "fe80::72:1", "reason": "link-local"},
	} {
		ctxMap := got[i].ContextMap()
		for k, v := range want {
			if ctxMap[k] != v {
				t.Errorf("warning %d: %s = %v, want %q", i, k, ctxMap[k], v)
			}
		}
	}
}
