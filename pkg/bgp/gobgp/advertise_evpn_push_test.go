package gobgp

import (
	"context"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// PushEVPNInclusiveMulticast reports the encoder's verdict, not a generic
// failure from the RIB: a route the encoder rejects never reaches AddPath.
func TestPushEVPNInclusiveMulticastReportsEncodeError(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)

	err := s.PushEVPNInclusiveMulticast(context.Background(), bgp.EVPNRoute{
		Type:    bgp.EVPNRouteTypeInclusiveMulticast,
		RD:      "not-an-rd",
		SRv6SID: "fd00:2:2:24::",
		NextHop: "2001:db8::1",
	})
	if err == nil || !strings.Contains(err.Error(), "parse RD") {
		t.Fatalf("error = %v, want the encoder's parse RD error", err)
	}

	s.advMu.Lock()
	advertised, claimed := len(s.advertised), len(s.producers)
	s.advMu.Unlock()
	if advertised != 0 || claimed != 0 {
		t.Errorf("a rejected route left %d UUIDs and %d claims", advertised, claimed)
	}
}
