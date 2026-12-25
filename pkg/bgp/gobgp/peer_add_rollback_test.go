package gobgp

import (
	"context"
	"errors"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// An AddPeer that fails after GoBGP accepted the peer (here: the caller's
// context ends while AddPeer waits for admin_down) must leave no peer in
// GoBGP, so the same peer can be added again and nothing outlives the error.
func TestAddPeerRemovesPeerWhenItFailsAfterGoBGPAccepted(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	bg := context.Background()
	p := bgp.PeerConfig{
		Neighbor:  "198.51.100.7",
		PeerASN:   65020,
		AdminDown: true,
		Families:  []bgp.Family{bgp.FamilyIPv6Unicast},
	}
	cancelled, cancel := context.WithCancel(bg)
	cancel()
	err := s.AddPeer(cancelled, p)
	if err == nil {
		t.Skip("AddPeer finished before it looked at the context; the window was not hit")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("AddPeer error = %v, want context.Canceled", err)
	}
	if _, gerr := s.GetPeer(bg, p.Neighbor); !errors.Is(gerr, bgp.ErrPeerNotFound) {
		t.Fatalf("GetPeer after failed AddPeer = %v, want ErrPeerNotFound", gerr)
	}
	s.dynMu.Lock()
	_, static := s.staticPeers[p.Neighbor]
	s.dynMu.Unlock()
	if static {
		t.Fatalf("failed AddPeer left %s in staticPeers", p.Neighbor)
	}
	if err := s.AddPeer(bg, p); err != nil {
		t.Fatalf("AddPeer again: %v", err)
	}
}
