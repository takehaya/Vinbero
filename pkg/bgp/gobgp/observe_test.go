package gobgp

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestObservePeer(t *testing.T) {
	var s Session
	var seen []bgp.PeerStatus
	active := false
	s.SetPeerObserver(func() bool { return active }, func(addr string, state func() bgp.PeerStatus) {
		if addr != "192.0.2.2" {
			t.Fatalf("peer key %q", addr)
		}
		seen = append(seen, state())
	})
	ev := &apiutil.WatchEventMessage_PeerEvent{Type: apiutil.PEER_EVENT_STATE, Peer: apiutil.Peer{State: apiutil.PeerState{
		NeighborAddress: netip.MustParseAddr("::ffff:192.0.2.2"),
		SessionState:    gobgppkt.BGP_FSM_ESTABLISHED,
		LocalCap:        mpCaps(gobgppkt.RF_IPv6_UC),
	}}}
	s.observePeer(ev)
	active = true
	s.observePeer(ev)
	s.forgetObservedPeer("192.0.2.2")
	if len(seen) != 2 || seen[0].SessionState != "established" || !slices.Equal(seen[0].Families, []bgp.Family{bgp.FamilyIPv6Unicast}) ||
		seen[1].Neighbor != "192.0.2.2" || seen[1].SessionState != "" {
		t.Fatalf("peer updates: %+v", seen)
	}
}

func TestObservedPeerDeletionAndIdle(t *testing.T) {
	const addr = "192.0.2.2"
	s := &Session{staticPeers: map[string]struct{}{addr: {}}}
	var state string
	s.SetPeerObserver(func() bool { return true }, func(_ string, status func() bgp.PeerStatus) { state = status().SessionState })
	event := &apiutil.WatchEventMessage_PeerEvent{Type: apiutil.PEER_EVENT_STATE, Peer: apiutil.Peer{State: apiutil.PeerState{NeighborAddress: netip.MustParseAddr(addr), SessionState: gobgppkt.BGP_FSM_IDLE}}}
	s.observePeer(event)
	if state != "idle" {
		t.Fatal("configured idle peer missing")
	}
	delete(s.staticPeers, addr)
	s.forgetObservedPeer(addr)
	s.observePeer(event)
	if state != "" {
		t.Fatal("late IDLE restored deleted peer")
	}
}
