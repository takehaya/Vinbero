package gobgp

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestObservePeer(t *testing.T) {
	var s Session
	var seen []string
	ev := &apiutil.WatchEventMessage_PeerEvent{Peer: apiutil.Peer{State: apiutil.PeerState{
		NeighborAddress: netip.MustParseAddr("::ffff:192.0.2.2"), SessionState: gobgppkt.BGP_FSM_ESTABLISHED,
	}}}
	s.observePeer(ev)
	s.SetPeerObserver(func(addr string) { seen = append(seen, addr) })
	s.observePeer(ev)
	s.notePeer("192.0.2.2")
	s.SetPeerObserver(nil)
	s.observePeer(ev)
	if !slices.Equal(seen, []string{"192.0.2.2", "192.0.2.2"}) {
		t.Fatal(seen)
	}
}

func TestHostFeedPeerReuse(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	const target, other = "192.0.2.4", "192.0.2.5"
	// Delay the WatchPeer stream on a different peer while the synchronous
	// add and delete notifications pass it.
	entered, resume := make(chan struct{}, 1), make(chan struct{})
	defer func() {
		select {
		case <-resume:
		default:
			close(resume)
		}
	}()
	got := make(chan struct{}, 16)
	s.SetPeerObserver(func(addr string) {
		switch addr {
		case other:
			select {
			case entered <- struct{}{}:
			default:
			}
			<-resume
		case target:
			select {
			case got <- struct{}{}:
			default:
			}
		}
	})
	defer s.SetPeerObserver(nil)
	check := func(families ...bgp.Family) {
		t.Helper()
		select {
		case <-got:
		case <-time.After(5 * time.Second):
			t.Fatal("missing peer notification")
		}
		peers := map[string]*bgp.PeerStatus{target: nil}
		if err := s.ObservedPeers(t.Context(), peers); err != nil {
			t.Fatal(err)
		}
		p := peers[target]
		if len(families) == 0 {
			if p != nil {
				t.Fatalf("removed peer %+v still present", p)
			}
			return
		}
		if p == nil || !slices.Equal(p.Families, families) || p.SessionState != "idle" {
			t.Fatalf("want families %v, got %+v", families, p)
		}
	}
	add := func(addr string, family bgp.Family, down bool) {
		t.Helper()
		if err := s.AddPeer(t.Context(), bgp.PeerConfig{Neighbor: addr, PeerASN: 65001, AdminDown: down, Passive: true, Families: []bgp.Family{family}}); err != nil {
			t.Fatal(err)
		}
	}
	add(target, bgp.FamilyIPv4Unicast, true)
	check(bgp.FamilyIPv4Unicast)
	add(other, bgp.FamilyIPv4Unicast, false)
	select {
	case <-entered:
	case <-time.After(8 * time.Second):
		t.Fatal("no live event")
	}
	if err := s.DeletePeer(t.Context(), target); err != nil {
		t.Fatal(err)
	}
	check()
	add(target, bgp.FamilyIPv6Unicast, true)
	check(bgp.FamilyIPv6Unicast)
	close(resume)
	check(bgp.FamilyIPv6Unicast) // delayed IDLE of the IPv4 peer
	peers := map[string]*bgp.PeerStatus{target: nil, "192.0.2.6": nil}
	if err := s.ObservedPeers(t.Context(), peers); err != nil || len(peers) != 2 || peers[target] == nil || peers["192.0.2.6"] != nil {
		t.Fatal(peers, err)
	}
}
