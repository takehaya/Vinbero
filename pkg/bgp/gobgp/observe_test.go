package gobgp

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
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

func TestHostFeedMappedPeer(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	if err := s.bgpServer().AddPeer(t.Context(), &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
		Conf:      &gobgpapi.PeerConf{NeighborAddress: "::ffff:192.0.2.9", PeerAsn: 65010},
		Transport: &gobgpapi.Transport{PassiveMode: true},
	}}); err != nil {
		t.Fatal(err)
	}
	const key = "192.0.2.9"
	for _, peers := range []map[string]*bgp.PeerStatus{{key: nil}, {key: nil, "192.0.2.10": nil}} {
		if err := s.ObservedPeers(t.Context(), peers); err != nil || peers[key] == nil {
			t.Errorf("missing mapped peer %v: %v", peers, err)
		}
	}
}

// A peer configured down can become visible by address without changing state.
func TestHostFeedPendingPeer(t *testing.T) {
	iface := os.Getenv("VINBERO_OBSERVE_TEST_LINK")
	if iface == "" {
		ns, name := ambiguousNeighborLink(t, "op")
		waitHelperLinkLocalAddress(t, ns, name)
		cmd := exec.Command("ip", "netns", "exec", ns, os.Args[0], "-test.run=^TestHostFeedPendingPeer$")
		cmd.Env = append(os.Environ(), "VINBERO_OBSERVE_TEST_LINK="+name)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("pending peer: %s %v", out, err)
		}
		return
	}
	s := newTestSession(t)
	startTestSession(t, s)
	got := make(chan string, 8)
	s.SetPeerObserver(func(key string) {
		select {
		case got <- key:
		default:
		}
	})
	defer s.SetPeerObserver(nil)
	if err := s.AddBootPeer(t.Context(), bgp.PeerConfig{NeighborInterface: iface, PeerASN: 65010, AdminDown: true, Passive: true}); err != nil {
		t.Fatal(err)
	}
	runIP(t, "-6", "neigh", "del", "fe80::b", "dev", iface)
	s.tryPromotePendingUnnumbered(t.Context(), s.bgpServer(), iface, time.Second)
	target := "fe80::a%" + iface
	if p, err := s.GetPeer(t.Context(), target); err != nil || p.SessionState != "idle" {
		t.Fatalf("wanted resolved idle peer, got %+v, %v", p, err)
	}
	select {
	case key := <-got:
		if key != target {
			t.Fatal(key)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("missing notification for resolved peer")
	}
}

func TestObservedPeerFilters(t *testing.T) {
	for _, n := range []int{2, 8, 9} {
		peers := map[string]*bgp.PeerStatus{}
		want := map[string]int{}
		for i := range n {
			addr := fmt.Sprintf("2001:db8::%d", i+1)
			peers[addr] = nil
			want[addr] = 1
		}
		if n == 9 {
			want = map[string]int{"": 1}
		}
		got := map[string]int{}
		err := listObservedPeers(t.Context(), peers, func(_ context.Context, req *gobgpapi.ListPeerRequest, _ func(*gobgpapi.Peer)) error {
			got[req.Address]++
			return nil
		})
		if err != nil || !maps.Equal(got, want) {
			t.Errorf("%d dirty peers: filters %v, want %v, err %v", n, got, want, err)
		}
	}
}
