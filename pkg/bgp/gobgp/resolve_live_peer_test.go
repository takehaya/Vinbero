package gobgp

import (
	"context"
	"fmt"
	"testing"

	gobgpapi "github.com/osrg/gobgp/v4/api"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func addPassivePeers(t *testing.T, s *Session, from, n int) {
	t.Helper()
	for i := from; i < from+n; i++ {
		addr := fmt.Sprintf("198.51.%d.%d", 100+i/250, 1+i%250)
		if err := s.AddPeer(context.Background(), bgp.PeerConfig{Neighbor: addr, PeerASN: 65010, Passive: true}); err != nil {
			t.Fatalf("AddPeer %s: %v", addr, err)
		}
	}
}

func lookupAllocs(t *testing.T, s *Session, key string) float64 {
	t.Helper()
	ctx := context.Background()
	srv := s.bgpServer()
	return testing.AllocsPerRun(20, func() {
		p, _, err := s.resolveLivePeer(ctx, srv, key, false)
		if err != nil || p == nil {
			t.Fatalf("resolveLivePeer(%s) = %v, %v", key, p, err)
		}
	})
}

// A one-peer lookup converts the peer it looks for, not every peer in GoBGP:
// ten times the peers must not make it anywhere near ten times as costly. A
// peer group update looks up each member it refreshes, so a lookup that
// converted every peer made that update grow with the square of its size.
func TestResolveLivePeerDoesNotConvertEveryPeer(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	addPassivePeers(t, s, 0, 20)
	small := lookupAllocs(t, s, "198.51.100.1")
	addPassivePeers(t, s, 20, 180)
	large := lookupAllocs(t, s, "198.51.100.1")
	t.Logf("allocations per lookup: %v with 20 peers, %v with 200 peers", small, large)
	if large > 4*small {
		t.Fatalf("lookup of one peer among 200 allocates %v times, %.1fx the %v of a lookup among 20", large, large/small, small)
	}
}

// Keys in another form than GoBGP's own still find the peer, and a key of no
// peer finds nothing.
func TestResolveLivePeerKeyForms(t *testing.T) {
	ctx := context.Background()
	s := newTestSession(t)
	startTestSession(t, s)
	srv := s.bgpServer()
	addPassivePeers(t, s, 0, 3)
	if err := s.AddPeer(ctx, bgp.PeerConfig{Neighbor: "2001:db8::1", PeerASN: 65010, Passive: true}); err != nil {
		t.Fatalf("AddPeer v6: %v", err)
	}
	if err := srv.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
		Conf:      &gobgpapi.PeerConf{NeighborAddress: "::ffff:192.0.2.9", PeerAsn: 65010},
		Transport: &gobgpapi.Transport{PassiveMode: true},
	}}); err != nil {
		t.Fatalf("srv.AddPeer mapped: %v", err)
	}
	for _, tc := range []struct{ key, want string }{
		{"198.51.100.2", "198.51.100.2"},
		{" 198.51.100.3 ", "198.51.100.3"},
		{"2001:DB8:0::1", "2001:db8::1"},
		{"192.0.2.9", "192.0.2.9"},
		{"::ffff:192.0.2.9", "192.0.2.9"},
		{"198.51.100.99", ""},
		{"", ""},
	} {
		p, resolved, err := s.resolveLivePeer(ctx, srv, tc.key, false)
		if err != nil {
			t.Fatalf("resolveLivePeer(%q): %v", tc.key, err)
		}
		if (p == nil) != (tc.want == "") || resolved != tc.want {
			t.Errorf("resolveLivePeer(%q) = %v, %q; want %q", tc.key, p != nil, resolved, tc.want)
		}
	}
	// The returned key must work directly with the server's IPv4 peer map.
	_, resolved, err := s.resolveLivePeer(ctx, srv, "::ffff:192.0.2.9", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.DeletePeer(ctx, &gobgpapi.DeletePeerRequest{Address: resolved}); err != nil {
		t.Fatalf("delete mapped peer using %q: %v", resolved, err)
	}
}
