package gobgp

import (
	"context"
	"strings"
	"testing"

	gobgpapi "github.com/osrg/gobgp/v4/api"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// A dynamic neighbor that GoBGP deletes between the member listing of a peer
// group update and the calls made for it must not fail the update: there is
// nothing left to reconcile for it. The neighbor is added and deleted straight
// on the GoBGP server, as GoBGP does on connect and on session loss.
func TestPeerGroupMemberWalkSkipsMemberThatLeftGoBGP(t *testing.T) {
	ctx := context.Background()
	s := newTestSession(t)
	startTestSession(t, s)
	srv := s.bgpServer()

	pg := bgp.PeerGroupConfig{Name: "dyn", PeerASN: 65010, Passive: true}
	if err := s.PutPeerGroup(ctx, pg); err != nil {
		t.Fatalf("PutPeerGroup: %v", err)
	}
	if err := s.AddPeer(ctx, bgp.PeerConfig{Neighbor: "198.51.100.1", PeerGroup: "dyn", Passive: true}); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	const gone = "198.51.100.200"
	if err := srv.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
		Conf:      &gobgpapi.PeerConf{NeighborAddress: gone, PeerGroup: "dyn"},
		Transport: &gobgpapi.Transport{PassiveMode: true},
	}}); err != nil {
		t.Fatalf("srv.AddPeer: %v", err)
	}
	var members []*gobgpapi.Peer
	if err := srv.ListPeer(ctx, &gobgpapi.ListPeerRequest{}, func(p *gobgpapi.Peer) {
		if peerGroupNameOfAPI(p) == "dyn" {
			members = append(members, p)
		}
	}); err != nil {
		t.Fatalf("ListPeer: %v", err)
	}
	if len(members) != 2 {
		t.Fatalf("listed %d members, want 2", len(members))
	}
	if err := srv.DeletePeer(ctx, &gobgpapi.DeletePeerRequest{Address: gone}); err != nil {
		t.Fatalf("srv.DeletePeer: %v", err)
	}

	// The update wants the neighbor that left admin-down, so both the
	// admin-state reconcile and the policy reconcile run for it.
	s.adminMu.Lock()
	s.policyMu.Lock()
	err := s.reconcileListedPeerGroupMembersLocked(ctx, srv, pg, members, map[string]bool{gone: true, "198.51.100.1": false})
	s.policyMu.Unlock()
	s.adminMu.Unlock()
	if err != nil {
		t.Fatalf("member walk failed for a member that left GoBGP: %v", err)
	}

	// A member that is still in GoBGP keeps its error.
	if err := srv.AddPeer(ctx, &gobgpapi.AddPeerRequest{Peer: &gobgpapi.Peer{
		Conf:      &gobgpapi.PeerConf{NeighborAddress: gone, PeerGroup: "dyn"},
		Transport: &gobgpapi.Transport{PassiveMode: true},
	}}); err != nil {
		t.Fatalf("srv.AddPeer again: %v", err)
	}
	bad := pg
	bad.ImportPolicies = []string{"no-such-policy"}
	s.adminMu.Lock()
	s.policyMu.Lock()
	err = s.reconcileListedPeerGroupMembersLocked(ctx, srv, bad, members, nil)
	s.policyMu.Unlock()
	s.adminMu.Unlock()
	if err == nil || !strings.Contains(err.Error(), gone) || !strings.Contains(err.Error(), "198.51.100.1:") {
		t.Fatalf("member walk dropped the error of a member that is still in GoBGP: %v", err)
	}
}
