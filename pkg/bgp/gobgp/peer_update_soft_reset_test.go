package gobgp

import (
	"context"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// setImportReject puts (reject) or removes the import reject of neighbor
// without a soft reset, so the routes already received keep the verdict of
// the old policy. GoBGP's neighbor config keeps the policy it had at its
// last AddPeer or UpdatePeer, so the next UpdatePeer replaces it and GoBGP
// answers that a soft reset in is needed.
func setImportReject(t *testing.T, s *Session, neighbor string, reject bool) {
	t.Helper()
	ctx := context.Background()
	if !reject {
		if err := s.DeletePolicyAssignment(ctx, neighbor, bgp.PolicyDirectionImport, false); err != nil {
			t.Fatalf("DeletePolicyAssignment: %v", err)
		}
		return
	}
	if err := s.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        neighbor,
		Direction:     bgp.PolicyDirectionImport,
		DefaultAction: bgp.RouteDispositionReject,
	}, false); err != nil {
		t.Fatalf("SetPolicyAssignment: %v", err)
	}
}

func adjInCount(s *Session, neighbor string, rf gobgppkt.Family) int {
	n := 0
	_ = s.bgpServer().ListPath(apiutil.ListPathRequest{
		TableType:      gobgpapi.TableType_TABLE_TYPE_ADJ_IN,
		Name:           neighbor,
		Family:         rf,
		EnableFiltered: true,
	}, func(_ gobgppkt.NLRI, paths []*apiutil.Path) {
		n += len(paths)
	})
	return n
}

// UpdatePeer with doSoftResetIn must do the inbound soft reset that GoBGP
// says the update needs: GoBGP's UpdatePeer only reports the need. Without
// doSoftResetIn no reset is done and the need is reported.
func TestUpdatePeerDoesTheSoftResetInItIsAskedFor(t *testing.T) {
	ctx := context.Background()
	port1 := policyFreePort(t)
	port2 := policyFreePort(t)
	s1 := startPolicyTestSession(t, 65101, "192.0.2.1", port1, true)
	s2 := startPolicyTestSession(t, 65102, "192.0.2.2", port2, true)
	addTestIPv4Path(t, s1, "10.10.0.0/24", "192.0.2.1", nil)
	setImportReject(t, s2, "127.0.0.1", true)

	p2 := bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65101, Description: "before",
		Passive: true, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
		Families: []bgp.Family{bgp.FamilyIPv4Unicast},
	}
	p1 := bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65102, RemotePort: uint16(port2),
		HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
		Families: []bgp.Family{bgp.FamilyIPv4Unicast},
	}
	if err := s2.AddPeer(ctx, p2); err != nil {
		t.Fatalf("s2.AddPeer: %v", err)
	}
	if err := s2.StartListening(ctx); err != nil {
		t.Fatalf("s2.StartListening: %v", err)
	}
	if err := s1.AddPeer(ctx, p1); err != nil {
		t.Fatalf("s1.AddPeer: %v", err)
	}
	if err := s1.StartListening(ctx); err != nil {
		t.Fatalf("s1.StartListening: %v", err)
	}
	waitPeerState(t, s2, "127.0.0.1", "established", 10*time.Second)
	waitCond(t, "the route in s2's Adj-RIB-In", 10*time.Second, func() bool {
		return adjInCount(s2, "127.0.0.1", gobgppkt.RF_IPv4_UC) > 0
	})
	if hasRibPrefix(s2, gobgppkt.RF_IPv4_UC, "10.10.0.0/24") {
		t.Fatal("the import policy did not reject the route")
	}

	// Not asked: no reset, and the reply says one is needed.
	setImportReject(t, s2, "127.0.0.1", false)
	p2.Description = "not asked"
	res, err := s2.UpdatePeer(ctx, p2, false)
	if err != nil {
		t.Fatalf("UpdatePeer without soft reset: %v", err)
	}
	if !res.NeedsSoftResetIn {
		t.Fatal("UpdatePeer that replaced the import policy returned NeedsSoftResetIn=false")
	}
	time.Sleep(500 * time.Millisecond)
	if hasRibPrefix(s2, gobgppkt.RF_IPv4_UC, "10.10.0.0/24") {
		t.Fatal("UpdatePeer without doSoftResetIn re-evaluated the received routes")
	}

	// Asked: the routes are evaluated again under the new policy, and no
	// reset is left to do.
	setImportReject(t, s2, "127.0.0.1", true)
	p2.Description = "reject again"
	if _, err := s2.UpdatePeer(ctx, p2, false); err != nil {
		t.Fatalf("UpdatePeer: %v", err)
	}
	setImportReject(t, s2, "127.0.0.1", false)
	p2.Description = "asked"
	res, err = s2.UpdatePeer(ctx, p2, true)
	if err != nil {
		t.Fatalf("UpdatePeer with soft reset: %v", err)
	}
	waitCond(t, "the received route after the soft reset in", 3*time.Second, func() bool {
		return hasRibPrefix(s2, gobgppkt.RF_IPv4_UC, "10.10.0.0/24")
	})
	if res.NeedsSoftResetIn {
		t.Fatal("UpdatePeer with doSoftResetIn returned NeedsSoftResetIn=true after doing the reset")
	}
}
