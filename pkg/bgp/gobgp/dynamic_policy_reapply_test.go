package gobgp

import (
	"context"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// startReapplyHub starts a hub with a dynamic neighbor range 127.0.0.0/24 of
// at most maxPeers peers in a group that accepts every route, and a
// quarantine (import reject) staged for 127.0.0.21 before it connects.
func startReapplyHub(t *testing.T, logger *zap.Logger, maxPeers uint32) (*Session, int) {
	t.Helper()
	ctx := context.Background()
	hubPort := freeLocalTCPPort(t)
	hub := NewSession(logger)
	if err := hub.Start(ctx, bgp.GlobalConfig{LocalASN: 65480, RouterID: "198.51.100.80", ListenPort: int32(hubPort)}); err != nil {
		t.Fatalf("hub.Start: %v", err)
	}
	t.Cleanup(func() { _ = hub.Stop(ctx) })
	if err := hub.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "dyn-allow-all",
		Statements: []bgp.PolicyStatement{{
			Name:    "accept",
			Actions: bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
		}},
	}); err != nil {
		t.Fatalf("hub.PutPolicy: %v", err)
	}
	if err := hub.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:                "pg-dyn",
		HoldTimeSec:         30,
		KeepaliveSec:        10,
		ConnectRetrySec:     1,
		Families:            []bgp.Family{bgp.FamilyIPv4Unicast},
		ImportPolicies:      []string{"dyn-allow-all"},
		DefaultImportAction: bgp.RouteDispositionReject,
	}); err != nil {
		t.Fatalf("hub.PutPeerGroup: %v", err)
	}
	if err := hub.AddDynamicNeighbor(ctx, bgp.DynamicNeighborConfig{
		Prefix: "127.0.0.0/24", PeerGroup: "pg-dyn", MaxDynamicPeers: maxPeers,
	}); err != nil {
		t.Fatalf("hub.AddDynamicNeighbor: %v", err)
	}
	if err := hub.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target: "127.0.0.21", Direction: bgp.PolicyDirectionImport, DefaultAction: bgp.RouteDispositionReject,
	}, false); err != nil {
		t.Fatalf("hub.SetPolicyAssignment: %v", err)
	}
	return hub, hubPort
}

func startReapplyClient(t *testing.T, asn uint32, localIP string, hubPort int) *Session {
	t.Helper()
	ctx := context.Background()
	c := NewSession(zap.NewNop())
	// The client only connects out, so it listens nowhere.
	if err := c.Start(ctx, bgp.GlobalConfig{LocalASN: asn, RouterID: localIP, ListenPort: -1}); err != nil {
		t.Fatalf("client %s Start: %v", localIP, err)
	}
	t.Cleanup(func() { _ = c.Stop(ctx) })
	if err := c.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", PeerASN: 65480, LocalAddress: localIP, RemotePort: uint16(hubPort),
		HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
		Families: []bgp.Family{bgp.FamilyIPv4Unicast},
	}); err != nil {
		t.Fatalf("client %s AddPeer: %v", localIP, err)
	}
	return c
}

// waitRawEstablished reads GoBGP directly, so it needs no Session lock.
func waitRawEstablished(t *testing.T, hub *Session, addr string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		var st gobgpapi.PeerState_SessionState
		_ = hub.bgpServer().ListPeer(context.Background(), &gobgpapi.ListPeerRequest{Address: addr}, func(p *gobgpapi.Peer) {
			st = p.GetState().GetSessionState()
		})
		if st == gobgpapi.PeerState_SESSION_STATE_ESTABLISHED {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("dynamic neighbor %s not established on the hub", addr)
}

func hubHasIPv4Prefix(hub *Session, pfx string) bool {
	found := false
	_ = hub.ListRoutes(bgp.FamilyIPv4Unicast, func(ev bgp.RouteEvent) {
		if !ev.IsWithdraw && ev.Unicast != nil && ev.Unicast.Prefix == pfx {
			found = true
		}
	})
	return found
}

// A dynamic neighbor that connects while adminMu is busy for longer than 2 s
// still gets its per-neighbor quarantine once the lock is free. The reapply
// used to start a 2 s deadline before it waited for the lock, so its lookup
// failed and the quarantine was dropped.
func TestDynamicNeighborPolicyReappliedAfterLongLockWait(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	hub, hubPort := startReapplyHub(t, zap.New(core), 4)
	hub.adminMu.Lock()
	locked := true
	defer func() {
		if locked {
			hub.adminMu.Unlock()
		}
	}()
	cl := startReapplyClient(t, 65481, "127.0.0.21", hubPort)
	waitRawEstablished(t, hub, "127.0.0.21")
	if err := advertiseHelperIPv4Unicast(cl, "10.93.1.0/24", "127.0.0.21"); err != nil {
		t.Fatalf("advertise: %v", err)
	}
	time.Sleep(2500 * time.Millisecond)
	hub.adminMu.Unlock()
	locked = false

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if a, ok := rawImportPolicy(hub, "127.0.0.21"); ok && a.DefaultAction == gobgpapi.RouteAction_ROUTE_ACTION_REJECT && len(a.Policies) == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if a, _ := rawImportPolicy(hub, "127.0.0.21"); a == nil || len(a.Policies) != 0 || a.DefaultAction != gobgpapi.RouteAction_ROUTE_ACTION_REJECT {
		t.Fatalf("quarantine of 127.0.0.21 not applied after the lock wait: GoBGP import assignment %v", a)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && hubHasIPv4Prefix(hub, "10.93.1.0/24") {
		time.Sleep(25 * time.Millisecond)
	}
	if hubHasIPv4Prefix(hub, "10.93.1.0/24") {
		t.Fatal("route of the quarantined dynamic neighbor still accepted")
	}
	if n := logs.Len(); n != 0 {
		t.Fatalf("reapply logged %d warnings, first %q", n, logs.All()[0].Message)
	}
}

func rawImportPolicy(hub *Session, addr string) (*gobgpapi.PolicyAssignment, bool) {
	var out *gobgpapi.PolicyAssignment
	err := hub.bgpServer().ListPolicyAssignment(context.Background(), &gobgpapi.ListPolicyAssignmentRequest{
		Name: addr, Direction: gobgpapi.PolicyDirection_POLICY_DIRECTION_IMPORT,
	}, func(a *gobgpapi.PolicyAssignment) { out = a })
	return out, err == nil && out != nil
}

// An over-cap dynamic neighbor is evicted while a policy reapply waits for
// adminMu: evictions do not queue behind the reapply.
func TestDynamicNeighborEvictionDoesNotWaitForPolicyReapply(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	hub, hubPort := startReapplyHub(t, zap.New(core), 1)
	hub.adminMu.Lock()
	defer hub.adminMu.Unlock()

	// 127.0.0.21 is admitted and queued for the reapply, which then waits
	// for adminMu; 127.0.0.22 is over the cap of 1.
	startReapplyClient(t, 65481, "127.0.0.21", hubPort)
	waitRawEstablished(t, hub, "127.0.0.21")
	startReapplyClient(t, 65482, "127.0.0.22", hubPort)

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range logs.FilterMessage(logMsgEvictedOverCapDynamicPeer).All() {
			if e.ContextMap()["peer"] == "127.0.0.22" {
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("over-cap dynamic neighbor 127.0.0.22 not evicted while a policy reapply waited for adminMu")
}

// The first update must already be filtered while the watcher is waiting
// for adminMu to apply a pending assignment to the newly created peer.
func TestPendingDynamicAssignmentBeforeReapply(t *testing.T) {
	ctx := context.Background()
	hub := NewSession(zap.NewNop())
	port := freeLocalTCPPort(t)
	if err := hub.Start(ctx, bgp.GlobalConfig{LocalASN: 65480, RouterID: "198.51.100.80", ListenPort: int32(port), DeferListen: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hub.Stop(ctx) })
	const addr = "127.0.0.21"
	a := bgp.PolicyAssignment{Target: addr, Direction: bgp.PolicyDirectionImport, DefaultAction: bgp.RouteDispositionReject}
	hub.GuardDynamicPolicyAtBoot(a.Direction)
	if err := hub.SetPolicyAssignment(ctx, a, false); err != nil {
		t.Fatal(err)
	}
	if err := hub.PutPeerGroup(ctx, bgp.PeerGroupConfig{Name: "accept", Families: []bgp.Family{bgp.FamilyIPv4Unicast}}); err != nil {
		t.Fatal(err)
	}
	if err := hub.AddDynamicNeighbor(ctx, bgp.DynamicNeighborConfig{Prefix: "127.0.0.0/24", PeerGroup: "accept", AllowOpenImport: true}); err != nil {
		t.Fatal(err)
	}
	if err := hub.StartListening(ctx); err != nil {
		t.Fatal(err)
	}
	func() {
		hub.adminMu.Lock()
		defer hub.adminMu.Unlock()
		cl := startReapplyClient(t, 65481, addr, port)
		waitRawEstablished(t, hub, addr)
		if err := advertiseHelperIPv4Unicast(cl, "10.93.1.0/24", addr); err != nil {
			t.Fatal(err)
		}
		for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if hubHasIPv4Prefix(hub, "10.93.1.0/24") {
				t.Fatal("peer's route imported before policy reapply")
			}
		}
	}()
	if err := hub.DeletePolicyAssignment(ctx, addr, a.Direction, true); err != nil {
		t.Fatal(err)
	}
	other := startReapplyClient(t, 65482, "127.0.0.22", port)
	waitRawEstablished(t, hub, "127.0.0.22")
	if err := advertiseHelperIPv4Unicast(other, "10.93.2.0/24", "127.0.0.22"); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if hubHasIPv4Prefix(hub, "10.93.1.0/24") && hubHasIPv4Prefix(hub, "10.93.2.0/24") {
			return
		}
	}
	t.Fatal("existing and new peers must both import after deletion")
}
