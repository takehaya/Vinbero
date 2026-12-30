package gobgp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
	"github.com/takehaya/vinbero/pkg/fib"
)

func handleExtendedLiveHelperCmd(ctx context.Context, sess *Session, cmd liveHelperCmd) liveHelperResp {
	switch cmd.Op {
	case "put_policy":
		return helperErrResp(sess.PutPolicy(ctx, *cmd.Policy))
	case "put_peer_group":
		return helperErrResp(sess.PutPeerGroup(ctx, *cmd.PeerGroup))
	case "add_boot_peer":
		return helperErrResp(sess.AddBootPeer(ctx, *cmd.Peer))
	case "add_dynamic_neighbor":
		return helperErrResp(sess.AddDynamicNeighbor(ctx, *cmd.DynamicNeighbor))
	case "peer_statuses":
		sts, err := sess.PeerStatuses(ctx)
		if err != nil {
			return liveHelperResp{Err: err.Error()}
		}
		return liveHelperResp{PeerStatuses: sts}
	case "advertise_vpn":
		return helperErrResp(sess.Advertise(ctx, *cmd.VPN))
	case "advertise_ipv4_uc":
		return helperErrResp(advertiseHelperIPv4Unicast(sess, cmd.Prefix, cmd.NextHop))
	case "list_routes":
		var uRoutes []bgp.UnicastRoute
		var vRoutes []bgp.VPNRoute
		err := sess.ListRoutes(cmd.Family, func(ev bgp.RouteEvent) {
			if ev.Unicast != nil {
				uRoutes = append(uRoutes, *ev.Unicast)
			}
			if ev.VPN != nil {
				vRoutes = append(vRoutes, *ev.VPN)
			}
		})
		if err != nil {
			return liveHelperResp{Err: err.Error()}
		}
		return liveHelperResp{UnicastRoutes: uRoutes, VPNRoutes: vRoutes}
	case "fib_roundtrip":
		return helperErrResp(fibRoundTripInNetns(cmd.Prefix, cmd.NextHop))
	default:
		return liveHelperResp{Err: fmt.Sprintf("unknown op %q", cmd.Op)}
	}
}

func advertiseHelperIPv4Unicast(sess *Session, prefixStr, nextHopStr string) error {
	srv := sess.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	pfx, err := netip.ParsePrefix(prefixStr)
	if err != nil {
		return err
	}
	nlri, err := gobgppkt.NewIPAddrPrefix(pfx.Masked())
	if err != nil {
		return err
	}
	nh, err := netip.ParseAddr(nextHopStr)
	if err != nil {
		return err
	}
	attrs := []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0)}
	if nh.Is6() {
		mp, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_IPv4_UC, []gobgppkt.PathNLRI{{NLRI: nlri}}, nh)
		if err != nil {
			return err
		}
		attrs = append(attrs, mp)
	} else {
		nhAttr, err := gobgppkt.NewPathAttributeNextHop(nh)
		if err != nil {
			return err
		}
		attrs = append(attrs, nhAttr)
	}
	resps, err := srv.AddPath(apiutil.AddPathRequest{
		Paths: []*apiutil.Path{{Family: gobgppkt.RF_IPv4_UC, Nlri: nlri, Attrs: attrs}},
	})
	if err != nil {
		return err
	}
	if len(resps) > 0 && resps[0].Error != nil {
		return resps[0].Error
	}
	return nil
}

func fibRoundTripInNetns(prefixStr, nextHopStr string) error {
	pfx, err := netip.ParsePrefix(prefixStr)
	if err != nil {
		return err
	}
	nh, err := netip.ParseAddr(nextHopStr)
	if err != nil {
		return err
	}
	inj := fib.NewKernelInjector()
	if err := inj.Add(fib.Route{
		Prefix:   pfx.Masked(),
		NextHops: []fib.NextHop{{Gw: nh}},
	}); err != nil {
		return err
	}
	routes, err := inj.List()
	if err != nil {
		return err
	}
	found := false
	for _, r := range routes {
		if r.Prefix == pfx.Masked() && len(r.NextHops) == 1 && r.NextHops[0].Gw == nh.WithZone("") && r.NextHops[0].Ifindex > 0 {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("RTA_VIA route %s via %s not found in fib.List(): %+v", pfx, nh, routes)
	}
	if err := inj.Delete(pfx.Masked()); err != nil {
		return err
	}
	after, err := inj.List()
	if err != nil {
		return err
	}
	for _, r := range after {
		if r.Prefix == pfx.Masked() {
			return fmt.Errorf("route %s still present after Delete", pfx)
		}
	}
	return nil
}

func TestDecodeUnicastNextHop(t *testing.T) {
	nlriV4, _ := gobgppkt.NewIPAddrPrefix(netip.MustParsePrefix("10.1.0.0/24"))
	nlriV6, _ := gobgppkt.NewIPAddrPrefix(netip.MustParsePrefix("2001:db8:1::/64"))

	t.Run("RFC 8950 link-local IPv6 next hop inherits PeerAddress zone", func(t *testing.T) {
		mp, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_IPv4_UC, []gobgppkt.PathNLRI{{NLRI: nlriV4}}, netip.MustParseAddr("fe80::2"))
		if err != nil {
			t.Fatalf("NewPathAttributeMpReachNLRI: %v", err)
		}
		p := &apiutil.Path{
			Family:      gobgppkt.RF_IPv4_UC,
			Nlri:        nlriV4,
			PeerAddress: netip.MustParseAddr("fe80::2%veth0"),
			Attrs:       []gobgppkt.PathAttributeInterface{mp},
		}
		ev, ok := pathToRouteEvent(p)
		if !ok || ev.Family != bgp.FamilyIPv4Unicast || ev.Unicast == nil {
			t.Fatalf("pathToRouteEvent = (%+v, %v), want ipv4_unicast", ev, ok)
		}
		if ev.Unicast.NextHop != "fe80::2%veth0" {
			t.Fatalf("NextHop = %q, want fe80::2%%veth0", ev.Unicast.NextHop)
		}
	})

	t.Run("RFC 2545 unspecified global + link-local next hop falls back to LinkLocalNexthop with zone", func(t *testing.T) {
		mp, err := gobgppkt.NewPathAttributeMpReachNLRI(gobgppkt.RF_IPv6_UC, []gobgppkt.PathNLRI{{NLRI: nlriV6}}, netip.MustParseAddr("::"))
		if err != nil {
			t.Fatalf("NewPathAttributeMpReachNLRI: %v", err)
		}
		mp.LinkLocalNexthop = netip.MustParseAddr("fe80::5")
		p := &apiutil.Path{
			Family:      gobgppkt.RF_IPv6_UC,
			Nlri:        nlriV6,
			PeerAddress: netip.MustParseAddr("fe80::5%eth1"),
			Attrs:       []gobgppkt.PathAttributeInterface{mp},
		}
		if got := decodeUnicastNextHop(p); got != "fe80::5%eth1" {
			t.Fatalf("decodeUnicastNextHop = %q, want fe80::5%%eth1", got)
		}
	})

	t.Run("legacy IPv4 NEXT_HOP", func(t *testing.T) {
		nh, _ := gobgppkt.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.2"))
		p := &apiutil.Path{
			Family:      gobgppkt.RF_IPv4_UC,
			Nlri:        nlriV4,
			PeerAddress: netip.MustParseAddr("192.0.2.2"),
			Attrs:       []gobgppkt.PathAttributeInterface{nh},
		}
		if got := decodeUnicastNextHop(p); got != "192.0.2.2" {
			t.Fatalf("decodeUnicastNextHop = %q, want 192.0.2.2", got)
		}
	})
}

func TestPeerGroupAndDynamicNeighborGuards(t *testing.T) {
	ctx := context.Background()
	s := newTestSession(t)
	startTestSession(t, s)

	// Nonexistent import policy on PeerGroup is rejected.
	err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:           "pg-missing-pol",
		ImportPolicies: []string{"does-not-exist"},
	})
	if !errors.Is(err, bgp.ErrPolicyNotFound) {
		t.Fatalf("PutPeerGroup with missing policy = %v, want ErrPolicyNotFound", err)
	}

	// Open PeerGroup (no import policy, default action unspecified) blocks DynamicNeighbor without allow_open_import.
	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:     "pg-open",
		Families: []bgp.Family{bgp.FamilyIPv4Unicast},
	}); err != nil {
		t.Fatalf("PutPeerGroup pg-open: %v", err)
	}
	err = s.AddDynamicNeighbor(ctx, bgp.DynamicNeighborConfig{
		Prefix:    "192.0.2.0/24",
		PeerGroup: "pg-open",
	})
	if !errors.Is(err, bgp.ErrDynamicNeighborOpenImport) {
		t.Fatalf("AddDynamicNeighbor open without flag = %v, want ErrDynamicNeighborOpenImport", err)
	}

	// Explicit allow_open_import=true succeeds and applies DefaultMaxDynamicPeers=64.
	if err := s.AddDynamicNeighbor(ctx, bgp.DynamicNeighborConfig{
		Prefix:          "192.0.2.0/24",
		PeerGroup:       "pg-open",
		AllowOpenImport: true,
	}); err != nil {
		t.Fatalf("AddDynamicNeighbor allow_open_import: %v", err)
	}
	dns, err := s.ListDynamicNeighbors(ctx)
	if err != nil || len(dns) != 1 || dns[0].MaxDynamicPeers != bgp.DefaultMaxDynamicPeers {
		t.Fatalf("ListDynamicNeighbors = (%+v, %v), want 1 entry with default max=%d", dns, err, bgp.DefaultMaxDynamicPeers)
	}

	// Deleting PeerGroup while referenced by DynamicNeighbor fails with ErrPeerGroupInUse.
	if err := s.DeletePeerGroup(ctx, "pg-open"); !errors.Is(err, bgp.ErrPeerGroupInUse) {
		t.Fatalf("DeletePeerGroup in use = %v, want ErrPeerGroupInUse", err)
	}

	// Policy-protected PeerGroup allows DynamicNeighbor without allow_open_import; DeletePolicy is blocked while referenced.
	if err := s.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "imp-safe",
		Statements: []bgp.PolicyStatement{{
			Name:    "accept-all",
			Actions: bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
		}},
	}); err != nil {
		t.Fatalf("PutPolicy: %v", err)
	}
	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:                "pg-safe",
		ImportPolicies:      []string{"imp-safe"},
		DefaultImportAction: bgp.RouteDispositionReject,
	}); err != nil {
		t.Fatalf("PutPeerGroup pg-safe: %v", err)
	}
	if err := s.AddDynamicNeighbor(ctx, bgp.DynamicNeighborConfig{
		Prefix:          "198.51.100.0/24",
		PeerGroup:       "pg-safe",
		MaxDynamicPeers: 4,
	}); err != nil {
		t.Fatalf("AddDynamicNeighbor pg-safe: %v", err)
	}
	if err := s.DeletePolicy(ctx, "imp-safe"); !errors.Is(err, bgp.ErrPolicyInUse) {
		t.Fatalf("DeletePolicy referenced by PeerGroup = %v, want ErrPolicyInUse", err)
	}
	// Updating pg-safe to strip import protection while dynamic neighbor requires it fails.
	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name: "pg-safe",
	}); !errors.Is(err, bgp.ErrDynamicNeighborOpenImport) {
		t.Fatalf("PutPeerGroup removing protection = %v, want ErrDynamicNeighborOpenImport", err)
	}
	// Updating pg-safe auth while a dynamic neighbor range is attached fails with ErrPeerGroupInUse
	// (GoBGP only installs per-prefix listener MD5 keys in AddDynamicNeighbor).
	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:                "pg-safe",
		ImportPolicies:      []string{"imp-safe"},
		DefaultImportAction: bgp.RouteDispositionReject,
		Auth: auth.PeerAuth{
			Mode:           auth.AuthModeMD5,
			MD5PasswordRef: auth.AuthRef("file:/etc/vinbero/pg-md5.key"),
		},
	}); !errors.Is(err, bgp.ErrPeerGroupInUse) {
		t.Fatalf("PutPeerGroup changing auth while dynamic attached = %v, want ErrPeerGroupInUse", err)
	}
	// Updating non-auth fields (e.g. description) with unchanged auth still succeeds.
	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:                "pg-safe",
		Description:         "updated-desc",
		ImportPolicies:      []string{"imp-safe"},
		DefaultImportAction: bgp.RouteDispositionReject,
	}); err != nil {
		t.Fatalf("PutPeerGroup non-auth update with dynamic attached = %v, want nil", err)
	}

	// PeerGroup timer inheritance: static member with 0 timers inherits group hold/keepalive/connect-retry.
	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:            "pg-fast-timers",
		PeerASN:         65200,
		HoldTimeSec:     9,
		KeepaliveSec:    3,
		ConnectRetrySec: 2,
		Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
	}); err != nil {
		t.Fatalf("PutPeerGroup pg-fast-timers: %v", err)
	}
	if err := s.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:  "192.0.2.55",
		PeerGroup: "pg-fast-timers",
	}); err != nil {
		t.Fatalf("AddPeer member inheriting timers: %v", err)
	}
	st, err := s.GetPeer(ctx, "192.0.2.55")
	if err != nil {
		t.Fatalf("GetPeer(192.0.2.55): %v", err)
	}
	if st.HoldTimeSec != 9 || st.KeepaliveSec != 3 || st.ConnectRetrySec != 2 || st.PeerASN != 65200 {
		t.Fatalf("inherited peer status = (hold=%d keepalive=%d retry=%d asn=%d), want (9, 3, 2, 65200)",
			st.HoldTimeSec, st.KeepaliveSec, st.ConnectRetrySec, st.PeerASN)
	}
	if err := s.DeletePeer(ctx, "192.0.2.55"); err != nil {
		t.Fatalf("DeletePeer(192.0.2.55): %v", err)
	}
	if err := s.DeletePeerGroup(ctx, "pg-fast-timers"); err != nil {
		t.Fatalf("DeletePeerGroup(pg-fast-timers): %v", err)
	}

	// Clean teardown works once dynamic neighbors are deleted first.
	if err := s.DeleteDynamicNeighbor(ctx, "198.51.100.0/24", "pg-safe"); err != nil {
		t.Fatalf("DeleteDynamicNeighbor: %v", err)
	}
	if err := s.DeletePeerGroup(ctx, "pg-safe"); err != nil {
		t.Fatalf("DeletePeerGroup pg-safe: %v", err)
	}
	if err := s.DeletePolicy(ctx, "imp-safe"); err != nil {
		t.Fatalf("DeletePolicy imp-safe after pg delete: %v", err)
	}

	// DeletePeer and UpdatePeer on unknown peer/interface never panic, never create a pending peer, and return ErrPeerNotFound.
	if err := s.DeletePeer(ctx, "veth-nonexistent"); !errors.Is(err, bgp.ErrPeerNotFound) {
		t.Fatalf("DeletePeer unknown interface = %v, want ErrPeerNotFound", err)
	}
	if _, err := s.UpdatePeer(ctx, bgp.PeerConfig{
		NeighborInterface: "veth-nonexistent",
		PeerASN:           65399,
	}, false); !errors.Is(err, bgp.ErrPeerNotFound) {
		t.Fatalf("UpdatePeer unknown interface = %v, want ErrPeerNotFound", err)
	}
	if st, err := s.GetPeer(ctx, "veth-nonexistent"); !errors.Is(err, bgp.ErrPeerNotFound) {
		t.Fatalf("UpdatePeer unknown interface unexpectedly created peer: status=%+v err=%v", st, err)
	}
}

func freeLocalTCPPort(t *testing.T) int {
	t.Helper()
	return int(freePort(t))
}

func TestPeerGroupHitlessDescriptionAndPolicyRestoreOnDelete(t *testing.T) {
	ctx := context.Background()
	port1 := freeLocalTCPPort(t)
	port2 := freeLocalTCPPort(t)

	s1 := NewSession(zap.NewNop())
	s2 := NewSession(zap.NewNop())
	if err := s1.Start(ctx, bgp.GlobalConfig{LocalASN: 65401, RouterID: "198.51.100.1", ListenPort: int32(port1), DeferListen: true}); err != nil {
		t.Fatalf("s1.Start: %v", err)
	}
	defer func() { _ = s1.Stop(ctx) }()
	if err := s2.Start(ctx, bgp.GlobalConfig{LocalASN: 65402, RouterID: "198.51.100.2", ListenPort: int32(port2), DeferListen: true}); err != nil {
		t.Fatalf("s2.Start: %v", err)
	}
	defer func() { _ = s2.Stop(ctx) }()

	// s1 configures a peer group with default_import_action=reject and description v1.
	if err := s1.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:                "pg-guard",
		PeerASN:             65402,
		Description:         "v1",
		HoldTimeSec:         30,
		KeepaliveSec:        10,
		ConnectRetrySec:     1,
		Families:            []bgp.Family{bgp.FamilyIPv4Unicast},
		DefaultImportAction: bgp.RouteDispositionReject,
	}); err != nil {
		t.Fatalf("s1.PutPeerGroup: %v", err)
	}
	if err := s1.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:  "127.0.0.1",
		PeerGroup: "pg-guard",
		Passive:   true,
	}); err != nil {
		t.Fatalf("s1.AddPeer: %v", err)
	}
	if err := s1.StartListening(ctx); err != nil {
		t.Fatalf("s1.StartListening: %v", err)
	}

	if err := s2.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:        "127.0.0.1",
		PeerASN:         65401,
		RemotePort:      uint16(port1),
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		ConnectRetrySec: 1,
		Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
	}); err != nil {
		t.Fatalf("s2.AddPeer: %v", err)
	}
	if err := s2.StartListening(ctx); err != nil {
		t.Fatalf("s2.StartListening: %v", err)
	}

	waitPeerState(t, s1, "127.0.0.1", "established", 10*time.Second)

	// 1. Description-only PeerGroupPut must be hitless (0 flops, stays established).
	if err := s1.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:                "pg-guard",
		PeerASN:             65402,
		Description:         "v2-hitless",
		HoldTimeSec:         30,
		KeepaliveSec:        10,
		ConnectRetrySec:     1,
		Families:            []bgp.Family{bgp.FamilyIPv4Unicast},
		DefaultImportAction: bgp.RouteDispositionReject,
	}); err != nil {
		t.Fatalf("s1.PutPeerGroup v2: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	stAfterDesc, err := s1.GetPeer(ctx, "127.0.0.1")
	if err != nil {
		t.Fatalf("s1.GetPeer: %v", err)
	}
	if stAfterDesc.SessionState != "established" || stAfterDesc.Flops != 0 {
		t.Fatalf("description-only PeerGroupPut flapped member: state=%s flops=%d", stAfterDesc.SessionState, stAfterDesc.Flops)
	}
	pgs, err := s1.ListPeerGroups(ctx)
	if err != nil || len(pgs) != 1 || pgs[0].Description != "v2-hitless" {
		t.Fatalf("ListPeerGroups = (%+v, %v), want description v2-hitless", pgs, err)
	}

	// 2. PeerGroup default_import_action=reject blocks 10.88.0.0/24; per-peer override
	// allows it; DeletePolicyAssignment must restore PeerGroup reject (NOT global accept).
	if err := advertiseHelperIPv4Unicast(s2, "10.88.0.0/24", "127.0.0.1"); err != nil {
		t.Fatalf("advertise 10.88.0.0/24: %v", err)
	}
	hasPrefix := func(pfx string) bool {
		found := false
		_ = s1.ListRoutes(bgp.FamilyIPv4Unicast, func(ev bgp.RouteEvent) {
			if !ev.IsWithdraw && ev.Unicast != nil && ev.Unicast.Prefix == pfx {
				found = true
			}
		})
		return found
	}
	time.Sleep(200 * time.Millisecond)
	if hasPrefix("10.88.0.0/24") {
		t.Fatal("10.88.0.0/24 accepted despite PeerGroup default_import_action=reject")
	}

	if err := s1.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        "127.0.0.1",
		Direction:     bgp.PolicyDirectionImport,
		DefaultAction: bgp.RouteDispositionAccept,
	}, true); err != nil {
		t.Fatalf("SetPolicyAssignment accept: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !hasPrefix("10.88.0.0/24") {
		time.Sleep(25 * time.Millisecond)
	}
	if !hasPrefix("10.88.0.0/24") {
		t.Fatal("10.88.0.0/24 not accepted after per-peer accept assignment")
	}

	// Updating the PeerGroup's own import policy MUST NOT overwrite the live
	// per-peer accept assignment on 127.0.0.1.
	if err := s1.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "pg-reject-all",
		Statements: []bgp.PolicyStatement{{
			Name:    "deny",
			Actions: bgp.PolicyActions{Disposition: bgp.RouteDispositionReject},
		}},
	}); err != nil {
		t.Fatalf("s1.PutPolicy: %v", err)
	}
	if err := s1.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:                "pg-guard",
		PeerASN:             65402,
		Description:         "v2-hitless",
		HoldTimeSec:         30,
		KeepaliveSec:        10,
		ConnectRetrySec:     1,
		Families:            []bgp.Family{bgp.FamilyIPv4Unicast},
		ImportPolicies:      []string{"pg-reject-all"},
		DefaultImportAction: bgp.RouteDispositionReject,
	}); err != nil {
		t.Fatalf("s1.PutPeerGroup with import policy: %v", err)
	}
	if err := s1.ResetPeer(ctx, "127.0.0.1", bgp.ResetSoftIn, ""); err != nil {
		t.Fatalf("s1.ResetPeer soft-in: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if !hasPrefix("10.88.0.0/24") {
		t.Fatal("PutPeerGroup overwrote live per-peer import assignment on 127.0.0.1")
	}

	// Deleting the per-peer assignment restores the PeerGroup's reject policy.
	if err := s1.DeletePolicyAssignment(ctx, "127.0.0.1", bgp.PolicyDirectionImport, true); err != nil {
		t.Fatalf("DeletePolicyAssignment: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && hasPrefix("10.88.0.0/24") {
		time.Sleep(25 * time.Millisecond)
	}
	if hasPrefix("10.88.0.0/24") {
		t.Fatal("10.88.0.0/24 still accepted after DeletePolicyAssignment; PeerGroup default_import_action=reject was not restored")
	}

	// Mirror case: after the per-peer assignment is deleted, updating the PeerGroup
	// to accept MUST propagate to the member so 10.88.0.0/24 is accepted again.
	if err := s1.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:                "pg-guard",
		PeerASN:             65402,
		Description:         "v3-accept",
		HoldTimeSec:         30,
		KeepaliveSec:        10,
		ConnectRetrySec:     1,
		Families:            []bgp.Family{bgp.FamilyIPv4Unicast},
		DefaultImportAction: bgp.RouteDispositionAccept,
	}); err != nil {
		t.Fatalf("s1.PutPeerGroup accept: %v", err)
	}
	if err := s1.ResetPeer(ctx, "127.0.0.1", bgp.ResetSoftIn, ""); err != nil {
		t.Fatalf("s1.ResetPeer soft-in after accept: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !hasPrefix("10.88.0.0/24") {
		time.Sleep(25 * time.Millisecond)
	}
	if !hasPrefix("10.88.0.0/24") {
		t.Fatal("10.88.0.0/24 not accepted after PutPeerGroup updated group policy to accept")
	}
}

func TestDynamicNeighborGhostPeerDoesNotLockOutCap(t *testing.T) {
	// 1. State-machine unit checks on evaluateDynamicPeerEvent.
	s := NewSession(zap.NewNop())
	pfx := netip.MustParsePrefix("10.241.0.0/24")
	rk := dynamicRangeKey{prefix: pfx.String(), peerGroup: "pg-dyn"}
	s.dynamicRanges[rk] = dynamicRangeEntry{
		cfg: bgp.DynamicNeighborConfig{
			Prefix:          pfx.String(),
			PeerGroup:       "pg-dyn",
			MaxDynamicPeers: 1,
			AllowOpenImport: true,
		},
		parsed: pfx,
	}
	mkEv := func(ip string, state gobgppkt.FSMState) *apiutil.WatchEventMessage_PeerEvent {
		return &apiutil.WatchEventMessage_PeerEvent{
			Type: apiutil.PEER_EVENT_STATE,
			Peer: apiutil.Peer{
				Conf: apiutil.PeerConf{PeerGroup: "pg-dyn"},
				State: apiutil.PeerState{
					NeighborAddress: netip.MustParseAddr(ip),
					PeerGroup:       "pg-dyn",
					SessionState:    state,
				},
			},
		}
	}

	// Ghost peer: OPENSENT -> IDLE (and ACTIVE) frees slot and requests a ghost check.
	if evict := s.evaluateDynamicPeerEvent(mkEv("10.241.0.1", gobgppkt.BGP_FSM_OPENSENT)); evict.addr != "" {
		t.Fatalf("OPENSENT evicted = %+v, want empty", evict)
	}
	if evict := s.evaluateDynamicPeerEvent(mkEv("10.241.0.1", gobgppkt.BGP_FSM_IDLE)); evict != (dynamicEvictReq{addr: "10.241.0.1", checkGhost: true}) {
		t.Fatalf("ghost IDLE evicted = %+v, want {10.241.0.1, checkGhost=true}", evict)
	}
	if evict := s.evaluateDynamicPeerEvent(mkEv("10.241.0.1", gobgppkt.BGP_FSM_ACTIVE)); evict != (dynamicEvictReq{addr: "10.241.0.1", checkGhost: true}) {
		t.Fatalf("ghost ACTIVE evicted = %+v, want {10.241.0.1, checkGhost=true}", evict)
	}

	// Legitimate peer now fits in the 1-slot cap; over-cap peer 3 gets immediate eviction (checkGhost=false).
	if evict := s.evaluateDynamicPeerEvent(mkEv("10.241.0.2", gobgppkt.BGP_FSM_OPENSENT)); evict.addr != "" {
		t.Fatalf("peer 2 OPENSENT evicted = %+v, want empty", evict)
	}
	if evict := s.evaluateDynamicPeerEvent(mkEv("10.241.0.2", gobgppkt.BGP_FSM_ESTABLISHED)); evict.addr != "" {
		t.Fatalf("peer 2 ESTABLISHED evicted = %+v, want empty", evict)
	}
	if evict := s.evaluateDynamicPeerEvent(mkEv("10.241.0.3", gobgppkt.BGP_FSM_ESTABLISHED)); evict != (dynamicEvictReq{addr: "10.241.0.3", checkGhost: false}) {
		t.Fatalf("over-cap peer 3 ESTABLISHED evicted = %+v, want {10.241.0.3, checkGhost=false}", evict)
	}

	// Authoritative GR-helper ghost check: PeerRestarting=true is NEVER evicted (even across
	// failed reconnects back to IDLE/ACTIVE); non-GR IDLE/ACTIVE dynamic peer IS evicted;
	// OPENSENT/ESTABLISHED or static peer is NEVER evicted.
	if shouldEvictGhostDynamicPeer(&gobgpapi.Peer{
		Conf:            &gobgpapi.PeerConf{PeerGroup: "pg-dyn"},
		State:           &gobgpapi.PeerState{SessionState: gobgpapi.PeerState_SESSION_STATE_IDLE},
		GracefulRestart: &gobgpapi.GracefulRestart{PeerRestarting: true},
	}) {
		t.Fatal("GR-helper restarting dynamic peer in IDLE must NOT be evicted")
	}
	if shouldEvictGhostDynamicPeer(&gobgpapi.Peer{
		Conf:            &gobgpapi.PeerConf{PeerGroup: "pg-dyn"},
		State:           &gobgpapi.PeerState{SessionState: gobgpapi.PeerState_SESSION_STATE_ACTIVE},
		GracefulRestart: &gobgpapi.GracefulRestart{PeerRestarting: true},
	}) {
		t.Fatal("GR-helper restarting dynamic peer in ACTIVE must NOT be evicted")
	}
	if !shouldEvictGhostDynamicPeer(&gobgpapi.Peer{
		Conf:            &gobgpapi.PeerConf{PeerGroup: "pg-dyn"},
		State:           &gobgpapi.PeerState{SessionState: gobgpapi.PeerState_SESSION_STATE_IDLE},
		GracefulRestart: &gobgpapi.GracefulRestart{PeerRestarting: false},
	}) {
		t.Fatal("non-GR dynamic peer in IDLE MUST be evicted")
	}
	if shouldEvictGhostDynamicPeer(&gobgpapi.Peer{
		Conf:  &gobgpapi.PeerConf{PeerGroup: "pg-dyn"},
		State: &gobgpapi.PeerState{SessionState: gobgpapi.PeerState_SESSION_STATE_OPENSENT},
	}) {
		t.Fatal("reconnecting dynamic peer in OPENSENT must NOT be evicted")
	}
	if shouldEvictGhostDynamicPeer(&gobgpapi.Peer{
		Conf:  &gobgpapi.PeerConf{NeighborAddress: "10.241.0.9", PeerGroup: "pg-dyn"},
		State: &gobgpapi.PeerState{SessionState: gobgpapi.PeerState_SESSION_STATE_ACTIVE},
	}) {
		t.Fatal("static peer must NOT be evicted by ghost check")
	}

	// 2. Live GoBGP loopback test: TCP connect-then-close ghost from 127.0.0.2 must not
	// lock out a subsequent legitimate dynamic BGP client from 127.0.0.3 with max_dynamic_peers=1.
	ctx := context.Background()
	hubPort := freeLocalTCPPort(t)
	clientPort := freeLocalTCPPort(t)
	hub := NewSession(zap.NewNop())
	if err := hub.Start(ctx, bgp.GlobalConfig{LocalASN: 65450, RouterID: "198.51.100.50", ListenPort: int32(hubPort)}); err != nil {
		t.Fatalf("hub.Start: %v", err)
	}
	defer func() { _ = hub.Stop(ctx) }()
	if err := hub.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:                "pg-ghost",
		PeerASN:             0,
		HoldTimeSec:         30,
		KeepaliveSec:        10,
		ConnectRetrySec:     1,
		Families:            []bgp.Family{bgp.FamilyIPv4Unicast},
		DefaultImportAction: bgp.RouteDispositionReject,
	}); err != nil {
		t.Fatalf("hub.PutPeerGroup: %v", err)
	}
	if err := hub.AddDynamicNeighbor(ctx, bgp.DynamicNeighborConfig{
		Prefix:          "127.0.0.0/24",
		PeerGroup:       "pg-ghost",
		MaxDynamicPeers: 1,
	}); err != nil {
		t.Fatalf("hub.AddDynamicNeighbor: %v", err)
	}

	// Complete a raw TCP handshake from 127.0.0.2, wait until GoBGP accepts the
	// dynamic peer into neighborMap, then close immediately without BGP OPEN.
	dialer := &net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")},
		Timeout:   2 * time.Second,
	}
	conn, err := dialer.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", hubPort))
	if err != nil {
		t.Fatalf("ghost TCP dial: %v", err)
	}
	acceptDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(acceptDeadline) {
		if _, gerr := hub.GetPeer(ctx, "127.0.0.2"); gerr == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, gerr := hub.GetPeer(ctx, "127.0.0.2"); gerr != nil {
		_ = conn.Close()
		t.Fatalf("hub did not accept ghost dynamic peer 127.0.0.2: %v", gerr)
	}
	_ = conn.Close()

	// Verify the ghost dynamic peer 127.0.0.2 is purged from GoBGP promptly.
	purgeDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(purgeDeadline) {
		if _, gerr := hub.GetPeer(ctx, "127.0.0.2"); errors.Is(gerr, bgp.ErrPeerNotFound) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if st, gerr := hub.GetPeer(ctx, "127.0.0.2"); !errors.Is(gerr, bgp.ErrPeerNotFound) {
		t.Fatalf("ghost dynamic peer 127.0.0.2 still present in GoBGP: status=%+v err=%v", st, gerr)
	}

	// Connect legitimate BGP client from 127.0.0.3; it must reach ESTABLISHED.
	client := NewSession(zap.NewNop())
	if err := client.Start(ctx, bgp.GlobalConfig{LocalASN: 65453, RouterID: "198.51.100.53", ListenPort: int32(clientPort)}); err != nil {
		t.Fatalf("client.Start: %v", err)
	}
	defer func() { _ = client.Stop(ctx) }()
	if err := client.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:        "127.0.0.1",
		PeerASN:         65450,
		LocalAddress:    "127.0.0.3",
		RemotePort:      uint16(hubPort),
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		ConnectRetrySec: 1,
		Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
	}); err != nil {
		t.Fatalf("client.AddPeer: %v", err)
	}
	waitPeerState(t, client, "127.0.0.1", "established", 10*time.Second)
}

func BenchmarkDynamicNeighborAdmission64Peers(b *testing.B) {
	s := NewSession(zap.NewNop())
	pfx := netip.MustParsePrefix("10.240.0.0/24")
	rk := dynamicRangeKey{prefix: pfx.String(), peerGroup: "bench-pg"}
	s.dynamicRanges[rk] = dynamicRangeEntry{
		cfg: bgp.DynamicNeighborConfig{
			Prefix:          pfx.String(),
			PeerGroup:       "bench-pg",
			MaxDynamicPeers: 64,
			AllowOpenImport: true,
		},
		parsed: pfx,
	}

	upEvents := make([]*apiutil.WatchEventMessage_PeerEvent, 65)
	downEvents := make([]*apiutil.WatchEventMessage_PeerEvent, 64)
	for i := range 65 {
		addr := netip.AddrFrom4([4]byte{10, 240, 0, byte(i + 1)})
		upEvents[i] = &apiutil.WatchEventMessage_PeerEvent{
			Type: apiutil.PEER_EVENT_STATE,
			Peer: apiutil.Peer{
				Conf: apiutil.PeerConf{PeerGroup: "bench-pg"},
				State: apiutil.PeerState{
					NeighborAddress: addr,
					PeerGroup:       "bench-pg",
					SessionState:    gobgppkt.BGP_FSM_ESTABLISHED,
				},
			},
		}
		if i < 64 {
			downEvents[i] = &apiutil.WatchEventMessage_PeerEvent{
				Type: apiutil.PEER_EVENT_STATE,
				Peer: apiutil.Peer{
					Conf: apiutil.PeerConf{PeerGroup: "bench-pg"},
					State: apiutil.PeerState{
						NeighborAddress: addr,
						PeerGroup:       "bench-pg",
						SessionState:    gobgppkt.BGP_FSM_IDLE,
					},
				},
			}
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		for i := range 64 {
			if evict := s.evaluateDynamicPeerEvent(upEvents[i]); evict.addr != "" {
				b.Fatalf("peer %d unexpectedly evicted: %+v", i, evict)
			}
		}
		if evict := s.evaluateDynamicPeerEvent(upEvents[64]); evict.addr != "10.240.0.65" || evict.checkGhost {
			b.Fatalf("65th peer evict = %+v, want {10.240.0.65, checkGhost=false}", evict)
		}
		for i := range 64 {
			s.evaluateDynamicPeerEvent(downEvents[i])
		}
	}
}

func TestPeerGroupUpdatePreservesAdminStateAndRefreshesGRFamilies(t *testing.T) {
	ctx := context.Background()
	s := newTestSession(t)
	startTestSession(t, s)

	gr := &bgp.GracefulRestart{
		RestartTimeSec: 90,
		Families:       []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast},
	}

	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:            "pg-admin-gr",
		PeerASN:         65501,
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		ConnectRetrySec: 5,
		Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
	}); err != nil {
		t.Fatalf("PutPeerGroup initial: %v", err)
	}

	// Member 1: added UP, then administratively disabled via DisablePeer; also has GR + inherited families.
	if err := s.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:        "198.51.100.11",
		PeerGroup:       "pg-admin-gr",
		GracefulRestart: gr,
	}); err != nil {
		t.Fatalf("AddPeer member 1: %v", err)
	}
	if err := s.DisablePeer(ctx, "198.51.100.11", "maintenance"); err != nil {
		t.Fatalf("DisablePeer member 1: %v", err)
	}

	// Member 2: added AdminDown=true, then administratively enabled via EnablePeer.
	if err := s.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:        "198.51.100.12",
		PeerGroup:       "pg-admin-gr",
		AdminDown:       true,
		GracefulRestart: gr,
	}); err != nil {
		t.Fatalf("AddPeer member 2: %v", err)
	}
	if err := s.EnablePeer(ctx, "198.51.100.12"); err != nil {
		t.Fatalf("EnablePeer member 2: %v", err)
	}

	// Update PeerGroup changing PeerASN (forces GoBGP member re-add), Families, and AddPathsReceive.
	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:            "pg-admin-gr",
		PeerASN:         65502,
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		ConnectRetrySec: 5,
		Families:        []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyVPNv4},
		AddPathsReceive: true,
	}); err != nil {
		t.Fatalf("PutPeerGroup update: %v", err)
	}

	st1, err := s.GetPeer(ctx, "198.51.100.11")
	if err != nil {
		t.Fatalf("GetPeer member 1: %v", err)
	}
	if !st1.AdminDown || st1.AdminState != "down" {
		t.Fatalf("member 1 admin state reverted after PutPeerGroup: down=%v state=%q", st1.AdminDown, st1.AdminState)
	}
	if st1.PeerASN != 65502 || !st1.AddPathsReceive || len(st1.Families) != 2 {
		t.Fatalf("member 1 did not inherit updated group ASN/families/add-paths: %+v", st1)
	}

	st2, err := s.GetPeer(ctx, "198.51.100.12")
	if err != nil {
		t.Fatalf("GetPeer member 2: %v", err)
	}
	if st2.AdminDown || st2.AdminState != "up" {
		t.Fatalf("member 2 admin state reverted after PutPeerGroup: down=%v state=%q", st2.AdminDown, st2.AdminState)
	}
	if st2.PeerASN != 65502 || !st2.AddPathsReceive || len(st2.Families) != 2 {
		t.Fatalf("member 2 did not inherit updated group ASN/families/add-paths: %+v", st2)
	}

	// Preflight rollback guard: if a GR member's MD5 secret file disappears,
	// PutPeerGroup changing families must fail BEFORE mutating GoBGP or reverting
	// member 1's disabled admin state, and retrying after restoring the key succeeds.
	if ProbeTCPMD5() == nil {
		keyPath := t.TempDir() + "/member3.key"
		if err := os.WriteFile(keyPath, []byte("member3-md5-secret\n"), 0o600); err != nil {
			t.Fatalf("write key: %v", err)
		}
		if err := s.AddPeer(ctx, bgp.PeerConfig{
			Neighbor:        "198.51.100.13",
			PeerGroup:       "pg-admin-gr",
			GracefulRestart: gr,
			Auth: auth.PeerAuth{
				Mode:           auth.AuthModeMD5,
				MD5PasswordRef: auth.AuthRef("file:" + keyPath),
			},
		}); err != nil {
			t.Fatalf("AddPeer member 3: %v", err)
		}
		if err := os.Remove(keyPath); err != nil {
			t.Fatalf("remove key: %v", err)
		}
		if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
			Name:            "pg-admin-gr",
			PeerASN:         65503,
			HoldTimeSec:     30,
			KeepaliveSec:    10,
			ConnectRetrySec: 5,
			Families:        []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyVPNv4, bgp.FamilyIPv6Unicast},
			AddPathsReceive: true,
		}); err == nil {
			t.Fatal("PutPeerGroup succeeded despite unreadable GR member MD5 key")
		}
		// Member 1 must STILL be disabled and PeerGroup must STILL be at ASN 65502 (not mutated).
		st1AfterFail, err := s.GetPeer(ctx, "198.51.100.11")
		if err != nil {
			t.Fatalf("GetPeer member 1 after failed PutPeerGroup: %v", err)
		}
		if !st1AfterFail.AdminDown || st1AfterFail.AdminState != "down" || st1AfterFail.PeerASN != 65502 {
			t.Fatalf("member 1 mutated after failed PutPeerGroup: down=%v state=%q asn=%d",
				st1AfterFail.AdminDown, st1AfterFail.AdminState, st1AfterFail.PeerASN)
		}
		// Restore key and retry: must succeed and update all GR members while keeping member 1 down.
		if err := os.WriteFile(keyPath, []byte("member3-md5-secret\n"), 0o600); err != nil {
			t.Fatalf("restore key: %v", err)
		}
		if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
			Name:            "pg-admin-gr",
			PeerASN:         65503,
			HoldTimeSec:     30,
			KeepaliveSec:    10,
			ConnectRetrySec: 5,
			Families:        []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyVPNv4, bgp.FamilyIPv6Unicast},
			AddPathsReceive: true,
		}); err != nil {
			t.Fatalf("PutPeerGroup retry after restoring key: %v", err)
		}
		st1Retry, err := s.GetPeer(ctx, "198.51.100.11")
		if err != nil {
			t.Fatalf("GetPeer member 1 after retry: %v", err)
		}
		if !st1Retry.AdminDown || st1Retry.PeerASN != 65503 || len(st1Retry.Families) != 3 {
			t.Fatalf("member 1 after retry = %+v, want AdminDown=true ASN=65503 3 families", st1Retry)
		}
	}
}

func TestLiveUnnumberedAndDynamicNeighbor(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root / CAP_NET_ADMIN for Linux netns live test")
	}

	pid := os.Getpid() % 100000
	ns1 := fmt.Sprintf("vb-b2-ns1-%d", pid)
	ns2 := fmt.Sprintf("vb-b2-ns2-%d", pid)
	veth1 := fmt.Sprintf("vb2a%d", pid)
	veth2 := fmt.Sprintf("vb2b%d", pid)

	runIP(t, "netns", "add", ns1)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns1).Run() })
	runIP(t, "netns", "add", ns2)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns2).Run() })

	runIP(t, "link", "add", veth1, "type", "veth", "peer", "name", veth2)
	runIP(t, "link", "set", veth1, "netns", ns1)
	runIP(t, "link", "set", veth2, "netns", ns2)
	runIP(t, "-n", ns1, "link", "set", "lo", "up")
	runIP(t, "-n", ns2, "link", "set", "lo", "up")

	// Disable IPv6 DAD on both veths so link-local addresses become non-tentative
	// immediately while leaving the IPv6 neighbor cache completely empty to exercise
	// ND priming in AddPeer.
	runNetnsCmd(t, ns1, "sysctl", "-q", "-w", "net.ipv6.conf."+veth1+".accept_dad=0")
	runNetnsCmd(t, ns2, "sysctl", "-q", "-w", "net.ipv6.conf."+veth2+".accept_dad=0")
	runIP(t, "-n", ns1, "link", "set", veth1, "up")
	runIP(t, "-n", ns2, "link", "set", veth2, "up")
	// Flush neighbor tables explicitly so ND priming MUST discover the peer.
	runIP(t, "-n", ns1, "-6", "neigh", "flush", "dev", veth1)
	runIP(t, "-n", ns2, "-6", "neigh", "flush", "dev", veth2)

	t.Run("Unnumbered_NDPrime_RTAVia_And_SafeDeleteLinkDown", func(t *testing.T) {
		sp1 := startNetnsSpeaker(t, ns1)
		sp2 := startNetnsSpeaker(t, ns2)
		sp1.mustCall(t, liveHelperCmd{Op: "start", ASN: 65301, RouterID: "198.51.100.1", ListenPort: 179, DeferListen: true})
		sp2.mustCall(t, liveHelperCmd{Op: "start", ASN: 65302, RouterID: "198.51.100.2", ListenPort: 179, DeferListen: true})

		// Add unnumbered peers on fresh veth with empty neighbor cache; ND priming discovers link-local.
		sp2.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
			NeighborInterface: veth2, PeerASN: 65301, Passive: true,
			HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
		}})
		sp2.mustCall(t, liveHelperCmd{Op: "start_listening"})

		sp1.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
			NeighborInterface: veth1, PeerASN: 65302,
			HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
		}})
		sp1.mustCall(t, liveHelperCmd{Op: "start_listening"})

		st2 := waitHelperPeerState(t, sp2, veth2, "established", 15*time.Second)
		if st2.NeighborInterface != veth2 || !strings.HasPrefix(st2.Neighbor, "fe80::") || !strings.HasSuffix(st2.Neighbor, "%"+veth2) {
			t.Fatalf("unexpected unnumbered peer status: %+v", st2)
		}
		if st2.Dynamic {
			t.Fatalf("static unnumbered peer marked dynamic: %+v", st2)
		}

		// Advertise IPv4 prefix 10.77.0.0/24 over RFC 8950 unnumbered IPv6 link-local session.
		sp1.mustCall(t, liveHelperCmd{Op: "advertise_ipv4_uc", Prefix: "10.77.0.0/24", NextHop: "::"})

		var learned bgp.UnicastRoute
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			resp := sp2.mustCall(t, liveHelperCmd{Op: "list_routes", Family: bgp.FamilyIPv4Unicast})
			for _, ur := range resp.UnicastRoutes {
				if ur.Prefix == "10.77.0.0/24" {
					learned = ur
					break
				}
			}
			if learned.Prefix != "" {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if learned.Prefix != "10.77.0.0/24" {
			t.Fatalf("speaker 2 did not learn 10.77.0.0/24 over unnumbered session")
		}
		if !strings.HasPrefix(learned.NextHop, "fe80::") || !strings.HasSuffix(learned.NextHop, "%"+veth2) {
			t.Fatalf("learned RFC 8950 next hop = %q, want zoned fe80::...%%%s", learned.NextHop, veth2)
		}
		if _, err := bgp.ValidateUnderlayNextHop(learned.NextHop); err != nil {
			t.Fatalf("ValidateUnderlayNextHop(%q) failed: %v", learned.NextHop, err)
		}

		// Install learned IPv4-over-IPv6-LL route into ns2 kernel FIB via RTA_VIA, verify List & Delete.
		sp2.mustCall(t, liveHelperCmd{Op: "fib_roundtrip", Prefix: learned.Prefix, NextHop: learned.NextHop})

		// Bring link down and verify DeletePeer on unnumbered peer succeeds without panic or link-local lookup error.
		runIP(t, "-n", ns2, "link", "set", veth2, "down")
		sp2.mustCall(t, liveHelperCmd{Op: "delete_peer", Neighbor: veth2})
		sp1.close()
		sp2.close()
		runIP(t, "-n", ns2, "link", "set", veth2, "up")
	})

	t.Run("Unnumbered_LinkDownAtBoot_PendingAndAutoPromote", func(t *testing.T) {
		// Link is down at boot: AddPeer must NOT fail or stall; it queues as
		// pending, remains visible via GetPeer/ListPeers, and auto-promotes to
		// ESTABLISHED once the link comes up.
		runIP(t, "-n", ns2, "link", "set", veth2, "down")
		sp1 := startNetnsSpeaker(t, ns1)
		sp2 := startNetnsSpeaker(t, ns2)
		sp1.mustCall(t, liveHelperCmd{Op: "start", ASN: 65301, RouterID: "10.200.0.1", ListenPort: 179, DeferListen: true})
		sp2.mustCall(t, liveHelperCmd{Op: "start", ASN: 65302, RouterID: "10.200.0.2", ListenPort: 179, DeferListen: true})

		addStart := time.Now()
		sp2.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
			NeighborInterface: veth2, PeerASN: 65301, Passive: true,
			Description: "pending-unnumbered",
			HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
		}})
		if elapsed := time.Since(addStart); elapsed > 1*time.Second {
			t.Fatalf("AddPeer on down unnumbered link took %v, want fast pending queue", elapsed)
		}
		sp2.mustCall(t, liveHelperCmd{Op: "start_listening"})

		// Pending peer is queryable via GetPeer and shows NeighborInterface with empty resolved Neighbor.
		stPending := sp2.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: veth2}).PeerStatus
		if stPending == nil || stPending.NeighborInterface != veth2 || stPending.Neighbor != "" || stPending.Description != "pending-unnumbered" {
			t.Fatalf("pending GetPeer = %+v, want interface=%s neighbor='' desc='pending-unnumbered'", stPending, veth2)
		}

		// Also verify deleting a second pending peer while link is missing succeeds cleanly.
		sp2.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
			NeighborInterface: "veth-absent", PeerASN: 65399,
		}})
		sp2.mustCall(t, liveHelperCmd{Op: "delete_peer", Neighbor: "veth-absent"})

		// Bring veth2 up and add speaker 1; speaker 2's background worker must
		// discover the link-local neighbor, promote the peer into GoBGP, and reach ESTABLISHED.
		runIP(t, "-n", ns2, "link", "set", veth2, "up")
		sp1.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
			NeighborInterface: veth1, PeerASN: 65302,
			HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
		}})
		sp1.mustCall(t, liveHelperCmd{Op: "start_listening"})

		waitHelperPeerState(t, sp2, veth2, "established", 15*time.Second)
		stPromoted := sp2.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: veth2}).PeerStatus
		if stPromoted == nil || !strings.HasPrefix(stPromoted.Neighbor, "fe80::") || !strings.HasSuffix(stPromoted.Neighbor, "%"+veth2) {
			t.Fatalf("promoted unnumbered peer = %+v, want resolved fe80::...%%%s", stPromoted, veth2)
		}
		sp1.close()
		sp2.close()
	})

	t.Run("Unnumbered_LinkDown_PutPeerGroup_UpdatePeer_And_Rejoin", func(t *testing.T) {
		// Regression test: a dead fabric link on a live unnumbered member must NOT
		// block PutPeerGroup or UpdatePeer; the member is demoted to pending and
		// rejoins with the updated config once the link comes back up.
		sp1 := startNetnsSpeaker(t, ns1)
		sp2 := startNetnsSpeaker(t, ns2)
		sp1.mustCall(t, liveHelperCmd{Op: "start", ASN: 65301, RouterID: "10.200.0.1", ListenPort: 179, DeferListen: true})
		sp2.mustCall(t, liveHelperCmd{Op: "start", ASN: 65302, RouterID: "10.200.0.2", ListenPort: 179, DeferListen: true})

		sp2.mustCall(t, liveHelperCmd{Op: "put_peer_group", PeerGroup: &bgp.PeerGroupConfig{
			Name:                "pg-fabric",
			PeerASN:             65301,
			Description:         "v1",
			HoldTimeSec:         30,
			KeepaliveSec:        10,
			ConnectRetrySec:     1,
			Families:            []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast},
			DefaultImportAction: bgp.RouteDispositionReject,
		}})
		sp2.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
			NeighborInterface: veth2,
			PeerGroup:         "pg-fabric",
			Passive:           true,
		}})
		sp2.mustCall(t, liveHelperCmd{Op: "start_listening"})

		sp1.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
			NeighborInterface: veth1,
			PeerASN:           65302,
			HoldTimeSec:       30,
			KeepaliveSec:      10,
			ConnectRetrySec:   1,
		}})
		sp1.mustCall(t, liveHelperCmd{Op: "start_listening"})
		waitHelperPeerState(t, sp2, veth2, "established", 15*time.Second)

		// Take veth2 down and flush its neighbor cache so GoBGP cannot resolve
		// the IPv6 link-local neighbor.
		runIP(t, "-n", ns2, "link", "set", veth2, "down")
		runIP(t, "-n", ns2, "-6", "neigh", "flush", "dev", veth2)

		// 1. PutPeerGroup must succeed by demoting the down unnumbered member to pending.
		sp2.mustCall(t, liveHelperCmd{Op: "put_peer_group", PeerGroup: &bgp.PeerGroupConfig{
			Name:                "pg-fabric",
			PeerASN:             65301,
			Description:         "v2-updated-while-link-down",
			HoldTimeSec:         24,
			KeepaliveSec:        8,
			ConnectRetrySec:     1,
			Families:            []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyIPv6Unicast},
			DefaultImportAction: bgp.RouteDispositionAccept,
		}})
		stDemoted := sp2.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: veth2}).PeerStatus
		if stDemoted == nil || stDemoted.NeighborInterface != veth2 || stDemoted.Neighbor != "" || stDemoted.PeerGroup != "pg-fabric" {
			t.Fatalf("expected demoted pending peer on down link, got %+v", stDemoted)
		}

		// Bring veth2 back up: member must auto-promote with the updated group timers (hold=24) and re-establish.
		runIP(t, "-n", ns2, "link", "set", veth2, "up")
		stRejoined := waitHelperPeerState(t, sp2, veth2, "established", 15*time.Second)
		if stRejoined.HoldTimeSec != 24 || stRejoined.KeepaliveSec != 8 {
			t.Fatalf("rejoined member did not inherit updated group timers: hold=%d keepalive=%d",
				stRejoined.HoldTimeSec, stRejoined.KeepaliveSec)
		}

		// 2. Direct UpdatePeer on a live unnumbered peer while its link is down must also
		// succeed (demoting to pending with the new config) and re-establish once link returns.
		runIP(t, "-n", ns2, "link", "set", veth2, "down")
		runIP(t, "-n", ns2, "-6", "neigh", "flush", "dev", veth2)
		sp2.mustCall(t, liveHelperCmd{Op: "update_peer", Peer: &bgp.PeerConfig{
			NeighborInterface: veth2,
			PeerGroup:         "pg-fabric",
			Passive:           true,
			Description:       "updated-live-while-down",
			HoldTimeSec:       18,
			KeepaliveSec:      6,
		}})
		stUpdPending := sp2.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: veth2}).PeerStatus
		if stUpdPending == nil || stUpdPending.Neighbor != "" || stUpdPending.Description != "updated-live-while-down" {
			t.Fatalf("UpdatePeer while link down did not demote with new config: %+v", stUpdPending)
		}

		runIP(t, "-n", ns2, "link", "set", veth2, "up")
		stAfterUpd := waitHelperPeerState(t, sp2, veth2, "established", 15*time.Second)
		if stAfterUpd.Description != "updated-live-while-down" || stAfterUpd.HoldTimeSec != 18 {
			t.Fatalf("rejoined member after UpdatePeer while down = (desc=%q hold=%d), want (updated-live-while-down, 18)",
				stAfterUpd.Description, stAfterUpd.HoldTimeSec)
		}

		sp1.close()
		sp2.close()
	})

	// Configure IPv4 addresses on veth1/veth2 for IPv4-transport SRv6 overlay + dynamic neighbor tests.
	runIP(t, "-n", ns1, "addr", "add", "10.201.1.1/24", "dev", veth1)
	runIP(t, "-n", ns2, "addr", "add", "10.201.1.2/24", "dev", veth2)
	runIP(t, "-n", ns2, "addr", "add", "10.201.1.11/24", "dev", veth2)
	runIP(t, "-n", ns2, "addr", "add", "10.201.1.12/24", "dev", veth2)
	runIP(t, "-n", ns2, "addr", "add", "10.201.1.13/24", "dev", veth2)

	t.Run("IPv4Transport_SRv6VPNv4Overlay_And_StrictNextHopCheck", func(t *testing.T) {
		// ValidateIPv6NextHop MUST keep rejecting link-local for SRv6 overlays.
		if _, err := bgp.ValidateIPv6NextHop("fe80::1"); err == nil {
			t.Fatal("ValidateIPv6NextHop(\"fe80::1\") unexpectedly succeeded")
		}
		if _, err := bgp.ValidateIPv6NextHop("fe80::1%eth0"); err == nil {
			t.Fatalf("ValidateIPv6NextHop(%q) unexpectedly succeeded", "fe80::1%eth0")
		}

		sp1 := startNetnsSpeaker(t, ns1)
		sp2 := startNetnsSpeaker(t, ns2)
		sp1.mustCall(t, liveHelperCmd{Op: "start", ASN: 65311, RouterID: "10.201.1.1", ListenPort: 179, DeferListen: true})
		sp2.mustCall(t, liveHelperCmd{Op: "start", ASN: 65312, RouterID: "10.201.1.2", ListenPort: 179, DeferListen: true})

		sp2.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
			Neighbor: "10.201.1.1", PeerASN: 65311, LocalAddress: "10.201.1.2", Passive: true,
			HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
			Families: []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyIPv4Unicast},
		}})
		sp2.mustCall(t, liveHelperCmd{Op: "start_listening"})

		sp1.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
			Neighbor: "10.201.1.2", PeerASN: 65312, LocalAddress: "10.201.1.1",
			HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
			Families: []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyIPv4Unicast},
		}})
		sp1.mustCall(t, liveHelperCmd{Op: "start_listening"})

		waitHelperPeerState(t, sp2, "10.201.1.1", "established", 10*time.Second)

		sp1.mustCall(t, liveHelperCmd{Op: "advertise_vpn", VPN: &bgp.VPNRoute{
			Family:  bgp.FamilyVPNv4,
			Prefix:  "10.88.0.0/24",
			RD:      "65311:100",
			RTs:     []string{"65311:100"},
			SRv6SID: "fd00:88:1::1",
			NextHop: "fd00:88::1",
		}})

		var gotVPN bgp.VPNRoute
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			resp := sp2.mustCall(t, liveHelperCmd{Op: "list_routes", Family: bgp.FamilyVPNv4})
			for _, vr := range resp.VPNRoutes {
				if vr.Prefix == "10.88.0.0/24" {
					gotVPN = vr
					break
				}
			}
			if gotVPN.Prefix != "" {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if gotVPN.Prefix != "10.88.0.0/24" || gotVPN.SRv6SID != "fd00:88:1::1" || gotVPN.NextHop != "fd00:88::1" {
			t.Fatalf("received VPNv4 over IPv4 transport = %+v, want prefix=10.88.0.0/24 sid=fd00:88:1::1 nh=fd00:88::1", gotVPN)
		}
		sp1.close()
		sp2.close()
	})

	t.Run("DynamicNeighbor_MaxDynamicPeers2_WatchPeerEviction_And_ImportGuard", func(t *testing.T) {
		hub := startNetnsSpeaker(t, ns1)
		hub.mustCall(t, liveHelperCmd{Op: "start", ASN: 65400, RouterID: "10.201.1.1", ListenPort: 179, DeferListen: true})

		// Open peer group without import policy or allow_open_import MUST be rejected.
		hub.mustCall(t, liveHelperCmd{Op: "put_peer_group", PeerGroup: &bgp.PeerGroupConfig{
			Name:     "unsafe-pg",
			Families: []bgp.Family{bgp.FamilyIPv4Unicast},
		}})
		guardResp := hub.call(t, liveHelperCmd{Op: "add_dynamic_neighbor", DynamicNeighbor: &bgp.DynamicNeighborConfig{
			Prefix:          "10.201.1.0/24",
			PeerGroup:       "unsafe-pg",
			MaxDynamicPeers: 2,
		}})
		if guardResp.Err == "" || !strings.Contains(guardResp.Err, "allow_open_import") {
			t.Fatalf("expected open-import guard error, got %+v", guardResp)
		}

		// Policy-protected peer group with max_dynamic_peers=2.
		hub.mustCall(t, liveHelperCmd{Op: "put_policy", Policy: &bgp.RoutePolicy{
			Name: "dyn-imp",
			Statements: []bgp.PolicyStatement{{
				Name:    "accept",
				Actions: bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
			}},
		}})
		hub.mustCall(t, liveHelperCmd{Op: "put_peer_group", PeerGroup: &bgp.PeerGroupConfig{
			Name:                "dyn-pg",
			Families:            []bgp.Family{bgp.FamilyIPv4Unicast},
			HoldTimeSec:         30,
			KeepaliveSec:        10,
			ImportPolicies:      []string{"dyn-imp"},
			DefaultImportAction: bgp.RouteDispositionReject,
		}})
		hub.mustCall(t, liveHelperCmd{Op: "add_dynamic_neighbor", DynamicNeighbor: &bgp.DynamicNeighborConfig{
			Prefix:          "10.201.1.0/24",
			PeerGroup:       "dyn-pg",
			MaxDynamicPeers: 2,
		}})
		hub.mustCall(t, liveHelperCmd{Op: "start_listening"})

		startClient := func(asn uint32, ip string) *netnsSpeaker {
			c := startNetnsSpeaker(t, ns2)
			c.mustCall(t, liveHelperCmd{Op: "start", ASN: asn, RouterID: ip, ListenPort: -1})
			c.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
				Neighbor: "10.201.1.1", PeerASN: 65400, LocalAddress: ip,
				HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1,
				Families: []bgp.Family{bgp.FamilyIPv4Unicast},
			}})
			return c
		}

		c1 := startClient(65411, "10.201.1.11")
		c2 := startClient(65412, "10.201.1.12")
		st1 := waitHelperPeerState(t, hub, "10.201.1.11", "established", 10*time.Second)
		st2 := waitHelperPeerState(t, hub, "10.201.1.12", "established", 10*time.Second)
		if !st1.Dynamic || st1.PeerGroup != "dyn-pg" || !st2.Dynamic || st2.PeerGroup != "dyn-pg" {
			t.Fatalf("expected dynamic peers in dyn-pg: st1=%+v st2=%+v", st1, st2)
		}

		// 3rd client connects: WatchPeer eviction worker must disconnect it so hub stays <= 2.
		//
		// The worker deletes the peer once the hub's session reaches OpenSent,
		// and the deletion can land at any point of the handshake. If the
		// connection closes before the hub's KEEPALIVE reaches c3, c3 never
		// reaches Established and counts no flop: GoBGP closes a session
		// that it deletes before Established without a NOTIFICATION. Every
		// attempt can go that way, so the hub's eviction log is the
		// evidence that holds in each order.
		//
		// One eviction is enough. c3's first connection attempt starts
		// within 1 s (GoBGP's firstConnectDelayMax). A failed dial is
		// retried within 2 s (connectRetryDelay of the minimum ConnectRetry,
		// 2 s), and a closed session within 3 s (an idle hold of 1 or 2 s,
		// then up to 1 s before the first attempt). So 5 s leaves room for
		// the first attempt and at least one retry.
		c3 := startClient(65413, "10.201.1.13")
		evictionHolds := func() bool {
			evicted := slices.Contains(hub.mustCall(t, liveHelperCmd{
				Op: "logged_peers", LogMessage: logMsgEvictedOverCapDynamicPeer,
			}).LoggedPeers, "10.201.1.13")
			resp := hub.mustCall(t, liveHelperCmd{Op: "peer_statuses"})
			hasC3 := false
			establishedDyn := 0
			for _, st := range resp.PeerStatuses {
				if st.Neighbor == "10.201.1.13" {
					hasC3 = true
				}
				if st.Dynamic && st.SessionState == "established" {
					establishedDyn++
				}
			}
			return evicted && !hasC3 && establishedDyn == 2
		}
		// Unless an earlier check succeeds, the last check starts at or
		// after the deadline, so that an eviction logged before the
		// deadline always counts.
		deadline := time.Now().Add(5 * time.Second)
		evictedSeen := false
		for {
			last := !time.Now().Before(deadline)
			if evictedSeen = evictionHolds(); evictedSeen || last {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !evictedSeen {
			hubSts := hub.mustCall(t, liveHelperCmd{Op: "peer_statuses"}).PeerStatuses
			c3St := c3.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: "10.201.1.1"}).PeerStatus
			t.Fatalf("expected 3rd dynamic client to be evicted (cap=2); hub=%+v c3=%+v", hubSts, c3St)
		}

		// Close c1: slot frees up -> c3 is now admitted and reaches ESTABLISHED!
		c1.close()
		waitHelperPeerState(t, hub, "10.201.1.13", "established", 15*time.Second)

		c2.close()
		c3.close()
		hub.close()
	})
}

func TestPeerGroupMemberEmptyPolicyOverrideSurvivesAddAndUpdate(t *testing.T) {
	ctx := context.Background()
	port1 := freeLocalTCPPort(t)
	port2 := freeLocalTCPPort(t)

	s1 := NewSession(zap.NewNop())
	s2 := NewSession(zap.NewNop())
	if err := s1.Start(ctx, bgp.GlobalConfig{LocalASN: 65461, RouterID: "198.51.100.61", ListenPort: int32(port1), DeferListen: true}); err != nil {
		t.Fatalf("s1.Start: %v", err)
	}
	defer func() { _ = s1.Stop(ctx) }()
	if err := s2.Start(ctx, bgp.GlobalConfig{LocalASN: 65462, RouterID: "198.51.100.62", ListenPort: int32(port2), DeferListen: true}); err != nil {
		t.Fatalf("s2.Start: %v", err)
	}
	defer func() { _ = s2.Stop(ctx) }()

	if err := s1.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "allow-all",
		Statements: []bgp.PolicyStatement{{
			Name:    "accept",
			Actions: bgp.PolicyActions{Disposition: bgp.RouteDispositionAccept},
		}},
	}); err != nil {
		t.Fatalf("s1.PutPolicy: %v", err)
	}
	if err := s1.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:                "pg-allow",
		PeerASN:             65462,
		HoldTimeSec:         30,
		KeepaliveSec:        10,
		ConnectRetrySec:     1,
		Families:            []bgp.Family{bgp.FamilyIPv4Unicast},
		ImportPolicies:      []string{"allow-all"},
		DefaultImportAction: bgp.RouteDispositionReject,
	}); err != nil {
		t.Fatalf("s1.PutPeerGroup: %v", err)
	}

	// Pre-stage a quarantine assignment (empty policy list + default reject)
	// before AddPeer, mirroring daemon restart / boot order.
	if err := s1.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        "127.0.0.1",
		Direction:     bgp.PolicyDirectionImport,
		DefaultAction: bgp.RouteDispositionReject,
	}, false); err != nil {
		t.Fatalf("s1.SetPolicyAssignment pre-staged quarantine: %v", err)
	}
	if err := s1.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:  "127.0.0.1",
		PeerGroup: "pg-allow",
		Passive:   true,
	}); err != nil {
		t.Fatalf("s1.AddPeer: %v", err)
	}
	if err := s1.StartListening(ctx); err != nil {
		t.Fatalf("s1.StartListening: %v", err)
	}

	if err := s2.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:        "127.0.0.1",
		PeerASN:         65461,
		RemotePort:      uint16(port1),
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		ConnectRetrySec: 1,
		Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
	}); err != nil {
		t.Fatalf("s2.AddPeer: %v", err)
	}
	if err := s2.StartListening(ctx); err != nil {
		t.Fatalf("s2.StartListening: %v", err)
	}

	waitPeerState(t, s1, "127.0.0.1", "established", 10*time.Second)

	if err := advertiseHelperIPv4Unicast(s2, "10.91.0.0/24", "127.0.0.1"); err != nil {
		t.Fatalf("advertise 10.91.0.0/24: %v", err)
	}
	hasPrefix := func(pfx string) bool {
		found := false
		_ = s1.ListRoutes(bgp.FamilyIPv4Unicast, func(ev bgp.RouteEvent) {
			if !ev.IsWithdraw && ev.Unicast != nil && ev.Unicast.Prefix == pfx {
				found = true
			}
		})
		return found
	}

	// 1. Pre-staged empty-list reject assignment must override group's [allow-all] on AddPeer.
	time.Sleep(200 * time.Millisecond)
	if hasPrefix("10.91.0.0/24") {
		t.Fatal("10.91.0.0/24 accepted on AddPeer despite pre-staged empty-list reject assignment")
	}

	// 2. Hitless UpdatePeer on member must preserve the empty-list quarantine override.
	if _, err := s1.UpdatePeer(ctx, bgp.PeerConfig{
		Neighbor:    "127.0.0.1",
		PeerGroup:   "pg-allow",
		Passive:     true,
		HoldTimeSec: 24,
	}, true); err != nil {
		t.Fatalf("s1.UpdatePeer hitless: %v", err)
	}
	if err := s1.ResetPeer(ctx, "127.0.0.1", bgp.ResetSoftIn, ""); err != nil {
		t.Fatalf("s1.ResetPeer soft-in: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if hasPrefix("10.91.0.0/24") {
		t.Fatal("10.91.0.0/24 accepted after UpdatePeer; group policy leaked over empty-list assignment")
	}

	// 3. Deleting the per-peer quarantine restores pg-allow's [allow-all] policy.
	if err := s1.DeletePolicyAssignment(ctx, "127.0.0.1", bgp.PolicyDirectionImport, true); err != nil {
		t.Fatalf("s1.DeletePolicyAssignment: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !hasPrefix("10.91.0.0/24") {
		time.Sleep(25 * time.Millisecond)
	}
	if !hasPrefix("10.91.0.0/24") {
		t.Fatal("10.91.0.0/24 not accepted after deleting quarantine assignment")
	}

	// 4. Re-applying quarantine at runtime and then running a session-recreating UpdatePeer
	// must keep the empty-list reject assignment intact.
	if err := s1.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        "127.0.0.1",
		Direction:     bgp.PolicyDirectionImport,
		DefaultAction: bgp.RouteDispositionReject,
	}, true); err != nil {
		t.Fatalf("s1.SetPolicyAssignment runtime quarantine: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && hasPrefix("10.91.0.0/24") {
		time.Sleep(25 * time.Millisecond)
	}
	if hasPrefix("10.91.0.0/24") {
		t.Fatal("10.91.0.0/24 still present after runtime quarantine")
	}
	if _, err := s1.UpdatePeer(ctx, bgp.PeerConfig{
		Neighbor:        "127.0.0.1",
		PeerGroup:       "pg-allow",
		Passive:         true,
		HoldTimeSec:     24,
		AddPathsReceive: true,
	}, true); err != nil {
		t.Fatalf("s1.UpdatePeer recreate: %v", err)
	}
	waitPeerState(t, s1, "127.0.0.1", "established", 10*time.Second)
	time.Sleep(200 * time.Millisecond)
	if hasPrefix("10.91.0.0/24") {
		t.Fatal("10.91.0.0/24 accepted after session-recreating UpdatePeer despite quarantine assignment")
	}
}

func TestPeerGroupMemberAddPathsReceiveWithoutGR(t *testing.T) {
	ctx := context.Background()
	s := newTestSession(t)
	startTestSession(t, s)

	// Case 1: Group has explicit families and AddPathsReceive=false; member sets AddPathsReceive=true without GR.
	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:            "pg-rr",
		PeerASN:         65511,
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		ConnectRetrySec: 5,
		Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
	}); err != nil {
		t.Fatalf("PutPeerGroup pg-rr: %v", err)
	}
	if err := s.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:        "198.51.100.21",
		PeerGroup:       "pg-rr",
		AddPathsReceive: true,
	}); err != nil {
		t.Fatalf("AddPeer 198.51.100.21: %v", err)
	}
	st, err := s.GetPeer(ctx, "198.51.100.21")
	if err != nil {
		t.Fatalf("GetPeer 198.51.100.21: %v", err)
	}
	if !st.AddPathsReceive || len(st.Families) != 1 || st.Families[0] != bgp.FamilyIPv4Unicast {
		t.Fatalf("member 198.51.100.21 status = %+v, want AddPathsReceive=true Families=[ipv4_unicast]", st)
	}

	// Updating group families must refresh the member while preserving AddPathsReceive=true.
	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:            "pg-rr",
		PeerASN:         65511,
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		ConnectRetrySec: 5,
		Families:        []bgp.Family{bgp.FamilyIPv4Unicast, bgp.FamilyVPNv4},
	}); err != nil {
		t.Fatalf("PutPeerGroup pg-rr expand families: %v", err)
	}
	st, err = s.GetPeer(ctx, "198.51.100.21")
	if err != nil {
		t.Fatalf("GetPeer 198.51.100.21 after group update: %v", err)
	}
	if !st.AddPathsReceive || len(st.Families) != 2 {
		t.Fatalf("member 198.51.100.21 after group update = %+v, want AddPathsReceive=true and 2 families", st)
	}

	// Case 2: Group has no explicit families and AddPathsReceive=false; member sets AddPathsReceive=true without GR.
	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:            "pg-empty",
		PeerASN:         65512,
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		ConnectRetrySec: 5,
	}); err != nil {
		t.Fatalf("PutPeerGroup pg-empty: %v", err)
	}
	if err := s.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:        "198.51.100.22",
		PeerGroup:       "pg-empty",
		AddPathsReceive: true,
	}); err != nil {
		t.Fatalf("AddPeer 198.51.100.22: %v", err)
	}
	st2, err := s.GetPeer(ctx, "198.51.100.22")
	if err != nil {
		t.Fatalf("GetPeer 198.51.100.22: %v", err)
	}
	if !st2.AddPathsReceive || len(st2.Families) != 1 || st2.Families[0] != bgp.FamilyIPv4Unicast {
		t.Fatalf("member 198.51.100.22 status = %+v, want AddPathsReceive=true Families=[ipv4_unicast]", st2)
	}

	// Case 3: Group has no explicit families and AddPathsReceive=true; member inherits AddPathsReceive=true.
	if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:            "pg-empty-ap",
		PeerASN:         65513,
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		ConnectRetrySec: 5,
		AddPathsReceive: true,
	}); err != nil {
		t.Fatalf("PutPeerGroup pg-empty-ap: %v", err)
	}
	if err := s.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:  "198.51.100.23",
		PeerGroup: "pg-empty-ap",
	}); err != nil {
		t.Fatalf("AddPeer 198.51.100.23: %v", err)
	}
	st3, err := s.GetPeer(ctx, "198.51.100.23")
	if err != nil {
		t.Fatalf("GetPeer 198.51.100.23: %v", err)
	}
	if !st3.AddPathsReceive || len(st3.Families) != 1 || st3.Families[0] != bgp.FamilyIPv4Unicast {
		t.Fatalf("member 198.51.100.23 status = %+v, want AddPathsReceive=true Families=[ipv4_unicast]", st3)
	}
}

func TestDeleteDynamicNeighborDisconnectsAdmittedPeersAndAllowsGroupDelete(t *testing.T) {
	ctx := context.Background()
	hubPort := freeLocalTCPPort(t)
	c1Port := freeLocalTCPPort(t)
	c2Port := freeLocalTCPPort(t)

	hub := NewSession(zap.NewNop())
	if err := hub.Start(ctx, bgp.GlobalConfig{LocalASN: 65470, RouterID: "198.51.100.70", ListenPort: int32(hubPort)}); err != nil {
		t.Fatalf("hub.Start: %v", err)
	}
	defer func() { _ = hub.Stop(ctx) }()

	if err := hub.PutPeerGroup(ctx, bgp.PeerGroupConfig{
		Name:                "pg-cut",
		HoldTimeSec:         30,
		KeepaliveSec:        10,
		ConnectRetrySec:     1,
		Families:            []bgp.Family{bgp.FamilyIPv4Unicast},
		DefaultImportAction: bgp.RouteDispositionAccept,
	}); err != nil {
		t.Fatalf("hub.PutPeerGroup: %v", err)
	}
	if err := hub.AddDynamicNeighbor(ctx, bgp.DynamicNeighborConfig{
		Prefix:          "127.0.0.0/24",
		PeerGroup:       "pg-cut",
		MaxDynamicPeers: 4,
		AllowOpenImport: true,
	}); err != nil {
		t.Fatalf("hub.AddDynamicNeighbor /24: %v", err)
	}
	if err := hub.AddDynamicNeighbor(ctx, bgp.DynamicNeighborConfig{
		Prefix:          "127.0.0.12/32",
		PeerGroup:       "pg-cut",
		MaxDynamicPeers: 2,
		AllowOpenImport: true,
	}); err != nil {
		t.Fatalf("hub.AddDynamicNeighbor /32: %v", err)
	}

	startClient := func(asn uint32, localIP string, port int) *Session {
		c := NewSession(zap.NewNop())
		if err := c.Start(ctx, bgp.GlobalConfig{LocalASN: asn, RouterID: localIP, ListenPort: int32(port)}); err != nil {
			t.Fatalf("client %s Start: %v", localIP, err)
		}
		t.Cleanup(func() { _ = c.Stop(ctx) })
		if err := c.AddPeer(ctx, bgp.PeerConfig{
			Neighbor:        "127.0.0.1",
			PeerASN:         65470,
			LocalAddress:    localIP,
			RemotePort:      uint16(hubPort),
			HoldTimeSec:     30,
			KeepaliveSec:    10,
			ConnectRetrySec: 1,
			Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
		}); err != nil {
			t.Fatalf("client %s AddPeer: %v", localIP, err)
		}
		return c
	}

	c1 := startClient(65471, "127.0.0.11", c1Port)
	c2 := startClient(65472, "127.0.0.12", c2Port)
	waitPeerState(t, hub, "127.0.0.11", "established", 10*time.Second)
	waitPeerState(t, hub, "127.0.0.12", "established", 10*time.Second)

	if err := advertiseHelperIPv4Unicast(c1, "10.92.1.0/24", "127.0.0.11"); err != nil {
		t.Fatalf("c1 advertise: %v", err)
	}
	if err := advertiseHelperIPv4Unicast(c2, "10.92.2.0/24", "127.0.0.12"); err != nil {
		t.Fatalf("c2 advertise: %v", err)
	}
	hasPrefix := func(pfx string) bool {
		found := false
		_ = hub.ListRoutes(bgp.FamilyIPv4Unicast, func(ev bgp.RouteEvent) {
			if !ev.IsWithdraw && ev.Unicast != nil && ev.Unicast.Prefix == pfx {
				found = true
			}
		})
		return found
	}
	waitPrefix := func(pfx string, want bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && hasPrefix(pfx) != want {
			time.Sleep(25 * time.Millisecond)
		}
		if hasPrefix(pfx) != want {
			t.Fatalf("hub hasPrefix(%s) = %v, want %v", pfx, hasPrefix(pfx), want)
		}
	}
	waitPrefix("10.92.1.0/24", true)
	waitPrefix("10.92.2.0/24", true)

	// Delete the /24 range: 127.0.0.11 MUST be disconnected and its route withdrawn,
	// while 127.0.0.12 (covered by the narrower /32 range) MUST remain ESTABLISHED.
	if err := hub.DeleteDynamicNeighbor(ctx, "127.0.0.0/24", "pg-cut"); err != nil {
		t.Fatalf("hub.DeleteDynamicNeighbor /24: %v", err)
	}
	if st, err := hub.GetPeer(ctx, "127.0.0.11"); !errors.Is(err, bgp.ErrPeerNotFound) {
		t.Fatalf("127.0.0.11 still present after deleting /24 range: status=%+v err=%v", st, err)
	}
	waitPrefix("10.92.1.0/24", false)
	st2, err := hub.GetPeer(ctx, "127.0.0.12")
	if err != nil || st2.SessionState != "established" {
		t.Fatalf("127.0.0.12 disturbed by deleting broader /24 range: status=%+v err=%v", st2, err)
	}
	if !hasPrefix("10.92.2.0/24") {
		t.Fatal("10.92.2.0/24 missing after deleting broader /24 range")
	}

	// Delete the /32 range: 127.0.0.12 MUST be disconnected and DeletePeerGroup MUST succeed immediately.
	if err := hub.DeleteDynamicNeighbor(ctx, "127.0.0.12/32", "pg-cut"); err != nil {
		t.Fatalf("hub.DeleteDynamicNeighbor /32: %v", err)
	}
	if st, err := hub.GetPeer(ctx, "127.0.0.12"); !errors.Is(err, bgp.ErrPeerNotFound) {
		t.Fatalf("127.0.0.12 still present after deleting /32 range: status=%+v err=%v", st, err)
	}
	waitPrefix("10.92.2.0/24", false)
	if err := hub.DeletePeerGroup(ctx, "pg-cut"); err != nil {
		t.Fatalf("hub.DeletePeerGroup after deleting all dynamic ranges failed: %v", err)
	}
}

func TestDynamicNeighborPerPeerPolicyAppliedOnBootAndReconnect(t *testing.T) {
	ctx := context.Background()
	hubPort := freeLocalTCPPort(t)
	c1Port := freeLocalTCPPort(t)
	c2Port := freeLocalTCPPort(t)

	hub := NewSession(zap.NewNop())
	if err := hub.Start(ctx, bgp.GlobalConfig{LocalASN: 65480, RouterID: "198.51.100.80", ListenPort: int32(hubPort)}); err != nil {
		t.Fatalf("hub.Start: %v", err)
	}
	defer func() { _ = hub.Stop(ctx) }()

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
		Name:                "pg-dyn-pol",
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
		Prefix:          "127.0.0.0/24",
		PeerGroup:       "pg-dyn-pol",
		MaxDynamicPeers: 4,
	}); err != nil {
		t.Fatalf("hub.AddDynamicNeighbor: %v", err)
	}

	// 1. Pre-stage quarantine assignment for 127.0.0.21 BEFORE it ever connects
	// (mirrors boot-time policy restore before dynamic peers dial in).
	if err := hub.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        "127.0.0.21",
		Direction:     bgp.PolicyDirectionImport,
		DefaultAction: bgp.RouteDispositionReject,
	}, false); err != nil {
		t.Fatalf("hub.SetPolicyAssignment pre-staged 127.0.0.21: %v", err)
	}

	startClient := func(asn uint32, localIP string, port int) *Session {
		c := NewSession(zap.NewNop())
		if err := c.Start(ctx, bgp.GlobalConfig{LocalASN: asn, RouterID: localIP, ListenPort: int32(port)}); err != nil {
			t.Fatalf("client %s Start: %v", localIP, err)
		}
		if err := c.AddPeer(ctx, bgp.PeerConfig{
			Neighbor:        "127.0.0.1",
			PeerASN:         65480,
			LocalAddress:    localIP,
			RemotePort:      uint16(hubPort),
			HoldTimeSec:     30,
			KeepaliveSec:    10,
			ConnectRetrySec: 1,
			Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
		}); err != nil {
			_ = c.Stop(ctx)
			t.Fatalf("client %s AddPeer: %v", localIP, err)
		}
		return c
	}

	hasPrefix := func(pfx string) bool {
		found := false
		_ = hub.ListRoutes(bgp.FamilyIPv4Unicast, func(ev bgp.RouteEvent) {
			if !ev.IsWithdraw && ev.Unicast != nil && ev.Unicast.Prefix == pfx {
				found = true
			}
		})
		return found
	}
	waitPrefix := func(pfx string, want bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && hasPrefix(pfx) != want {
			time.Sleep(25 * time.Millisecond)
		}
		if hasPrefix(pfx) != want {
			t.Fatalf("hub hasPrefix(%s) = %v, want %v", pfx, hasPrefix(pfx), want)
		}
	}

	c1 := startClient(65481, "127.0.0.21", c1Port)
	defer func() { _ = c1.Stop(ctx) }()
	c2 := startClient(65482, "127.0.0.22", c2Port)

	waitPeerState(t, hub, "127.0.0.21", "established", 10*time.Second)
	waitPeerState(t, hub, "127.0.0.22", "established", 10*time.Second)

	if err := advertiseHelperIPv4Unicast(c1, "10.93.1.0/24", "127.0.0.21"); err != nil {
		t.Fatalf("c1 advertise: %v", err)
	}
	if err := advertiseHelperIPv4Unicast(c2, "10.93.2.0/24", "127.0.0.22"); err != nil {
		t.Fatalf("c2 advertise: %v", err)
	}

	// Unquarantined 127.0.0.22 inherits pg-dyn-pol's [dyn-allow-all] and is accepted;
	// pre-staged quarantined 127.0.0.21 MUST remain rejected.
	waitPrefix("10.93.2.0/24", true)
	waitPrefix("10.93.1.0/24", false)
	time.Sleep(200 * time.Millisecond)
	if hasPrefix("10.93.1.0/24") {
		t.Fatal("10.93.1.0/24 accepted from pre-staged quarantined dynamic peer 127.0.0.21")
	}

	// 2. Quarantine live dynamic peer 127.0.0.22, then tear down and reconnect it
	// from a brand-new client session so GoBGP runs stopNeighbor + newDynamicPeer.
	if err := hub.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target:        "127.0.0.22",
		Direction:     bgp.PolicyDirectionImport,
		DefaultAction: bgp.RouteDispositionReject,
	}, true); err != nil {
		t.Fatalf("hub.SetPolicyAssignment live quarantine 127.0.0.22: %v", err)
	}
	waitPrefix("10.93.2.0/24", false)

	// Stop c2 completely and wait until hub purges the dynamic peer entry.
	_ = c2.Stop(ctx)
	purgeDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(purgeDeadline) {
		if _, err := hub.GetPeer(ctx, "127.0.0.22"); errors.Is(err, bgp.ErrPeerNotFound) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if st, err := hub.GetPeer(ctx, "127.0.0.22"); !errors.Is(err, bgp.ErrPeerNotFound) {
		t.Fatalf("127.0.0.22 still present after disconnect: status=%+v err=%v", st, err)
	}

	// Reconnect 127.0.0.22 and re-advertise 10.93.2.0/24; quarantine MUST survive reconnect.
	c2PortReconnect := freeLocalTCPPort(t)
	c2Reconnect := startClient(65482, "127.0.0.22", c2PortReconnect)
	defer func() { _ = c2Reconnect.Stop(ctx) }()
	waitPeerState(t, hub, "127.0.0.22", "established", 10*time.Second)
	if err := advertiseHelperIPv4Unicast(c2Reconnect, "10.93.2.0/24", "127.0.0.22"); err != nil {
		t.Fatalf("c2Reconnect advertise: %v", err)
	}
	waitPrefix("10.93.2.0/24", false)
	time.Sleep(250 * time.Millisecond)
	if hasPrefix("10.93.2.0/24") {
		t.Fatal("10.93.2.0/24 bypassed quarantine after dynamic peer 127.0.0.22 reconnected")
	}

	// 3. Removing the quarantine restores pg-dyn-pol's [dyn-allow-all] and accepts 10.93.2.0/24.
	if err := hub.DeletePolicyAssignment(ctx, "127.0.0.22", bgp.PolicyDirectionImport, true); err != nil {
		t.Fatalf("hub.DeletePolicyAssignment 127.0.0.22: %v", err)
	}
	waitPrefix("10.93.2.0/24", true)
}

func TestPeerGroupAuthConflictPreflightAndRollback(t *testing.T) {
	ctx := context.Background()

	// 1. Unit checks for auth.ValidateMemberGroupAuth.
	md5Auth := auth.PeerAuth{Mode: auth.AuthModeMD5, MD5PasswordRef: auth.AuthRef("file:/tmp/md5.key")}
	aoAuth1 := auth.PeerAuth{Mode: auth.AuthModeTCPAO, TcpAoKeychain: "kc1", TcpAoSendID: 1}
	aoAuth0 := auth.PeerAuth{Mode: auth.AuthModeTCPAO, TcpAoKeychain: "kc1", TcpAoSendID: 0}
	if err := auth.ValidateMemberGroupAuth("p1", aoAuth1, md5Auth); err == nil {
		t.Fatal("expected error for tcp_ao member vs md5 group")
	}
	if err := auth.ValidateMemberGroupAuth("p1", md5Auth, aoAuth1); err == nil {
		t.Fatal("expected error for md5 member vs tcp_ao group")
	}
	if err := auth.ValidateMemberGroupAuth("p1", aoAuth0, aoAuth1); err == nil {
		t.Fatal("expected error for tcp_ao send_id=0 member vs send_id=1 group")
	}
	if err := auth.ValidateMemberGroupAuth("p1", auth.PeerAuth{}, md5Auth); err != nil {
		t.Fatalf("inheriting member with md5 group unexpected err: %v", err)
	}
	if err := auth.ValidateMemberGroupAuth("p1", auth.PeerAuth{}, aoAuth1); err != nil {
		t.Fatalf("inheriting member with tcp_ao group unexpected err: %v", err)
	}
	if err := auth.ValidateMemberGroupAuth("p1", aoAuth1, aoAuth1); err != nil {
		t.Fatalf("matching tcp_ao member and group unexpected err: %v", err)
	}

	// 2. Live GoBGP rollback recovery test: verifies rollbackPeerGroupUpdateLocked
	// restores both a mutated member (preserving live AdminDown) and a member
	// deleted midway through a failed UpdatePeerGroup.
	s := newTestSession(t)
	startTestSession(t, s)

	prevPG := bgp.PeerGroupConfig{
		Name:            "pg-rb",
		PeerASN:         65601,
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		ConnectRetrySec: 5,
		Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
	}
	if err := s.PutPeerGroup(ctx, prevPG); err != nil {
		t.Fatalf("PutPeerGroup pg-rb: %v", err)
	}
	memberA := bgp.PeerConfig{Neighbor: "198.51.100.41", PeerGroup: "pg-rb"}
	memberB := bgp.PeerConfig{Neighbor: "198.51.100.42", PeerGroup: "pg-rb"}
	if err := s.AddPeer(ctx, memberA); err != nil {
		t.Fatalf("AddPeer memberA: %v", err)
	}
	if err := s.DisablePeer(ctx, memberA.Neighbor, "maint"); err != nil {
		t.Fatalf("DisablePeer memberA: %v", err)
	}
	if err := s.AddPeer(ctx, memberB); err != nil {
		t.Fatalf("AddPeer memberB: %v", err)
	}

	// Simulate mid-UpdatePeerGroup failure: GoBGP already switched group + memberA
	// to ASN 65602 and deleted memberB before failing addNeighbor.
	srv := s.bgpServer()
	mutatedPG := prevPG
	mutatedPG.PeerASN = 65602
	if err := withAPIPeerGroup(mutatedPG, func(apiPG *gobgpapi.PeerGroup) error {
		_, err := srv.UpdatePeerGroup(ctx, &gobgpapi.UpdatePeerGroupRequest{PeerGroup: apiPG})
		return err
	}); err != nil {
		t.Fatalf("simulate UpdatePeerGroup: %v", err)
	}
	if err := srv.DeletePeer(ctx, &gobgpapi.DeletePeerRequest{Address: memberB.Neighbor}); err != nil {
		t.Fatalf("simulate mid-update delete of memberB: %v", err)
	}

	s.adminMu.Lock()
	s.policyMu.Lock()
	s.rollbackPeerGroupUpdateLocked(ctx, srv, prevPG, &peerGroupUpdatePlan{
		liveMembers: []bgp.PeerConfig{memberA, memberB},
		liveAdminDown: map[string]bool{
			memberA.Neighbor: true,
			memberB.Neighbor: false,
		},
	})
	s.policyMu.Unlock()
	s.adminMu.Unlock()

	stA, err := s.GetPeer(ctx, memberA.Neighbor)
	if err != nil {
		t.Fatalf("GetPeer memberA after rollback: %v", err)
	}
	if stA.PeerASN != 65601 || !stA.AdminDown || stA.AdminState != "down" {
		t.Fatalf("memberA after rollback = (asn=%d down=%v state=%q), want (65601, true, down)",
			stA.PeerASN, stA.AdminDown, stA.AdminState)
	}
	stB, err := s.GetPeer(ctx, memberB.Neighbor)
	if err != nil {
		t.Fatalf("GetPeer vanished memberB after rollback: %v", err)
	}
	if stB.PeerASN != 65601 || stB.AdminDown || stB.AdminState != "up" {
		t.Fatalf("memberB after rollback = (asn=%d down=%v state=%q), want (65601, false, up)",
			stB.PeerASN, stB.AdminDown, stB.AdminState)
	}

	// 3. Live GoBGP auth conflict preflight when kernel supports both MD5 and TCP-AO.
	if ProbeTCPMD5() == nil && ProbeTCPAO() == nil {
		dir := t.TempDir()
		md5Path := dir + "/md5.key"
		aoPath := dir + "/ao.key"
		if err := os.WriteFile(md5Path, []byte("group-md5-secret\n"), 0o600); err != nil {
			t.Fatalf("write md5 key: %v", err)
		}
		if err := os.WriteFile(aoPath, []byte("member-ao-secret-0123456789abcdef\n"), 0o600); err != nil {
			t.Fatalf("write ao key: %v", err)
		}
		if err := s.PutTcpAoKeychain(ctx, auth.TcpAoKeychainSpec{
			Name: "kc-conflict",
			Keys: []auth.TcpAoKeySpec{{
				SendID:       1,
				ReceiveID:    1,
				Algorithm:    auth.TcpAoAlgorithmHMACSHA1,
				MasterKeyRef: auth.AuthRef("file:" + aoPath),
			}},
		}); err != nil {
			t.Fatalf("PutTcpAoKeychain: %v", err)
		}

		// Group with no auth; member1 inherits, member2 has TCP-AO.
		if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
			Name:            "pg-ao-vs-md5",
			PeerASN:         65610,
			HoldTimeSec:     30,
			KeepaliveSec:    10,
			ConnectRetrySec: 5,
			Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
		}); err != nil {
			t.Fatalf("PutPeerGroup pg-ao-vs-md5: %v", err)
		}
		if err := s.AddPeer(ctx, bgp.PeerConfig{
			Neighbor:  "198.51.100.51",
			PeerGroup: "pg-ao-vs-md5",
		}); err != nil {
			t.Fatalf("AddPeer inheriting member: %v", err)
		}
		if err := s.AddPeer(ctx, bgp.PeerConfig{
			Neighbor:  "198.51.100.52",
			PeerGroup: "pg-ao-vs-md5",
			Auth: auth.PeerAuth{
				Mode:          auth.AuthModeTCPAO,
				TcpAoKeychain: "kc-conflict",
				TcpAoSendID:   1,
			},
		}); err != nil {
			t.Fatalf("AddPeer tcp_ao member: %v", err)
		}

		// Updating pg-ao-vs-md5 to MD5 must fail preflight with ErrPeerGroupInUse
		// and leave BOTH members intact in GoBGP.
		err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
			Name:            "pg-ao-vs-md5",
			PeerASN:         65611,
			HoldTimeSec:     30,
			KeepaliveSec:    10,
			ConnectRetrySec: 5,
			Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
			Auth: auth.PeerAuth{
				Mode:           auth.AuthModeMD5,
				MD5PasswordRef: auth.AuthRef("file:" + md5Path),
			},
		})
		if !errors.Is(err, bgp.ErrPeerGroupInUse) {
			t.Fatalf("PutPeerGroup md5 vs tcp_ao member = %v, want ErrPeerGroupInUse", err)
		}
		st51, err := s.GetPeer(ctx, "198.51.100.51")
		if err != nil || st51.PeerASN != 65610 || st51.AuthMode != auth.AuthModeNone {
			t.Fatalf("member 198.51.100.51 mutated after rejected PutPeerGroup: status=%+v err=%v", st51, err)
		}
		st52, err := s.GetPeer(ctx, "198.51.100.52")
		if err != nil || st52.PeerASN != 65610 || st52.AuthMode != auth.AuthModeTCPAO {
			t.Fatalf("member 198.51.100.52 missing/mutated after rejected PutPeerGroup: status=%+v err=%v", st52, err)
		}

		// Missing TCP-AO keychain on PutPeerGroup must also fail BEFORE mutating members.
		if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
			Name:            "pg-ao-vs-md5",
			PeerASN:         65612,
			HoldTimeSec:     30,
			KeepaliveSec:    10,
			ConnectRetrySec: 5,
			Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
			Auth: auth.PeerAuth{
				Mode:          auth.AuthModeTCPAO,
				TcpAoKeychain: "nonexistent-kc",
				TcpAoSendID:   1,
			},
		}); err == nil {
			t.Fatal("PutPeerGroup with missing TCP-AO keychain unexpectedly succeeded")
		}
		if st51b, err := s.GetPeer(ctx, "198.51.100.51"); err != nil || st51b.PeerASN != 65610 {
			t.Fatalf("member 198.51.100.51 mutated after missing-keychain PutPeerGroup: status=%+v err=%v", st51b, err)
		}

		// Reverse: inheriting-only group switching MD5 -> TCP-AO MUST succeed.
		if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
			Name:            "pg-inherit-switch",
			PeerASN:         65620,
			HoldTimeSec:     30,
			KeepaliveSec:    10,
			ConnectRetrySec: 5,
			Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
			Auth: auth.PeerAuth{
				Mode:           auth.AuthModeMD5,
				MD5PasswordRef: auth.AuthRef("file:" + md5Path),
			},
		}); err != nil {
			t.Fatalf("PutPeerGroup pg-inherit-switch md5: %v", err)
		}
		if err := s.AddPeer(ctx, bgp.PeerConfig{
			Neighbor:  "198.51.100.53",
			PeerGroup: "pg-inherit-switch",
		}); err != nil {
			t.Fatalf("AddPeer 198.51.100.53: %v", err)
		}
		if err := s.PutPeerGroup(ctx, bgp.PeerGroupConfig{
			Name:            "pg-inherit-switch",
			PeerASN:         65620,
			HoldTimeSec:     30,
			KeepaliveSec:    10,
			ConnectRetrySec: 5,
			Families:        []bgp.Family{bgp.FamilyIPv4Unicast},
			Auth: auth.PeerAuth{
				Mode:          auth.AuthModeTCPAO,
				TcpAoKeychain: "kc-conflict",
				TcpAoSendID:   1,
			},
		}); err != nil {
			t.Fatalf("PutPeerGroup pg-inherit-switch md5->tcp_ao for inheriting member failed: %v", err)
		}
		if st53, err := s.GetPeer(ctx, "198.51.100.53"); err != nil || st53.AuthMode != auth.AuthModeTCPAO {
			t.Fatalf("inheriting member 198.51.100.53 after md5->tcp_ao switch: status=%+v err=%v", st53, err)
		}

		// Adding a member with MD5 into a TCP-AO group must fail preflight.
		if err := s.AddPeer(ctx, bgp.PeerConfig{
			Neighbor:  "198.51.100.54",
			PeerGroup: "pg-inherit-switch",
			Auth: auth.PeerAuth{
				Mode:           auth.AuthModeMD5,
				MD5PasswordRef: auth.AuthRef("file:" + md5Path),
			},
		}); err == nil {
			t.Fatal("AddPeer md5 member into tcp_ao group unexpectedly succeeded")
		}
	}
}

func runNetnsCmd(t *testing.T, ns string, name string, args ...string) {
	t.Helper()
	full := append([]string{"netns", "exec", ns, name}, args...)
	out, err := exec.Command("ip", full...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %v failed: %v (%s)", full, err, string(out))
	}
}

func TestPeerAlreadyGone(t *testing.T) {
	s := NewSession(zap.NewNop())
	ctx := t.Context()
	if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "192.0.2.1", ListenPort: -1}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	const address = "2001:0db8::1"
	missing := s.bgpServer().DeletePeer(ctx, &gobgpapi.DeletePeerRequest{Address: address})
	if !peerAlreadyGone(missing, address) || peerAlreadyGone(missing, "2001:db8::2") {
		t.Fatalf("unexpected missing-peer error for %s: %v", address, missing)
	}
	for _, err := range []error{nil, errors.New("can't find a peer configuration for interface eth0"),
		fmt.Errorf("cleanup: %w", missing), errors.New(missing.Error() + "0"), context.Canceled} {
		if peerAlreadyGone(err, address) {
			t.Errorf("ignored %v", err)
		}
	}
}
