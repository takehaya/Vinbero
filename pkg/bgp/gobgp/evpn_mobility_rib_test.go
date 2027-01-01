package gobgp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/takehaya/vinbero/pkg/bgp"
)

const mobilityTestMAC = "02:01:00:00:00:01"

func mobilityTestCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func mobilityTestCount(s *Session) int {
	n := 0
	_ = s.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
		if ev.EVPN != nil && ev.EVPN.MAC == mobilityTestMAC {
			n++
		}
	})
	return n
}

func mobilityTestHub(t *testing.T, a *Session, gr *bgp.GracefulRestart, peers ...int) {
	for _, i := range peers {
		mobilityTestCheck(t, a.AddPeer(t.Context(), bgp.PeerConfig{Neighbor: fmt.Sprintf("127.0.0.%d", i), PeerASN: uint32(65000 + i), Passive: true, PassiveSet: true, Families: []bgp.Family{bgp.FamilyEVPN}, HoldTimeSec: 30, KeepaliveSec: 10, GracefulRestart: gr}))
	}
}

func mobilityTestConnect(t *testing.T, s *Session, i int, port int32, gr *bgp.GracefulRestart) {
	mobilityTestCheck(t, s.AddPeer(t.Context(), bgp.PeerConfig{Neighbor: "127.0.0.1", LocalAddress: fmt.Sprintf("127.0.0.%d", i), RemotePort: uint16(port), PeerASN: 65001, Families: []bgp.Family{bgp.FamilyEVPN}, HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1, GracefulRestart: gr}))
	waitUntil(t, "established", func() bool {
		peers, err := s.Peers(t.Context())
		return err == nil && len(peers) == 1 && peers[0].SessionState == "established"
	})
}

func TestMobilityGR(t *testing.T) {
	a, port := startAutoESISpeaker(t, 1, true)
	b, _ := startAutoESISpeaker(t, 2, false)
	ctx := t.Context()
	gr := &bgp.GracefulRestart{RestartTimeSec: 15, Families: []bgp.Family{bgp.FamilyEVPN}}
	own := autoESITestRoute(1, mobilityTestMAC, "", [10]byte{})
	exp := a.AsEVPNProducer(ProducerExport)
	producer := exp.(*evpnProducerSession)
	key := bgp.EVPNMACKey{RD: own.RD, MAC: own.MAC}
	mobilityTestHub(t, a, gr, 2)
	mobilityTestConnect(t, b, 2, port, gr)
	mobilityTestCheck(t, exp.PushEVPNMac(ctx, own))
	waitUntil(t, "A at B", func() bool { return mobilityTestCount(b) == 1 })
	winner := autoESITestRoute(2, mobilityTestMAC, "", autoESITestID)
	winner.MobilitySeq = 5
	mobilityTestCheck(t, b.AsEVPNProducer(ProducerExport).PushEVPNMac(ctx, winner))
	waitUntil(t, "suppressed", func() bool { _, live := producer.MACPublication(key, own.ESI); return !live })
	mobilityTestCheck(t, b.Stop(context.Background()))
	time.Sleep(400 * time.Millisecond)
	id, _ := producer.MACPublication(key, own.ESI)
	if _, ok, err := producer.RestoreMAC(own, autoESITestID, id); err != nil || ok || mobilityTestCount(a) != 1 {
		t.Fatalf("restored across GR hold, peer=%d error=%v", mobilityTestCount(a), err)
	}
	next, _ := startAutoESISpeaker(t, 2, false)
	mobilityTestCheck(t, next.AsEVPNProducer(ProducerExport).PushEVPNMac(ctx, winner))
	g := *gr
	g.Restarting = true
	mobilityTestConnect(t, next, 2, port, &g)
	time.Sleep(500 * time.Millisecond)
	if _, ok, err := producer.RestoreMAC(own, autoESITestID, id); err != nil || ok || localEVPNMacCount(t, a) != 0 {
		t.Fatal("premature restore on replay")
	}
	mobilityTestCheck(t, next.AsEVPNProducer(ProducerExport).WithdrawEVPNMac(ctx, bgp.EVPNMACKey{MAC: mobilityTestMAC, RD: winner.RD}))
	waitUntil(t, "one restore", func() bool {
		_, ok, err := producer.RestoreMAC(own, autoESITestID, id)
		mobilityTestCheck(t, err)
		return ok && localEVPNMacCount(t, a) == 1
	})
}
func TestMobilityESIType(t *testing.T) {
	a, port := startAutoESISpeaker(t, 1, true)
	b, _ := startAutoESISpeaker(t, 2, false)
	mobilityTestHub(t, a, nil, 2)
	mobilityTestConnect(t, b, 2, port, nil)
	own := autoESITestRoute(1, mobilityTestMAC, "", autoESITestID)
	winner := autoESITestRoute(2, mobilityTestMAC, "", autoESITestID)
	winner.ESI[0] = 3
	winner.MobilitySeq = 5
	mobilityTestCheck(t, a.AsEVPNProducer(ProducerExport).PushEVPNMac(t.Context(), own))
	waitUntil(t, "A at B", func() bool { return mobilityTestCount(b) == 1 })
	mobilityTestCheck(t, b.AsEVPNProducer(ProducerExport).PushEVPNMac(t.Context(), winner))
	waitUntil(t, "winner", func() bool { return localEVPNMacCount(t, a) == 0 && mobilityTestCount(a) == 1 })
	if localEVPNMacCount(t, a) != 0 {
		t.Errorf("local %x retained against seq=5 peer %x", own.ESI, winner.ESI)
	}
	winner.ESI[1]++
	mobilityTestCheck(t, b.AsEVPNProducer(ProducerExport).PushEVPNMac(t.Context(), winner))
	waitUntil(t, "changed ESI value suppresses", func() bool { return localEVPNMacCount(t, a) == 0 })
}

// Apply all 24 withdrawal orders, with all eight boundaries at which a
// pass can run. Two routes block (one IP sibling), two are in other VPNs.
func TestMobilityPermutations(t *testing.T) {
	ctx := t.Context()
	a, port := startAutoESISpeaker(t, 1, true)
	b, _ := startAutoESISpeaker(t, 2, false)
	c, _ := startAutoESISpeaker(t, 3, false)
	mobilityTestHub(t, a, nil, 2, 3)
	mobilityTestConnect(t, b, 2, port, nil)
	mobilityTestConnect(t, c, 3, port, nil)
	exp := a.AsEVPNProducer(ProducerExport).(*evpnProducerSession)
	senders := []bgp.EVPNController{b.AsEVPNProducer(ProducerExport), c.AsEVPNProducer(ProducerExport)}
	type trial struct {
		order          [4]int
		mask, blockers int
		local          bgp.EVPNRoute
		key            bgp.EVPNMACKey
		peer           [4]bgp.EVPNMACKey
		generation     uuid.UUID
	}
	var trials []*trial
	var permute func([4]int, int)
	permute = func(order [4]int, at int) {
		if at < 4 {
			for i := at; i < 4; i++ {
				next := order
				next[at], next[i] = next[i], next[at]
				permute(next, at+1)
			}
			return
		}
		for mask := range 8 {
			mac := fmt.Sprintf("02:02:00:00:00:%02x", len(trials))
			r := autoESITestRoute(1, mac, "", [10]byte{})
			r.RTs = append(r.RTs, r.RTs[0])
			mobilityTestCheck(t, exp.PushEVPNMac(ctx, r))
			key := bgp.EVPNMACKey{MAC: mac, RD: r.RD}
			id, live := exp.MACPublication(key, r.ESI)
			if !live {
				t.Fatal("missing initial publication")
			}
			trials = append(trials, &trial{order: order, mask: mask, blockers: 2, local: r, key: key, generation: id})
		}
	}
	permute([4]int{0, 1, 2, 3}, 0)
	count := func(s *Session) int {
		n := 0
		mobilityTestCheck(t, s.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
			if ev.EVPN != nil && ev.EVPN.Type == bgp.EVPNRouteTypeMACIP {
				n++
			}
		}))
		return n
	}
	waitUntil(t, "all initial routes", func() bool { return count(b) == 192 && count(c) == 192 })
	for _, tc := range trials {
		for i := range 4 {
			ip := ""
			if i%2 == 1 {
				ip = "2001:db8::9"
			}
			r := autoESITestRoute(i+2, tc.key.MAC, ip, autoESITestID)
			r.MobilitySeq = uint32(10 + i)
			if i >= 2 {
				r.RTs = []string{"65000:200"}
			}
			tc.peer[i] = bgp.EVPNMACKey{RD: r.RD, MAC: r.MAC, IPAddr: ip}
			mobilityTestCheck(t, senders[i%2].PushEVPNMac(ctx, r))
		}
	}
	waitUntil(t, "all competing routes", func() bool { return count(a) == 768 && localEVPNMacCount(t, a) == 0 })
	mobilityTestCheck(t, a.ResetPeer(ctx, "127.0.0.2", bgp.ResetSoftIn, ""))
	for step := range 4 {
		for _, tc := range trials {
			i := tc.order[step]
			mobilityTestCheck(t, senders[i%2].WithdrawEVPNMac(ctx, tc.peer[i]))
			if i < 2 {
				tc.blockers--
			}
		}
		waitUntil(t, "withdrawal batch", func() bool { return count(a) == (3-step)*192 })
		for _, tc := range trials {
			if step != 3 && tc.mask&(1<<step) == 0 {
				continue
			}
			id, live := exp.MACPublication(tc.key, tc.local.ESI)
			if id == uuid.Nil {
				t.Fatal("lost generation")
			}
			_, ok, err := exp.RestoreMAC(tc.local, autoESITestID, id)
			mobilityTestCheck(t, err)
			if ok != (tc.blockers == 0 && !live) || live && tc.blockers != 0 {
				t.Fatalf("order %v step %d blockers %d live %t added %t", tc.order, step, tc.blockers, live, ok)
			}
			if _, ok, err := exp.RestoreMAC(tc.local, autoESITestID, tc.generation); ok || err != nil {
				t.Fatal("late or duplicate restore")
			}
		}
	}
	if len(trials) != 192 || localEVPNMacCount(t, a) != 192 {
		t.Fatal("missing survivor")
	}
}

// Both PEs learned before the session came up. A tie leaves the local
// zero-ESI advertisement in place even when the peer has a lower next
// hop. Cover both an absent mobility community and an explicit sequence.
func TestMobilityTieOptionOff(t *testing.T) {
	for _, tt := range []struct {
		name     string
		localHop string
		peerESI  [10]byte
		seq      uint32
	}{
		{"peer segment, lower peer", "2001:db8::2", autoESITestID, 0},
		{"peer segment, higher peer", "2001:db8::0", autoESITestID, 0},
		{"peer segment, explicit tie", "2001:db8::2", autoESITestID, 4},
		{"zero ESIs, no community", "2001:db8::2", [10]byte{}, 0},
		{"zero ESIs, explicit tie", "2001:db8::2", [10]byte{}, 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, port := startAutoESISpeaker(t, 1, true)
			b, _ := startAutoESISpeaker(t, 2, false)
			local := autoESITestRoute(1, mobilityTestMAC, "", [10]byte{})
			local.NextHop, local.MobilitySeq = tt.localHop, tt.seq
			other := autoESITestRoute(2, mobilityTestMAC, "", tt.peerESI)
			other.NextHop, other.MobilitySeq = "2001:db8::1", tt.seq
			other.AutoESIRoutes = false
			exp := a.AsEVPNProducer(ProducerExport).(*evpnProducerSession)
			peer := b.AsEVPNProducer(ProducerOperator)
			mobilityTestCheck(t, exp.PushEVPNMac(t.Context(), local))
			mobilityTestCheck(t, peer.PushEVPNMac(t.Context(), other))
			k := bgp.EVPNMACKey{RD: local.RD, MAC: local.MAC}
			id, ok := exp.MACPublication(k, local.ESI)
			if !ok {
				t.Fatal("no legacy route")
			}
			mobilityTestHub(t, a, nil, 2)
			mobilityTestConnect(t, b, 2, port, nil)
			waitUntil(t, "both advertisements", func() bool { return mobilityTestCount(a) == 1 && mobilityTestCount(b) == 1 })
			for _, speaker := range []*Session{a, b} {
				mobilityTestCheck(t, speaker.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
					if r := ev.EVPN; r != nil && r.MAC == mobilityTestMAC && r.MobilitySeq != tt.seq {
						t.Errorf("received %s sequence %d, want %d", r.RD, r.MobilitySeq, tt.seq)
					}
				}))
			}
			mobilityTestCheck(t, peer.WithdrawEVPNMac(t.Context(), bgp.EVPNMACKey{RD: other.RD, MAC: other.MAC}))
			waitUntil(t, "peer withdrawal", func() bool { return mobilityTestCount(a) == 0 })
			if current, live := exp.MACPublication(k, local.ESI); !live || current != id || mobilityTestCount(b) != 1 {
				t.Fatal("lost ESI-zero route")
			}
		})
	}
}

// PushUnclaimedMAC advertises a host only while no other PE advertises its
// MAC. A refusal leaves nothing behind.
func TestPushUnclaimedMAC(t *testing.T) {
	a, port := startAutoESISpeaker(t, 1, true)
	b, _ := startAutoESISpeaker(t, 2, false)
	mobilityTestHub(t, a, nil, 2)
	mobilityTestConnect(t, b, 2, port, nil)
	exp := a.AsEVPNProducer(ProducerExport).(*evpnProducerSession)
	peer := b.AsEVPNProducer(ProducerExport)
	for _, tc := range []struct{ local, remote [10]byte }{
		{}, {remote: autoESITestID}, {local: autoESITestID},
	} {
		own := autoESITestRoute(1, mobilityTestMAC, "10.0.0.9", tc.local)
		key := bgp.EVPNMACKey{RD: own.RD, MAC: own.MAC, IPAddr: own.IPAddr}
		esi := tc.remote
		other := autoESITestRoute(2, mobilityTestMAC, "", esi)
		otherKey := bgp.EVPNMACKey{RD: other.RD, MAC: other.MAC}
		mobilityTestCheck(t, peer.PushEVPNMac(t.Context(), other))
		waitUntil(t, "the peer's route", func() bool { return mobilityTestCount(a) == 1 })
		if err := exp.PushUnclaimedMAC(own); !errors.Is(err, bgp.ErrMACElsewhere) {
			t.Fatalf("ESI %x: %v", esi, err)
		}
		if id, _ := exp.MACPublication(key, own.ESI); id != uuid.Nil || localEVPNMacCount(t, a) != 0 {
			t.Fatalf("ESI %x: the refused route is claimed as %s", esi, id)
		}
		mobilityTestCheck(t, peer.WithdrawEVPNMac(t.Context(), otherKey))
		waitUntil(t, "the peer's withdrawal", func() bool { return mobilityTestCount(a) == 0 })
		mobilityTestCheck(t, exp.PushUnclaimedMAC(own))
		id, live := exp.MACPublication(key, own.ESI)
		if !live {
			t.Fatalf("ESI %x: not advertised", esi)
		}
		// The exporter lost its ledger on a rebind, but its previous
		// withdrawal failed. The session still owns this exact NLRI.
		rebound := own
		rebound.SRv6SID = "fd00:1:2:10::"
		mobilityTestCheck(t, exp.PushUnclaimedMAC(rebound))
		if current, live := exp.MACPublication(key, own.ESI); !live || current == id {
			t.Fatalf("ESI %x: missing replacement for %s", esi, id)
		}
		waitUntil(t, "the replacement at the peer", func() bool {
			var found bool
			mobilityTestCheck(t, b.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
				if r := ev.EVPN; r != nil && r.MAC == own.MAC && r.SRv6SID == rebound.SRv6SID {
					found = true
				}
			}))
			return found
		})
		waitUntil(t, "the route at the peer", func() bool { return mobilityTestCount(b) == 1 })
		mobilityTestCheck(t, exp.WithdrawEVPNMac(t.Context(), key))
		waitUntil(t, "its withdrawal at the peer", func() bool { return mobilityTestCount(b) == 0 })
	}
	// A surviving neighbour still has its remembered ESI. Restoring
	// it beside another member of that segment is not a move.
	other := autoESITestRoute(2, mobilityTestMAC, "", autoESITestID)
	other.MobilitySeq = 7
	mobilityTestCheck(t, peer.PushEVPNMac(t.Context(), other))
	waitUntil(t, "the same-segment peer", func() bool { return mobilityTestCount(a) == 1 })
	own := autoESITestRoute(1, mobilityTestMAC, "10.0.0.9", autoESITestID)
	mobilityTestCheck(t, exp.PushUnclaimedMAC(own))
	waitUntil(t, "the restored neighbour at the peer", func() bool {
		var found bool
		mobilityTestCheck(t, b.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
			if r := ev.EVPN; r != nil && r.RD == own.RD && r.IPAddr == own.IPAddr {
				found = true
				if r.MobilitySeq != other.MobilitySeq {
					t.Errorf("same segment restored at %d, want %d", r.MobilitySeq, other.MobilitySeq)
				}
			}
		}))
		return found
	})
}

// Sharing the L3 VRF target alone never transfers ownership of a MAC,
// even when the peer advertises it on a segment.
func TestPushUnclaimedMACInOtherDomain(t *testing.T) {
	a, port := startAutoESISpeaker(t, 1, true)
	b, _ := startAutoESISpeaker(t, 2, false)
	mobilityTestHub(t, a, nil, 2)
	mobilityTestConnect(t, b, 2, port, nil)
	exp := a.AsEVPNProducer(ProducerExport).(*evpnProducerSession)
	peer := b.AsEVPNProducer(ProducerExport)
	symmetric := func(r bgp.EVPNRoute, bd int) bgp.EVPNRoute {
		r.RD = fmt.Sprintf("%s:%d", strings.TrimSuffix(r.RD, ":100"), bd)
		r.RTs, r.L3RTs = []string{fmt.Sprintf("65000:%d", bd)}, []string{"65000:900"}
		r.L3SRv6SID, r.RouterMAC = "fd00:9:1:90::", "02:00:00:00:09:01"
		return r
	}
	own := symmetric(autoESITestRoute(1, mobilityTestMAC, "10.0.150.9", [10]byte{}), 150)
	key := bgp.EVPNMACKey{RD: own.RD, MAC: own.MAC, IPAddr: own.IPAddr}
	for _, tc := range []struct {
		name string
		bd   int
		esi  [10]byte
		err  error
	}{
		{"other domain", 200, [10]byte{}, nil},
		{"other domain, on a segment", 200, autoESITestID, nil},
		{"own domain", 150, [10]byte{}, bgp.ErrMACElsewhere},
		{"own domain, on a segment", 150, autoESITestID, bgp.ErrMACElsewhere},
	} {
		other := symmetric(autoESITestRoute(2, mobilityTestMAC, "10.0.200.9", tc.esi), tc.bd)
		mobilityTestCheck(t, peer.PushEVPNMac(t.Context(), other))
		waitUntil(t, "the peer's route", func() bool { return mobilityTestCount(a) == 1 })
		if err := exp.PushUnclaimedMAC(own); !errors.Is(err, tc.err) {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if tc.err == nil {
			second := own
			second.IPAddr = "10.0.150.10"
			mobilityTestCheck(t, exp.PushUnclaimedMAC(second))
			waitUntil(t, "the routes at the peer", func() bool { return mobilityTestCount(b) == 2 })
			if n := localEVPNMacCount(t, b); n != 1 || mobilityTestCount(a) != 1 {
				t.Fatalf("%s: the peer has %d routes of its own", tc.name, n)
			}
			mobilityTestCheck(t, exp.WithdrawEVPNMac(t.Context(), key))
			key := key
			key.IPAddr = second.IPAddr
			mobilityTestCheck(t, exp.WithdrawEVPNMac(t.Context(), key))
			waitUntil(t, "its withdrawal at the peer", func() bool { return mobilityTestCount(b) == 0 })
		}
		if tc.esi != ([10]byte{}) {
			mobilityTestCheck(t, exp.PushEVPNMac(t.Context(), own))
			waitUntil(t, "the plain push at the peer", func() bool { return mobilityTestCount(b) == 1 })
			if tc.bd == 150 {
				waitUntil(t, "a move within the domain", func() bool { return localEVPNMacCount(t, b) == 0 })
			} else if localEVPNMacCount(t, b) != 1 {
				t.Fatal("a plain push displaced the other domain's route")
			}
			mobilityTestCheck(t, exp.WithdrawEVPNMac(t.Context(), key))
		}
		mobilityTestCheck(t, peer.WithdrawEVPNMac(t.Context(), bgp.EVPNMACKey{RD: other.RD, MAC: other.MAC, IPAddr: other.IPAddr}))
		waitUntil(t, "the peer's withdrawal", func() bool { return mobilityTestCount(a) == 0 && mobilityTestCount(b) == 0 })
	}
}

func TestTakeoverSequenceExhausted(t *testing.T) {
	a, port := startAutoESISpeaker(t, 1, true)
	b, _ := startAutoESISpeaker(t, 2, false)
	mobilityTestHub(t, a, nil, 2)
	mobilityTestConnect(t, b, 2, port, nil)
	exp := a.AsEVPNProducer(ProducerExport).(*evpnProducerSession)
	other := autoESITestRoute(2, mobilityTestMAC, "", [10]byte{})
	other.MobilitySeq = ^uint32(0)
	mobilityTestCheck(t, b.PushEVPNMac(t.Context(), other))
	waitUntil(t, "the peer's maximum sequence", func() bool { return mobilityTestCount(a) == 1 })
	for _, ip := range []string{"", "10.0.0.9", "2001:db8::9"} {
		r := autoESITestRoute(1, mobilityTestMAC, ip, [10]byte{})
		r.MobilitySeq = 1
		if seq, err := exp.PushSegmentMAC(r); err == nil || seq != 0 {
			t.Fatalf("exhausted takeover %q: sequence %d, err %v", ip, seq, err)
		}
	}
	if localEVPNMacCount(t, a) != 0 || len(a.producers) != 0 || len(a.advertised) != 0 {
		t.Fatal("exhausted sequence left a path or ownership behind")
	}
}
