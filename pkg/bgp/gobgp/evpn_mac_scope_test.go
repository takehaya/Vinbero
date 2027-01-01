package gobgp

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestEVPNMACScopeTargets(t *testing.T) {
	l2 := [8]byte{0, 2, 0xfd, 0xe8, 0, 0, 0, 150} // 65000:150
	for _, tc := range []struct {
		name    string
		bd, vrf []string
		want    [][8]byte
	}{
		{"shared target", []string{"65000:150", "65000:150"}, []string{"65000:900", "65000:150"}, [][8]byte{l2}},
		{"L3 only", nil, []string{"65000:900"}, nil},
		{"no targets", nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := irbMobilityRoute(1, 150, [10]byte{}, 0)
			r.RTs, r.L3RTs = tc.bd, tc.vrf
			p, err := encodeEVPNMacPath(r)
			mobilityTestCheck(t, err)
			if p.MACScope == nil || !slices.Equal(p.MACScope.L2RTs, tc.want) {
				t.Fatalf("MAC scope = %v, want L2 targets %v", p.MACScope, tc.want)
			}
		})
	}
}

// A VRRP group can use the same MAC in two VLANs of a tenant.
func irbMobilityRoute(pe, bd int, esi [10]byte, seq uint32) bgp.EVPNRoute {
	r := autoESITestRoute(pe, "00:00:5e:00:01:2a", fmt.Sprintf("10.0.%d.9", bd), esi)
	r.RD = fmt.Sprintf("10.0.0.%d:%d", pe, bd)
	r.RTs = []string{fmt.Sprintf("65000:%d", bd)}
	r.L3RTs = []string{"65000:900"}
	r.L3SRv6SID, r.RouterMAC = "fd00:9:1:90::", "02:00:00:00:09:01"
	r.MobilitySeq = seq
	return r
}

func hasIRBRoute(t *testing.T, s *Session, r bgp.EVPNRoute) bool {
	t.Helper()
	var found bool
	mobilityTestCheck(t, s.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
		got := ev.EVPN
		if got != nil && got.RD == r.RD && got.MAC == r.MAC && got.IPAddr == r.IPAddr {
			found = got.ESI == r.ESI && got.MobilitySeq == r.MobilitySeq &&
				len(got.RTs) == 1+len(r.L3RTs) && slices.Contains(got.RTs, r.RTs[0]) &&
				(len(r.L3RTs) == 0 || slices.Contains(got.RTs, r.L3RTs[0]))
		}
	}))
	return found
}

func TestIRBMACScope(t *testing.T) {
	for _, order := range []string{"segment first", "single-homed first", "move"} {
		t.Run(order, func(t *testing.T) {
			a, port := startAutoESISpeaker(t, 1, true)
			b, _ := startAutoESISpeaker(t, 2, false)
			c, _ := startAutoESISpeaker(t, 3, false)
			mobilityTestHub(t, a, nil, 2, 3)
			mobilityTestConnect(t, b, 2, port, nil)
			mobilityTestConnect(t, c, 3, port, nil)
			pa := a.AsEVPNProducer(ProducerExport).(*evpnProducerSession)
			pb := b.AsEVPNProducer(ProducerExport).(*evpnProducerSession)
			low := irbMobilityRoute(1, 150, [10]byte{}, 0)
			high := irbMobilityRoute(2, 200, autoESITestID, 41)
			key := bgp.EVPNMACKey{RD: high.RD, MAC: high.MAC, IPAddr: high.IPAddr}
			if order == "move" {
				low.MobilitySeq = 7
				low.ESI = autoESITestID
				low.ESI[9]++
				low.AutoESIRoutes = true
			}
			siblings := []bgp.EVPNRoute{low}
			if order == "move" {
				v6, mac := low, low
				v6.IPAddr = "2001:db8:150::9"
				mac.IPAddr, mac.L3RTs, mac.L3SRv6SID, mac.RouterMAC = "", nil, "", ""
				siblings = append(siblings, v6, mac)
			}
			if order != "segment first" {
				for _, r := range siblings {
					mobilityTestCheck(t, pa.PushEVPNMac(t.Context(), r))
					waitUntil(t, "BD 150 at B and C", func() bool { return hasIRBRoute(t, b, r) && hasIRBRoute(t, c, r) })
				}
			}
			n, err := pb.PushSegmentMAC(high)
			mobilityTestCheck(t, err)
			if n != 41 {
				t.Fatalf("BD 200 started at %d", n)
			}
			waitUntil(t, "BD 200 at A and C", func() bool { return hasIRBRoute(t, a, high) && hasIRBRoute(t, c, high) })
			id, live := pb.MACPublication(key, high.ESI)
			if !live {
				t.Fatal("BD 200 missing")
			}
			if order == "segment first" {
				mobilityTestCheck(t, pa.PushUnclaimedMAC(low))
				waitUntil(t, "BD 150 at B and C", func() bool { return hasIRBRoute(t, b, low) && hasIRBRoute(t, c, low) })
				low.MobilitySeq = 5
				mobilityTestCheck(t, pa.PushEVPNMac(t.Context(), low))
				waitUntil(t, "explicit sequence 5", func() bool { return hasIRBRoute(t, c, low) })
				// Simulate suppression without releasing the exporter's claim.
				srv := b.bgpServer()
				b.advMu.Lock()
				err = b.deleteLocalPathLocked(srv, macAdvKey(key))
				b.advMu.Unlock()
				mobilityTestCheck(t, err)
				waitUntil(t, "withdrawn BD 200", func() bool { return !hasIRBRoute(t, c, high) })
				seq, added, err := pb.RestoreMAC(high, high.ESI, id)
				mobilityTestCheck(t, err)
				if !added || seq != 41 {
					t.Fatalf("repair = %d, %v", seq, added)
				}
				if _, again, err := pb.RestoreMAC(high, high.ESI, id); err != nil || again {
					t.Fatalf("repeated repair = %v, %v", again, err)
				}
				waitUntil(t, "repaired BD 200", func() bool { return hasIRBRoute(t, c, high) })
				repaired, ok := pb.MACPublication(key, high.ESI)
				if !ok || repaired == id {
					t.Fatal("repair did not publish a new UUID")
				}
				id = repaired
			}
			if localEVPNMacCount(t, a) != len(siblings) || !hasIRBRoute(t, c, low) {
				t.Fatal("BD 200 displaced BD 150")
			}
			if order == "move" {
				moved := irbMobilityRoute(3, 150, autoESITestID, 0)
				pc := c.AsEVPNProducer(ProducerExport).(*evpnProducerSession)
				seq, err := pc.PushSegmentMAC(moved)
				mobilityTestCheck(t, err)
				if seq != 8 {
					t.Fatalf("BD 150 moved from 7 to %d, want 8", seq)
				}
				moved.MobilitySeq = 8
				waitUntil(t, "only BD 150 moves", func() bool {
					for _, old := range siblings {
						if hasIRBRoute(t, c, old) || hasIRBRoute(t, b, old) {
							return false
						}
					}
					return localEVPNMacCount(t, a) == 0 && hasIRBRoute(t, b, moved)
				})
				movedKey := bgp.EVPNMACKey{RD: moved.RD, MAC: moved.MAC, IPAddr: moved.IPAddr}
				mobilityTestCheck(t, pc.WithdrawEVPNMac(t.Context(), movedKey))
				waitUntil(t, "BD 150 withdrawal", func() bool { return !hasIRBRoute(t, b, moved) })
				seq, err = pc.PushSegmentMAC(moved)
				mobilityTestCheck(t, err)
				if seq != 8 {
					t.Fatalf("replay changed sequence to %d", seq)
				}
				waitUntil(t, "BD 150 replay", func() bool { return hasIRBRoute(t, b, moved) })
			}
			if current, live := pb.MACPublication(key, high.ESI); !live || current != id || !hasIRBRoute(t, c, high) {
				t.Fatal("lost BD 200")
			}
		})
	}
}

// Queue one advertisement at its session's publication lock while the
// other reaches the RIB. The route in BD 200 used to force a separate
// lookup and unguarded add for BD 150.
func TestPushUnclaimedMACOrder(t *testing.T) {
	for _, peerFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("peer first %t", peerFirst), func(t *testing.T) {
			a, port := startAutoESISpeaker(t, 1, true)
			b, _ := startAutoESISpeaker(t, 2, false)
			c, _ := startAutoESISpeaker(t, 3, false)
			mobilityTestHub(t, a, nil, 2, 3)
			mobilityTestConnect(t, b, 2, port, nil)
			mobilityTestConnect(t, c, 3, port, nil)
			other := irbMobilityRoute(3, 200, [10]byte{}, 41)
			mobilityTestCheck(t, c.PushEVPNMac(t.Context(), other))
			waitUntil(t, "shared L3 target", func() bool { return hasIRBRoute(t, a, other) })

			local := irbMobilityRoute(1, 150, [10]byte{}, 0)
			move := irbMobilityRoute(2, 150, autoESITestID, 7)
			key := bgp.EVPNMACKey{RD: local.RD, MAC: local.MAC, IPAddr: local.IPAddr}
			exp := a.AsEVPNProducer(ProducerExport).(*evpnProducerSession)
			push := func() error { return exp.PushUnclaimedMAC(local) }
			peer := func() error { return b.PushEVPNMac(t.Context(), move) }
			held, pending := b, peer
			if peerFirst {
				held, pending = a, push
			}
			done := make(chan error, 1)
			func() {
				held.advMu.Lock()
				defer held.advMu.Unlock()
				started := make(chan struct{})
				go func() {
					close(started)
					done <- pending()
				}()
				<-started
				if peerFirst {
					mobilityTestCheck(t, peer())
					waitUntil(t, "peer installed first", func() bool { return hasIRBRoute(t, a, move) })
					return
				}
				mobilityTestCheck(t, push())
				waitUntil(t, "host installed first", func() bool { return hasIRBRoute(t, b, local) })
			}()
			err := <-done
			if peerFirst {
				if id, _ := exp.MACPublication(key, local.ESI); !errors.Is(err, bgp.ErrMACElsewhere) || id != uuid.Nil {
					t.Fatalf("peer first: push = %v, claim = %s", err, id)
				}
			} else {
				mobilityTestCheck(t, err)
			}
			waitUntil(t, "peer wins only in BD 150", func() bool {
				_, live := exp.MACPublication(key, local.ESI)
				return !live && hasIRBRoute(t, a, move) && !hasIRBRoute(t, b, local) && hasIRBRoute(t, a, other)
			})
		})
	}
}
