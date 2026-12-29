package apply

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
)

// A bridge deletion can precede link down while the SVI neighbour survives.
// The third PE must still forward to the other member after reconciliation.
func TestAutoESIIRBLinkDownAfterFDBRemoval(t *testing.T) {
	s1, p1 := segmentSpeaker(t, 1)
	s2, p2 := segmentSpeaker(t, 2)
	s3, _ := segmentSpeaker(t, 3)

	segmentPeer(t, s1, "127.0.0.2", "127.0.0.1", 0)
	segmentPeer(t, s2, "127.0.0.1", "127.0.0.2", p1)
	segmentPeer(t, s1, "127.0.0.3", "127.0.0.1", 0)
	segmentPeer(t, s3, "127.0.0.1", "127.0.0.3", p1)
	segmentPeer(t, s2, "127.0.0.3", "127.0.0.2", 0)
	segmentPeer(t, s3, "127.0.0.2", "127.0.0.3", p2)

	var mu sync.Mutex
	pe1 := newESISpeakerWith(t, 1, true, s1.AsEVPNProducer(gobgp.ProducerExport))
	pe2 := newESISpeakerWith(t, 2, true, s2.AsEVPNProducer(gobgp.ProducerExport))
	obsA, obsF := evpnApplier(t)

	for _, pair := range []struct {
		s *gobgp.Session
		a *Applier
	}{{s1, pe1.a}, {s2, pe2.a}, {s3, obsA}} {
		a := pair.a
		stop, err := pair.s.Subscribe(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
			if ev.EVPN != nil {
				mu.Lock()
				a.Apply(ev)
				mu.Unlock()
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
	}

	pe1.exp.SetBDIRB(100, &export.BDIRBExportConfig{Asymmetric: true})
	pe2.exp.SetBDIRB(100, &export.BDIRBExportConfig{Asymmetric: true})
	t.Cleanup(pe1.exp.StartMACRepair(t.Context()))
	t.Cleanup(pe2.exp.StartMACRepair(t.Context()))

	hostIP := netip.MustParseAddr("10.0.0.1")
	locked := func(fn func()) {
		mu.Lock()
		defer mu.Unlock()
		fn()
	}
	locked(func() {
		pe1.frame(t)
		pe1.exp.OnLocalNeigh(100, hw(t), hostIP, true)
		pe2.frame(t)
		pe2.exp.OnLocalNeigh(100, hw(t), hostIP, true)
	})

	count := func(s *gobgp.Session) int {
		n := 0
		if err := s.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
			if r := ev.EVPN; r != nil && r.MAC == mobilityMAC && r.ESI == testESI {
				n++
			}
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Ensure both PEs have received each other's RT2s before the link
	// fails. The observer can learn them before that session is up.
	deadline := time.Now().Add(15 * time.Second)
	for count(s1) != 2 || count(s2) != 2 || count(s3) != 4 {
		if time.Now().After(deadline) {
			t.Fatalf("RT2s on PE1, PE2 and observer: %d, %d, %d", count(s1), count(s2), count(s3))
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Let the link notification run between the deletion and claim release.
	locked(func() {
		delete(pe1.fdb, fdbKey{100, mobilityMAC})
		pe1.exp.OnLocalMAC(100, hw(t), false)
		pe1.exp.CircuitPortChanged(7, false)
		pe1.a.ReleaseLocalMAC(100, hw(t))
	})

	reconcile := func() {
		pe1.exp.WithdrawGoneMACs()
		pe1.a.ReleaseGoneLocalMACs()
	}
	locked(reconcile)
	// Include one full interval of the five-second repair worker.
	time.Sleep(5500 * time.Millisecond)
	locked(reconcile)

	var routes []string
	healthy := map[string]bool{}
	if err := s3.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
		if r := ev.EVPN; r != nil && r.MAC == mobilityMAC {
			routes = append(routes, fmt.Sprintf("ip=%q nh=%s esi=%x seq=%d", r.IPAddr, r.NextHop, r.ESI, r.MobilitySeq))
			if r.NextHop == "2001:db8::2" && r.ESI == testESI {
				healthy[r.IPAddr] = true
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	if len(routes) != 2 || !healthy[""] || !healthy[hostIP.String()] {
		t.Fatalf("want only PE2's MAC and MAC+IP routes, got %v", routes)
	}
	mu.Lock()
	defer mu.Unlock()
	row := mobilityEntry(t, obsF)
	peer := obsF.bdPeers[bdPeerKey{100, row.PeerIndex}]
	if row.IsRemote == 0 || peer == nil || peer.Segments[0] != netip.MustParseAddr("fd00:2:1:10::").As16() {
		t.Fatalf("observer is not forwarding to PE2: row=%+v peer=%+v", row, peer)
	}
}
