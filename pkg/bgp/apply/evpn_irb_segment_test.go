package apply

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
)

func (p *esiSpeaker) LocalFdbSeen(bd uint16, mac net.HardwareAddr, _ uint64) bool {
	f, err := p.GetFdb(bd, mac)
	return err == nil && f.IsRemote == 0
}

// PE1 loses the FDB row of a host that PE2 still has, while PE1's SVI keeps
// its neighbour entry. PE1 must not take the host off the segment: PE2 keeps
// its routes, and once PE1's link is down the third PE forwards to PE2 only.
//
// Here the bridge deletes the row before the link notification arrives.
func TestAutoESIIRBLinkDownAfterFDBRemoval(t *testing.T) {
	testIRBRowLoss(t, "down")
}

// "fdb delete" and "fdb flush" send no event, and the FDB pass runs the
// exporter before the applier takes PE2's route.
func TestAutoESIIRBReconcileBeforeRelease(t *testing.T) {
	testIRBRowLoss(t, "reconcile")
}

// The CE sends the host's frames to PE2 only, so PE1's row ages, and then
// PE1's port flaps.
func TestAutoESIIRBAgeAndFlap(t *testing.T) {
	testIRBRowLoss(t, "age")
}

func testIRBRowLoss(t *testing.T, event string) {
	t.Helper()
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
	for _, p := range []*esiSpeaker{pe1, pe2} {
		p.esis[testESI].RedundancyMode = uint8(v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE)
	}

	for _, pair := range []struct {
		s *gobgp.Session
		a *Applier
	}{{s1, pe1.a}, {s2, pe2.a}, {s3, obsA}} {
		a := pair.a
		stop, err := pair.s.Subscribe(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
			// The demultiplexer drops a node's own routes too.
			if ev.EVPN != nil && !ev.Source.IsLocal() {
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
		pe2.frame(t)
		pe2.exp.OnLocalNeigh(100, hw(t), hostIP, true)
		learnLocal(pe1.fakeHeadend)
		pe1.exp.OnLocalMAC(100, hw(t), true)
		pe1.exp.OnLocalNeigh(100, hw(t), hostIP, true)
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

	// Check the exporter claim synchronously. A later pass can repair
	// the damage before the observer sees a transient ESI-zero update.
	pub := s1.AsEVPNProducer(gobgp.ProducerExport).(interface {
		MACPublication(bgp.EVPNMACKey, [10]byte) (uuid.UUID, bool)
	})
	key := bgp.EVPNMACKey{RD: "10.0.0.1:100", MAC: mobilityMAC, IPAddr: hostIP.String()}
	checkHost := func(want bool) {
		t.Helper()
		id, live := pub.MACPublication(key, testESI)
		zero, _ := pub.MACPublication(key, [10]byte{})
		if zero != uuid.Nil || (id != uuid.Nil) != want || live != want {
			var routes []string
			_ = s1.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
				if r := ev.EVPN; r != nil && r.MAC == mobilityMAC {
					routes = append(routes, fmt.Sprintf("ip=%q esi=%x seq=%d", r.IPAddr, r.ESI, r.MobilitySeq))
				}
			})
			t.Errorf("%s: PE1 segment claim %s (live %t), zero-ESI claim %s, want segment present %t routes=%v", event, id, live, zero, want, routes)
		}
	}
	checkHost(true)
	if err := pe1.DeleteFdb(100, hw(t)); err != nil {
		t.Fatal(err)
	}
	if event == "reconcile" {
		// fdb delete/flush sends no event. The watcher runs the
		// exporter before releasing the applier's local claim.
		pe1.exp.WithdrawGoneMACs()
		checkHost(true)
		locked(pe1.a.ReleaseGoneLocalMACs)
	} else {
		pe1.exp.OnLocalMAC(100, hw(t), false)
		switch event {
		case "age":
			// All recent frames arrived at PE2. PE1's SVI neighbour
			// survives the local FDB timeout and a port flap.
			pe1.exp.OnLocalNeigh(100, hw(t), hostIP, true)
			checkHost(true)
		}
		pe1.exp.CircuitPortChanged(7, false)
		checkHost(false)
		if event == "age" {
			pe1.exp.CircuitPortChanged(7, true)
			checkHost(true)
		}
		locked(func() { pe1.a.ReleaseLocalMAC(100, hw(t)) })
	}
	time.Sleep(5500 * time.Millisecond) // include a full MAC repair interval
	for _, p := range []*esiSpeaker{pe1, pe2} {
		p.exp.WithdrawGoneMACs()
		locked(p.a.ReleaseGoneLocalMACs)
	}
	if !pe2.LocalFdbSeen(100, hw(t), 0) {
		t.Fatal("PE2 lost its local FDB entry")
	}

	// Only PE2 still learns the host, so only its two routes are left.
	wantPE2 := func() {
		t.Helper()
		var routes []string
		healthy := map[string]bool{}
		deadline := time.Now().Add(10 * time.Second)
		for {
			routes, healthy = nil, map[string]bool{}
			if err := s3.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
				if r := ev.EVPN; r != nil && r.MAC == mobilityMAC {
					routes = append(routes, fmt.Sprintf("ip=%q nh=%s esi=%x seq=%d", r.IPAddr, r.NextHop, r.ESI, r.MobilitySeq))
					healthy[r.IPAddr] = healthy[r.IPAddr] || r.NextHop == "2001:db8::2" && r.ESI == testESI
				}
			}); err != nil {
				t.Fatal(err)
			}
			if len(routes) == 2 && healthy[""] && healthy[hostIP.String()] {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("want only PE2's MAC and MAC+IP routes, got %v", routes)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	wantPE2()
	// Where the observer sends the host's frames.
	wantForwarding := func(want ...string) {
		t.Helper()
		var got []string
		deadline := time.Now().Add(10 * time.Second)
		for {
			locked(func() { got = segmentPaths(obsF) })
			if slices.Equal(got, want) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("observer forwards to %v, want %v", got, want)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	if event != "down" {
		// PE1's circuit runs, so its A-D routes keep it as an alias.
		wantForwarding("fd00:1:1:10::", "fd00:2:1:10::")
		pe1.exp.CircuitPortChanged(7, false)
		wantPE2()
	}
	wantForwarding("fd00:2:1:10::")
}

// segmentPaths lists the SIDs that receive frames to the test host, sorted.
func segmentPaths(f *fakeHeadend) []string {
	row := f.fdb[fdbKey{100, mobilityMAC}]
	if row == nil || row.IsRemote == 0 {
		return nil
	}
	peer := f.bdPeers[bdPeerKey{100, row.PeerIndex}]
	if peer == nil {
		return nil
	}
	if peer.GroupId == 0 {
		return []string{netip.AddrFrom16(peer.Segments[0]).String()}
	}
	var out []string
	for _, p := range f.ecmpGroups[peer.GroupId] {
		out = append(out, netip.AddrFrom16(p.Entry.Segments[0]).String())
	}
	slices.Sort(out)
	return out
}
