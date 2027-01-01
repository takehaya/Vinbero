package export

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
)

// Two PEs on one segment over real GoBGP sessions.
type sessionPE struct {
	s    *gobgp.Session
	e    *EVPNExporter
	port int
}

func sessionPort(t *testing.T) int {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startSessionPE(t *testing.T, port, n int, auto, listen bool) *sessionPE {
	ctx := t.Context()
	pe := &sessionPE{port: port}
	s, port := sessionSpeaker(t, port, n, listen)
	pe.port = port
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	e, _, _ := newADExporter(t)
	e.evpn = s.AsEVPNProducer(gobgp.ProducerExport)
	e.nextHop = fmt.Sprintf("2001:db8::%d", n)
	e.CircuitChanged(7, 10, 100, adID, true)
	if err := e.ConfigureES(adID, fmt.Sprintf("10.0.0.%d:7", n), netip.MustParseAddr(e.nextHop).As16(), false, auto); err != nil {
		t.Fatal(err)
	}
	b := evpnTestBinding()
	b.RD = fmt.Sprintf("10.0.0.%d:100", n)
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPeer(ctx, bgp.PeerConfig{Neighbor: "127.0.0.1", LocalAddress: "127.0.0.1", RemotePort: uint16(port), Passive: listen, PeerASN: uint32(65003 - n), Families: []bgp.Family{bgp.FamilyEVPN}, HoldTimeSec: 90, KeepaliveSec: 30}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.startMACRepair(ctx, 30*time.Millisecond))
	pe.s, pe.e = s, e
	return pe
}

// remote RT2s for adMAC that s holds, as "RD ip esi seq".
func peerMACs(t *testing.T, s *gobgp.Session) []string {
	var out []string
	if err := s.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
		if r := ev.EVPN; r != nil && r.MAC == adMAC.String() {
			out = append(out, fmt.Sprintf("%s ip=%q esi=%x seq=%d", r.RD, r.IPAddr, r.ESI, r.MobilitySeq))
		}
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func waitForMACs(t *testing.T, what string, s *gobgp.Session, want int, id esiID) {
	t.Helper()
	until := time.Now().Add(15 * time.Second)
	for {
		count := 0
		if err := s.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
			if r := ev.EVPN; r != nil && r.MAC == adMAC.String() && r.ESI == id {
				count++
			}
		}); err != nil {
			t.Fatal(err)
		}
		if count == want {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("%s: got %d remote RT2s, want %d for ESI %x; table %v", what, count, want, id, peerMACs(t, s))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Both PEs have the option. A second bridge domain with the RD of the first
// is put on the segment at A: A cannot build its RT1 set, withdraws its RT1s
// and falls back to ESI zero. Then the
// second domain's circuit is removed and A's RT1s come back.
func TestAutoESIRT1FailureBothOn(t *testing.T) {
	port := sessionPort(t)
	a := startSessionPE(t, port, 1, true, true)
	b := startSessionPE(t, a.port, 2, true, false)
	a.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "A's RT2 at B", b.s, 1, adID)
	b.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "B's RT2 at A", a.s, 1, adID)
	dup := evpnTestBinding()
	dup.VRFName, dup.RD = "evi101", "10.0.0.1:100"
	if err := a.e.EnableBD(dup, 101, 11); err != nil {
		t.Fatal(err)
	}
	a.e.CircuitChanged(8, 10, 101, adID, true)
	waitForMACs(t, "fallback at B", b.s, 1, esiID{})
	waitForMACs(t, "B suppressed", a.s, 0, adID)
	if a.e.AutoESIError(adID) == "" {
		t.Fatal("missing duplicate RD error")
	}
	a.e.CircuitChanged(8, 10, 0, esiID{}, false)
	waitForMACs(t, "A recovered", b.s, 1, adID)
	waitForMACs(t, "B recovered without waiting for a withdrawal", a.s, 1, adID)
}

func TestAutoESIMixedSessions(t *testing.T) {
	port := sessionPort(t)
	a := startSessionPE(t, port, 1, false, true)
	b := startSessionPE(t, a.port, 2, true, false)
	b.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "B advertised", a.s, 1, adID)
	a.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "A advertised", b.s, 1, esiID{})
	waitForMACs(t, "B suppressed", a.s, 0, adID)
	op := a.s.AsEVPNProducer(gobgp.ProducerOperator)
	extra := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeMACIP, RD: "10.0.0.1:101", MAC: adMAC.String(), RTs: []string{"65000:100"}, NextHop: "2001:db8::1", SRv6SID: "fd00:1:1:10::", MobilitySeq: 1}
	if err := op.PushEVPNMac(t.Context(), extra); err != nil {
		t.Fatal(err)
	}
	waitForMACs(t, "another path", b.s, 2, esiID{})
	// Dropping the later path must leave the original suppressor in
	// effect, even though it arrived before the local withdrawal.
	if err := op.WithdrawEVPNMac(t.Context(), bgp.EVPNMACKey{RD: extra.RD, MAC: extra.MAC}); err != nil {
		t.Fatal(err)
	}
	waitForMACs(t, "original path remains", b.s, 1, esiID{})
	b.e.repairMACs(t.Context())
	if b.live() {
		t.Fatal("restored with a blocker")
	}
	if err := op.PushEVPNMac(t.Context(), extra); err != nil {
		t.Fatal(err)
	}
	waitForMACs(t, "both paths again", b.s, 2, esiID{})
	a.e.CircuitChanged(7, 10, 100, adID, false)
	a.e.OnLocalMAC(100, adMAC, false)
	waitForMACs(t, "one path remains", b.s, 1, esiID{})
	b.e.repairMACs(t.Context())
	if b.live() {
		t.Fatal("restored with a blocker")
	}
	if err := op.WithdrawEVPNMac(t.Context(), bgp.EVPNMACKey{RD: extra.RD, MAC: extra.MAC}); err != nil {
		t.Fatal(err)
	}
	waitForMACs(t, "B restored", a.s, 1, adID)
}

func TestAutoESIRollingOptIn(t *testing.T) {
	port := sessionPort(t)
	a := startSessionPE(t, port, 1, false, true)
	b := startSessionPE(t, a.port, 2, true, false)
	b.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "B advertised", a.s, 1, adID)
	a.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "A advertised", b.s, 1, esiID{})
	waitForMACs(t, "B suppressed", a.s, 0, adID)
	if err := a.e.ConfigureES(adID, "10.0.0.1:7", netip.MustParseAddr(a.e.nextHop).As16(), false, true); err != nil {
		t.Fatal(err)
	}
	waitForMACs(t, "A opted in", b.s, 1, adID)
	waitForMACs(t, "B restored", a.s, 1, adID)
}

// Both PEs already hold the host before B enables automatic routes.
func TestAutoESIOneSidedOptIn(t *testing.T) {
	port := sessionPort(t)
	a := startSessionPE(t, port, 1, false, true)
	b := startSessionPE(t, a.port, 2, false, false)
	a.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "A at B", b.s, 1, esiID{})
	b.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "B at A", a.s, 1, esiID{})
	if err := b.e.ConfigureES(adID, "10.0.0.2:7", netip.MustParseAddr(b.e.nextHop).As16(), false, true); err != nil {
		t.Fatal(err)
	}
	waitForMACs(t, "B opted in", a.s, 1, adID)
	waitForMACs(t, "A suppressed", b.s, 0, esiID{})
	b.e.CircuitPortChanged(7, false)
	b.e.OnLocalMAC(100, adMAC, false)
	waitForMACs(t, "B withdrew", a.s, 0, adID)
	waitForMACs(t, "A restored", b.s, 1, esiID{})
}

type takeoverSeq struct{}

func (takeoverSeq) LocalMACSeq(uint16, net.HardwareAddr) uint32 { return 1 }

func TestAutoESISessionDown(t *testing.T) {
	port := sessionPort(t)
	a := startSessionPE(t, port, 1, true, true)
	b := startSessionPE(t, a.port, 2, false, false)
	a.e.SetMACMobility(takeoverSeq{})
	b.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "B at A", a.s, 1, esiID{})
	a.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "A at B", b.s, 1, adID)
	waitForMACs(t, "B suppressed", a.s, 0, esiID{})
	if err := a.s.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for !b.live() {
		if time.Now().After(deadline) {
			t.Fatal("no local UUID after session loss")
		}
		time.Sleep(time.Millisecond * 20)
	}
}

func TestAutoESIHostsBothFamilies(t *testing.T) {
	port := sessionPort(t)
	a := startSessionPE(t, port, 1, true, true)
	b := startSessionPE(t, a.port, 2, false, false)
	a.e.SetMACMobility(takeoverSeq{})
	b.e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	b.e.OnLocalMAC(100, adMAC, true)
	b.e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("10.0.0.9"), true)
	b.e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("2001:db8:9::9"), true)
	waitForMACs(t, "B's three routes", a.s, 3, esiID{})
	a.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "A at B", b.s, 1, adID)
	waitForMACs(t, "B suppressed", a.s, 0, esiID{})
	a.e.CircuitPortChanged(7, false)
	waitForMACs(t, "B's MAC and both host routes restored", a.s, 3, esiID{})
}

func TestAutoESIPeriodicPassRestores(t *testing.T) {
	port := sessionPort(t)
	ctx := t.Context()
	a := startSessionPE(t, port, 1, true, true)
	a.e.SetMACMobility(takeoverSeq{})

	bSess := gobgp.NewSession(zap.NewNop())
	if err := bSess.Start(ctx, bgp.GlobalConfig{LocalASN: 65002, RouterID: "10.0.0.2", ListenPort: -1}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bSess.Stop(context.Background()) })
	bExp, _, _ := newADExporter(t)
	bExp.evpn = bSess.AsEVPNProducer(gobgp.ProducerExport)
	bExp.nextHop = "2001:db8::2"
	bExp.CircuitChanged(7, 10, 100, adID, true)
	if err := bExp.ConfigureES(adID, "10.0.0.2:7", netip.MustParseAddr(bExp.nextHop).As16(), false, false); err != nil {
		t.Fatal(err)
	}
	bind := evpnTestBinding()
	bind.RD = "10.0.0.2:100"
	if err := bExp.EnableBD(bind, 100, 10); err != nil {
		t.Fatal(err)
	}
	if err := bSess.AddPeer(ctx, bgp.PeerConfig{
		Neighbor: "127.0.0.1", LocalAddress: "127.0.0.1", RemotePort: uint16(a.port),
		PeerASN: 65001, Families: []bgp.Family{bgp.FamilyEVPN}, HoldTimeSec: 90, KeepaliveSec: 30,
	}); err != nil {
		t.Fatal(err)
	}

	bExp.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "B at A", a.s, 1, esiID{})
	a.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "A at B", bSess, 1, adID)
	waitForMACs(t, "B suppressed", a.s, 0, esiID{})

	a.e.CircuitPortChanged(7, false)
	waitForMACs(t, "A withdrew", bSess, 0, adID)
	waitForMACs(t, "B still suppressed before periodic pass", a.s, 0, esiID{})

	bExp.repairMACs(ctx)
	waitForMACs(t, "B restored by periodic pass", a.s, 1, esiID{})
}

func TestAutoESISameRDSuppression(t *testing.T) {
	port := sessionPort(t)
	ctx := t.Context()
	startSharedRD := func(n int, auto, listen bool) *sessionPE {
		pe := &sessionPE{port: port}
		s, p := sessionSpeaker(t, port, n, listen)
		port = p
		t.Cleanup(func() { _ = s.Stop(context.Background()) })
		e, _, _ := newADExporter(t)
		e.evpn = s.AsEVPNProducer(gobgp.ProducerExport)
		e.nextHop = fmt.Sprintf("2001:db8::%d", n)
		e.CircuitChanged(7, 10, 100, adID, true)
		if err := e.ConfigureES(adID, fmt.Sprintf("10.0.0.%d:7", n), netip.MustParseAddr(e.nextHop).As16(), false, auto); err != nil {
			t.Fatal(err)
		}
		b := evpnTestBinding()
		b.RD = "65000:100"
		if err := e.EnableBD(b, 100, 10); err != nil {
			t.Fatal(err)
		}
		if err := s.AddPeer(ctx, bgp.PeerConfig{
			Neighbor: "127.0.0.1", LocalAddress: "127.0.0.1", RemotePort: uint16(port),
			Passive: listen, PeerASN: uint32(65003 - n), Families: []bgp.Family{bgp.FamilyEVPN},
			HoldTimeSec: 90, KeepaliveSec: 30,
		}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(e.startMACRepair(ctx, 30*time.Millisecond))
		pe.s, pe.e = s, e
		return pe
	}
	a := startSharedRD(1, false, true)
	b := startSharedRD(2, true, false)
	b.e.SetMACMobility(takeoverSeq{})

	a.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "A at B with shared RD", b.s, 1, esiID{})
	b.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "B at A with shared RD", a.s, 1, adID)
	waitForMACs(t, "A suppressed on shared RD", b.s, 0, esiID{})

	b.e.CircuitPortChanged(7, false)
	waitForMACs(t, "B withdrew shared RD route", a.s, 0, adID)
	waitForMACs(t, "A restored on shared RD", b.s, 1, esiID{})
}

func (p *sessionPE) live() bool {
	p.e.mu.Lock()
	defer p.e.mu.Unlock()
	st := p.e.bds[100]
	key := bgp.EVPNMACKey{RD: st.binding.RD, MAC: adMAC.String()}
	_, live := p.e.evpn.(macRepairer).MACPublication(key, st.advertised[key].esi)
	return live
}

func sessionSpeaker(t *testing.T, port, n int, listen bool) (*gobgp.Session, int) {
	t.Helper()
	for range 8 {
		s := gobgp.NewSession(zap.NewNop())
		lp := int32(-1)
		if listen {
			lp = int32(port)
		}
		err := s.Start(t.Context(), bgp.GlobalConfig{LocalASN: uint32(65000 + n), RouterID: fmt.Sprintf("10.0.0.%d", n), ListenPort: lp})
		if err == nil {
			return s, port
		}
		if !listen || !strings.Contains(err.Error(), "address already in use") {
			t.Fatal(err)
		}
		port = sessionPort(t)
	}
	t.Fatal("could not bind test BGP speaker")
	return nil, 0
}

func (*fdbEntrySidOps) GetFdbOwner(uint16, net.HardwareAddr) (bpf.OwnerTag, bool, error) {
	return "", false, nil
}
func (*fdbEntrySidOps) GetEsi(esiID) (*bpf.EsiEntry, error) {
	return &bpf.EsiEntry{LocalAttached: 1, RedundancyMode: uint8(v1.EsiRedundancyMode_ESI_REDUNDANCY_MODE_ALL_ACTIVE)}, nil
}

// A failed withdrawal on rebind can leave a neighbour in the BGP
// session after its domain's old exporter ledger is gone.
func TestUnclaimedHostRecoversSessionRoute(t *testing.T) {
	h := newADHost(t, true)
	delete(h.entries, adMAC.String())
	s, _ := sessionSpeaker(t, 0, 1, false)
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	h.evpn = s.AsEVPNProducer(gobgp.ProducerExport)
	h.nextHop = "2001:db8::1"
	st := h.bds[100]
	check := func(want bool) {
		t.Helper()
		_, recorded := st.advertisedHosts[h.kv]
		_, live := h.evpn.(macRepairer).MACPublication(h.kv, esiID{})
		if recorded != want || live != want || st.unsettled[h.kv.MAC] {
			t.Fatalf("recorded %t, live %t, pending %v, want %t", recorded, live, st.unsettled, want)
		}
	}
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	check(true)
	delete(st.advertisedHosts, h.kv)
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	check(true)
	h.OnLocalNeigh(100, adMAC, h.ip, false)
	check(false)
}

// Two domains can address the same local path. Only a route that neither
// domain tracks can be left over from a failed withdrawal on rebind.
func TestUnclaimedHostPreservesSharedRD(t *testing.T) {
	h := newADHost(t, true)
	s, _ := sessionSpeaker(t, 0, 1, false)
	t.Cleanup(func() { _ = s.Stop(context.Background()) })
	h.evpn = s.AsEVPNProducer(gobgp.ProducerExport)
	h.nextHop = "2001:db8::1"
	other := evpnTestBinding()
	other.VRFName, other.VRFID, other.RD = "evi200", 4, "65000:0100"
	if err := h.EnableBD(other, 200, 20); err != nil {
		t.Fatal(err)
	}
	h.SetBDIRB(200, &BDIRBExportConfig{Asymmetric: true})
	h.row.Oif, h.row.PeerIndex = 6, 0
	h.OnLocalNeigh(100, adMAC, h.ip, true)
	speaker := h.evpn.(macRepairer)
	id, live := speaker.MACPublication(h.kv, esiID{})
	if !live {
		t.Fatal("missing first publication")
	}
	delete(h.entries, adMAC.String())
	h.OnLocalNeigh(200, adMAC, h.ip, true)
	if next, live := speaker.MACPublication(h.kv, esiID{}); !live || next != id || len(h.bds[200].advertisedHosts) != 0 {
		t.Fatalf("second domain displaced %s with %s, live %t", id, next, live)
	}
	h.OnLocalNeigh(100, adMAC, h.ip, false)
	h.WithdrawGoneMACs()
	if len(h.bds[200].advertisedHosts) != 1 {
		t.Fatal("second domain never retried the released key")
	}
}
