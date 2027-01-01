package export

import (
	"net"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func (m fakeMobility) LocalMACClaim(bd uint16, mac net.HardwareAddr) bgp.MACClaim {
	return bgp.MACClaim{Sequence: m.LocalMACSeq(bd, mac)}
}

func (m fakeMobility) AdvanceLocalMACClaim(_ uint16, mac net.HardwareAddr, old bgp.MACClaim, newSeq uint32) bool {
	if seq, held := m[mac.String()]; held && seq == old.Sequence && newSeq > seq {
		m[mac.String()] = newSeq
		return true
	}
	return false
}

func TestAutoESIRestoredSequence(t *testing.T) {
	port := sessionPort(t)
	a := startSessionPE(t, port, 1, true, true)
	b := startSessionPE(t, a.port, 2, false, false)
	a.e.SetMACMobility(fakeMobility{adMAC.String(): 6})
	seqs := fakeMobility{adMAC.String(): 5}
	b.e.SetMACMobility(seqs)
	b.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "B at A", a.s, 1, esiID{})
	a.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "A at B", b.s, 1, adID)
	waitForMACs(t, "B suppressed", a.s, 0, esiID{})
	if err := a.e.ConfigureES(adID, "10.0.0.1:7", netip.MustParseAddr(a.e.nextHop).As16(), false, false); err != nil {
		t.Fatal(err)
	}
	waitForMACs(t, "B restored on the same segment", a.s, 1, esiID{})
	b.e.mu.Lock()
	seq := seqs[adMAC.String()]
	b.e.mu.Unlock()
	if seq != 7 {
		t.Fatalf("exporter retained %d after restoring to 7, remote RIB %v", seq, peerMACs(t, a.s))
	}
	a.e.OnLocalMAC(100, adMAC, false)
	waitForMACs(t, "A gone", b.s, 0, esiID{})
	if err := b.e.ConfigureES(adID, "10.0.0.2:7", netip.MustParseAddr(b.e.nextHop).As16(), false, true); err != nil {
		t.Fatal(err)
	}
	waitForMACs(t, "B replaced after the peer left", a.s, 1, adID)
}

func TestAutoESIInstalledSequence(t *testing.T) {
	a := startSessionPE(t, sessionPort(t), 1, true, true)
	b := startSessionPE(t, a.port, 2, true, false)
	a.e.SetMACMobility(fakeMobility{adMAC.String(): 6})
	seqs := fakeMobility{adMAC.String(): 3}
	b.e.SetMACMobility(seqs)
	a.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "A at B", b.s, 1, adID)
	b.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "B at A", a.s, 1, adID)
	b.e.mu.Lock()
	defer b.e.mu.Unlock()
	if seqs[adMAC.String()] != 6 {
		t.Fatalf("installed shared sequence lost: %v", seqs)
	}
}

// A first learn during fallback has no previous publication. The
// automatic circuit still needs to advance past the peer's sequence.
func TestAutoESIFirstLearnInFallback(t *testing.T) {
	a := startSessionPE(t, sessionPort(t), 1, true, true)
	b := startSessionPE(t, a.port, 2, true, false)
	dup := evpnTestBinding()
	dup.VRFName, dup.RD = "evi101", "10.0.0.2:100"
	if err := b.e.EnableBD(dup, 101, 11); err != nil {
		t.Fatal(err)
	}
	b.e.CircuitChanged(8, 10, 101, adID, true)
	a.e.SetMACMobility(fakeMobility{adMAC.String(): 6})
	seqs := fakeMobility{adMAC.String(): 6}
	b.e.SetMACMobility(seqs)
	a.e.OnLocalMAC(100, adMAC, true)
	waitForMACs(t, "A at B", b.s, 1, adID)
	b.e.OnLocalMAC(100, adMAC, true)
	b.e.mu.Lock()
	seq := seqs[adMAC.String()]
	b.e.mu.Unlock()
	if seq != 7 {
		t.Fatalf("fallback did not advance sequence: %d", seq)
	}
	waitForMACs(t, "fallback at A", a.s, 1, esiID{})
}
