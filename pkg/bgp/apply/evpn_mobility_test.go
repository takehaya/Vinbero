package apply

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// GetFdb lets the applier tell a local entry from a route's (localFdbReader).
func (f *fakeHeadend) GetFdb(bdID uint16, mac net.HardwareAddr) (*bpf.FdbEntry, error) {
	e, ok := f.fdb[fdbKey{bdID, mac.String()}]
	if !ok {
		return nil, errors.New("no such entry")
	}
	cp := *e
	return &cp, nil
}

// learnLocal writes the local entry the bridge or the XDP learner writes.
func learnLocal(fh *fakeHeadend) {
	fh.fdb[fdbKey{100, mobilityMAC}] = &bpf.FdbEntry{Oif: 7, BdId: 100, LastSeen: 1}
}

func hw(t *testing.T) net.HardwareAddr {
	t.Helper()
	mac, err := net.ParseMAC(mobilityMAC)
	if err != nil {
		t.Fatal(err)
	}
	return mac
}

// A host whose RT2 another PE advertised and that then shows up on a local
// port takes the place of the RT2's entry: the claim removes it, so the
// watcher can write the local one, and the local RT2 is to carry the
// sequence number one above the RT2's. The RT2 delivered again does not
// write over the local entry; one with a higher sequence number (the host
// moved on) does, and the local RT2 has no sequence number left.
func TestEVPNLocalMACTakesTheRT2sPlace(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 3))
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("RT2 entry = %+v, want remote", e)
	}
	if !a.ClaimLocalMAC(100, hw(t)) {
		t.Fatal("a MAC seen on a local port did not take the RT2's place")
	}
	if _, ok := fh.fdb[fdbKey{100, mobilityMAC}]; ok {
		t.Fatal("the claim left the RT2's entry in place")
	}
	if got := a.LocalMACSeq(100, hw(t)); got != 4 {
		t.Errorf("local sequence number = %d, want 4", got)
	}
	learnLocal(fh)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 3))
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 4))
	if e := mobilityEntry(t, fh); e.IsRemote != 0 || e.Oif != 7 {
		t.Fatalf("an RT2 without a higher sequence number wrote over the local MAC: %+v", e)
	}
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 5))
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("an RT2 with a higher sequence number did not take the MAC: %+v", e)
	}
	if got := a.LocalMACSeq(100, hw(t)); got != 0 {
		t.Errorf("local sequence number after the move away = %d, want 0", got)
	}
}

// A MAC learned locally before any RT2 for it arrives (a host on a segment
// this PE and the advertising PE both attach, or one that just moved here)
// keeps its local entry against an RT2 with no MAC Mobility sequence number.
// The RT2 stays in the ledger and is installed once the local entry is gone.
func TestEVPNRT2StandsAsideForALocalMAC(t *testing.T) {
	a, fh := evpnApplier(t)
	learnLocal(fh)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0))
	if e := mobilityEntry(t, fh); e.IsRemote != 0 || e.Oif != 7 {
		t.Fatalf("the RT2 wrote over a local MAC: %+v", e)
	}
	a.ReleaseLocalMAC(100, hw(t)) // still local: nothing changes
	if e := mobilityEntry(t, fh); e.IsRemote != 0 {
		t.Fatalf("a release while the MAC is local installed the RT2: %+v", e)
	}
	delete(fh.fdb, fdbKey{100, mobilityMAC})
	a.ReleaseLocalMAC(100, hw(t))
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("the RT2 was not installed once the local entry was gone: %+v", e)
	}
	// It is the applier's entry again: its withdrawal removes it.
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0)})
	if _, ok := fh.fdb[fdbKey{100, mobilityMAC}]; ok {
		t.Error("the withdrawn RT2's entry stayed")
	}
}

// The withdrawal of an RT2 that stood aside for a local MAC leaves the local
// entry alone: it was never the RT2's.
func TestEVPNWithdrawOfAnRT2ThatStoodAsideKeepsTheLocalMAC(t *testing.T) {
	a, fh := evpnApplier(t)
	learnLocal(fh)
	r := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0)
	applyRT2(a, r)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: r})
	if e := mobilityEntry(t, fh); e.IsRemote != 0 || e.Oif != 7 {
		t.Fatalf("the withdrawal touched the local MAC: %+v", e)
	}
}

// A sticky RT2 (RFC 7432 Sec. 15.2) is not taken over by a local port, and
// writes over a local entry.
func TestEVPNStickyRT2KeepsTheMAC(t *testing.T) {
	a, fh := evpnApplier(t)
	r := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0)
	r.Sticky = true
	applyRT2(a, r)
	if a.ClaimLocalMAC(100, hw(t)) {
		t.Fatal("a local port took a sticky MAC")
	}
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("the sticky RT2's entry is gone: %+v", e)
	}

	a, fh = evpnApplier(t)
	learnLocal(fh)
	applyRT2(a, r)
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("a sticky RT2 stood aside for a local MAC: %+v", e)
	}
}

// A claim that cannot remove the RT2's entry leaves the ledger as it was:
// the entry is still the applier's, and nothing is advertised for it.
func TestEVPNClaimKeepsTheEntryWhenTheDeleteFails(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0))
	fh.fdbDelErr = errors.New("boom")
	if a.ClaimLocalMAC(100, hw(t)) {
		t.Fatal("the claim succeeded although the entry could not be removed")
	}
	if got := a.LocalMACSeq(100, hw(t)); got != 0 {
		t.Errorf("local sequence number = %d after a failed claim, want 0", got)
	}
	fh.fdbDelErr = nil
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0)})
	if _, ok := fh.fdb[fdbKey{100, mobilityMAC}]; ok {
		t.Error("the RT2's entry stayed after its withdrawal")
	}
}

// A MAC that keeps moving between a local port and another PE is a
// duplicate after macDupMoves moves within macDupWindow (RFC 7432 Sec.
// 15.1): the RT2 holds it, as before MAC Mobility, and a local port no longer
// takes it, until the local host is gone. Moves further apart than the
// window do not add up.
func TestEVPNDuplicateMACStaysWithTheRT2(t *testing.T) {
	a, fh := evpnApplier(t)
	now := time.Unix(1000, 0)
	a.evpn.mobility.now = func() time.Time { return now }
	seq := uint32(0)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", seq))
	// Each round is two moves: here, then back to the other PE.
	for range (macDupMoves - 1) / 2 {
		if !a.ClaimLocalMAC(100, hw(t)) {
			t.Fatal("a claim before the MAC is a duplicate was refused")
		}
		learnLocal(fh)
		seq = a.LocalMACSeq(100, hw(t)) + 1
		applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", seq))
		now = now.Add(time.Second)
	}
	if a.ClaimLocalMAC(100, hw(t)) {
		t.Fatalf("the claim of move %d within %s was not refused", macDupMoves, macDupWindow)
	}
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("the duplicate MAC left the RT2: %+v", e)
	}
	a.ReleaseLocalMAC(100, hw(t)) // the local host is gone
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", seq))
	now = now.Add(macDupWindow)
	if !a.ClaimLocalMAC(100, hw(t)) {
		t.Error("the MAC is still a duplicate after the local host was gone and the window passed")
	}
}

// An RT2 from a segment this PE attaches is not a move (RFC 7432 Sec. 14.1):
// whatever its sequence number, it does not write over a MAC learned
// locally, and a local port takes the MAC from it without raising the
// sequence number.
func TestEVPNRT2OfALocalSegmentIsNotAMove(t *testing.T) {
	esi := [bpf.ESILen]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	r := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 6)
	r.ESI = esi

	a, fh := evpnApplier(t)
	fh.esis[esi] = &bpf.EsiEntry{LocalAttached: 1}
	learnLocal(fh)
	applyRT2(a, r)
	if e := mobilityEntry(t, fh); e.IsRemote != 0 {
		t.Fatalf("an RT2 of a local segment wrote over the local MAC: %+v", e)
	}

	a, fh = evpnApplier(t)
	fh.esis[esi] = &bpf.EsiEntry{LocalAttached: 1}
	applyRT2(a, r)
	if !a.ClaimLocalMAC(100, hw(t)) {
		t.Fatal("a local port did not take the MAC from an RT2 of a local segment")
	}
	if got := a.LocalMACSeq(100, hw(t)); got != 6 {
		t.Errorf("local sequence number = %d, want the RT2's 6, not raised", got)
	}
}

// When the data plane turns a local MAC remote (the host moved to the PE of
// an RT2 that stood aside for it), no event says so: the reconciliation pass
// installs the RT2. It leaves a MAC alone that is still local, and does not
// end a duplicate, which has no local entry while the RT2 holds it.
func TestEVPNReconciliationInstallsTheRT2OfAMACNoLongerLocal(t *testing.T) {
	a, fh := evpnApplier(t)
	learnLocal(fh)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0))
	a.ReleaseGoneLocalMACs()
	if e := mobilityEntry(t, fh); e.IsRemote != 0 {
		t.Fatalf("the pass installed the RT2 over a MAC that is still local: %+v", e)
	}
	fh.fdb[fdbKey{100, mobilityMAC}] = &bpf.FdbEntry{IsRemote: 1, PeerIndex: 99, BdId: 100, LastSeen: 1} // learned from the core
	a.ReleaseGoneLocalMACs()
	if e := mobilityEntry(t, fh); e.PeerIndex == 99 {
		t.Fatalf("the pass did not install the RT2 that stood aside: %+v", e)
	}

	a, fh = evpnApplier(t)
	a.evpn.mobility.macs[macDPKey{100, mobilityMAC}] = &macMobility{duplicate: true}
	a.evpn.mobility.watch(macDPKey{100, mobilityMAC})
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0))
	a.ReleaseGoneLocalMACs()
	if a.ClaimLocalMAC(100, hw(t)) {
		t.Error("the reconciliation pass ended a duplicate")
	}
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Errorf("the duplicate MAC left the RT2: %+v", e)
	}
}
