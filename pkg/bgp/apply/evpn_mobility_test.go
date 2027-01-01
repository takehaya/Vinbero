package apply

import (
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// GetFdb lets the applier tell a local entry from a route's (localFdbReader).
func (f *fakeHeadend) GetFdb(bdID uint16, mac net.HardwareAddr) (*bpf.FdbEntry, error) {
	f.fdbMu.Lock()
	defer f.fdbMu.Unlock()
	e, ok := f.fdb[fdbKey{bdID, mac.String()}]
	if !ok {
		return nil, errors.New("no such entry")
	}
	cp := *e
	return &cp, nil
}

// learnLocal writes the local entry the bridge or the XDP learner writes.
func learnLocal(fh *fakeHeadend) {
	fh.fdbMu.Lock()
	defer fh.fdbMu.Unlock()
	fh.fdb[fdbKey{100, mobilityMAC}] = &bpf.FdbEntry{Oif: 7, BdId: 100, LastSeen: 1}
}

// claim is the FDB watcher's claim of mobilityMAC: the learn it hands over
// writes the local entry.
func claim(t *testing.T, a *Applier, fh *fakeHeadend) bool {
	t.Helper()
	return a.ClaimLocalMAC(100, hw(t), func() bool {
		learnLocal(fh)
		return true
	})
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
// port takes the place of the RT2's entry: the claim removes it and has the
// watcher write the local one while the applier is locked, so no RT2 write
// comes in between, and the local RT2 is to carry the sequence number one
// above the RT2's. The RT2 delivered again does not
// write over the local entry; one with a higher sequence number (the host
// moved on) does, and the local RT2 has no sequence number left.
func TestEVPNLocalMACTakesTheRT2sPlace(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 3))
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("RT2 entry = %+v, want remote", e)
	}
	claimed := a.ClaimLocalMAC(100, hw(t), func() bool {
		if _, ok := fh.fdb[fdbKey{100, mobilityMAC}]; ok {
			t.Error("the claim left the RT2's entry in place")
		}
		if a.evpnMu.TryLock() {
			a.evpnMu.Unlock()
			t.Error("the local entry is written while the applier is not locked")
		}
		learnLocal(fh)
		return true
	})
	if !claimed {
		t.Fatal("a MAC seen on a local port did not take the RT2's place")
	}
	if e := mobilityEntry(t, fh); e.IsRemote != 0 || e.Oif != 7 {
		t.Fatalf("entry after the claim = %+v, want the local one", e)
	}
	if got := a.LocalMACSeq(100, hw(t)); got != 4 {
		t.Errorf("local sequence number = %d, want 4", got)
	}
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
	if claim(t, a, fh) {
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
	if claim(t, a, fh) {
		t.Fatal("the claim succeeded although the entry could not be removed")
	}
	if got := a.LocalMACSeq(100, hw(t)); got != 0 {
		t.Errorf("local sequence number = %d after a failed claim, want 0", got)
	}
	if m := a.evpn.mobility.macs[macDPKey{100, mobilityMAC}]; m != nil && len(m.moves) != 0 {
		t.Errorf("a failed claim counted a move: %+v", m)
	}
	fh.fdbDelErr = nil
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0)})
	if _, ok := fh.fdb[fdbKey{100, mobilityMAC}]; ok {
		t.Error("the RT2's entry stayed after its withdrawal")
	}
}

// A claim whose local entry cannot be written puts the RT2's entry back,
// still the applier's, and counts no move.
func TestEVPNClaimPutsTheRT2BackWhenTheLearnFails(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 3))
	if a.ClaimLocalMAC(100, hw(t), func() bool { return false }) {
		t.Fatal("the claim succeeded although the local entry was not written")
	}
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("entry after the failed claim = %+v, want the RT2's back", e)
	}
	if got := a.LocalMACSeq(100, hw(t)); got != 0 {
		t.Errorf("local sequence number = %d after a failed claim, want 0", got)
	}
	if m := a.evpn.mobility.macs[macDPKey{100, mobilityMAC}]; m != nil {
		t.Errorf("a failed claim left mobility state: %+v", m)
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 3)})
	if _, ok := fh.fdb[fdbKey{100, mobilityMAC}]; ok {
		t.Error("the RT2's entry stayed after its withdrawal")
	}
}

// An RT2 that wins over a local MAC but cannot write its entry leaves the
// local MAC as it was: its sequence number stays, and no move is counted
// until the write succeeds.
func TestEVPNFailedRT2WriteOverALocalMACCountsNoMove(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 3))
	if !claim(t, a, fh) {
		t.Fatal("claim refused")
	}
	fh.fdbErr = errors.New("boom")
	for range macDupMoves {
		applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 5))
	}
	if e := mobilityEntry(t, fh); e.IsRemote != 0 {
		t.Fatalf("entry = %+v, want the local one while the write fails", e)
	}
	if got := a.LocalMACSeq(100, hw(t)); got != 4 {
		t.Errorf("local sequence number = %d after failed writes, want 4", got)
	}
	m := a.evpn.mobility.macs[macDPKey{100, mobilityMAC}]
	if m == nil || len(m.moves) != 1 || m.duplicate {
		t.Fatalf("mobility state after failed writes = %+v, want the one move here", m)
	}
	fh.fdbErr = nil
	applyRT2(a, mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 6))
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("entry = %+v, want the RT2's once the write succeeds", e)
	}
	if len(m.moves) != 2 {
		t.Errorf("moves = %d, want 2", len(m.moves))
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
		if !claim(t, a, fh) {
			t.Fatal("a claim before the MAC is a duplicate was refused")
		}
		seq = a.LocalMACSeq(100, hw(t)) + 1
		applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", seq))
		now = now.Add(time.Second)
	}
	if claim(t, a, fh) {
		t.Fatalf("the claim of move %d within %s was not refused", macDupMoves, macDupWindow)
	}
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Fatalf("the duplicate MAC left the RT2: %+v", e)
	}
	a.ReleaseLocalMAC(100, hw(t)) // the local host is gone
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", seq))
	now = now.Add(macDupWindow)
	if !claim(t, a, fh) {
		t.Error("the MAC is still a duplicate after the local host was gone and the window passed")
	}
}

// An RT2 from a segment this PE attaches is not a move (RFC 7432 Sec. 14.1):
// whatever its sequence number, it does not write over a MAC learned
// locally, and a local port takes the MAC from it without counting a move.
// The sequence number is still raised: GoBGP refuses a local RT2 whose number
// is not above the received one's.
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
	if !claim(t, a, fh) {
		t.Fatal("a local port did not take the MAC from an RT2 of a local segment")
	}
	if got := a.LocalMACSeq(100, hw(t)); got != 7 {
		t.Errorf("local sequence number = %d, want 7", got)
	}
	if m := a.evpn.mobility.macs[macDPKey{100, mobilityMAC}]; m == nil || len(m.moves) != 0 {
		t.Errorf("the takeover from a local segment counted a move: %+v", m)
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
	if claim(t, a, fh) {
		t.Error("the reconciliation pass ended a duplicate")
	}
	if e := mobilityEntry(t, fh); e.IsRemote != 1 {
		t.Errorf("the duplicate MAC left the RT2: %+v", e)
	}
}

// An RT2 that comes again with another SID replaces its own contribution:
// the MAC still has an RT2 throughout, so a duplicate stays one.
func TestEVPNReplacedRT2KeepsADuplicate(t *testing.T) {
	a, fh := evpnApplier(t)
	now := time.Unix(1000, 0)
	a.evpn.mobility.now = func() time.Time { return now }
	a.evpn.mobility.macs[macDPKey{100, mobilityMAC}] = &macMobility{duplicate: true}
	a.evpn.mobility.watch(macDPKey{100, mobilityMAC})
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0))
	now = now.Add(macDupWindow)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d3::", "2001:db8::2", 0))
	if claim(t, a, fh) {
		t.Error("replacing the RT2 ended a duplicate")
	}
}

// The underlying fake does not persist owners or set the static bit.
// Mirror CreateFdbOwned so a report can be checked against both maps.
type heldRT2Maps struct {
	*fakeHeadend
	owner bpf.OwnerTag
}

func (m *heldRT2Maps) GetFdbOwner(uint16, net.HardwareAddr) (bpf.OwnerTag, bool, error) {
	return m.owner, m.owner != "", nil
}

func (m *heldRT2Maps) CreateFdbOwned(bd uint16, mac net.HardwareAddr, e *bpf.FdbEntry, owner bpf.OwnerTag) error {
	m.owner = owner
	copy := *e
	copy.IsStatic = 1
	return m.CreateFdb(bd, mac, &copy)
}

func TestEVPNClaimHeldMAC(t *testing.T) {
	for _, name := range []string{"no holder", "no owner", "RPC", "plugin", "other AS", "dynamic", "local", "gone", "different peer", "sticky path", "overflow", "duplicate", "learn failure", "local segment", "automatic segment", "ordinary"} {
		t.Run(name, func(t *testing.T) {
			a, fh := evpnApplier(t)
			maps := &heldRT2Maps{fakeHeadend: fh}
			a.fdbBd = maps
			mk := macDPKey{100, mobilityMAC}
			r := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 9)
			if name == "overflow" {
				r.MobilitySeq = ^uint32(0)
			}
			if name == "local segment" || name == "automatic segment" {
				r.ESI[1] = 1
				fh.esis[r.ESI] = &bpf.EsiEntry{LocalAttached: 1}
				fh.esis[r.ESI].SetAutoESIRoutes(name == "automatic segment")
			}
			applyRT2(a, r)
			if name == "sticky path" {
				other := mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 1)
				other.Sticky = true
				applyRT2(a, other)
			}
			entry := mobilityEntry(t, fh)
			peer := entry.PeerIndex
			switch name {
			case "no holder":
				delete(a.evpn.fdbFrom, mk)
			case "no owner":
				maps.owner = ""
			case "RPC":
				maps.owner = bpf.OwnerRPC
			case "plugin":
				maps.owner = bpf.OwnerPluginBundle("test")
			case "other AS":
				maps.owner = bpf.OwnerBGPEVPN(a.localASN + 1)
			case "dynamic":
				entry.IsStatic = 0
			case "local":
				entry.IsRemote = 0
			case "gone":
				delete(fh.fdb, fdbKey{100, mobilityMAC})
			case "different peer":
				peer++
			case "duplicate":
				for range macDupMoves - 1 {
					a.evpn.mobility.moved(mk, a.evpn.mobility.get(mk))
				}
			}
			before, owner := *entry, maps.owner
			called := false
			success := name == "ordinary" || name == "local segment" || name == "automatic segment"
			// A fifth move must reach the real claim to be counted.
			// The preview itself must not count it or consume the RT2.
			wantPreview := success || name == "duplicate" || name == "learn failure"
			if got := a.MayClaimHeldMAC(100, hw(t), peer); got != wantPreview {
				t.Fatalf("MayClaimHeldMAC = %t, want %t", got, wantPreview)
			}
			claim := func() bool {
				return a.ClaimHeldMAC(100, hw(t), peer, func() bool {
					called = true
					if a.evpnMu.TryLock() {
						a.evpnMu.Unlock()
						t.Fatal("claim outside evpnMu")
					}
					if name == "learn failure" {
						return false
					}
					learnLocal(fh)
					return true
				})
			}
			if claim() != success || called != (success || name == "learn failure") {
				t.Fatalf("unexpected claim, called learn=%t", called)
			}
			if success {
				want := uint32(10)
				if name == "automatic segment" {
					want = 9
				}
				if a.LocalMACSeq(100, hw(t)) != want || a.MayClaimHeldMAC(100, hw(t), peer) || claim() {
					t.Fatal("wrong sequence or repeated claim")
				}
				if name != "ordinary" && len(a.evpn.mobility.macs[mk].moves) > 0 {
					t.Fatal("local segment counted as a move")
				}
				return
			}
			if name == "duplicate" && (a.MayClaimHeldMAC(100, hw(t), peer) || claim() || len(a.evpn.mobility.macs[mk].moves) != macDupMoves) {
				t.Fatal("duplicate counted twice")
			}
			if name == "gone" {
				if len(fh.fdb) != 0 {
					t.Fatal("revived deleted entry")
				}
			} else if got := mobilityEntry(t, fh); *got != before || maps.owner != owner {
				t.Fatalf("changed entry or owner: %+v %s", got, maps.owner)
			}
			if a.LocalMACSeq(100, hw(t)) != 0 {
				t.Fatal("refusal published a local sequence")
			}
		})
	}
}

func TestEVPNRestoredMACSequence(t *testing.T) {
	a, fh := evpnApplier(t)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 4))
	if !claim(t, a, fh) {
		t.Fatal("initial takeover failed")
	}
	a.RecordRestoredMACSeq(100, hw(t), 5, 7)
	a.RecordRestoredMACSeq(100, hw(t), 5, 10)
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 6))
	if a.LocalMACSeq(100, hw(t)) != 7 || mobilityEntry(t, fh).IsRemote != 0 {
		t.Fatal("sequence 6 displaced the restored local sequence 7")
	}
	applyRT2(a, mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 8))
	a.RecordRestoredMACSeq(100, hw(t), 7, 9)
	if a.LocalMACSeq(100, hw(t)) != 0 || mobilityEntry(t, fh).IsRemote != 1 {
		t.Fatal("late restore revived a released takeover")
	}
}

func TestEVPNDuplicateAcrossOptIn(t *testing.T) {
	a, fh := evpnApplier(t)
	mk := macDPKey{100, mobilityMAC}
	m := a.evpn.mobility.get(mk)
	m.duplicate = true
	r := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 6)
	applyRT2(a, r)
	fh.esis[testESI] = &bpf.EsiEntry{LocalAttached: 1}
	fh.esis[testESI].SetAutoESIRoutes(true)
	r.ESI = testESI
	applyRT2(a, r)
	if claim(t, a, fh) {
		t.Fatal("opt-in cleared duplicate protection")
	}
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: r})
	applyRT2(a, r)
	if !claim(t, a, fh) {
		t.Fatal("last withdrawal did not clear the duplicate")
	}
}

// A local RT2 on a different AC in this BD does not make this learn
// shared. Legacy AddPath must receive a sequence above the peer's.
func TestEVPNOrdinaryLearnFromAutomaticSegment(t *testing.T) {
	a, fh := evpnApplier(t)
	fh.esis[testESI] = &bpf.EsiEntry{LocalAttached: 1}
	fh.esis[testESI].SetAutoESIRoutes(true)
	r := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 6)
	r.ESI = testESI
	applyRT2(a, r)
	if !a.ClaimLocalMAC(100, hw(t), func() bool {
		fh.fdb[fdbKey{100, mobilityMAC}] = &bpf.FdbEntry{Oif: 8, BdId: 100, LastSeen: 1}
		return true
	}) || a.LocalMACSeq(100, hw(t)) != 7 {
		t.Fatal("ordinary AC reused the sequence of a different segment")
	}
}

// Port 7 is the segment circuit in these tests. Port 8 is ordinary. An entry
// names only the port, which may have more circuits (moreCircuits).
func (fh *fakeHeadend) LearnedOnSegment(bd uint16, mac net.HardwareAddr, esi [bpf.ESILen]byte) bool {
	f := fh.fdb[fdbKey{bd, mac.String()}]
	if f == nil || f.Oif != 7 || fh.esis[esi] == nil {
		return false
	}
	got, _ := bpf.PortSegment(slices.Values(append(slices.Clone(fh.moreCircuits), esi)))
	return got == esi
}

func TestEVPNRestoredSequenceAfterSameNumberReclaim(t *testing.T) {
	a, fh := evpnApplier(t)
	r := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0)
	applyRT2(a, r)
	if !claim(t, a, fh) {
		t.Fatal("initial takeover failed")
	}
	before := a.LocalMACSeq(100, hw(t))
	seq, record, fresh, ok := a.PrepareMACSeq(100, hw(t), true)
	if !ok || seq != before || !fresh || record == nil {
		t.Fatal("no write-back for the initial claim")
	}
	r.MobilitySeq = 2
	applyRT2(a, r)
	if a.LocalMACSeq(100, hw(t)) != 0 {
		t.Fatal("peer did not displace the first claim")
	}
	fh.esis[testESI] = &bpf.EsiEntry{LocalAttached: 1}
	fh.esis[testESI].SetAutoESIRoutes(true)
	other := mobilityRT2("65000:3", "fd00:3:3:d2::", "2001:db8::3", 1)
	other.ESI = testESI
	applyRT2(a, other)
	a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, IsWithdraw: true, EVPN: r})
	if !claim(t, a, fh) || before != 1 || a.LocalMACSeq(100, hw(t)) != before {
		t.Fatal("the new segment claim should reuse 1")
	}
	record(3)
	if got := a.LocalMACSeq(100, hw(t)); got != 1 {
		t.Fatalf("late installation advanced the new claim to %d", got)
	}
}

// Interleave the exporter with the remote write after the sequence
// comparison, while the FDB still contains the local learn.
type remoteWriteMaps struct {
	*fakeHeadend
	during func()
	fail   bool
}

func (m *remoteWriteMaps) CreateFdbOwned(bd uint16, mac net.HardwareAddr, entry *bpf.FdbEntry, owner bpf.OwnerTag) error {
	m.during()
	if m.fail {
		return errors.New("write refused")
	}
	return m.fakeHeadend.CreateFdbOwned(bd, mac, entry, owner)
}

func TestEVPNRemoteWriteDuringTakeover(t *testing.T) {
	for _, fail := range []bool{false, true} {
		a, fh := evpnApplier(t)
		r := mobilityRT2("65000:2", "fd00:2:2:d2::", "2001:db8::2", 0)
		applyRT2(a, r)
		if !claim(t, a, fh) {
			t.Fatal("takeover failed")
		}
		before := a.LocalMACSeq(100, hw(t))
		seq, record, fresh, ok := a.PrepareMACSeq(100, hw(t), true)
		if !ok || seq != before || !fresh || record == nil {
			t.Fatal("no write-back for the initial claim")
		}
		called := false
		a.fdbBd = &remoteWriteMaps{fakeHeadend: fh, fail: fail, during: func() {
			called = true
			if _, _, _, ok := a.PrepareMACSeq(100, hw(t), true); ok {
				t.Error("exporter could still start a push")
			}
			if record(3) {
				t.Error("accepted a raise while remote 2 replaces local 1")
			}
		}}
		r.MobilitySeq = 2
		applyRT2(a, r)
		if !called {
			t.Fatal("no FDB write")
		}
		after := a.LocalMACSeq(100, hw(t))
		if fail {
			a.RecordRestoredMACSeq(100, hw(t), before, 3)
			if after != before || a.LocalMACSeq(100, hw(t)) != 3 {
				t.Fatal("failed remote write lost the local claim")
			}
		} else if after != 0 || mobilityEntry(t, fh).IsRemote == 0 {
			t.Fatal("peer did not take over")
		}
	}
}
