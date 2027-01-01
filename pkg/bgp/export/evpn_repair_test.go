package export

import (
	"context"
	"fmt"
	"github.com/google/uuid"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"net"
	"net/netip"
	"testing"
	"time"
)

type repairRecorder struct {
	*adRecorder
	live             bool
	probes, attempts int
	pause            func()
}

func (r *repairRecorder) MACPublication(bgp.EVPNMACKey, esiID) (uuid.UUID, bool) {
	r.probes++
	if r.pause != nil {
		r.pause()
	}
	return uuid.UUID{1}, r.live
}

func (r *repairRecorder) RestoreMAC(path bgp.EVPNRoute, physical esiID, id uuid.UUID) (uint32, bool, error) {
	r.attempts++
	return path.MobilitySeq, true, nil
}

type repairOps struct {
	*fdbEntrySidOps
	owned    bool
	ownerErr error
	es       *bpf.EsiEntry
}

func (r *repairOps) GetFdbOwner(uint16, net.HardwareAddr) (bpf.OwnerTag, bool, error) {
	return "", r.owned, r.ownerErr
}
func (r *repairOps) GetEsi(esiID) (*bpf.EsiEntry, error) { return r.es, nil }

func repairSetup(t *testing.T) (*EVPNExporter, *repairRecorder, *repairOps) {
	t.Helper()
	e, a, _ := newADExporter(t)
	r := &repairRecorder{adRecorder: a}
	ops := e.sidOps.(*fdbEntrySidOps)
	es, _ := ops.GetEsi(adID)
	f := &repairOps{fdbEntrySidOps: ops, es: es}
	e.sidOps, e.evpn = f, r
	e.CircuitChanged(7, 10, 100, adID, true)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	return e, r, f
}

// Change one fact between the snapshot and revalidation. These are legacy
// exports with a zero wire ESI, where the local evidence matters most.
func TestAutoESIDelayedRepair(t *testing.T) {
	for _, test := range []string{"valid", "generation", "drain", "duplicate", "reservation", "cap", "missing", "static", "remote", "owner", "error", "no ESI", "detached", "single active", "wrong port", "wrong VLAN", "wrong BD", "ambiguous", "same segment", "down", "zero", "opt in", "opt in, rewrite failed", "withdrawn", "queued", "new origin", "IP gone", "IRB unready", "IP queued"} {
		t.Run(test, func(t *testing.T) {
			e, r, ops := repairSetup(t)
			e.OnLocalMAC(100, adMAC, true)
			e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
			e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.9"), true)
			st, keys := e.repairKeys(100)
			if len(keys) != 2 {
				t.Fatal("need both claims")
			}
			k := keys[0]
			row := ops.entries[adMAC.String()]
			st.binding.MaxPrefixes = 2
			switch test {
			case "generation":
				e.bds[100] = new(bdState)
			case "drain":
				st.draining = true
			case "duplicate":
				e.bds[101] = st
				e.bdsByRD[k.key.RD][101] = struct{}{}
			case "reservation":
				e.ad.bootMAC = map[bgp.EVPNMACKey]bool{k.key: true}
			case "cap":
				st.binding.MaxPrefixes = 1
			case "missing":
				delete(ops.entries, adMAC.String())
			case "static":
				row.IsStatic = 1
			case "remote":
				row.IsRemote = 1
			case "owner":
				ops.owned = true
			case "error":
				ops.ownerErr = fmt.Errorf("unavailable")
			case "no ESI":
				ops.es = nil
			case "detached":
				ops.es.LocalAttached = 0
			case "single active":
				ops.es.RedundancyMode = 0
			case "wrong port":
				row.Oif = 9
			case "wrong VLAN":
				row.PeerIndex = 11
			case "wrong BD":
				e.CircuitChanged(7, 10, 101, adID, true)
			case "ambiguous":
				row.PeerIndex = 0
				e.CircuitChanged(7, 0, 100, esiID{}, true)
			case "same segment":
				row.PeerIndex = 0
				e.CircuitChanged(7, 0, 100, adID, true)
			case "down":
				e.CircuitPortChanged(7, false)
			case "zero":
				e.CircuitChanged(7, 10, 100, esiID{}, true)
			case "opt in":
				attachAD(t, e)
			case "opt in, rewrite failed":
				r.macErr = fmt.Errorf("busy")
				attachAD(t, e)
				if st.advertised[k.key] != k.origin {
					t.Fatal("expected a failed rewrite")
				}
			case "withdrawn":
				delete(st.local, k.key)
			case "queued":
				st.waiting.add(k.key)
			case "new origin":
				k.origin.seq = 4
			case "IP gone":
				k = keys[1]
				delete(st.localHosts, k.key)
			case "IRB unready":
				k = keys[1]
				e.irbCfg[100].Asymmetric = false
			case "IP queued":
				k = keys[1]
				st.waitingHosts.add(k.key)
			}
			e.repairMissing(100, st, k, uuid.UUID{1}, r)
			if (r.attempts == 1) != (test == "valid" || test == "same segment") {
				t.Fatalf("attempts=%d", r.attempts)
			}
		})
	}
}

// The repair restores the route of a host pinned on a segment with the option.
// The operator owns the entry then. Without an entry the exporter remembers
// where the host was, but the repair does not rely on that.
func TestAutoESIRepairPin(t *testing.T) {
	for _, now := range []string{"pinned", "moved", "gone"} {
		e, r, ops := repairSetup(t)
		attachAD(t, e)
		e.OnLocalMAC(100, adMAC, true)
		row := ops.entries[adMAC.String()]
		row.IsStatic, ops.owned = 1, true
		e.WithdrawGoneMACs()
		switch now {
		case "moved":
			row.Oif = 9
		case "gone":
			delete(ops.entries, adMAC.String())
			ops.owned = false
		}
		st, keys := e.repairKeys(100)
		e.repairMissing(100, st, keys[0], uuid.UUID{1}, r)
		if (r.attempts != 0) != (now == "pinned") {
			t.Fatalf("%s: %d attempts", now, r.attempts)
		}
	}
}

func TestAutoESIRepairHostFanout(t *testing.T) {
	e, r, _ := repairSetup(t)
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	for i := range 400 {
		e.OnLocalNeigh(100, adMAC, netip.AddrFrom4([4]byte{10, 1, byte(i >> 8), byte(i)}), true)
	}
	e.repairMACs(t.Context())
	if r.probes != 400 || r.attempts != 400 {
		t.Fatalf("%d probes, %d attempts", r.probes, r.attempts)
	}
}

func TestAutoESIRepairTeardown(t *testing.T) {
	e, r, f := repairSetup(t)
	for i := range 20000 {
		mac := meshMAC(i)
		f.entries[mac.String()] = &bpf.FdbEntry{Oif: 7, PeerIndex: 10}
		e.OnLocalMAC(100, mac, true)
	}
	r.live = true
	e.repairMACs(t.Context())
	if r.probes != 20000 || r.attempts != 0 {
		t.Fatalf("%d probes, %d attempts", r.probes, r.attempts)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	r.live = false
	r.pause = func() { close(entered); <-release }
	ctx, cancel := context.WithCancel(t.Context())
	stop := e.startMACRepair(ctx, time.Millisecond)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		cancel()
		close(release)
		stop()
		t.Fatal("worker did not start")
	}
	cancel()
	close(release)
	stop()
	if r.probes != 20001 || r.attempts != 0 {
		t.Fatal("worker continued after cancellation")
	}
}

func TestAutoESIHoldsAdvertisedSID(t *testing.T) {
	e, a, _ := newADExporter(t)
	other := adID
	other[9]++
	for i, id := range []esiID{adID, other} {
		e.CircuitChanged(uint32(7+i), 10, 100, id, true)
		if err := e.ConfigureES(id, adRD, testLocalPE, false, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	sid := e.bds[100].sid
	a.failWithdraw = true
	e.DisableBD(100)
	if _, ok := e.keys[sid]; !ok || e.ad.aliasRefs[sid.String()] != 2 {
		t.Fatal("released SID with outstanding alias advertisements")
	}
	a.failWithdraw = false
	e.syncADLocked(adID)
	if _, ok := e.keys[sid]; !ok || e.ad.aliasRefs[sid.String()] != 1 {
		t.Fatal("second segment still uses this SID")
	}
	e.WithdrawGoneMACs()
	if _, ok := e.keys[sid]; ok || len(e.ad.heldSIDs) != 0 {
		t.Fatal("leaked retired SID")
	}
}

type partialADDelete struct {
	*adRecorder
	failEVI bool
}

func (a *partialADDelete) WithdrawEVPNEthernetAD(ctx context.Context, k bgp.EVPNADKey) error {
	if a.failEVI && k.EthernetTag != bgp.EVPNMaxEthernetTag {
		return fmt.Errorf("per-EVI withdrawal failed")
	}
	return a.adRecorder.WithdrawEVPNEthernetAD(ctx, k)
}

func TestAutoESIReenableDuringPartialRetirement(t *testing.T) {
	e, rec, _ := newADExporter(t)
	a := &partialADDelete{adRecorder: rec, failEVI: true}
	e.evpn = a
	e.CircuitChanged(7, 10, 100, adID, true)
	attachAD(t, e)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	e.OnLocalMAC(100, adMAC, true)
	if err := e.ConfigureES(adID, adRD, testLocalPE, false, false); err != nil {
		t.Fatal(err)
	}
	if len(a.gone) != 1 || a.gone[0].EthernetTag != bgp.EVPNMaxEthernetTag || len(a.pushed) != 2 || a.pushed[1].ESI != (esiID{}) {
		t.Fatal("failed to stage partial retirement")
	}
	attachAD(t, e)
	e.WithdrawGoneMACs()
	if len(a.pushed) != 2 || e.ad.segments[adID].covered[100] {
		t.Fatalf("RT2 selected withdrawn coverage: %v", a.events)
	}
	a.failEVI = false
	e.WithdrawGoneMACs()
	if len(a.pushed) != 3 || a.pushed[2].ESI != adID || len(a.ads) != 4 {
		t.Fatalf("failed to restore coverage: %v", a.events)
	}
}

func TestAutoESIDownDuringOptOut(t *testing.T) {
	for _, downFirst := range []bool{true, false} {
		e, a, row := newADExporter(t)
		attachAD(t, e)
		e.CircuitChanged(7, 10, 100, adID, true)
		if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
			t.Fatal(err)
		}
		e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
		ip := netip.MustParseAddr("192.0.2.9")
		e.OnLocalMAC(100, adMAC, true)
		e.OnLocalNeigh(100, adMAC, ip, true)
		entries := e.sidOps.(*fdbEntrySidOps).entries
		flush := func() {
			delete(entries, adMAC.String())
			e.OnLocalMAC(100, adMAC, false)
			e.CircuitPortChanged(7, false)
		}
		if downFirst {
			flush()
		} else {
			a.pushErr = fmt.Errorf("RT2 replacement refused")
		}
		_ = e.ConfigureES(adID, adRD, testLocalPE, false, false)
		a.pushErr = nil
		if !downFirst {
			flush()
		}
		e.WithdrawGoneMACs()
		e.OnLocalMAC(100, adMAC, true)
		e.OnLocalNeigh(100, adMAC, ip, true)
		if len(a.withdrawn) != 2 || len(a.pushed) != 2 {
			t.Fatalf("dead AC advertised, down first=%v, events=%v", downFirst, a.events)
		}
		e.CircuitPortChanged(7, true)
		entries[adMAC.String()] = row
		e.OnLocalMAC(100, adMAC, true)
		if len(a.pushed) != 4 || a.pushed[2].ESI != (esiID{}) || a.pushed[3].ESI != (esiID{}) {
			t.Fatal("legacy reachability missing on return")
		}
	}
}

type countSegmentAdds struct {
	*adRecorder
	adds int
}

func (a *countSegmentAdds) PushSegmentMAC(r bgp.EVPNRoute) (uint32, error) {
	a.adds++
	return r.MobilitySeq, a.PushEVPNMac(context.Background(), r)
}

func TestAutoESIDownAfterOptOutSweep(t *testing.T) {
	e, a, _ := newADExporter(t)
	speaker := &countSegmentAdds{adRecorder: a}
	e.evpn = speaker
	attachAD(t, e)
	e.CircuitChanged(7, 10, 100, adID, true)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	e.OnLocalMAC(100, adMAC, true)
	ip := netip.MustParseAddr("192.0.2.9")
	e.OnLocalNeigh(100, adMAC, ip, true)
	if err := e.ConfigureES(adID, adRD, testLocalPE, false, false); err != nil {
		t.Fatal(err)
	}
	e.WithdrawGoneMACs()
	// Force a legacy re-advertisement. Retaining the last circuit must
	// not opt the host back into shared sequence selection.
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true, RouterMAC: "02:00:00:00:01:00"})
	if speaker.adds != 4 || len(a.pushed) != 5 {
		t.Fatalf("segment calls=%d total=%d", speaker.adds, len(a.pushed))
	}
	delete(e.sidOps.(*fdbEntrySidOps).entries, adMAC.String())
	e.OnLocalMAC(100, adMAC, false)
	e.CircuitPortChanged(7, false)
	if len(a.withdrawn) != 2 {
		t.Fatalf("kept a lost origin: %v", a.withdrawn)
	}
}

type crossingRepair struct {
	*repairRecorder
}

func (r crossingRepair) RestoreMAC(_ bgp.EVPNRoute, _ esiID, _ uuid.UUID) (uint32, bool, error) {
	r.attempts++
	if r.attempts == 1 {
		return 2, true, nil
	}
	return 0, false, nil
}

// Both publications are missing. A peer blocks the second restore
// after the first raises the claim. Only a fresh learn may take over.
func TestTakeoverRepairStillGuardsEveryKey(t *testing.T) {
	e, recorder, _ := repairSetup(t)
	e.evpn = crossingRepair{recorder}
	e.mobility = fakeMobility{adMAC.String(): 1}
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	e.OnLocalMAC(100, adMAC, true)
	e.OnLocalNeigh(100, adMAC, netip.MustParseAddr("192.0.2.9"), true)
	e.repairMACs(t.Context())
	if recorder.attempts != 2 || len(recorder.pushed) != 2 {
		t.Fatalf("got %d guarded restores and %d pushes, want two of each", recorder.attempts, len(recorder.pushed))
	}
}
