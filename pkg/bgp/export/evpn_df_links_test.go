package export

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
)

func TestDFBridgeAttachment(t *testing.T) {
	for _, automatic := range []bool{false, true} {
		for _, policy := range []string{"auto", "on", "off"} {
			t.Run(fmt.Sprintf("%s/automatic=%t", policy, automatic), func(t *testing.T) {
				e, a, _ := newADExporter(t)
				df := new(recordingADDF)
				e.SetMACMobility(df)
				// A stopped bridge AC at boot, with a live point-to-point circuit.
				e.CircuitChanged(7, 10, 100, adID, false)
				e.CircuitChanged(8, 20, 0, adID, true)
				err := e.ConfigureESLinks(adID, adRD, testLocalPE, true, automatic, policy)
				off := policy == "off"
				if off && automatic {
					if err == nil || len(a.pushedES) != 0 {
						t.Fatal("automatic routes accepted disabled tracking")
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				check := func(running, total uint32, tracked, up bool) {
					t.Helper()
					s := e.DFLinkStatus(adID)
					if s.Running != running || s.Total != total || s.Tracked != tracked || s.Advertised != up || s.Pending != "" || (s.Reason == "") != tracked {
						t.Fatalf("running=%d/%d tracked=%v up=%v: %+v", running, total, tracked, up, s)
					}
				}
				check(0, 1, !off, off)
				if !off && (df.sent != 0 || len(a.pushedES) > 0) {
					t.Fatal("RT4 or RFC wait started with a stopped bridge circuit")
				}
				e.CircuitPortChanged(7, true)
				e.CircuitChanged(9, 11, 101, adID, true)
				e.CircuitPortChanged(7, false)
				check(1, 2, !off, true)
				if len(a.pushedES) != 1 || df.sent != 1 || len(a.withdrawnES) > 0 {
					t.Fatal("surviving AC should keep RT4 and wait")
				}
				e.CircuitPortChanged(9, false)
				check(0, 2, !off, off)
				e.CircuitPortChanged(9, false)
				if !off && (len(a.withdrawnES) != 1 || df.failed == 0 || df.legacy != 0) {
					t.Fatal("no withdrawal or DF reset")
				}
				e.CircuitChanged(9, 11, 0, esiID{}, false)
				e.CircuitChanged(7, 10, 0, esiID{}, false)
				check(0, 0, policy == "on", policy != "on")
				e.CircuitChanged(8, 20, 0, esiID{}, false)
				check(0, 0, policy == "on" || automatic, !automatic && policy != "on")
				e.CircuitChanged(7, 10, 100, adID, true)
				check(1, 1, !off, true)
				if off && (len(a.pushedES) != 1 || len(a.withdrawnES) != 0 || df.failed != 0) {
					t.Fatal("disabled tracking reacted to a link event")
				}
				n := len(a.withdrawnES)
				e.Detach()
				e.CircuitPortChanged(7, false)
				e.WithdrawGoneMACs()
				if len(a.withdrawnES) != n || e.DFLinkStatus(adID).Advertised {
					t.Fatal("detached segment still active")
				}
			})
		}
	}
}

func TestLegacyDFOnRT4Change(t *testing.T) {
	e, a, _ := newADExporter(t)
	df := new(recordingADDF)
	e.SetMACMobility(df)
	check := func(want int) {
		t.Helper()
		if df.legacy != want || df.sent != 0 || df.failed != 0 {
			t.Fatalf("want %d legacy elections, got %d legacy, %d RFC waits, %d resets", want, df.legacy, df.sent, df.failed)
		}
	}
	e.CircuitChanged(7, 0, 100, adID, true)
	e.CircuitChanged(8, 0, 100, adID, true)
	for range 2 {
		if err := e.ConfigureES(adID, adRD, testLocalPE, false, false); err != nil {
			t.Fatal(err)
		}
	}
	e.CircuitPortChanged(7, false)
	check(0)
	a.esWithdrawErr = errors.New("unavailable")
	e.CircuitPortChanged(8, false)
	check(0)
	e.CircuitPortChanged(8, true) // canceled withdrawal, RT4 stayed up
	check(0)
	e.CircuitPortChanged(8, false)
	a.esWithdrawErr = nil
	e.WithdrawGoneMACs()
	check(1)
	a.pushErr = errors.New("unavailable")
	e.CircuitPortChanged(7, true)
	check(1)
	a.pushErr = nil
	e.WithdrawGoneMACs()
	check(2)
	other := testLocalPE
	other[15]++
	if err := e.ConfigureES(adID, adRD, other, false, false); err != nil {
		t.Fatal(err)
	}
	if err := e.ConfigureES(adID, "10.0.0.1:8", other, false, false); err != nil {
		t.Fatal(err)
	}
	e.DisableES(adID)
	check(2)
}

func TestLegacyDFReplacingRD(t *testing.T) {
	e, a, _ := newADExporter(t)
	df := new(recordingADDF)
	e.SetMACMobility(df)
	e.CircuitChanged(7, 0, 100, adID, true)
	if err := e.ConfigureES(adID, adRD, testLocalPE, false, false); err != nil {
		t.Fatal(err)
	}
	// The old RT4 stays installed across a failed change of RD.
	a.pushErr = errors.New("add failed")
	if err := e.ConfigureES(adID, "10.0.0.1:8", testLocalPE, false, false); err == nil {
		t.Fatal("expected failed RD change")
	}
	a.pushErr, a.esWithdrawErr = nil, errors.New("withdraw failed")
	e.WithdrawGoneMACs()
	if len(a.pushedES) != 2 || e.PendingRT4Withdrawals() != 1 || df.legacy != 0 {
		t.Fatalf("replacing an installed RT4 triggered %d elections, pushes=%d", df.legacy, len(a.pushedES))
	}
	a.esWithdrawErr = nil
	e.WithdrawGoneMACs()
	if e.PendingRT4Withdrawals() != 0 || df.legacy != 0 {
		t.Fatalf("retiring the old RD triggered %d elections", df.legacy)
	}
}

func TestAutoESIRT4RetryOncePerPass(t *testing.T) {
	e, a, _ := newADExporter(t)
	e.CircuitChanged(7, 0, 100, adID, true)
	a.pushErr = errors.New("unavailable")
	if err := e.ConfigureES(adID, adRD, testLocalPE, true, true); err == nil {
		t.Fatal("expected failed RT4")
	}
	a.events = nil
	e.WithdrawGoneMACs()
	if len(a.events) != 1 || a.events[0] != "ES" {
		t.Fatalf("want one RT4 retry in the FDB pass, got %v", a.events)
	}
}

func TestDFLinkRetry(t *testing.T) {
	for _, automatic := range []bool{false, true} {
		t.Run(fmt.Sprint(automatic), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e, a, _ := newADExporter(t)
				e.CircuitChanged(7, 0, 100, adID, true)
				df := new(recordingADDF)
				e.SetMACMobility(df)
				stop := e.StartRT4Retry(t.Context())
				defer stop()
				a.pushErr = errors.New("unavailable")
				if err := e.ConfigureES(adID, adRD, testLocalPE, true, automatic); err == nil {
					t.Fatal("missing push error")
				}
				synctest.Wait()
				check := func(op string, advertised bool) {
					t.Helper()
					status := e.DFLinkStatus(adID)
					if status.Advertised != advertised || (op == "" && status.Pending != "") || (op != "" && (!strings.Contains(status.Pending, op+" "+adRD) || !strings.Contains(status.Pending, "unavailable"))) {
						t.Fatalf("want pending %q, advertised=%v: %+v", op, advertised, status)
					}
				}
				check("add", false)
				e.mu.Lock()
				wasSent := df.sent
				a.pushErr = nil
				e.mu.Unlock()
				if wasSent != 0 {
					t.Fatal("started wait on failure")
				}
				time.Sleep(time.Second)
				synctest.Wait()
				check("", true)
				if df.sent != 1 {
					t.Fatal("missing RFC wait after successful retry")
				}
				a.esWithdrawErr = errors.New("unavailable")
				e.CircuitPortChanged(7, false)
				check("withdraw", true)
				e.mu.Lock()
				a.esWithdrawErr = nil
				e.mu.Unlock()
				time.Sleep(time.Second)
				synctest.Wait()
				check("", false)
				if len(a.withdrawnES) != 1 {
					t.Fatal("missing retry")
				}
				// Last loss, deletion or GR must cancel a pending add.
				for _, end := range []func(){func() { e.CircuitPortChanged(7, false) }, func() { e.DisableES(adID) }, e.Detach} {
					a.pushErr = errors.New("unavailable")
					e.CircuitPortChanged(7, true)
					_ = e.ConfigureES(adID, adRD, testLocalPE, true, automatic)
					check("add", false)
					end()
					check("", false)
					a.pushErr = nil
					time.Sleep(time.Second)
					synctest.Wait()
					if len(a.pushedES) != 1 {
						t.Fatal("late retry resurrected route")
					}
				}
			})
		})
	}
}

func TestDFLinkSnapshotMACs(t *testing.T) {
	for _, reserved := range []bool{false, true} {
		t.Run(fmt.Sprintf("reserved=%t", reserved), func(t *testing.T) {
			e, a, _ := newADExporter(t)
			b := evpnTestBinding()
			ip := netip.MustParseAddr("192.0.2.10")
			fail := true
			if err := e.StartSegmentInputs(false, func() error {
				if fail {
					return errors.New("read circuits")
				}
				e.CircuitChanged(7, 10, 100, adID, false)
				if len(a.withdrawn) != 0 || len(a.withdrawnES) != 0 {
					t.Fatal("partial circuit replay withdrew routes")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			var release func()
			if reserved {
				release = e.ReserveSegmentRoutes(&netresource.ManagedBgpRoutes{
					EvpnMac: []netresource.ManagedBgpEvpnMac{
						{RD: b.RD, MAC: adMAC.String()},
						{RD: b.RD, MAC: adMAC.String(), IPAddr: ip.String()},
					},
				})
			}
			attachAD(t, e)
			e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
			if err := e.EnableBD(b, 100, 10); err != nil {
				t.Fatal(err)
			}
			e.OnLocalMAC(100, adMAC, true)
			e.OnLocalNeigh(100, adMAC, ip, true)
			if reserved {
				if len(a.pushed) != 0 {
					t.Fatal("snapshot failure let automatic export take a saved operator MAC")
				}
				release()
			}
			if len(a.pushed) != 2 || a.pushed[0].ESI != (esiID{}) || a.pushed[1].ESI != (esiID{}) || a.pushed[0].IPAddr == a.pushed[1].IPAddr {
				t.Fatalf("want MAC and MAC+IP with ESI zero before replay, got %+v", a.pushed)
			}
			fail = false
			if err := e.CheckAutoESI(adID, adRD); err != nil {
				t.Fatal(err)
			}
			if len(a.withdrawn) != 2 || len(a.withdrawnES) != 1 {
				t.Fatalf("down circuit left routes after replay: RT2 withdrawals %v RT4 withdrawals %v", a.withdrawn, a.withdrawnES)
			}
		})
	}
}

func TestDFLinkSnapshotUnknownHost(t *testing.T) {
	e, r, ops := repairSetup(t)
	e.CircuitChanged(7, 10, 0, esiID{}, false)
	if err := e.StartSegmentInputs(false, func() error { return errors.New("read circuits") }); err != nil {
		t.Fatal(err)
	}
	attachAD(t, e)
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	delete(ops.entries, adMAC.String())
	ip := netip.MustParseAddr("192.0.2.10")
	release := e.ReserveSegmentRoutes(&netresource.ManagedBgpRoutes{
		EvpnMac: []netresource.ManagedBgpEvpnMac{{RD: evpnTestBinding().RD, MAC: adMAC.String(), IPAddr: ip.String()}},
	})
	e.OnLocalNeigh(100, adMAC, ip, true)
	if len(r.pushed) != 0 {
		t.Fatal("took the operator's saved host route during replay")
	}
	release()
	if len(r.pushed) != 1 || r.pushed[0].ESI != (esiID{}) {
		t.Fatalf("want one host with ESI zero, got %+v", r.pushed)
	}
	// The peer's route can arrive before the circuit list is readable.
	e.repairMACs(t.Context())
	if len(r.withdrawn) != 0 || r.probes != 0 {
		t.Fatal("a domain without known circuits needs no publication probes")
	}
	ops.entries[adMAC.String()] = &bpf.FdbEntry{IsRemote: 1, Esi: adID}
	e.repairMACs(t.Context())
	if len(r.withdrawn) != 1 || r.withdrawn[0].IPAddr != ip.String() {
		t.Fatalf("did not yield the host to the other member: %+v", r.withdrawn)
	}
}

func TestDFUnknownOnCircuitCreate(t *testing.T) {
	e, a, f := newADExporter(t)
	f.IsStatic = 1
	e.CircuitChanged(7, 10, 100, adID, false)
	attachAD(t, e)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatal(err)
	}
	e.OnLocalMAC(100, adMAC, true)
	// A replacement's interrupted lookup leaves the circuit down for
	// automatic routes, but link tracking lacks evidence to suppress RT4.
	e.CircuitUnknown(7, 10, 100, adID, false)
	if s := e.DFLinkStatus(adID); s.Tracked || !s.Advertised || len(a.ads) != 0 || len(a.pushed) != 0 {
		t.Fatalf("inconclusive lookup: %+v, events %v", s, a.events)
	}
	e.CircuitPortChanged(7, true)
	if len(a.ads) != 2 || len(a.pushed) != 1 || a.pushed[0].ESI != adID {
		t.Fatalf("port up: %v", a.events)
	}
}

func TestDFUnknownEvidence(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, a, _ := newADExporter(t)
		core, logs := observer.New(zap.InfoLevel)
		e.logger = zap.New(core)
		fail := true
		if err := e.StartSegmentInputs(false, func() error {
			if fail {
				return errors.New("unreadable")
			}
			e.CircuitChanged(7, 10, 100, adID, false)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if err := e.ConfigureESLinks(adID, adRD, testLocalPE, false, false, "on"); err != nil {
			t.Fatal(err)
		}
		stop := e.StartRT4Retry(t.Context())
		defer stop()
		synctest.Wait()
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if s := e.DFLinkStatus(adID); s.Tracked || !s.Advertised || s.Reason != "circuits unreadable" || logs.FilterLevelExact(zap.WarnLevel).Len() != 1 {
			t.Fatalf("fallback: %+v %v", s, logs.All())
		}
		e.inputMu.Lock()
		fail = false
		e.inputMu.Unlock()
		time.Sleep(time.Second)
		synctest.Wait()
		if len(a.withdrawnES) != 1 {
			t.Fatal("did not recover without opt-in")
		}
		e.CircuitUnknown(7, 10, 100, adID, true)
		if s := e.DFLinkStatus(adID); s.Tracked || !s.Advertised || s.Running != 0 || s.Reason != "circuit liveness unknown" {
			t.Fatalf("unknown: %+v", s)
		}
		e.CircuitPortChanged(7, true)
		e.CircuitPortChanged(7, true)
		if s := e.DFLinkStatus(adID); !s.Tracked || s.Running != 1 || len(a.pushedES) != 2 {
			t.Fatalf("unknown to running: %+v", s)
		}
		if logs.FilterMessage("DF link tracking changed").Len() != 4 {
			t.Fatal(logs.All())
		}
	})
}
