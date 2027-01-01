package apply

import (
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func TestRFCDFVectors(t *testing.T) {
	for _, n := range []int{2, 3} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { exchangeRT4(t, n, -1, true) })
		})
	}
	for _, legacy := range []int{0, 1} {
		t.Run(fmt.Sprintf("legacy%d", legacy), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { exchangeRT4(t, 2, legacy, false) })
		})
	}
}

func exchangeRT4(t *testing.T, n, legacy int, rewrite bool) {
	peers := make([]*Applier, n)
	fh := make([]*fakeHeadend, n)
	paths := make([]bgp.RouteEvent, n)
	for i := range peers {
		addr := fmt.Sprintf("2001:db8::%d", i+1)
		peers[i], fh[i] = evpnApplier(t)
		seedLocalEsi(fh[i], testESI, addr)
		rec := new(rt4Recorder)
		exp := export.NewEVPNExporter(rec, nil, locator.NewManager(), addr, zap.NewNop())
		if err := exp.EnableESWithDF(testESI, fmt.Sprintf("65000:%d", i+1), netip.MustParseAddr(addr).As16(), i != legacy); err != nil {
			t.Fatal(err)
		}
		r := rec.pushed[0]
		if r.DFEC != (i != legacy) {
			t.Fatal("wrong DF EC")
		}
		if rewrite {
			r.NextHop = fmt.Sprintf("2001:db8:1::%d", n-i)
		}
		paths[i] = bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &r}
		if i != legacy {
			fh[i].esis[testESI].DfMode = bpf.DFRFC7432
			peers[i].RT4Sent(testESI)
		}
	}
	for i, p := range peers {
		for j := 1; j < n; j++ {
			p.Apply(paths[(i+j)%n])
		}
	}
	time.Sleep(3 * time.Second)
	synctest.Wait()
	for v := uint32(99); v <= 101; v++ {
		winners := 0
		for i, f := range fh {
			e := f.esis[testESI]
			won := e.IsDF(v)
			if i == legacy {
				won = e.DfPeSrcAddr == e.LocalPeSrcAddr
			} else if won != (int(v)%n == i) || int(e.DfCount) != n || int(e.DfRank) != i {
				t.Fatalf("V=%d PE=%d %+v", v, i, e)
			}
			if won {
				winners++
			}
		}
		want := 1
		if legacy >= 0 && v%2 != 0 {
			want = 2 - 2*legacy
		}
		if winners != want {
			t.Fatalf("V=%d winners %d, want %d", v, winners, want)
		}
	}
	if legacy < 0 {
		// Withdrawing a lower origin must change both N and the local rank.
		paths[0].IsWithdraw = true
		peers[n-1].Apply(paths[0])
		if e := fh[n-1].esis[testESI]; int(e.DfCount) != n-1 || int(e.DfRank) != n-2 {
			t.Fatalf("lower origin withdrawn: %+v", e)
		}
	}
	paths[n-1].IsWithdraw = true
	peers[0].Apply(paths[n-1])
	if legacy != 0 && int(fh[0].esis[testESI].DfCount) != n-1 {
		t.Fatal("withdrawal did not change N")
	}
}

func TestRFCDFWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, f := evpnApplier(t)
		seedLocalEsi(f, testESI, "fd00:3::")
		e := f.esis[testESI]
		e.DfMode = bpf.DFRFC7432
		a.Apply(esPath("1:1", "192.0.2.1", 1))
		time.Sleep(4 * time.Second)
		if e.DfReady != 0 {
			t.Fatal("elected before RT4 sent")
		}
		a.RT4Sent(testESI)
		time.Sleep(2 * time.Second)
		if e.DfReady != 0 {
			t.Fatal("premature election")
		}
		a.Apply(esPath("1:1", "192.0.2.1", 1))
		a.RT4Sent(testESI) // a duplicate acknowledgement must not restart the wait
		time.Sleep(time.Second)
		synctest.Wait()
		if !e.IsDF(101) {
			t.Fatalf("did not elect after wait %+v", e)
		}
		e.DfReady = 0
		a.RT4Sent(testESI)
		a.ReelectDF(testESI)
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if e.DfReady != 0 {
			t.Fatal("stale timer")
		}
	})
}

type dfReadCounter struct {
	fdbBdOps
	reads atomic.Int32
}

func (c *dfReadCounter) GetEsi(id [bpf.ESILen]byte) (*bpf.EsiEntry, error) {
	c.reads.Add(1)
	return c.fdbBdOps.GetEsi(id)
}

func TestRFCDFLinkDuringHold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, f := restartedESApplier(t, true, nil)
		e := f.esis[testESI]
		e.DfMode, e.DfCount, e.DfRank, e.DfReady = bpf.DFRFC7432, 3, 2, 1
		e.DfPeSrcAddr = [16]byte{}
		if ready, err := a.RT4Lost(testESI); err != nil || ready {
			t.Fatalf("held rank qualified for immediate return: ready=%t err=%v", ready, err)
		}
		check := func(reason string) {
			t.Helper()
			synctest.Wait()
			a.evpn.esMu.Lock()
			snapshot := *e
			a.evpn.esMu.Unlock()
			if _, held, got := a.DFOrigins(testESI, &snapshot); held || got != reason || snapshot.DfReady != 0 {
				t.Errorf("want unready %q, got ready=%d held=%t reason=%q", reason, snapshot.DfReady, held, got)
			}
		}
		check("RT4 not advertised")
		counter := &dfReadCounter{fdbBdOps: a.fdbBd}
		a.fdbBd = counter
		// Even a return classified before the hold cannot skip discovery.
		a.RT4SentFrom(testESI, netip.AddrFrom16(e.LocalPeSrcAddr), true)
		check("waiting")
		time.Sleep(3 * time.Second)
		check("waiting for graceful restart")
		reads := counter.reads.Load()
		time.Sleep(10 * time.Second)
		check("waiting for graceful restart")
		if n := counter.reads.Load() - reads; n != 0 {
			t.Errorf("polled esi_map %d times during hold", n)
		}
		// A write failure on release still needs a retry on a quiet ES.
		a.SetESBook(&retryRankBook{fakeDFBook: &fakeDFBook{fh: f}})
		a.EVPNEndOfRIB()
		check("map write failed")
		time.Sleep(time.Second)
		synctest.Wait()
		if e.DfReady == 0 || e.DfCount != 1 {
			t.Fatal("failed to retry rank publication after release")
		}
	})
}

func TestRFCDFHold(t *testing.T) {
	for _, end := range []string{"sweep", "eor", "replace"} {
		a, f := restartedESApplier(t, true, nil)
		e := f.esis[testESI]
		e.DfMode, e.DfCount, e.DfRank, e.DfReady = bpf.DFRFC7432, 3, 2, 1
		e.DfPeSrcAddr = [16]byte{}
		a.Apply(esPath("1:1", "192.0.2.1", 1))
		if !e.IsDF(101) || e.DfCount != 3 || e.DfRank != 2 {
			t.Fatal("replay changed held election")
		}
		switch end {
		case "sweep":
			if _, err := a.SweepRetained(); err != nil {
				t.Fatal(err)
			}
		case "eor":
			a.EVPNEndOfRIB()
		case "replace":
			a.ReelectDF(testESI)
		}
		if e.DfCount != 2 || e.DfRank != 1 {
			t.Fatalf("%s kept stale election: %+v", end, e)
		}
	}
}

func TestRFCDFDiagnostics(t *testing.T) {
	a, f := evpnApplier(t)
	seedLocalEsi(f, testESI, "fd00:3::")
	e := f.esis[testESI]
	e.DfMode, e.DfReady = bpf.DFRFC7432, 1
	core, logs := observer.New(zap.WarnLevel)
	a.logger = zap.New(core)
	ev := esPath("1:1", "192.0.2.1", 1)
	ev.EVPN.IPAddr = "192.0.2.9"
	ev.EVPN.DFEC, ev.EVPN.DFNonDefault = true, true
	a.Apply(ev)
	a.Apply(ev)
	if !e.IsDF(101) || e.DfRank != 1 || e.DfCount != 2 {
		t.Fatalf("mixed origins or unsupported algorithm stopped election: %+v", e)
	}
	ev.EVPN.DFEC, ev.EVPN.DFNonDefault = false, false
	a.Apply(ev)
	a.Apply(ev)
	for _, msg := range []string{"mixed RT4 origins", "another DF algorithm", "verify DF mode"} {
		if logs.FilterMessageSnippet(msg).Len() != 1 {
			t.Fatalf("expected one warning for %q: %v", msg, logs.All())
		}
	}
}

func TestRFCDFOriginLimits(t *testing.T) {
	a, f := evpnApplier(t)
	seedLocalEsi(f, testESI, "fd00:3::")
	e := f.esis[testESI]
	e.DfMode, e.DfReady = bpf.DFRFC7432, 1
	for i := 0; i <= maxMembersPerESI; i++ {
		ev := esPath("1:1", "192.0.2.1", 1)
		ev.EVPN.IPAddr = fmt.Sprintf("2001:db8::%x", i+1)
		a.Apply(ev) // shared next hop reaches its own path limit first
	}
	if e.DfCount != maxMembersPerESI+1 || len(f.esPeers) != 1 {
		t.Fatalf("unexpected origin or source limits: %+v peers=%v", e, f.esPeers)
	}
	for i := 2; i <= maxPathsPerESMember+1; i++ {
		ev := esPath("1:1", "192.0.2.1", uint32(i))
		ev.EVPN.IPAddr = "2001:db8::1"
		a.Apply(ev)
	}
	if got := a.evpn.esOrigins.paths; got != maxMembersPerESI+maxPathsPerESMember-1 {
		t.Fatalf("retained %d paths", got)
	}
}

type retryRankBook struct {
	*fakeDFBook
	writes int
}

func (b *retryRankBook) WriteDFRank(esi [bpf.ESILen]byte, e *bpf.EsiEntry) error {
	b.writes++
	if b.writes == 1 {
		return errors.New("map unavailable")
	}
	return b.fakeDFBook.WriteDFRank(esi, e)
}

func TestRFCDFRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, f := evpnApplier(t)
		seedLocalEsi(f, testESI, "fd00:3::")
		e := f.esis[testESI]
		e.DfMode = bpf.DFRFC7432
		book := &retryRankBook{fakeDFBook: &fakeDFBook{fh: f}}
		a.SetESBook(book)
		check := func(want string, writes int) {
			t.Helper()
			synctest.Wait()
			_, _, reason := a.DFOrigins(testESI, e)
			a.evpn.esMu.Lock()
			defer a.evpn.esMu.Unlock()
			if reason != want || book.writes != writes || e.IsDF(100) != (want == "") {
				t.Fatalf("reason=%q writes=%d entry=%+v, want %q and %d writes", reason, book.writes, e, want, writes)
			}
		}
		check("RT4 not advertised", 0)
		a.RT4Sent(testESI)
		check("waiting", 0)
		time.Sleep(3 * time.Second)
		check("map write failed", 1)
		time.Sleep(time.Second)
		check("", 2)
		time.Sleep(4 * time.Second)
		check("", 2)
	})
}

func TestRFCDFHoldWithoutPeerInventory(t *testing.T) {
	err := errors.New("cannot list peers")
	f := newFakeHeadend()
	seedLocalEsi(f, testESI, "fd00:9:9::")
	a := NewApplier(heldDFDP{fakeHeadend: f, listErr: &err}, testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), WithGracefulRestart())
	t.Cleanup(a.Close)
	e := f.esis[testESI]
	e.DfMode, e.DfCount, e.DfRank, e.DfReady = bpf.DFRFC7432, 3, 2, 1
	e.DfPeSrcAddr = [16]byte{}
	a.KeepEarlierDF([][bpf.ESILen]byte{testESI})
	a.ElectRestoredDF(testESI)
	a.Apply(esPath("1:1", "192.0.2.1", 1))
	if _, held, _ := a.DFOrigins(testESI, e); !held || e.DfCount != 3 || e.DfRank != 2 {
		t.Fatalf("inventory failure lost rank: %+v", e)
	}
	err = nil
	a.EVPNEndOfRIB()
	if e.DfCount != 2 || e.DfRank != 1 {
		t.Fatalf("EOR kept old rank: %+v", e)
	}
}

func TestRFCDFWaitWarning(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core), WithEVPNDFWait(100*time.Millisecond))
	if logs.Len() != 0 {
		t.Fatal("warned at the recommended minimum")
	}
	WithEVPNDFWait(time.Millisecond)(a)
	if logs.FilterMessageSnippet("evpn_df_wait").Len() != 1 || a.dfWait != time.Millisecond {
		t.Fatal("short wait should warn once and still take effect")
	}
}

func rfcLink(t *testing.T, n int, auto, boot bool, wait time.Duration) *esiSpeaker {
	t.Helper()
	p := newESISpeaker(t, n, auto)
	if wait > 0 {
		WithEVPNDFWait(wait)(p.a)
	}
	if boot {
		start := p.exp.DeferAutoDF()
		defer start()
	}
	e := p.esis[testESI]
	e.DfMode = bpf.DFRFC7432
	if err := p.exp.ConfigureES(testESI, fmt.Sprintf("10.0.0.%d:1", n), e.LocalPeSrcAddr, true, auto); err != nil {
		t.Fatal(err)
	}
	if boot {
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if e.DfReady != 0 || p.a.evpn.dfTimers[testESI] != nil {
			t.Fatal("boot replay spent the wait before the speaker was ready")
		}
	}
	return p
}

// synctest.Wait joins work already finished. Take the writer's lock
// when sampling a rank that a future timer can still change.
func (p *esiSpeaker) dfRankSnapshot() *bpf.EsiEntry {
	p.a.evpn.esMu.Lock()
	defer p.a.evpn.esMu.Unlock()
	e := *p.esis[testESI]
	return &e
}

func TestRFCDFSoleReturn(t *testing.T) {
	for _, auto := range []bool{false, true} {
		for _, boot := range []bool{false, true} {
			t.Run(fmt.Sprintf("auto=%t/boot=%t", auto, boot), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					p := rfcLink(t, 1, auto, boot, 0)
					time.Sleep(2999 * time.Millisecond)
					synctest.Wait()
					if p.dfRankSnapshot().DfReady != 0 {
						t.Fatal("empty membership skipped discovery")
					}
					time.Sleep(time.Millisecond)
					synctest.Wait()
					if !p.dfRankSnapshot().IsDF(100) {
						t.Fatal("default wait did not expire at three seconds")
					}
					p.exp.CircuitPortChanged(7, false)
					if p.dfRankSnapshot().DfReady != 0 {
						t.Fatal("rank survived loss")
					}
					p.exp.CircuitPortChanged(7, true)
					if e := p.dfRankSnapshot(); !e.IsDF(100) || e.DfRank != 0 || e.DfCount != 1 || p.a.evpn.dfTimers[testESI] != nil {
						t.Fatalf("sole PE did not resume synchronously: %+v", e)
					}
				})
			})
		}
	}
}

func peerOrigin(n int) bgp.RouteEvent {
	ev := esPath(fmt.Sprintf("10.0.0.%d:1", n), "192.0.2.10", 1)
	ev.EVPN.IPAddr = fmt.Sprintf("2001:db8::%d", n)
	ev.EVPN.DFEC = true
	return ev
}

func TestRFCDFJointOutage(t *testing.T) {
	for _, early := range []bool{false, true} {
		t.Run(fmt.Sprintf("withdrawalBeforeSecondLoss=%t", early), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				const wait = 200 * time.Millisecond
				left, right := rfcLink(t, 1, false, false, wait), rfcLink(t, 2, true, false, wait)
				left.a.Apply(peerOrigin(2))
				right.a.Apply(peerOrigin(1))
				time.Sleep(wait)
				synctest.Wait()
				if left.dfRankSnapshot().DfCount != 2 || right.dfRankSnapshot().DfCount != 2 {
					t.Fatal("expected both PEs in the initial election")
				}

				gone1, gone2 := peerOrigin(1), peerOrigin(2)
				gone1.IsWithdraw, gone2.IsWithdraw = true, true
				left.exp.CircuitPortChanged(7, false)
				if early {
					right.a.Apply(gone1)
				}
				right.exp.CircuitPortChanged(7, false)
				if !early {
					right.a.Apply(gone1)
				}
				left.a.Apply(gone2)

				// Both links recover before either new RT4 reaches its peer.
				// Only the PE already alone at loss can forward immediately.
				left.exp.CircuitPortChanged(7, true)
				right.exp.CircuitPortChanged(7, true)
				l, r := left.dfRankSnapshot(), right.dfRankSnapshot()
				for _, v := range []uint32{100, 101} {
					if l.IsDF(v) || r.IsDF(v) != early {
						t.Fatalf("before RT4 delivery, V=%d: left=%+v right=%+v", v, l, r)
					}
				}
				right.a.Apply(peerOrigin(1))
				left.a.Apply(peerOrigin(2))
				time.Sleep(wait - time.Millisecond)
				synctest.Wait()
				l, r = left.dfRankSnapshot(), right.dfRankSnapshot()
				if l.DfReady != 0 || r.IsDF(100) || r.IsDF(101) != early {
					t.Fatalf("during discovery: left=%+v right=%+v", l, r)
				}
				time.Sleep(time.Millisecond)
				synctest.Wait()
				l, r = left.dfRankSnapshot(), right.dfRankSnapshot()
				if !l.IsDF(100) || l.IsDF(101) || r.IsDF(100) || !r.IsDF(101) {
					t.Fatalf("after discovery: left=%+v right=%+v", l, r)
				}
			})
		})
	}
}

func TestRFCDFReturnPeerTiming(t *testing.T) {
	for _, wait := range []time.Duration{0, 200 * time.Millisecond} {
		t.Run(wait.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				left, right := rfcLink(t, 1, false, false, wait), rfcLink(t, 2, false, false, wait)
				time.Sleep(3 * time.Second)
				synctest.Wait()
				left.exp.CircuitPortChanged(7, false)
				left.a.Apply(peerOrigin(1)) // reflected local origin
				left.exp.CircuitPortChanged(7, true)
				if !left.dfRankSnapshot().IsDF(101) {
					t.Fatal("reflected self counted as a peer")
				}
				// A new origin during the skipped wait re-elects immediately.
				left.a.Apply(peerOrigin(2))
				right.a.Apply(peerOrigin(1))
				l, r := left.dfRankSnapshot(), right.dfRankSnapshot()
				for _, v := range []uint32{100, 101} {
					if l.IsDF(v) == r.IsDF(v) || l.IsDF(v) != (v == 100) {
						t.Fatalf("late peer, V=%d: left=%+v right=%+v", v, l, r)
					}
				}
				left.exp.CircuitPortChanged(7, false)
				gone := peerOrigin(1)
				gone.IsWithdraw = true
				right.a.Apply(gone)
				left.exp.CircuitPortChanged(7, true)
				l, r = left.dfRankSnapshot(), right.dfRankSnapshot()
				if !r.IsDF(100) || l.DfReady != 0 {
					t.Fatal("known peer should remain DF until the advertisement arrives")
				}
				if wait == 0 {
					wait = 3 * time.Second
				} else if _, _, reason := left.a.DFOrigins(testESI, l); reason != "waiting (200ms)" {
					t.Fatalf("configured wait missing from es list: %q", reason)
				}
				time.Sleep(50 * time.Millisecond)
				right.a.Apply(peerOrigin(1))
				if r = right.dfRankSnapshot(); r.IsDF(100) || !r.IsDF(101) {
					t.Fatal("ready peer did not cede at receipt")
				}
				time.Sleep(wait - 51*time.Millisecond)
				synctest.Wait()
				if left.dfRankSnapshot().DfReady != 0 {
					t.Fatal("returning PE elected too early")
				}
				time.Sleep(time.Millisecond)
				synctest.Wait()
				if l = left.dfRankSnapshot(); !l.IsDF(100) || l.IsDF(101) {
					t.Fatal("returning PE missed the configured deadline")
				}
			})
		})
	}
}

func TestRFCDFReturnDuringDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := rfcLink(t, 1, false, false, 0)
		p.exp.CircuitPortChanged(7, false)
		p.exp.CircuitPortChanged(7, true)
		e := p.esis[testESI]
		if _, _, reason := p.a.DFOrigins(testESI, e); reason != "waiting" {
			t.Fatal("flap skipped incomplete discovery")
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		p.exp.CircuitPortChanged(7, false)
		p.a.SetESBook(&retryRankBook{fakeDFBook: &fakeDFBook{fh: p.fakeHeadend}})
		p.exp.CircuitPortChanged(7, true)
		if _, _, reason := p.a.DFOrigins(testESI, e); reason != "map write failed" {
			t.Fatalf("failed immediate publication: %q", reason)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if !p.dfRankSnapshot().IsDF(100) {
			t.Fatal("failed immediate rank write did not retry")
		}
	})
}
