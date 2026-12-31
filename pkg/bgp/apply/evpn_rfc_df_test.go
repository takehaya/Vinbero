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
		if err := a.RT4Failed(testESI); err != nil {
			t.Fatal(err)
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
		a.RT4Sent(testESI)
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
