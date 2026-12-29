package apply

import (
	"fmt"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"go.uber.org/zap"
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
