package apply

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func TestDFLinkRepeatCreate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newESISpeaker(t, 1, true)
		create := func() {
			t.Helper()
			entry := p.esis[testESI]
			if err := p.a.WriteOperatorES(testESI, func() error {
				entry.DfMode = bpf.DFRFC7432
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if err := p.exp.ConfigureES(testESI, "10.0.0.1:1", entry.LocalPeSrcAddr, true, true); err != nil {
				t.Fatal(err)
			}
		}
		create()
		time.Sleep(time.Second)
		create() // The operator write cancels the first wait. RT4 remains installed.
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if !p.esis[testESI].IsDF(100) {
			t.Fatal("automatic segment never became ready after repeated es create")
		}
	})
}

func TestDFLinkRollback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newESISpeaker(t, 1, false)
		e := p.esis[testESI]
		e.DfMode = bpf.DFRFC7432
		p.exp.CircuitPortChanged(7, false)
		if err := p.exp.ConfigureES(testESI, "10.0.0.1:1", e.LocalPeSrcAddr, true, false); err != nil {
			t.Fatal(err)
		}
		for _, up := range []bool{true, false} {
			saveErr := errors.New("save failed")
			err := p.a.WriteOperatorES(testESI, func() error {
				p.esis[testESI] = &bpf.EsiEntry{LocalAttached: 1, LocalPeSrcAddr: e.LocalPeSrcAddr}
				p.exp.CircuitPortChanged(7, up)
				p.esis[testESI] = e // the segment book puts the old entry back
				return saveErr
			})
			if p.dfRankSnapshot().DfReady != 0 {
				t.Fatal("rollback skipped discovery or retained a lost rank")
			}
			time.Sleep(3 * time.Second)
			synctest.Wait()
			if !errors.Is(err, saveErr) || p.exp.DFLinkStatus(testESI).Advertised != up || e.IsDF(100) != up {
				t.Fatalf("link up=%t during rollback: err=%v entry=%+v", up, err, e)
			}
		}
		p.exp.CircuitPortChanged(7, true)
		if p.dfRankSnapshot().DfReady != 0 {
			t.Fatal("loss during the operator write qualified for immediate return")
		}
	})
}

func TestDFLinkResetRetry(t *testing.T) {
	for _, immediate := range []bool{false, true} {
		t.Run(fmt.Sprint(immediate), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				automatic := !immediate
				p := newESISpeaker(t, 1, automatic)
				e := p.esis[testESI]
				e.DfMode, e.DfReady, e.DfCount = bpf.DFRFC7432, 1, 1
				if err := p.exp.ConfigureES(testESI, "10.0.0.1:1", e.LocalPeSrcAddr, true, automatic); err != nil {
					t.Fatal(err)
				}
				p.a.SetESBook(&retryRankBook{fakeDFBook: &fakeDFBook{fh: p.fakeHeadend}})
				p.exp.CircuitPortChanged(7, false)
				if _, _, reason := p.a.DFOrigins(testESI, e); reason != "map reset failed" {
					t.Fatalf("missing reset failure: %q", reason)
				}
				if !immediate {
					time.Sleep(time.Second)
					synctest.Wait()
					if e.DfReady != 0 {
						t.Fatal("rank reset was not retried during the outage")
					}
					if reason := p.exp.AutoESIError(testESI); reason != "no running circuit" {
						t.Fatalf("stale automatic route error: %q", reason)
					}
				}
				p.exp.CircuitPortChanged(7, true)
				p.a.evpn.esMu.Lock()
				ready := e.DfReady
				p.a.evpn.esMu.Unlock()
				if ready != 0 {
					t.Fatal("stale DF rank survived the failed reset")
				}
				time.Sleep(3 * time.Second)
				synctest.Wait()
				if !e.IsDF(100) {
					t.Fatal("failed reset prevented recovery")
				}
			})
		})
	}
}

func TestDFLinkReplacedOrigin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newESISpeaker(t, 1, false)
		e := p.esis[testESI]
		e.DfMode = bpf.DFRFC7432
		p.exp.CircuitPortChanged(7, false)
		configure := func() {
			t.Helper()
			if err := p.exp.ConfigureES(testESI, "10.0.0.1:1", e.LocalPeSrcAddr, true, false); err != nil {
				t.Fatal(err)
			}
		}
		configure()
		if err := p.a.WriteOperatorES(testESI, func() error {
			e.LocalPeSrcAddr = netip.MustParseAddr("2001:db8::2").As16()
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// The old publication completes between the write and the new push.
		p.exp.CircuitPortChanged(7, true)
		if _, _, reason := p.a.DFOrigins(testESI, e); reason != "RT4 not advertised" {
			t.Fatalf("old origin armed a wait: %q", reason)
		}
		time.Sleep(4 * time.Second)
		synctest.Wait()
		if e.DfReady != 0 {
			t.Fatal("old origin started the new attachment's wait")
		}
		configure()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if !e.IsDF(100) {
			t.Fatal("new origin did not start its own wait")
		}
	})
}

func TestDFLinkOriginAfterReadFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, f := evpnApplier(t)
		seedLocalEsi(f, testESI, "2001:db8::2")
		e := f.esis[testESI]
		e.DfMode = bpf.DFRFC7432
		// The exporter acknowledged the old address while the map was
		// unreadable. Only the election can detect the mismatch now.
		f.esiGetErr = errors.New("map unavailable")
		a.RT4SentFrom(testESI, netip.MustParseAddr("2001:db8::1"), true)
		a.evpn.esMu.Lock()
		f.esiGetErr = nil
		a.evpn.esMu.Unlock()
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if _, _, reason := a.DFOrigins(testESI, e); e.DfReady != 0 || reason != "RT4 not advertised" {
			t.Fatalf("old origin survived map recovery: ready=%d reason=%q", e.DfReady, reason)
		}
	})
}

func TestDFLinkResetDuringElection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, f := evpnApplier(t)
		seedLocalEsi(f, testESI, "2001:db8::1")
		e := f.esis[testESI]
		e.DfMode, e.DfReady, e.DfCount = bpf.DFRFC7432, 1, 1
		a.SetESBook(&retryRankBook{fakeDFBook: &fakeDFBook{fh: f}})
		if err := a.RT4Failed(testESI); err == nil {
			t.Fatal("expected the first reset to fail")
		}
		a.Apply(esPath("1:1", "192.0.2.1", 1))
		a.evpn.esMu.Lock()
		count := e.DfCount
		a.evpn.esMu.Unlock()
		if count != 1 {
			t.Fatal("peer RT4 published a new rank during reset")
		}
		// Upserting the same attachment can reuse the stale ready rank.
		if err := a.WriteOperatorES(testESI, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if e.DfReady != 0 || e.DfCount != 0 {
			t.Fatal("upsert canceled the pending reset")
		}
	})
}

func TestDFLinkLateRT4Sent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, f := evpnApplier(t)
		defer a.Close()
		seedLocalEsi(f, testESI, "2001:db8::1")
		f.esis[testESI].DfMode = bpf.DFRFC7432
		if err := a.WriteOperatorES(testESI, func() error {
			delete(f.esis, testESI)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// An in-flight add may complete after deletion but before DisableES.
		a.RT4Sent(testESI)
		if a.evpn.dfTimers[testESI] != nil {
			t.Fatal("late RT4 armed an election timer for a deleted segment")
		}
	})
}

func TestDFLinkReturnBeforeReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, f := evpnApplier(t)
		seedLocalEsi(f, testESI, "2001:db8::1")
		e := f.esis[testESI]
		e.DfMode, e.DfReady, e.DfCount = bpf.DFRFC7432, 1, 1
		f.esiGetErr = errors.New("map unavailable")
		if err := a.RT4Failed(testESI); err == nil {
			t.Fatal("expected read failure")
		}
		a.RT4Sent(testESI)
		time.Sleep(time.Second)
		synctest.Wait()
		a.evpn.esMu.Lock()
		f.esiGetErr = nil
		a.evpn.esMu.Unlock()
		time.Sleep(time.Second)
		synctest.Wait()
		a.evpn.esMu.Lock()
		ready := e.DfReady
		a.evpn.esMu.Unlock()
		if ready != 0 {
			t.Fatal("rank not cleared after map recovery")
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		if !e.IsDF(100) {
			t.Fatal("lost a publication while the map was unavailable")
		}
	})
}

// Run all four combinations over the same full mesh. Each has its own ESI,
// RD and pair of ports, and shares no election state with the other three.
type dfWirePE struct {
	session  *gobgp.Session
	listen   int
	applier  *Applier
	exporter *export.EVPNExporter
}

func dfWireID(k int) [10]byte { return [10]byte{0, 2, 1, 2, 3, 4, byte(k + 1)} }

func newDFMesh(t *testing.T, size int, maps []*bpf.MapOperations, opts ...Option) []dfWirePE {
	t.Helper()
	peers := make([]dfWirePE, size)
	for i := range peers {
		p := &peers[i]
		p.session, p.listen = segmentSpeaker(t, i+1)
		loc := testLocatorManager(t)
		mem := newFakeHeadend()
		var dp dataPlane = mem
		if maps != nil {
			dp = maps[i]
		}
		p.applier = NewApplier(dp, loc, vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop(), opts...)
		t.Cleanup(p.applier.Close)
		addr := netip.MustParseAddr(fmt.Sprintf("2001:db8::%d", i+1))
		p.exporter = export.NewEVPNExporter(p.session.AsEVPNProducer(gobgp.ProducerExport), nil, loc, addr.String(), zap.NewNop())
		p.exporter.SetMACMobility(p.applier)
		for k := range 4 {
			id := dfWireID(k)
			e := &bpf.EsiEntry{LocalAttached: 1, LocalPeSrcAddr: addr.As16()}
			if k%2 == 1 {
				e.DfMode = bpf.DFRFC7432
			}
			e.SetAutoESIRoutes(k >= 2)
			if maps == nil {
				mem.esis[id] = e
			} else if err := maps[i].CreateEsi(id, e); err != nil {
				t.Fatal(err)
			}
			p.applier.ReelectDF(id)
			for j := range 2 {
				p.exporter.CircuitChanged(uint32(10+k*2+j), 0, uint16(100+j), id, true)
			}
			if err := p.exporter.ConfigureES(id, fmt.Sprintf("10.0.0.%d:%d", i+1, k+1), addr.As16(), k%2 == 1, k >= 2); err != nil {
				t.Fatal(err)
			}
		}
		d := demux.New(p.session, p.session, zap.NewNop())
		if _, err := d.RegisterBuiltin("applier", []bgp.Family{bgp.FamilyEVPN}, p.applier.Apply); err != nil {
			t.Fatal(err)
		}
		if err := d.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Stop)
	}
	for i, p := range peers {
		for j := range i {
			a, b := fmt.Sprintf("127.0.0.%d", j+1), fmt.Sprintf("127.0.0.%d", i+1)
			segmentPeer(t, peers[j].session, b, a, 0)
			segmentPeer(t, p.session, a, b, peers[j].listen)
		}
	}
	return peers
}

func (p dfWirePE) port(j int, up bool) {
	for k := range 4 {
		p.exporter.CircuitPortChanged(uint32(10+2*k+j), up)
	}
}

func (p dfWirePE) links(up bool) { p.port(0, up); p.port(1, up) }

// Verify both the imported RIB and the applier, even when removing a path
// does not move a service. Legacy can still name self on a disconnected PE:
// only the surviving PEs can deliver a frame to the CE.
func (p dfWirePE) verdict(t *testing.T, k, local int, live []int) (string, bool) {
	t.Helper()
	id := dfWireID(k)
	var rib []int
	err := p.session.ListRoutes(bgp.FamilyEVPN, func(ev bgp.RouteEvent) {
		if r := ev.EVPN; r != nil && r.Type == bgp.EVPNRouteTypeEthernetSegment && r.ESI == id {
			rib = append(rib, int(netip.MustParseAddr(r.NextHop).As16()[15]))
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(rib)
	up := slices.Contains(live, local)
	want := slices.DeleteFunc(slices.Clone(live), func(i int) bool { return local == i })
	ok := slices.Equal(rib, want) && p.exporter.DFLinkStatus(id).Advertised == up
	p.applier.evpn.esMu.Lock()
	defer p.applier.evpn.esMu.Unlock()
	e, err := p.applier.fdbBd.GetEsi(id)
	if err != nil {
		t.Fatal(err)
	}
	if k%2 == 0 {
		winner := local
		if len(live) > 0 {
			winner = min(winner, live[0])
		}
		return fmt.Sprint(e.DfPeSrcAddr[15]), ok && int(e.DfPeSrcAddr[15]) == winner
	}
	if !up {
		return "-", ok && e.DfReady == 0 && e.DfCount == 0 && p.applier.evpn.dfTimers[id] == nil
	}
	roles := ""
	for _, v := range []uint32{100, 101, 103} {
		owns := e.IsDF(v)
		ok = ok && owns == (local == live[int(v)%len(live)])
		if owns {
			roles += "Y"
		} else {
			roles += "-"
		}
	}
	return roles, ok && e.DfReady != 0 && int(e.DfCount) == len(live) && int(e.DfRank) == slices.Index(live, local)
}

func waitDFMesh(t *testing.T, peers []dfWirePE, step string, live ...int) {
	t.Helper()
	for until := time.Now().Add(15 * time.Second); ; {
		var observed [4][]string
		ok := true
		for k := range 4 {
			for i, p := range peers {
				v, match := p.verdict(t, k, i+1, live)
				observed[k] = append(observed[k], v)
				ok = ok && match
			}
		}
		if ok {
			t.Logf("%s live=%v legacy, RFC(100/101/103), automatic legacy, automatic RFC: %v", step, live, observed)
			return
		}
		if time.Now().After(until) {
			t.Fatalf("%s live=%v got %v", step, live, observed)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

type legacyLinkWire struct{ *esiSpeaker }

func (w legacyLinkWire) PushEVPNEthernetSegment(_ context.Context, r bgp.EVPNRoute) error {
	return w.queue(r, false)
}

func (w legacyLinkWire) WithdrawEVPNEthernetSegment(context.Context, bgp.EVPNESKey) error {
	return w.queue(*w.updates[len(w.updates)-1].EVPN, true)
}

type failingDFBook struct {
	*fakeDFBook
	failures int
}

func (b *failingDFBook) WriteDF(id [bpf.ESILen]byte, previous, df [16]byte, manual bool) ([16]byte, error) {
	if b.failures > 0 {
		b.failures--
		return [16]byte{}, errors.New("DF write failed")
	}
	return b.fakeDFBook.WriteDF(id, previous, df, manual)
}

func TestLegacyDFLinkRecovery(t *testing.T) {
	for _, fault := range []string{"read", "write", "repeated"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				wire := legacyLinkWire{&esiSpeaker{}}
				p, q := newESISpeakerWith(t, 1, false, wire), newESISpeaker(t, 2, false)
				one, two := p.esis[testESI], q.esis[testESI]
				book := &failingDFBook{fakeDFBook: &fakeDFBook{fh: p.fakeHeadend, advertised: true}}
				p.a.SetESBook(book)
				stop := p.exp.StartRT4Retry(t.Context())
				defer stop()
				synctest.Wait()
				p.a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "2001:db8::2")})
				q.a.Apply(wire.updates[0])
				p.exp.CircuitPortChanged(7, false)
				q.a.Apply(wire.updates[1])
				if two.DfPeSrcAddr != two.LocalPeSrcAddr {
					t.Fatal("PE2 did not take over")
				}
				if err := p.a.WriteOperatorDF(testESI, func() error {
					book.operator = map[[bpf.ESILen]byte][16]byte{testESI: two.LocalPeSrcAddr}
					_, err := p.a.fdbBd.SetEsiDfPe(testESI, two.LocalPeSrcAddr)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				switch fault {
				case "read":
					p.esiGetErr = errors.New("read failed")
				case "write":
					book.failures = 1
				case "repeated":
					book.failures = 3
				}
				p.exp.CircuitPortChanged(7, true)
				p.a.evpn.esMu.Lock()
				p.esiGetErr = nil
				attempts := book.failures + 1
				p.a.evpn.esMu.Unlock()
				q.a.Apply(wire.updates[2])
				for range attempts {
					p.a.evpn.esMu.Lock()
					noDF := one.DfPeSrcAddr == two.LocalPeSrcAddr && two.DfPeSrcAddr == one.LocalPeSrcAddr
					p.a.evpn.esMu.Unlock()
					if !noDF {
						t.Fatal("expected no forwarder until map recovery")
					}
					time.Sleep(time.Second)
					synctest.Wait()
				}
				if one.DfPeSrcAddr != one.LocalPeSrcAddr || two.DfPeSrcAddr != one.LocalPeSrcAddr || book.failures != 0 {
					t.Fatalf("want only PE1 forwarding after recovery, DFs %x, %x", one.DfPeSrcAddr, two.DfPeSrcAddr)
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if len(wire.updates) != 3 {
					t.Fatalf("expected add, withdraw, add only, got %d updates", len(wire.updates))
				}
			})
		})
	}
}

func TestLegacyDFLinkRetryLifetime(t *testing.T) {
	for _, change := range []string{"manual", "rollback", "delete/recreate", "origin", "rfc7432", "detach", "missing", "superseded", "close"} {
		t.Run(change, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newESISpeaker(t, 1, false)
				e := p.esis[testESI]
				origin := netip.AddrFrom16(e.LocalPeSrcAddr)
				manual := netip.MustParseAddr("2001:db8::2").As16()
				e.DfPeSrcAddr = manual
				counter := &dfReadCounter{fdbBdOps: p.a.fdbBd}
				p.a.fdbBd = counter
				p.esiGetErr = errors.New("read failed")
				p.a.LegacyRT4Changed(testESI, origin)
				p.a.evpn.esMu.Lock()
				p.esiGetErr = nil
				switch change {
				case "origin":
					e.LocalPeSrcAddr = netip.MustParseAddr("2001:db8::3").As16()
				case "rfc7432":
					e.DfMode, e.DfRank, e.DfCount = bpf.DFRFC7432, 1, 2
				case "detach":
					e.LocalAttached = 0
				case "missing":
					delete(p.esis, testESI)
				}
				p.a.evpn.esMu.Unlock()
				switch change {
				case "manual", "rollback":
					failure := errors.New("save failed")
					err := p.a.WriteOperatorDF(testESI, func() error {
						time.Sleep(time.Second)
						synctest.Wait()
						if e.DfPeSrcAddr != manual {
							t.Fatal("timer elected during a save")
						}
						if change == "rollback" {
							return failure
						}
						return nil
					})
					if (change == "rollback") != errors.Is(err, failure) {
						t.Fatal(err)
					}
				case "delete/recreate":
					if err := p.a.WriteOperatorES(testESI, func() error { delete(p.esis, testESI); return nil }); err != nil {
						t.Fatal(err)
					}
					p.esis[testESI] = e
				case "superseded":
					p.a.LegacyRT4Changed(testESI, netip.MustParseAddr("2001:db8::3"))
				case "close":
					p.a.Close()
				}
				time.Sleep(time.Second)
				synctest.Wait()
				want := manual
				if change == "rollback" {
					want = e.LocalPeSrcAddr
				}
				if e.DfPeSrcAddr != want || (change == "rfc7432" && e.DfCount != 2) {
					t.Fatalf("wrong election after %s: %+v", change, e)
				}
				reads := counter.reads.Load()
				if change == "close" && reads != 1 {
					t.Fatal("timer read after Close")
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if counter.reads.Load() != reads {
					t.Fatal("retry did not stop")
				}
			})
		})
	}
}

// A new link notification during a save is owed even if replay against
// the committed or restored entry fails. An older timer is not.
func TestLegacyDFLinkDeferredRetry(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		t.Run(fmt.Sprintf("rollback=%t", rollback), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newESISpeaker(t, 1, false)
				e := p.esis[testESI]
				manual := netip.MustParseAddr("2001:db8::2").As16()
				e.DfPeSrcAddr = manual
				book := &failingDFBook{fakeDFBook: &fakeDFBook{fh: p.fakeHeadend, advertised: true}, failures: 1}
				p.a.SetESBook(book)
				err := p.a.WriteOperatorDF(testESI, func() error {
					p.a.LegacyRT4Changed(testESI, netip.AddrFrom16(e.LocalPeSrcAddr))
					if book.failures == 0 {
						t.Fatal("link callback elected against a provisional entry")
					}
					if rollback {
						return errors.New("save failed")
					}
					return nil
				})
				if (err != nil) != rollback || book.failures != 0 {
					t.Fatalf("missing replay, err=%v", err)
				}
				time.Sleep(time.Second)
				synctest.Wait()
				if e.DfPeSrcAddr != e.LocalPeSrcAddr {
					t.Fatal("lost the link election after a failed replay")
				}
			})
		})
	}
}

func TestLegacyDFLinkAfterModeChange(t *testing.T) {
	p := newESISpeaker(t, 1, false)
	e := p.esis[testESI]
	// A legacy notification can arrive after an operator has already
	// switched the entry to RFC mode, keeping the same source address.
	e.DfMode, e.DfCount, e.DfRank, e.DfReady = bpf.DFRFC7432, 2, 1, 1
	p.a.LegacyRT4Changed(testESI, netip.AddrFrom16(e.LocalPeSrcAddr))
	if e.DfCount != 2 || e.DfRank != 1 {
		t.Fatal("stale legacy callback recomputed the RFC rank")
	}
}

func TestLegacyDFLinkDuringWrite(t *testing.T) {
	p := newESISpeaker(t, 1, false)
	e := p.esis[testESI]
	manual := netip.MustParseAddr("2001:db8::2").As16()
	e.DfPeSrcAddr = manual
	p.a.LegacyRT4Changed(testESI, netip.MustParseAddr("2001:db8::3"))
	if e.DfPeSrcAddr != manual {
		t.Fatal("an old origin overrode the operator's DF")
	}
	// The segment book restores the DF on rollback. The link event
	// must still take effect after the book puts the entry back.
	failure := errors.New("save failed")
	err := p.a.WriteOperatorES(testESI, func() error {
		delete(p.esis, testESI)
		p.exp.CircuitPortChanged(7, false)
		p.esis[testESI] = e
		return failure
	})
	if !errors.Is(err, failure) || e.DfPeSrcAddr != e.LocalPeSrcAddr {
		t.Fatalf("lost withdrawal during rollback: %v, DF %x", err, e.DfPeSrcAddr)
	}
	e.DfPeSrcAddr = manual
	p.exp.CircuitPortChanged(7, true)
	if e.DfPeSrcAddr != e.LocalPeSrcAddr {
		t.Fatal("local RT4 return failed to replace a manual DF set during loss")
	}
}

// Set the higher address on both PEs and on either PE alone. A local
// operator choice is invisible to the other PE. After a withdrawal and
// return, both must be back in the same election.
func TestDFLinkManualDF(t *testing.T) {
	peers := newDFMesh(t, 2, nil)
	waitDFMesh(t, peers, "start", 1, 2)
	manual := netip.MustParseAddr("2001:db8::2").As16()
	for _, writers := range [][]int{{1, 2}, {1}, {2}} {
		for lost, p := range peers {
			label := fmt.Sprintf("df-set PE2 on %v, flap PE%d", writers, lost+1)
			for _, n := range writers {
				a := peers[n-1].applier
				// Both legacy segments. RFC mode refuses the override at
				// the RPC and follows the same link changes without it.
				for _, k := range []int{0, 2} {
					id := dfWireID(k)
					if err := a.WriteOperatorDF(id, func() error {
						a.evpn.esMu.Lock()
						defer a.evpn.esMu.Unlock()
						_, err := a.fdbBd.SetEsiDfPe(id, manual)
						return err
					}); err != nil {
						t.Fatal(err)
					}
					if got, _ := peers[n-1].verdict(t, k, n, []int{1, 2}); got != "2" {
						t.Fatalf("%s: PE%d lost manual DF before the flap: %s", label, n, got)
					}
				}
			}
			p.links(false)
			waitDFMesh(t, peers, label+" down", 2-lost)
			p.links(true)
			waitDFMesh(t, peers, label+" up", 1, 2)
		}
	}
}

// Sample the origin table and rank under the same lock as RT4 import.
// Once PE1 is visible, PE2 must already have handed back service 100.
func (p dfWirePE) receivedReturn(t *testing.T, k int) bool {
	t.Helper()
	id := dfWireID(k)
	p.applier.evpn.esMu.Lock()
	defer p.applier.evpn.esMu.Unlock()
	e, err := p.applier.fdbBd.GetEsi(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.applier.evpn.esOrigins.candidates(id, netip.AddrFrom16(e.LocalPeSrcAddr))) != 2 {
		return false
	}
	if e.IsDF(100) || !e.IsDF(101) {
		t.Fatalf("PE2 did not cede at RT4 receipt on segment %d: %+v", k, e)
	}
	return true
}

func TestDFLinkWire(t *testing.T) {
	t.Run("200ms", func(t *testing.T) {
		const wait = 200 * time.Millisecond
		p := newDFMesh(t, 2, nil, WithEVPNDFWait(wait))
		waitDFMesh(t, p, "start", 1, 2)
		p[0].links(false)
		waitDFMesh(t, p, "PE2 took over", 2)
		start := time.Now()
		p[0].links(true)
		for _, k := range []int{1, 3} {
			for !p[1].receivedReturn(t, k) && time.Since(start) < wait {
				time.Sleep(time.Millisecond)
			}
			if time.Since(start) >= wait {
				t.Fatalf("PE2 did not cede segment %d before the wait ended", k)
			}
		}
		waitDFMesh(t, p, "PE1 returned", 1, 2)
		if elapsed := time.Since(start); elapsed < wait || elapsed >= 2*time.Second {
			t.Fatalf("PE1 returned in %s, want at least %s and less than 2s", elapsed, wait)
		}
	})
	t.Run("pair", func(t *testing.T) {
		p := newDFMesh(t, 2, nil)
		waitDFMesh(t, p, "start", 1, 2)
		p[0].port(0, false)
		waitDFMesh(t, p, "one VLAN lost", 1, 2)
		p[0].port(1, false)
		waitDFMesh(t, p, "DF lost", 2)
		p[0].links(true)
		waitDFMesh(t, p, "DF returned", 1, 2)
		p[1].links(false)
		waitDFMesh(t, p, "non-DF lost", 1)
		p[0].links(false)
		waitDFMesh(t, p, "both lost")
		p[1].links(true)
		waitDFMesh(t, p, "only PE2 returned", 2)
	})
	t.Run("three", func(t *testing.T) {
		p := newDFMesh(t, 3, nil)
		waitDFMesh(t, p, "start", 1, 2, 3)
		p[0].links(false)
		waitDFMesh(t, p, "DF lost", 2, 3)
	})
}

func TestLegacyDFRetryLogs(t *testing.T) {
	for _, fault := range []string{"read", "write", "cancel", "deferred"} {
		t.Run(fault, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, f := evpnApplier(t)
				defer a.Close()
				origin := netip.MustParseAddr("2001:db8::1")
				seedLocalEsi(f, testESI, origin.String())
				core, logs := observer.New(zap.InfoLevel)
				a.logger = zap.New(core)
				book := &failingDFBook{fakeDFBook: &fakeDFBook{fh: f}}
				a.SetESBook(book)
				change := func() { a.LegacyRT4Changed(testESI, origin) }
				if fault == "deferred" {
					if err := a.WriteOperatorDF(testESI, func() error { change(); return nil }); err != nil {
						t.Fatal(err)
					}
					if logs.FilterLevelExact(zap.WarnLevel).Len() != 0 {
						t.Fatal("successful deferred election reported a retry")
					}
					logs.TakeAll()
				}
				counter := &dfReadCounter{fdbBdOps: a.fdbBd}
				a.fdbBd = counter
				if fault == "write" {
					book.failures = 5
				} else {
					f.esiGetErr = errors.New("read failed")
				}
				if fault == "deferred" {
					if err := a.WriteOperatorDF(testESI, func() error { change(); return nil }); err != nil {
						t.Fatal(err)
					}
				} else {
					change()
				}
				time.Sleep(4 * time.Second)
				synctest.Wait()
				if count := counter.reads.Load(); count != 5 {
					t.Fatalf("expected one attempt and four retries, got %d reads", count)
				}
				entries := logs.TakeAll()
				if len(entries) != 1 || entries[0].Level != zap.WarnLevel || entries[0].ContextMap()["esi"] != bpf.FormatESI(testESI) {
					t.Fatalf("want one warning over five attempts, got %v", entries)
				}
				a.evpn.esMu.Lock()
				f.esiGetErr = nil
				a.evpn.esMu.Unlock()
				if fault == "cancel" {
					a.Close()
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				entries = logs.TakeAll()
				if len(entries) != 1 || entries[0].Level != zap.InfoLevel || entries[0].ContextMap()["esi"] != bpf.FormatESI(testESI) {
					t.Fatalf("want one retry completion, got %v", entries)
				}
			})
		})
	}
}

func TestLegacyDFRetryGuards(t *testing.T) {
	for _, event := range []string{"fired", "reelect", "closed", "close during save", "provisional delete", "provisional election"} {
		t.Run(event, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, f := evpnApplier(t)
				defer a.Close()
				origin := netip.MustParseAddr("2001:db8::1")
				manual := netip.MustParseAddr("2001:db8::2").As16()
				seedLocalEsi(f, testESI, origin.String())
				e := f.esis[testESI]
				e.DfPeSrcAddr = manual
				change := func() { a.LegacyRT4Changed(testESI, origin) }
				if event == "closed" {
					a.Close()
					change()
				} else if event == "close during save" {
					if err := a.WriteOperatorDF(testESI, func() error { change(); a.Close(); return nil }); err != nil {
						t.Fatal(err)
					}
				} else {
					f.esiGetErr = errors.New("read failed")
					change()
				}
				want := manual
				switch event {
				case "fired":
					// Run the callback of an already fired timer after
					// the newer command wins esMu and cancels it.
					r := a.evpn.linkRetries[testESI]
					if err := a.WriteOperatorDF(testESI, func() error {
						f.esiGetErr = nil
						e.DfPeSrcAddr = manual
						return nil
					}); err != nil {
						t.Fatal(err)
					}
					a.retryLegacyLink(testESI, r)
				case "reelect":
					a.ReelectDF(testESI) // its own lookup fails too
				case "provisional delete", "provisional election":
					failure := errors.New("save failed")
					err := a.WriteOperatorES(testESI, func() error {
						f.esiGetErr = nil
						if event == "provisional delete" {
							delete(f.esis, testESI)
						}
						a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: rt4(testESI, "2001:db8::2")})
						f.esis[testESI] = e
						e.DfPeSrcAddr = manual
						f.esiGetErr = errors.New("replay failed")
						return failure
					})
					if !errors.Is(err, failure) {
						t.Fatal(err)
					}
					want = origin.As16()
				}
				a.evpn.esMu.Lock()
				f.esiGetErr = nil
				a.evpn.esMu.Unlock()
				time.Sleep(2 * time.Second)
				synctest.Wait()
				if e.DfPeSrcAddr != want {
					t.Fatalf("DF after %s = %x, want %x", event, e.DfPeSrcAddr, want)
				}
			})
		})
	}
}
