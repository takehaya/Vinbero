package apply

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
)

type capacityRequests struct {
	mu    sync.Mutex
	calls [][]bgp.Family
}

func (r *capacityRequests) record(f []bgp.Family) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, f)
}

func (r *capacityRequests) check(t *testing.T, want ...bgp.Family) []bgp.Family {
	t.Helper()
	synctest.Wait()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(want) == 0 {
		if len(r.calls) != 0 {
			t.Fatalf("unexpected capacity requests %v", r.calls)
		}
		return nil
	}
	if len(r.calls) != 1 || !slices.Equal(r.calls[0], want) {
		t.Fatalf("capacity requests %v, want one replay of %v", r.calls, want)
	}
	got := r.calls[0]
	r.calls = nil
	return got
}

const capacitySID = "fd00:2:2:b::"

func capacityAddr(i int) string { return fmt.Sprintf("10.1.%d.%d", i/256, i%256) }

func capacityISD(i int) bgp.RouteEvent {
	return mupISD("65000:1", capacityAddr(i)+"/32", capacitySID, bgp.SIDStructure{})
}

func capacityT2ST(i int) bgp.RouteEvent {
	return mupT2ST("65000:1", capacityAddr(i), uint32(i+1), 32, 1, 1, "")
}

func capacityEVI(i int) bgp.RouteEvent {
	esi := [10]byte{0, 1, 0, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)}
	return perEVIAD("65000:1", "fd00::2", capacitySID, esi)
}

func fillCapacity(a *Applier, n int, route func(int) bgp.RouteEvent) {
	for i := range n {
		a.Apply(route(i))
	}
}

func TestCapacityRetryLastPath(t *testing.T) {
	for _, tc := range []struct {
		name  string
		limit int
		size  func(*Applier) int
		route func(int) bgp.RouteEvent
	}{
		{"per-ES", maxTrackedESADs, func(a *Applier) int { return a.evpn.perESRoutes }, func(i int) bgp.RouteEvent {
			ev := perESAD("fd00::2", testESI, false)
			ev.EVPN.RD = fmt.Sprintf("65000:%d", i+1)
			return ev
		}},
		{"per-EVI", maxTrackedEviADs, func(a *Applier) int { return a.evpn.perEVIRoutes }, capacityEVI},
		{"ISD", maxMUPDiscoveryRoutes, func(a *Applier) int { return len(a.mupISD) }, capacityISD},
		{"DSD", maxMUPDiscoveryRoutes, func(a *Applier) int { return len(a.mupDSD) }, func(i int) bgp.RouteEvent {
			return mupDSD("65000:1", capacityAddr(i), 1, uint32(i+1), capacitySID)
		}},
		{"T1ST", maxMUPSessions, func(a *Applier) int { return len(a.mupT1ST) }, func(i int) bgp.RouteEvent {
			return mupT1ST("65000:1", capacityAddr(i)+"/32", "203.0.113.5", uint32(i+1), 9, "")
		}},
		{"T2ST", maxMUPSessions, func(a *Applier) int { return len(a.mupT2ST) }, capacityT2ST},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, _ := evpnApplier(t)
				defer a.Close()
				var requests capacityRequests
				a.SetCapacityRetry(requests.record)
				fillCapacity(a, tc.limit, tc.route)
				extra := tc.route(tc.limit)
				a.Apply(extra)
				a.Apply(withdrawn(extra)) // untracked
				a.Apply(extra)
				other := tc.route(0)
				other.Source = mupRR2
				a.Apply(other)
				a.Apply(withdrawn(tc.route(0)))
				time.Sleep(time.Minute)
				requests.check(t)
				if n := tc.size(a); n != tc.limit {
					t.Fatalf("after partial withdrawal got %d keys, want %d", n, tc.limit)
				}

				a.Apply(withdrawn(other))
				reconcileTracked(t, a)
				if n := tc.size(a); n != tc.limit-1 {
					t.Fatalf("after last withdrawal got %d keys, want %d", n, tc.limit-1)
				}
				time.Sleep(9 * time.Second)
				requests.check(t)
				time.Sleep(time.Second)
				requests.check(t, extra.Family)
				a.Apply(extra)
				if n := tc.size(a); n != tc.limit {
					t.Fatalf("replay left %d keys, want %d", n, tc.limit)
				}
				a.Apply(withdrawn(extra))
				time.Sleep(time.Minute)
				requests.check(t)
			})
		})
	}
}

func TestCapacityRetryCrossFamilyLateSetup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := evpnApplier(t)
		defer a.Close()
		fillCapacity(a, maxMUPDiscoveryRoutes, capacityISD)
		v6 := mupISD("65000:1", "2001:db8::/64", capacitySID, bgp.SIDStructure{})
		v6.Family = bgp.FamilyMUPIPv6
		a.Apply(v6)
		replacement := capacityISD(0)
		replacement.MUP.SRv6SID = "::"
		a.Apply(replacement)
		time.Sleep(time.Minute)
		reconcileTracked(t, a)
		var requests capacityRequests
		a.SetCapacityRetry(requests.record)
		requests.check(t, bgp.FamilyMUPIPv6)
		a.SetCapacityRetry(requests.record)
		requests.check(t)
	})
}

func TestCapacityRetryFailedUplinkRemoval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, fh := evpnApplier(t)
		defer a.Close()
		var requests capacityRequests
		a.SetCapacityRetry(requests.record)
		first := capacityT2ST(0)
		first.MUP.SRv6SID = capacitySID
		a.Apply(first)
		fillCapacity(a, maxMUPSessions, func(i int) bgp.RouteEvent { return capacityT2ST(i + 1) })
		fh.mupUplinkDelErr = errors.New("delete failed")
		a.Apply(withdrawn(first))
		if err := a.ReconcileTracked(); err == nil || len(a.mupT2ST) != maxMUPSessions {
			t.Fatalf("failed delete should retain the session, err %v, keys %d", err, len(a.mupT2ST))
		}
		time.Sleep(time.Minute)
		requests.check(t)
		fh.mupUplinkDelErr = nil
		reconcileTracked(t, a)
		time.Sleep(10 * time.Second)
		requests.check(t, bgp.FamilyMUPIPv4)
	})
}

func TestCapacityRetryBurst(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := evpnApplier(t)
		defer a.Close()
		var requests capacityRequests
		a.SetCapacityRetry(requests.record)
		fillCapacity(a, maxTrackedEviADs+1, capacityEVI)
		fillCapacity(a, maxMUPDiscoveryRoutes+1, capacityISD)
		v6 := mupISD("65000:1", "2001:db8::/64", capacitySID, bgp.SIDStructure{})
		v6.Family = bgp.FamilyMUPIPv6
		a.Apply(v6)
		// Neither a per-ES nor a DSD release helps either full table.
		for _, ev := range []bgp.RouteEvent{
			perESAD("fd00::3", testESI, false),
			mupDSD("65000:2", "10.0.0.1", 1, 1, capacitySID),
		} {
			a.Apply(ev)
			a.Apply(withdrawn(ev))
		}
		time.Sleep(time.Minute)
		requests.check(t)
		a.Apply(withdrawn(capacityEVI(0)))
		time.Sleep(9 * time.Second)
		for i := range 100 {
			a.Apply(withdrawn(capacityISD(i)))
			a.Apply(withdrawn(capacityEVI(i + 1)))
		}
		requests.check(t)
		time.Sleep(time.Second)
		requests.check(t, bgp.FamilyEVPN, bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6)
		time.Sleep(time.Minute)
		requests.check(t)
	})
}

func TestCapacityRetryOnlyForUsableNewKeys(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := evpnApplier(t)
		defer a.Close()
		var requests capacityRequests
		a.SetCapacityRetry(requests.record)
		fillCapacity(a, maxTrackedEviADs, capacityEVI)
		denied, bad := capacityEVI(maxTrackedEviADs), capacityEVI(maxTrackedEviADs+1)
		denied.EVPN.RTs = nil
		bad.EVPN.SRv6SID = "::"
		a.Apply(denied)
		a.Apply(bad)
		a.Apply(capacityEVI(0))
		a.Apply(withdrawn(capacityEVI(0)))
		fillCapacity(a, maxMUPDiscoveryRoutes, capacityISD)
		for i := range maxMUPPathsPerKey + 1 {
			ev := capacityISD(0)
			ev.Source = bgp.PathSource{Peer: mupRR2.Peer, PathID: uint32(i)}
			a.Apply(ev)
		}
		a.Apply(withdrawn(capacityISD(1)))
		if a.capacity.timer != nil {
			t.Fatal("an import denial, invalid SID, known key or per-key path limit counted as a table refusal")
		}
		time.Sleep(time.Minute)
		requests.check(t)
	})
}

func TestCapacityRetryClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := evpnApplier(t)
		var requests capacityRequests
		a.SetCapacityRetry(requests.record)
		fillCapacity(a, maxMUPDiscoveryRoutes+1, capacityISD)
		a.Apply(withdrawn(capacityISD(0)))
		if a.capacity.timer == nil {
			t.Fatal("no timer armed before close")
		}
		a.Close()
		a.Close()
		time.Sleep(time.Minute)
		a.SetCapacityRetry(requests.record)
		reconcileTracked(t, a)
		requests.check(t)
	})
}

// A snapshot error must still leave sessions resolved against the routes
// delivered so far. A retry that came due inside the scope waits for that
// final pass. Retrying the snapshot error itself belongs to the server.
func TestCapacityRetryDuringFailedReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, fh := evpnApplier(t)
		defer a.Close()
		var requests capacityRequests
		a.SetCapacityRetry(requests.record)
		fillCapacity(a, maxMUPDiscoveryRoutes+1, capacityISD)
		a.Apply(withdrawn(capacityISD(0)))
		const ue = "192.0.2.1/32"
		a.Apply(mupT1ST("65000:2", ue, capacityAddr(0), 1, 9, ""))
		a.Apply(capacityT2ST(0))
		listErr := errors.New("snapshot interrupted")
		err := a.ReplayFamiliesAndReconcile([]bgp.Family{bgp.FamilyMUPIPv4}, func(scope ReplayScope) error {
			return scope(func() error {
				a.Apply(capacityISD(0))
				a.Apply(mupDSD("65000:3", "10.0.0.1", 1, 1, capacitySID))
				if fh.v4created[ue] != nil || len(fh.mupUplink) != 0 {
					t.Fatal("discovery swept sessions during replay")
				}
				time.Sleep(10 * time.Second)
				requests.check(t)
				return listErr
			})
		})
		if !errors.Is(err, listErr) || fh.v4created[ue] == nil || len(fh.mupUplink) != 1 {
			t.Fatalf("after partial replay: err %v, downlink %v, uplinks %d", err, fh.v4created[ue], len(fh.mupUplink))
		}
		requests.check(t, bgp.FamilyMUPIPv4)
		time.Sleep(time.Minute)
		requests.check(t)
	})
}

// Replay through the live built-in view. By the time the timer fires, one
// refused route is gone, one belongs to a plugin, and another may already
// have a path from a second reflector.
func TestCapacityRetryScopedReplay(t *testing.T) {
	for _, refill := range []bool{false, true} {
		t.Run(fmt.Sprintf("refill=%t", refill), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, _ := evpnApplier(t)
				defer a.Close()
				var requests capacityRequests
				a.SetCapacityRetry(requests.record)
				src := &ribSource{}
				d := demux.New(src, src, nil)
				claims := demux.NewClaimRegistry(nil)
				d.SetClaimRegistry(claims)
				if _, err := d.RegisterBuiltin("applier", nil, a.Apply); err != nil {
					t.Fatal(err)
				}
				if err := d.Start(); err != nil {
					t.Fatal(err)
				}
				defer d.Stop()
				announce := func(ev bgp.RouteEvent) {
					src.rib = append(src.rib, ev)
					src.handler(ev)
				}
				route := func(i int) bgp.RouteEvent { return fromPath(capacityISD(i), mupRR2, false, false) }
				for i := range maxMUPDiscoveryRoutes {
					announce(route(i))
				}
				gone, owned, live := route(maxMUPDiscoveryRoutes), route(maxMUPDiscoveryRoutes+1), route(maxMUPDiscoveryRoutes+2)
				owned.EndpointBehavior = pluginBehavior
				announce(gone)
				announce(owned)
				announce(live)
				announce(route(maxMUPDiscoveryRoutes + 3)) // still no room for this one on replay
				if err := claims.Claim("custom", []uint16{pluginBehavior}); err != nil {
					t.Fatal(err)
				}
				src.handler(withdrawn(gone))
				src.handler(withdrawn(route(0)))
				src.rib = slices.DeleteFunc(src.rib, func(ev bgp.RouteEvent) bool {
					return ev.MUP == gone.MUP || ev.MUP.Prefix == capacityAddr(0)+"/32"
				})
				first := fromPath(live, mupRR1, false, false)
				if refill {
					announce(first)
				}
				time.Sleep(10 * time.Second)
				families := requests.check(t, bgp.FamilyMUPIPv4)
				err := a.ReplayFamiliesAndReconcile(families, func(scope ReplayScope) error {
					return d.ReplayBuiltinScoped("applier", families, scope)
				})
				if err != nil {
					t.Fatal(err)
				}
				entry := func(ev bgp.RouteEvent) *mupISDEntry {
					return a.mupISD[mupISDKey{rd: ev.MUP.RD, prefix: ev.MUP.Prefix}]
				}
				if entry(gone) != nil || entry(owned) != nil || entry(live) == nil {
					t.Fatalf("after replay: gone %v, owned %v, live %v", entry(gone), entry(owned), entry(live))
				}
				if refill {
					src.handler(withdrawn(first))
				}
				if e := entry(live); e == nil || e.source != live.Source {
					t.Fatalf("missing path from %v after replay: %v", live.Source, e)
				}
				time.Sleep(time.Minute)
				requests.check(t)
				// The refusal during replay needs a new release, even if
				// a path of an accepted key was withdrawn meanwhile.
				src.handler(withdrawn(route(1)))
				time.Sleep(20 * time.Second)
				requests.check(t, bgp.FamilyMUPIPv4)
			})
		})
	}
}

// A replay for a binding change can deliver all discovery routes even
// before any capacity refusal. The tracked pass after delivery must cover
// every session, including when the snapshot ended with an error.
func TestMUPReplayDefersDiscoverySweeps(t *testing.T) {
	for _, listErr := range []error{nil, errors.New("snapshot interrupted")} {
		t.Run(fmt.Sprintf("interrupted=%t", listErr != nil), func(t *testing.T) {
			a, fh := evpnApplier(t)
			defer a.Close()
			for i := range 3 {
				a.Apply(mupT1ST("65000:2", capacityAddr(i)+"/32", "192.0.2.1", uint32(i+1), 9, ""))
				a.Apply(capacityT2ST(i + 3))
			}
			err := a.ReplayAndReconcile(func(scope ReplayScope) error {
				return scope(func() error {
					a.Apply(mupISD("65000:1", "192.0.2.1/32", capacitySID, bgp.SIDStructure{}))
					a.Apply(mupDSD("65000:3", "10.0.0.1", 1, 1, capacitySID))
					if len(fh.v4created) != 0 || len(fh.mupUplink) != 0 {
						t.Error("discovery swept sessions inside the replay scope")
					}
					return listErr
				})
			})
			if !errors.Is(err, listErr) {
				t.Fatalf("replay returned %v, want %v", err, listErr)
			}
			for i := range 3 {
				if fh.v4created[capacityAddr(i)+"/32"] == nil || fh.mupUplink[mupUplinkKey{0, capacityAddr(i + 3), uint32(i + 4), 32}] == nil {
					t.Errorf("tracked pass missed downlink or uplink %d", i)
				}
			}
		})
	}
}

// One key leaves and returns every ten seconds. Each time it takes the
// slot before the replay can admit the extra key, until the last flap.
func TestCapacityRetryFlappingKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := evpnApplier(t)
		defer a.Close()
		var requests capacityRequests
		a.SetCapacityRetry(requests.record)
		fillCapacity(a, maxTrackedEviADs, capacityEVI)
		extra := capacityEVI(maxTrackedEviADs)
		a.Apply(extra)
		for tick := 1; tick <= 61; tick++ {
			a.Apply(withdrawn(capacityEVI(0)))
			if tick < 61 {
				a.Apply(capacityEVI(0))
			}
			time.Sleep(10 * time.Second)
			if !slices.Contains([]int{1, 3, 7, 15, 31, 61}, tick) {
				requests.check(t)
				continue
			}
			families := requests.check(t, bgp.FamilyEVPN)
			if err := a.ReplayFamiliesAndReconcile(families, func(scope ReplayScope) error {
				return scope(func() error { a.Apply(extra); return nil })
			}); err != nil {
				t.Fatal(err)
			}
		}
		if len(a.evpn.paths[evpnRouteKeyOf(extra.EVPN)]) == 0 {
			t.Fatal("last replay did not admit the extra key")
		}
		a.Apply(capacityEVI(0))
		a.Apply(withdrawn(extra))
		time.Sleep(10 * time.Second)
		requests.check(t, bgp.FamilyEVPN)
	})
}

func TestCapacityRetrySummarizesReplayRefusals(t *testing.T) {
	a, _ := evpnApplier(t)
	defer a.Close()
	fillCapacity(a, maxTrackedEviADs, capacityEVI)
	fillCapacity(a, maxMUPDiscoveryRoutes, capacityISD)
	core, logs := observer.New(zap.WarnLevel)
	a.logger = zap.New(core)
	extra := capacityEVI(maxTrackedEviADs)
	if err := a.ReplayAndReconcile(func(scope ReplayScope) error {
		return scope(func() error {
			a.Apply(extra)
			a.Apply(capacityISD(maxMUPDiscoveryRoutes))
			a.Apply(capacityISD(maxMUPDiscoveryRoutes + 1))
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	if got := logs.TakeAll(); len(got) != 1 || got[0].ContextMap()["routes"] != int64(3) {
		t.Fatalf("want one warning for three routes, got %v", got)
	}
	a.Apply(extra)
	if logs.Len() != 1 {
		t.Error("live refusal missing its own warning")
	}
}

// Another replay can admit a route while the batch is waiting. Keep
// uncovered families and any release after a refusal within the snapshot.
func TestCapacityRetryInterveningReplay(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		alsoV6, releaseDuring bool
		want                  []bgp.Family
	}{
		{name: "admitted"},
		{name: "other family", alsoV6: true, want: []bgp.Family{bgp.FamilyMUPIPv6}},
		{name: "new release", releaseDuring: true, want: []bgp.Family{bgp.FamilyMUPIPv4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, _ := evpnApplier(t)
				defer a.Close()
				var requests capacityRequests
				a.SetCapacityRetry(requests.record)
				fillCapacity(a, maxMUPDiscoveryRoutes, capacityISD)
				extra := capacityISD(maxMUPDiscoveryRoutes)
				a.Apply(extra)
				if tc.alsoV6 {
					v6 := mupISD("65000:1", "2001:db8::/64", capacitySID, bgp.SIDStructure{})
					v6.Family = bgp.FamilyMUPIPv6
					a.Apply(v6)
				}
				a.Apply(withdrawn(capacityISD(0)))
				time.Sleep(time.Second)
				err := a.ReplayFamiliesAndReconcile([]bgp.Family{bgp.FamilyMUPIPv4}, func(scope ReplayScope) error {
					return scope(func() error {
						a.Apply(extra)
						if tc.releaseDuring {
							a.Apply(capacityISD(maxMUPDiscoveryRoutes + 1))
							a.Apply(withdrawn(capacityISD(1)))
						}
						return nil
					})
				})
				if err != nil || a.mupISD[mupISDKey{rd: extra.MUP.RD, prefix: extra.MUP.Prefix}] == nil {
					t.Fatalf("intervening replay did not admit the waiting route, err %v", err)
				}
				time.Sleep(9 * time.Second)
				requests.check(t, tc.want...)
			})
		})
	}
}

// After a refused key disappears, even an empty family snapshot can
// clear the old refusal and its backoff before another slot opens.
func TestCapacityRetryCleanSnapshotBeforeRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := evpnApplier(t)
		defer a.Close()
		var requests capacityRequests
		a.SetCapacityRetry(requests.record)
		fillCapacity(a, maxMUPDiscoveryRoutes+1, capacityISD)
		a.Apply(withdrawn(capacityISD(0)))
		a.Apply(capacityISD(0))
		time.Sleep(10 * time.Second)
		fams := requests.check(t, bgp.FamilyMUPIPv4)
		extra := capacityISD(maxMUPDiscoveryRoutes)
		replay := func(events ...bgp.RouteEvent) {
			t.Helper()
			err := a.ReplayFamiliesAndReconcile(fams, func(scope ReplayScope) error {
				return scope(func() error {
					for _, ev := range events {
						a.Apply(ev)
					}
					return nil
				})
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		replay(extra)
		a.Apply(withdrawn(extra))
		replay()
		a.Apply(withdrawn(capacityISD(0)))
		time.Sleep(time.Minute)
		requests.check(t)
		a.Apply(capacityISD(0))
		a.Apply(extra)
		a.Apply(withdrawn(capacityISD(0)))
		time.Sleep(10 * time.Second)
		requests.check(t, bgp.FamilyMUPIPv4)
	})
}

// IPv4 and IPv6 share the table. A clean IPv6 result cannot shorten
// its wait while IPv4 keeps hitting the same limit.
func TestCapacityRetryMixedFamilyBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := evpnApplier(t)
		defer a.Close()
		var requests capacityRequests
		a.SetCapacityRetry(requests.record)
		fillCapacity(a, maxMUPDiscoveryRoutes, capacityISD)
		v4 := capacityISD(maxMUPDiscoveryRoutes)
		v6 := mupISD("65000:1", "2001:db8::/64", capacitySID, bgp.SIDStructure{})
		v6.Family = bgp.FamilyMUPIPv6
		a.Apply(v4)
		for _, delay := range []time.Duration{10 * time.Second, 20 * time.Second, 40 * time.Second} {
			a.Apply(v6)
			a.Apply(withdrawn(capacityISD(0)))
			a.Apply(capacityISD(0))
			a.Apply(v6)
			a.Apply(withdrawn(v6))
			time.Sleep(delay - time.Second)
			requests.check(t)
			time.Sleep(time.Second)
			fams := requests.check(t, bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6)
			err := a.ReplayFamiliesAndReconcile(fams, func(scope ReplayScope) error {
				return scope(func() error { a.Apply(v4); return nil })
			})
			if err != nil {
				t.Fatal(err)
			}
			// A clean IPv6 snapshot must not reset the shared delay
			// while the IPv4 refusal is still outstanding.
			err = a.ReplayFamiliesAndReconcile([]bgp.Family{bgp.FamilyMUPIPv6}, func(scope ReplayScope) error {
				return scope(func() error { return nil })
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		// Only IPv4 asked for the ISD replay. A different family
		// sharing its table can hit the limit before the read fails.
		a.Apply(withdrawn(capacityISD(0)))
		time.Sleep(80 * time.Second)
		fams := append(requests.check(t, bgp.FamilyMUPIPv4), bgp.FamilyMUPIPv6)
		listErr := errors.New("snapshot interrupted")
		err := a.ReplayFamiliesAndReconcile(fams, func(scope ReplayScope) error {
			return scope(func() error { a.Apply(v4); a.Apply(v6); return listErr })
		})
		if !errors.Is(err, listErr) {
			t.Fatal(err)
		}
		a.Apply(withdrawn(capacityISD(1)))
		time.Sleep(159 * time.Second)
		requests.check(t)
		time.Sleep(time.Second)
		requests.check(t, bgp.FamilyMUPIPv6)
	})
}

// A requested snapshot can refuse a key, then remove another key.
// The release starts the next batch with the increased delay.
func TestCapacityRetryReleaseAfterReplayRefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := evpnApplier(t)
		defer a.Close()
		var requests capacityRequests
		a.SetCapacityRetry(requests.record)
		fillCapacity(a, maxMUPDiscoveryRoutes+1, capacityISD)
		a.Apply(withdrawn(capacityISD(0)))
		a.Apply(capacityISD(0))
		time.Sleep(10 * time.Second)
		fams := requests.check(t, bgp.FamilyMUPIPv4)
		err := a.ReplayFamiliesAndReconcile(fams, func(scope ReplayScope) error {
			return scope(func() error {
				a.Apply(capacityISD(maxMUPDiscoveryRoutes))
				replacement := capacityISD(0)
				replacement.MUP.SRv6SID = "::"
				a.Apply(replacement)
				return nil
			})
		})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(19 * time.Second)
		requests.check(t)
		time.Sleep(time.Second)
		requests.check(t, bgp.FamilyMUPIPv4)
	})
}

// Reading the next family can fail after EVPN has already refused a
// route again. Count the refusal once across retries of the same read.
func TestCapacityRetryPartialSnapshotBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := evpnApplier(t)
		defer a.Close()
		var requests capacityRequests
		a.SetCapacityRetry(requests.record)
		fillCapacity(a, maxTrackedEviADs+1, capacityEVI)
		a.Apply(withdrawn(capacityEVI(0)))
		a.Apply(capacityEVI(0))
		time.Sleep(10 * time.Second)
		fams := append(requests.check(t, bgp.FamilyEVPN), bgp.FamilyMUPIPv4)
		listErr := errors.New("MUP snapshot interrupted")
		for range 2 {
			err := a.ReplayFamiliesAndReconcile(fams, func(scope ReplayScope) error {
				return scope(func() error { a.Apply(capacityEVI(maxTrackedEviADs)); return listErr })
			})
			if !errors.Is(err, listErr) {
				t.Fatal(err)
			}
		}
		a.Apply(withdrawn(capacityEVI(0)))
		time.Sleep(19 * time.Second)
		requests.check(t)
		time.Sleep(time.Second)
		requests.check(t, bgp.FamilyEVPN)
	})
}

// A MUP release can occur as soon as the EVPN part of the replay
// settles. Replacing the batch must leave no timer running after Close.
func TestCapacityRetryStopsTimerBeforeNextRelease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := evpnApplier(t)
		fillCapacity(a, maxTrackedEviADs+1, capacityEVI)
		fillCapacity(a, maxMUPDiscoveryRoutes+1, capacityISD)
		a.Apply(withdrawn(capacityEVI(0)))
		first := a.capacity.timer
		if first == nil {
			t.Fatal("missing EVPN timer")
		}

		a.evpnMu.Lock()
		a.capacity.settleLocked(refusedEVPN, tablePerES, tablePerEVI)
		a.evpnMu.Unlock()
		a.Apply(withdrawn(capacityISD(0)))
		second := a.capacity.timer
		a.Close()
		if second == nil || second == first {
			t.Fatal("MUP release did not start its own timer")
		}
		if first.Stop() || second.Stop() {
			t.Fatal("a capacity timer was still running after Close")
		}
	})
}

// The old batch expires while a replay is delivering routes. A slot
// opened after that replay refused a route needs a new, longer wait.
func TestCapacityRetryExpiredBatchDuringReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := evpnApplier(t)
		defer a.Close()
		var requests capacityRequests
		a.SetCapacityRetry(requests.record)
		fillCapacity(a, maxMUPDiscoveryRoutes+2, capacityISD)
		v6 := mupISD("65000:1", "2001:db8::/64", capacitySID, bgp.SIDStructure{})
		v6.Family = bgp.FamilyMUPIPv6
		a.Apply(v6)
		a.Apply(withdrawn(capacityISD(0)))
		time.Sleep(9 * time.Second)

		fams := []bgp.Family{bgp.FamilyMUPIPv4}
		err := a.ReplayFamiliesAndReconcile(fams, func(scope ReplayScope) error {
			return scope(func() error {
				a.Apply(capacityISD(maxMUPDiscoveryRoutes))
				a.Apply(capacityISD(maxMUPDiscoveryRoutes + 1))
				time.Sleep(2 * time.Second)
				requests.check(t)
				bad := capacityISD(1)
				bad.MUP.SRv6SID = "::"
				a.Apply(bad)
				return nil
			})
		})
		if err != nil {
			t.Fatal(err)
		}
		// IPv6 was due at ten seconds and was outside this snapshot.
		requests.check(t, bgp.FamilyMUPIPv6)
		time.Sleep(19 * time.Second)
		requests.check(t)
		time.Sleep(time.Second)
		requests.check(t, bgp.FamilyMUPIPv4)
	})
}

// A replay that first encounters a full table starts no backoff.
// If it covers a waiting request and still refuses a route, the
// next slot release must wait twice as long.
func TestCapacityRetrySnapshotRefusal(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pending bool
		wait    time.Duration
	}{
		{"first refusal", false, 10 * time.Second},
		{"intervening replay", true, 20 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, _ := evpnApplier(t)
				defer a.Close()
				var requests capacityRequests
				a.SetCapacityRetry(requests.record)
				fillCapacity(a, maxMUPDiscoveryRoutes, capacityISD)
				extra := capacityISD(maxMUPDiscoveryRoutes)
				if tc.pending {
					a.Apply(extra)
					a.Apply(withdrawn(capacityISD(0)))
					a.Apply(capacityISD(0))
					time.Sleep(time.Second)
				}
				err := a.ReplayFamiliesAndReconcile([]bgp.Family{bgp.FamilyMUPIPv4}, func(scope ReplayScope) error {
					return scope(func() error { a.Apply(extra); return nil })
				})
				if err != nil {
					t.Fatal(err)
				}
				a.Apply(withdrawn(capacityISD(1)))
				time.Sleep(tc.wait - time.Second)
				requests.check(t)
				time.Sleep(time.Second)
				requests.check(t, bgp.FamilyMUPIPv4)
			})
		})
	}
}

// IPv6 hits the limit during a replay. Its next wait doubles only if
// that replay also covers the expired IPv4 request in the same table.
func TestCapacityRetryExpiredBatchSharedLimit(t *testing.T) {
	for _, tc := range []struct {
		name        string
		coverV4     bool
		requestedV4 bool
		wait        time.Duration
	}{
		{name: "both families", coverV4: true, wait: 20 * time.Second},
		{name: "IPv6 only", wait: 10 * time.Second},
		{name: "IPv6 with IPv4 already requested", requestedV4: true, wait: 10 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, _ := evpnApplier(t)
				defer a.Close()
				var requests capacityRequests
				a.SetCapacityRetry(requests.record)
				old := mupISD("65000:1", "2001:db8::/64", capacitySID, bgp.SIDStructure{})
				old.Family = bgp.FamilyMUPIPv6
				a.Apply(old)
				fillCapacity(a, maxMUPDiscoveryRoutes, capacityISD)
				v4 := capacityISD(maxMUPDiscoveryRoutes - 1)
				if tc.requestedV4 {
					// The worker has already chosen IPv6 for this replay.
					// A queued IPv4 request will run in a later pass.
					a.Apply(withdrawn(capacityISD(1)))
					time.Sleep(10 * time.Second)
					requests.check(t, bgp.FamilyMUPIPv4)
					a.Apply(capacityISD(1))
					a.Apply(v4)
				}
				a.Apply(withdrawn(capacityISD(0)))
				time.Sleep(9 * time.Second)

				fams := []bgp.Family{bgp.FamilyMUPIPv6}
				if tc.coverV4 {
					fams = []bgp.Family{bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6}
				} else {
					a.Apply(v4)
				}
				err := a.ReplayFamiliesAndReconcile(fams, func(scope ReplayScope) error {
					return scope(func() error {
						if tc.coverV4 {
							a.Apply(v4)
						}
						v6 := mupISD("65000:1", "2001:db8:1::/64", capacitySID, bgp.SIDStructure{})
						v6.Family = bgp.FamilyMUPIPv6
						a.Apply(v6)
						time.Sleep(2 * time.Second)
						requests.check(t)
						old.MUP.SRv6SID = "::"
						a.Apply(old)
						return nil
					})
				})
				if err != nil {
					t.Fatal(err)
				}
				if !tc.coverV4 {
					requests.check(t, bgp.FamilyMUPIPv4)
				}
				time.Sleep(tc.wait - time.Second)
				requests.check(t)
				time.Sleep(time.Second)
				requests.check(t, bgp.FamilyMUPIPv6)
			})
		})
	}
}
