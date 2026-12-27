package cplane

import (
	"fmt"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// BenchmarkOwnerRoutes measures an entire refresh with the declaration
// already accepted. Perturb the ledger outside the timer. Every difference
// should cause exactly one update to the in-memory advertiser.
func BenchmarkOwnerRoutes(b *testing.B) { benchmarkOwnerRoutes(b, false) }

func BenchmarkObservedOwnerRoutes(b *testing.B) { benchmarkOwnerRoutes(b, true) }

func benchmarkOwnerRoutes(b *testing.B, observed bool) {
	for _, n := range []int{1000, 10000, 100000} {
		for _, changes := range []int{0, 1, n} {
			b.Run(fmt.Sprintf("routes=%d/changed=%d", n, changes), func(b *testing.B) {
				adv := &fakeAdvertiser{}
				set := NewAdvertiseSet(adv, NewLeases())
				sids := NewLocalSIDSet(&fakeAllocator{}, newFakeSIDOps(), nil, nil)
				if _, _, err := sids.Apply(ownerA, []LocalSID{{Name: "s", Locator: "main", Slot: 33}}, unlimited); err != nil {
					b.Fatal(err)
				}
				p, err := NewPluginOps(PluginOpsConfig{Owner: ownerA, Headend: newFakeHeadendOps(), Advertise: set, LocalSIDs: sids, Capabilities: testCaps(), Guard: NewGuard(testScope(), testLocators(), testBindings())})
				if err != nil {
					b.Fatal(err)
				}
				if observed {
					observeForTest(p)
				}
				routes := make([]AdvertisedRoute, n)
				for i := range routes {
					routes[i] = AdvertisedRoute{Family: bgp.FamilyVPNv4, VRF: testVRF, Prefix: fmt.Sprintf("10.%d.%d.%d/32", i>>16, (i>>8)&255, i&255), SRv6SID: "fd00:1::1", NextHop: "2001:db8::1"}
				}
				p.applyMu.Lock()
				p.holdAdvertiseDeclLocked(routes, 1)
				err = p.applyStandingRoutesLocked()
				p.applyMu.Unlock()
				if err != nil || set.LiveCount(ownerA) != n {
					b.Fatalf("initial apply: %v (%d live)", err, set.LiveCount(ownerA))
				}
				b.ReportAllocs()
				for b.Loop() {
					b.StopTimer()
					adv.advertise = adv.advertise[:0]
					if changes != 0 {
						for k, r := range set.live[ownerA] {
							r.NextHop = "2001:db8::2"
							set.live[ownerA][k] = r
							if changes == 1 {
								break
							}
						}
					}
					b.StartTimer()
					if _, err := p.ReconcileAdvertised(b.Context(), testVRF); err != nil {
						b.Fatal(err)
					}
					if len(adv.advertise) != changes || len(adv.withdrawn) != 0 {
						b.Fatal("unexpected BGP writes", len(adv.advertise), len(adv.withdrawn))
					}
				}
			})
		}
	}
}
