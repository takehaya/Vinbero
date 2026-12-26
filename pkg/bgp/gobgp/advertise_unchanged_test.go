package gobgp

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// A route advertised again as it is reaches no neighbor, in every kind of
// family a plugin advertises: one that is registered again declares its
// routes anew, and its peers must not see that.
func TestAdvertisingAnUnchangedRouteSendsNothing(t *testing.T) {
	ctx := context.Background()
	opaque := bgp.Family("test_opaque_advertise_unchanged")
	spec := opaqueTestSpec(opaque)
	registerOpaqueTestFamily(t, spec)
	const nextHop = "2001:db8::1"
	// advertise sends the n-th route of the family with the SID, or for a
	// family without one the next hop, that v selects.
	for _, tc := range []struct {
		family    bgp.Family
		api       *gobgpapi.Family
		advertise func(s *Session, n, v int) error
	}{
		{bgp.FamilyVPNv4, &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP, Safi: gobgpapi.Family_SAFI_MPLS_VPN}, func(s *Session, n, v int) error {
			return s.Advertise(ctx, bgp.VPNRoute{Family: bgp.FamilyVPNv4, RD: "65000:100", RTs: []string{"65000:100"},
				Prefix: fmt.Sprintf("10.0.%d.0/24", n), SRv6SID: fmt.Sprintf("fd00:2:2:%x::", v), NextHop: nextHop})
		}},
		{bgp.FamilyIPv6Unicast, &gobgpapi.Family{Afi: gobgpapi.Family_AFI_IP6, Safi: gobgpapi.Family_SAFI_UNICAST}, func(s *Session, n, v int) error {
			return s.AdvertiseUnicast(ctx, bgp.UnicastRoute{Prefix: fmt.Sprintf("2001:db8:%x::/48", 0x100+n), NextHop: fmt.Sprintf("2001:db8::%x", v)})
		}},
		{opaque, &gobgpapi.Family{Afi: gobgpapi.Family_Afi(spec.AFI), Safi: gobgpapi.Family_Safi(spec.SAFI)}, func(s *Session, n, v int) error {
			rd, err := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, uint32(100+n)).Serialize()
			if err != nil {
				return err
			}
			return s.AdvertiseOpaque(ctx, bgp.OpaqueRoute{Family: opaque, NLRI: append(rd, 0, 0, 0, 0x2a),
				RTs: []string{"65000:100"}, SRv6SID: fmt.Sprintf("fd00:2:2:%x::", v), EndpointBehavior: 0x8001, NextHop: nextHop})
		}},
	} {
		t.Run(string(tc.family), func(t *testing.T) {
			port := freePort(t)
			s := startWithdrawSpeaker(t, port, []bgp.Family{tc.family})
			nb := withdrawNeighbor(t, uint32(port), []*gobgpapi.Family{tc.api})
			var (
				mu   sync.Mutex
				seen = map[string]int{}
			)
			if err := nb.WatchEvent(ctx, gobgpsrv.WatchEventMessageCallbacks{OnPathUpdate: func(paths []*apiutil.Path, _ time.Time) {
				mu.Lock()
				defer mu.Unlock()
				for _, p := range paths {
					seen[p.Nlri.String()]++
				}
			}}, gobgpsrv.WatchUpdate(false, "", "")); err != nil {
				t.Fatal(err)
			}
			waitEstablishedWithNeighbor(t, s)
			for i, step := range []struct {
				name string
				v    int
				want int // updates of route 0 so far
			}{
				{"new", 0xa, 1},
				{"unchanged", 0xa, 1},
				{"changed", 0xc, 2},
			} {
				// Updates of one session arrive in order, so once the next
				// route is there the neighbor has seen all that came before.
				for _, route := range [][2]int{{0, step.v}, {i + 1, 0xb}} {
					if err := tc.advertise(s, route[0], route[1]); err != nil {
						t.Fatalf("%s: %v", step.name, err)
					}
				}
				waitUntil(t, "the neighbor to receive the next route", func() bool {
					mu.Lock()
					defer mu.Unlock()
					return len(seen) == i+2
				})
				mu.Lock()
				updates := 0
				for _, n := range seen {
					updates += n
				}
				if got := updates - (i + 1); got != step.want {
					t.Errorf("%s: the neighbor received %d updates of the route, want %d: %v", step.name, got, step.want, seen)
				}
				mu.Unlock()
			}
		})
	}
}
