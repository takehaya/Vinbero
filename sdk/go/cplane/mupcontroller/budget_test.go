package mupcontroller

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
)

// sessions builds n ST1 routes towards one endpoint and the ISD they share.
func sessions(t *testing.T, n int) []cplane.Event {
	t.Helper()
	rd := bgp.NewRouteDistinguisherTwoOctetAS(65000, 7)
	var teid [4]byte
	binary.BigEndian.PutUint32(teid[:], 256)
	events := make([]cplane.Event, 0, n+1)
	for i := 0; i < n; i++ {
		prefix := netip.MustParsePrefix(fmt.Sprintf("10.64.%d.%d/32", i/256, i%256))
		events = append(events, route(t, bgp.NewMUPType1SessionTransformedRoute(rd, prefix, netip.AddrFrom4(teid), 9, netip.MustParseAddr("172.16.0.1"), nil)))
	}
	sid := bgp.NewPathAttributePrefixSID(bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L3Service,
		bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:a:0:100::"), bgp.ENDM_GTP4E,
			bgp.NewSRv6SIDStructureSubSubTLV(32, 16, 8, 72, 0, 0))))
	return append(events, route(t, bgp.NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("172.16.0.0/24")), sid))
}

// The host may deliver as many paths as the registration's input max_paths
// allows. The controller's view holds that many, rather than refusing at its
// own default of 4,096 while the host keeps sending.
func TestViewHoldsWhatTheHostDelivers(t *testing.T) {
	events := sessions(t, 4096) // 4,097 paths with the ISD
	for _, tc := range []struct {
		maxPaths uint32
		complete bool
	}{
		{0, false},    // a host that does not say: the default of 4,096
		{4096, false}, // the host's default
		{8192, true},
	} {
		t.Run(fmt.Sprint(tc.maxPaths), func(t *testing.T) {
			input := inputConfig(`,"observe_only":false`)
			input.MaxPaths = tc.maxPaths
			r := &recorder{}
			c, err := New(input, r, func(cplane.LogLevel, string) {})
			if err != nil {
				t.Fatal(err)
			}
			results := c.Update(replay(events))
			if !tc.complete {
				if len(results) == 0 || results[0].Disposition != cplane.InputIncomplete {
					t.Fatalf("results = %+v, want the view's budget to refuse 4,097 paths", results)
				}
				return
			}
			if len(results) != 0 {
				t.Fatalf("results = %+v, want 4,097 paths accepted", results)
			}
			if len(r.sets) == 0 || len(r.sets[len(r.sets)-1].Headends) != 4096 {
				t.Fatalf("declared %d sets, want one with 4,096 headends", len(r.sets))
			}
		})
	}
}

// The engine's default work bound does not grow with the View, so the largest
// View a host can deliver must still fit it: 65,535 sessions and their ISD at
// the input limit of 65,536 paths spend 6 * 65,535 + 4 = 393,214 units and
// resolve without the input being refused.
func TestDefaultWorkHoldsTheLargestView(t *testing.T) {
	if testing.Short() {
		t.Skip("builds 65,536 paths")
	}
	input := inputConfig(`,"observe_only":false`)
	input.MaxPaths = cplane.MaxInputPaths
	r := &recorder{}
	c, err := New(input, r, func(cplane.LogLevel, string) {})
	if err != nil {
		t.Fatal(err)
	}
	if got := c.engine.Limits().MaxWork; got != resolve.DefaultMaxWork {
		t.Fatalf("work bound %d at %d paths, want the default %d", got, cplane.MaxInputPaths, resolve.DefaultMaxWork)
	}
	if results := c.Update(replay(sessions(t, cplane.MaxInputPaths-1))); len(results) != 0 {
		t.Fatalf("results = %+v, want 65,536 paths resolved within the default work", results)
	}
	if len(r.sets) == 0 || len(r.sets[len(r.sets)-1].Headends) != cplane.MaxInputPaths-1 {
		t.Fatalf("declared %d sets, want one with 65,535 headends", len(r.sets))
	}
}
