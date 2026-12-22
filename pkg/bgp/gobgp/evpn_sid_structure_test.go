package gobgp

import (
	"strings"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// A PE whose locator is fd00:1:2:3::/64 advertises its EVPN SIDs with their
// SID Structure, so a receiver derives the PE's outer source fd00:1:2:3::
// instead of assuming /48 and keying the PE as fd00:1:2::.
func TestEVPNAdvertiseCarriesSIDStructure(t *testing.T) {
	st := bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16}
	esi := [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}
	base := bgp.EVPNRoute{
		RD:           "65000:100",
		RTs:          []string{"65000:100"},
		SRv6SID:      "fd00:1:2:3:10::",
		SIDStructure: st,
		NextHop:      "2001:db8::1",
	}
	rt2 := base
	rt2.Type, rt2.MAC = bgp.EVPNRouteTypeMACIP, "02:00:00:00:00:01"
	rt3 := base
	rt3.Type = bgp.EVPNRouteTypeInclusiveMulticast
	rt1 := base
	rt1.Type, rt1.ESI, rt1.EthernetTag = bgp.EVPNRouteTypeEthernetAD, esi, 100

	for name, tc := range map[string]struct {
		r      bgp.EVPNRoute
		encode func(bgp.EVPNRoute) (*apiutil.Path, error)
	}{
		"RT2":         {rt2, encodeEVPNMacPath},
		"RT3":         {rt3, encodeEVPNMulticastPath},
		"per-EVI RT1": {rt1, encodeEVPNEthernetADPath},
	} {
		t.Run(name, func(t *testing.T) {
			p, err := tc.encode(tc.r)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			got := decodeEVPNRoute(p)
			if got == nil {
				t.Fatal("decodeEVPNRoute returned nil")
			}
			if got.SRv6SID != tc.r.SRv6SID || got.SIDStructure != st {
				t.Errorf("SID/structure = %q/%+v, want %q/%+v", got.SRv6SID, got.SIDStructure, tc.r.SRv6SID, st)
			}
			if got.RemoteSrc != "fd00:1:2:3::" {
				t.Errorf("RemoteSrc = %q, want fd00:1:2:3::", got.RemoteSrc)
			}
		})
	}
}

// Vinbero sends the whole SID, so a structure that signals a transposition
// would make the receiver fold label bits that are not there.
func TestEVPNAdvertiseRefusesTransposedSIDStructure(t *testing.T) {
	r := bgp.EVPNRoute{
		Type:         bgp.EVPNRouteTypeMACIP,
		RD:           "65000:100",
		MAC:          "02:00:00:00:00:01",
		SRv6SID:      "fd00:1:2:3:10::",
		SIDStructure: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, TranspositionLen: 16, TranspositionOffset: 64},
		NextHop:      "2001:db8::1",
	}
	if _, err := encodeEVPNMacPath(r); err == nil || !strings.Contains(err.Error(), "transposition") {
		t.Errorf("encodeEVPNMacPath = %v, want a transposition error", err)
	}
}
