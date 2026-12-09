package gobgp

import (
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// An encoded path reports why it could not be encoded in EncodingError, and a
// nil NLRI leaves no identity behind: both a nil interface and a typed-nil
// pointer are the same missing destination.
func TestEncodeBGPPathMissingNLRI(t *testing.T) {
	var typedNil *gobgppkt.IPAddrPrefix
	tests := []struct {
		name string
		nlri gobgppkt.NLRI
	}{
		{"nil interface", nil},
		{"typed nil pointer", typedNil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := encodeBGPPath(&apiutil.Path{Family: gobgppkt.RF_IPv6_UC, Nlri: tc.nlri}, false)
			if out.EncodingError != "missing NLRI" {
				t.Fatalf("EncodingError = %q, want \"missing NLRI\"", out.EncodingError)
			}
			if out.NLRI != nil || out.RouteKey != nil || out.Attributes != nil {
				t.Errorf("a missing NLRI produced payload: NLRI=%v RouteKey=%v Attributes=%v",
					out.NLRI, out.RouteKey, out.Attributes)
			}
			if out.AFI != gobgppkt.AFI_IP6 || out.SAFI != gobgppkt.SAFI_UNICAST {
				t.Errorf("family = (%d,%d), want IPv6 unicast", out.AFI, out.SAFI)
			}
		})
	}
}

// A nil attribute aborts the attribute set. The route key is kept -- the
// destination is known -- but no partial set is exposed that could look
// complete to a consumer.
func TestEncodeBGPPathNilAttribute(t *testing.T) {
	nlri, err := gobgppkt.NewIPAddrPrefix(netip.MustParsePrefix("2001:db8::/64"))
	if err != nil {
		t.Fatalf("NewIPAddrPrefix: %v", err)
	}
	var typedNil *gobgppkt.PathAttributeOrigin

	tests := []struct {
		name string
		attr gobgppkt.PathAttributeInterface
	}{
		{"nil interface", nil},
		{"typed nil pointer", typedNil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := encodeBGPPath(&apiutil.Path{
				Family: gobgppkt.RF_IPv6_UC,
				Nlri:   nlri,
				Attrs:  []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0), tc.attr},
			}, false)
			if want := "encode attribute 1: nil attribute"; out.EncodingError != want {
				t.Fatalf("EncodingError = %q, want %q", out.EncodingError, want)
			}
			if out.RouteKey == nil {
				t.Error("the route key was lost with the failed attribute")
			}
			if out.Attributes != nil {
				t.Errorf("a partial attribute set was exposed: %v", out.Attributes)
			}
		})
	}
}

// An opaque NLRI's destination is the framer's key bytes, not its full wire
// form, and the full bytes still travel as the NLRI.
func TestEncodeBGPPathOpaqueRouteKey(t *testing.T) {
	name := bgp.Family("test_opaque_encode_key")
	registerOpaqueTestFamily(t, opaqueTestSpec(name))

	fam := gobgppkt.NewFamily(opaqueTestAFI, opaqueTestSAFI)
	nlri, err := gobgppkt.NewPluginOpaqueNLRI(fam, opaqueTestNLRI(t))
	if err != nil {
		t.Fatalf("NewPluginOpaqueNLRI: %v", err)
	}
	out := encodeBGPPath(&apiutil.Path{Family: fam, Nlri: nlri}, false)
	if out.EncodingError != "" {
		t.Fatalf("EncodingError = %q", out.EncodingError)
	}
	if string(out.RouteKey) != string(nlri.Key) {
		t.Errorf("RouteKey = %x, want the framer key %x", out.RouteKey, nlri.Key)
	}
	if string(out.NLRI) != string(nlri.Raw) {
		t.Errorf("NLRI = %x, want the wire NLRI %x", out.NLRI, nlri.Raw)
	}
}

// NLRI types with no compact key fall back to their textual form. EVPN is
// one: its ESI and labels can change without changing the destination.
func TestEncodeBGPPathFallbackRouteKey(t *testing.T) {
	p := rt2Path(t, "aa:bb:cc:00:00:01", "fd00:2:2:d2::")
	out := encodeBGPPath(p, false)
	if out.EncodingError != "" {
		t.Fatalf("EncodingError = %q", out.EncodingError)
	}
	if want := p.Nlri.String(); string(out.RouteKey) != want {
		t.Errorf("RouteKey = %q, want the NLRI string %q", out.RouteKey, want)
	}
}
