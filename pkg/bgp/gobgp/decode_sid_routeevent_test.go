package gobgp

import (
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// vpnPathWithPrefixSID builds a VPNv4 path carrying one Prefix-SID attribute
// with the given service TLVs, so decoding runs through the same conversion
// point the subscription and the loc-rib snapshot use.
func vpnPathWithPrefixSID(t *testing.T, tlvs ...gobgppkt.PrefixSIDTLVInterface) *apiutil.Path {
	t.Helper()
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	nlri, err := gobgppkt.NewLabeledVPNIPAddrPrefix(netip.MustParsePrefix("10.0.0.0/24"), *gobgppkt.NewMPLSLabelStack(0), rd)
	if err != nil {
		t.Fatalf("NewLabeledVPNIPAddrPrefix: %v", err)
	}
	psid := &gobgppkt.PathAttributePrefixSID{TLVs: tlvs}
	return &apiutil.Path{
		Family: gobgppkt.RF_IPv4_VPN,
		Nlri:   nlri,
		Attrs:  []gobgppkt.PathAttributeInterface{psid},
	}
}

// A Prefix-SID whose Information Sub-TLV cannot describe a SID leaves the
// decoded route without one, rather than with the unusable value.
func TestRouteEventWithoutUsableSID(t *testing.T) {
	unusable := gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service,
		&gobgppkt.SRv6InformationSubTLV{SID: make([]byte, 15)})

	ev, ok := pathToRouteEvent(vpnPathWithPrefixSID(t, unusable))
	if !ok {
		t.Fatal("path not delivered")
	}
	if ev.VPN == nil {
		t.Fatal("VPN route not decoded")
	}
	if ev.VPN.SRv6SID != "" {
		t.Errorf("SRv6SID = %q, want none", ev.VPN.SRv6SID)
	}
	if ev.EndpointBehavior != 0 {
		t.Errorf("EndpointBehavior = %#x, want 0", ev.EndpointBehavior)
	}
}

// RFC 9252 Sec. 7: every SRv6 L3 Service TLV but the first is ignored. A
// first TLV with no usable Information Sub-TLV leaves the route without a
// SID; a later valid one is not used.
func TestRouteEventIgnoresServiceTLVsAfterTheFirst(t *testing.T) {
	unusable := gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service,
		&gobgppkt.SRv6InformationSubTLV{SID: make([]byte, 15)})
	usable := gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service,
		gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00::1"), gobgppkt.END_DT4))

	ev, ok := pathToRouteEvent(vpnPathWithPrefixSID(t, unusable, usable))
	if !ok || ev.VPN == nil {
		t.Fatal("path not delivered as a VPN route")
	}
	if got := ev.VPN.SRv6SID; got != "" {
		t.Errorf("SRv6SID = %q, want none: the second Service TLV must be ignored", got)
	}
	if ev.EndpointBehavior != 0 {
		t.Errorf("EndpointBehavior = %#x, want 0", ev.EndpointBehavior)
	}
}

// An empty first Service TLV is well formed on the wire; the route then has
// no service SID, even when a later Service TLV carries one.
func TestRouteEventEmptyFirstServiceTLVHidesTheSecond(t *testing.T) {
	empty := gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service)
	usable := gobgppkt.NewSRv6ServiceTLV(gobgppkt.TLVTypeSRv6L3Service,
		gobgppkt.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00::1"), gobgppkt.END_DT4))

	ev, ok := pathToRouteEvent(vpnPathWithPrefixSID(t, empty, usable))
	if !ok || ev.VPN == nil {
		t.Fatal("path not delivered as a VPN route")
	}
	if ev.VPN.SRv6SID != "" || ev.EndpointBehavior != 0 {
		t.Errorf("SRv6SID/EndpointBehavior = %q/%#x, want none", ev.VPN.SRv6SID, ev.EndpointBehavior)
	}
}
