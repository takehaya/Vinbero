package evpn

import (
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
	"github.com/takehaya/vinbero/sdk/go/cplane/routes"
)

func fixture(t *testing.T, flood bool) routes.Entry {
	t.Helper()
	return decoded(t, flood, true)
}

func decoded(t *testing.T, flood, withSID bool) routes.Entry {
	t.Helper()
	rd := bgp.NewRouteDistinguisherTwoOctetAS(65000, 7)
	var n *bgp.EVPNNLRI
	var err error
	behavior := bgp.END_DT2U
	if flood {
		n, err = bgp.NewEVPNMulticastEthernetTagRoute(rd, 0, netip.MustParseAddr("192.0.2.1"))
		behavior = bgp.END_DT2M
	} else {
		n, err = bgp.NewEVPNMacIPAdvertisementRoute(rd, bgp.EthernetSegmentIdentifier{}, 0, "02:00:00:00:00:01", netip.Addr{}, []uint32{0})
	}
	if err != nil {
		t.Fatal(err)
	}
	mp, err := bgp.NewPathAttributeMpReachNLRI(bgp.RF_EVPN, []bgp.PathNLRI{{NLRI: n}}, netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		t.Fatal(err)
	}
	sid := bgp.NewPathAttributePrefixSID(bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L2Service, bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:2::1"), behavior)))
	attrs := []bgp.PathAttributeInterface{mp}
	if withSID {
		attrs = append(attrs, sid)
	}
	packet, err := gobgppath.Encode(bgp.RF_EVPN, n, attrs)
	if err != nil {
		t.Fatal(err)
	}
	p, err := gobgppath.DecodePacket(packet)
	if err != nil {
		t.Fatal(err)
	}
	return routes.Entry{Family: "evpn", Path: p}
}

func TestStaticMACAndFloodBuilders(t *testing.T) {
	source := netip.MustParseAddr("fd00:feed::1")
	entry := fixture(t, false)
	rt2 := RT2Selector().Project(entry)
	if rt2.State != resolve.Present {
		t.Fatal(rt2)
	}
	out, err := BuildStaticMAC(rt2.Value, "l2", source)
	if err != nil || out.MAC != "02:00:00:00:00:01" || out.Flood || out.Context != "l2" || out.RemoteSrc != "2001:db8::1" || out.Segments[0] != "fd00:2::1" {
		t.Fatalf("static: %+v %v", out, err)
	}
	entry.Path.NLRI.(*bgp.EVPNNLRI).RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute).MacAddress[5] = 2
	if rt2.Value.MAC[5] != 1 {
		t.Fatal("projection borrowed MAC")
	}
	rt3 := RT3Selector().Project(fixture(t, true))
	if rt3.State != resolve.Present {
		t.Fatal(rt3)
	}
	out, err = BuildFlood(rt3.Value, "l2", source)
	if err != nil || !out.Flood || out.MAC != "" || out.SrcAddr != source.String() {
		t.Fatalf("flood: %+v %v", out, err)
	}
	if RT2Selector().Project(fixture(t, true)).State != resolve.Missing || RT3Selector().Project(fixture(t, false)).State != resolve.Missing {
		t.Fatal("unrelated route kinds were invalid")
	}
}

// Both projections render a 4-octet AS RD as the host does in Route.RD.
func TestSelectorsRenderFourOctetASRD(t *testing.T) {
	as4 := bgp.NewRouteDistinguisherFourOctetAS(70000, 7)
	mac, flood := fixture(t, false), fixture(t, true)
	mac.Path.NLRI.(*bgp.EVPNNLRI).RouteTypeData.(*bgp.EVPNMacIPAdvertisementRoute).RD = as4
	flood.Path.NLRI.(*bgp.EVPNNLRI).RouteTypeData.(*bgp.EVPNMulticastEthernetTagRoute).RD = as4
	if got := RT2Selector().Project(mac).Value.RD; got != "70000:7" {
		t.Errorf("RT2 RD = %q, want 70000:7", got)
	}
	if got := RT3Selector().Project(flood).Value.RD; got != "70000:7" {
		t.Errorf("RT3 RD = %q, want 70000:7", got)
	}
}

func TestUnsupportedEVPNProfiles(t *testing.T) {
	base := RT2Selector().Project(fixture(t, false)).Value
	source := netip.MustParseAddr("fd00:feed::1")
	for name, mutate := range map[string]func(*RT2){
		"ESI": func(r *RT2) { r.ESI[9] = 1 }, "Ethernet-tag": func(r *RT2) { r.EthernetTag = 1 },
		"multicast-MAC": func(r *RT2) { r.MAC[0] = 1 }, "zero-MAC": func(r *RT2) { r.MAC = [6]byte{} },
		"wrong-behavior":   func(r *RT2) { r.Service.Behavior = uint16(bgp.END_DT2M) },
		"missing-next-hop": func(r *RT2) { r.Remote = netip.Addr{} },
		"transposition":    func(r *RT2) { r.Service.HasStructure = true; r.Service.Structure.TranspositionLength = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			mutate(&r)
			if _, err := BuildStaticMAC(r, "l2", source); err == nil {
				t.Fatal("unsupported profile accepted")
			}
		})
	}
	if _, err := BuildStaticMAC(base, "", source); err == nil {
		t.Fatal("missing context accepted")
	}
	// A route without a SID decodes, and its projection is Invalid, not Missing,
	// so it is diagnosed instead of skipped like an unrelated one.
	if got := RT2Selector().Project(decoded(t, false, false)); got.State != resolve.Invalid || got.Reason != gobgppath.ErrMissingSID.Error() {
		t.Fatalf("RT2 without a SID: got %+v, want Invalid with reason %q", got, gobgppath.ErrMissingSID)
	}
	if got := RT3Selector().Project(decoded(t, true, false)); got.State != resolve.Invalid || got.Reason != gobgppath.ErrMissingSID.Error() {
		t.Fatalf("RT3 without a SID: got %+v, want Invalid with reason %q", got, gobgppath.ErrMissingSID)
	}
	entry := fixture(t, false)
	entry.Path.Attributes = append(entry.Path.Attributes, entry.Path.Attributes[0])
	if RT2Selector().Project(entry).State != resolve.Invalid {
		t.Fatal("duplicate next hop accepted")
	}
}

// RFC 9252 Sec. 3.1: a receiver ignores the SID Flags and uses the first SID
// Information Sub-TLV; the built-in EVPN applier installs such a route too.
func TestStaticMACUsesTheFirstSIDAndIgnoresItsFlags(t *testing.T) {
	entry := fixture(t, false)
	first := bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:2::1"), bgp.END_DT2U)
	first.Flags = 0x80
	second := bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:3::1"), bgp.END_DT2U)
	for i, a := range entry.Path.Attributes {
		if _, ok := a.(*bgp.PathAttributePrefixSID); ok {
			entry.Path.Attributes[i] = bgp.NewPathAttributePrefixSID(bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L2Service, first, second))
		}
	}
	rt2 := RT2Selector().Project(entry)
	if rt2.State != resolve.Present {
		t.Fatal(rt2)
	}
	out, err := BuildStaticMAC(rt2.Value, "l2", netip.MustParseAddr("fd00:feed::1"))
	if err != nil || out.Segments[0] != "fd00:2::1" {
		t.Fatalf("static: %+v %v", out, err)
	}
}
