package gobgp

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func encodeTestRT3(r bgp.EVPNRoute) (*apiutil.Path, error) {
	return encodeEVPNMulticastPath(r, netip.MustParseAddr("192.0.2.1"))
}

// Encoding an RT2 then decoding it back must round-trip the identity fields
// and the End.DT2U SID, proving advertise and receive agree on the wire form.
func TestEncodeEVPNMacPath_RoundTrip(t *testing.T) {
	in := bgp.EVPNRoute{
		Type:        bgp.EVPNRouteTypeMACIP,
		RD:          "65000:100",
		RTs:         []string{"65000:100"},
		EthernetTag: 0,
		MAC:         "aa:bb:cc:00:00:01",
		SRv6SID:     "fd00:2:2:d2::",
		NextHop:     "2001:db8::1",
	}
	path, err := encodeEVPNMacPath(in)
	if err != nil {
		t.Fatalf("encodeEVPNMacPath: %v", err)
	}
	got := decodeEVPNRoute(path)
	if got == nil {
		t.Fatal("decodeEVPNRoute returned nil for an encoded RT2")
	}
	if got.MAC != in.MAC {
		t.Errorf("MAC = %q, want %q", got.MAC, in.MAC)
	}
	if got.SRv6SID != in.SRv6SID {
		t.Errorf("SID = %q, want %q", got.SRv6SID, in.SRv6SID)
	}
	if got.RD != in.RD {
		t.Errorf("RD = %q, want %q", got.RD, in.RD)
	}
	if len(got.RTs) != 1 || got.RTs[0] != "65000:100" {
		t.Errorf("RTs = %v, want [65000:100]", got.RTs)
	}
	if got.EthernetTag != in.EthernetTag {
		t.Errorf("EthernetTag = %d, want %d", got.EthernetTag, in.EthernetTag)
	}
}

func TestEncodeEVPNMacPath_RejectsBadInput(t *testing.T) {
	base := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100", RTs: []string{"65000:100"},
		MAC: "aa:bb:cc:00:00:01", SRv6SID: "fd00:2:2:d2::", NextHop: "2001:db8::1",
	}
	cases := map[string]func(*bgp.EVPNRoute){
		"bad MAC":              func(r *bgp.EVPNRoute) { r.MAC = "zz" },
		"IPv4 SID":             func(r *bgp.EVPNRoute) { r.SRv6SID = "10.0.0.1" },
		"unspecified SID":      func(r *bgp.EVPNRoute) { r.SRv6SID = "::" },
		"IPv4 next hop":        func(r *bgp.EVPNRoute) { r.NextHop = "10.0.0.1" },
		"unspecified next hop": func(r *bgp.EVPNRoute) { r.NextHop = "::" },
		"bad RD":               func(r *bgp.EVPNRoute) { r.RD = "not-an-rd" },
	}
	for name, mut := range cases {
		r := base
		mut(&r)
		if _, err := encodeEVPNMacPath(r); err == nil {
			t.Errorf("%s: expected an error, got nil", name)
		}
	}
}

// Encoding an RT3 then decoding it back must round-trip the identity fields
// and the End.DT2M SID (carried in the L2 Service TLV alongside the PMSI
// Ingress Replication attribute).
func TestEncodeEVPNMulticastPath_RoundTrip(t *testing.T) {
	in := bgp.EVPNRoute{
		Type:        bgp.EVPNRouteTypeInclusiveMulticast,
		RD:          "65000:100",
		RTs:         []string{"65000:100"},
		EthernetTag: 5,
		SRv6SID:     "fd00:2:2:24::",
		NextHop:     "2001:db8::1",
	}
	path, err := encodeTestRT3(in)
	if err != nil {
		t.Fatalf("encodeEVPNMulticastPath: %v", err)
	}
	// FRR before 10.7 accepts only a nine-byte PMSI value for
	// Ingress Replication. Check flags, type, label and PE address.
	var wire []byte
	for _, a := range path.Attrs {
		if p, ok := a.(*gobgppkt.PathAttributePmsiTunnel); ok {
			wire, err = p.Serialize()
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if want := []byte{0xc0, 22, 9, 0, 6, 0, 0, 0, 192, 0, 2, 1}; !bytes.Equal(wire, want) {
		t.Errorf("PMSI = %x, want %x", wire, want)
	}
	got := decodeEVPNRoute(path)
	if got == nil {
		t.Fatal("decodeEVPNRoute returned nil for an encoded RT3")
	}
	if got.Type != bgp.EVPNRouteTypeInclusiveMulticast {
		t.Errorf("Type = %d, want InclusiveMulticast", got.Type)
	}
	if got.SRv6SID != in.SRv6SID {
		t.Errorf("SID = %q, want %q", got.SRv6SID, in.SRv6SID)
	}
	if got.RD != in.RD {
		t.Errorf("RD = %q, want %q", got.RD, in.RD)
	}
	if len(got.RTs) != 1 || got.RTs[0] != "65000:100" {
		t.Errorf("RTs = %v, want [65000:100]", got.RTs)
	}
	if got.EthernetTag != in.EthernetTag {
		t.Errorf("EthernetTag = %d, want %d", got.EthernetTag, in.EthernetTag)
	}
}

func TestEncodeEVPNMulticastPath_RejectsBadInput(t *testing.T) {
	base := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeInclusiveMulticast, RD: "65000:100", RTs: []string{"65000:100"},
		SRv6SID: "fd00:2:2:24::", NextHop: "2001:db8::1",
	}
	cases := map[string]func(*bgp.EVPNRoute){
		"IPv4 SID":             func(r *bgp.EVPNRoute) { r.SRv6SID = "10.0.0.1" },
		"unspecified SID":      func(r *bgp.EVPNRoute) { r.SRv6SID = "::" },
		"IPv4 next hop":        func(r *bgp.EVPNRoute) { r.NextHop = "10.0.0.1" },
		"unspecified next hop": func(r *bgp.EVPNRoute) { r.NextHop = "::" },
		"bad RD":               func(r *bgp.EVPNRoute) { r.RD = "not-an-rd" },
	}
	for name, mut := range cases {
		r := base
		mut(&r)
		if _, err := encodeTestRT3(r); err == nil {
			t.Errorf("%s: expected an error, got nil", name)
		}
	}
	for _, id := range []netip.Addr{{}, netip.IPv4Unspecified(), netip.MustParseAddr("2001:db8::1")} {
		if _, err := encodeEVPNMulticastPath(base, id); err == nil {
			t.Errorf("accepted router ID %q", id)
		}
	}
}

// Encoding an RT4 then decoding it back must round-trip the ESI, the ES-Import
// route target, and the originating PE next hop. RT4 carries no SID.
func TestEncodeEVPNEthernetSegmentPath_RoundTrip(t *testing.T) {
	in := bgp.EVPNRoute{
		Type:       bgp.EVPNRouteTypeEthernetSegment,
		RD:         "65000:1",
		ESI:        [10]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99},
		ESImportRT: "aa:bb:cc:dd:ee:ff",
		NextHop:    "2001:db8::1",
	}
	path, err := encodeEVPNEthernetSegmentPath(in)
	if err != nil {
		t.Fatalf("encodeEVPNEthernetSegmentPath: %v", err)
	}
	got := decodeEVPNRoute(path)
	if got == nil {
		t.Fatal("decodeEVPNRoute returned nil for an encoded RT4")
	}
	if got.Type != bgp.EVPNRouteTypeEthernetSegment {
		t.Errorf("Type = %d, want EthernetSegment", got.Type)
	}
	if got.ESI != in.ESI {
		t.Errorf("ESI = %v, want %v", got.ESI, in.ESI)
	}
	if got.ESImportRT != in.ESImportRT {
		t.Errorf("ESImportRT = %q, want %q", got.ESImportRT, in.ESImportRT)
	}
	if got.NextHop != in.NextHop {
		t.Errorf("NextHop = %q, want %q", got.NextHop, in.NextHop)
	}
	if got.SRv6SID != "" {
		t.Errorf("RT4 carries no SID; got %q", got.SRv6SID)
	}
}

// Encoding a per-EVI RT1 then decoding it back must round-trip the ESI, tag,
// route targets and the End.DT2U SID — the exact fields the aliasing receive
// side (applyEVPNPerEVIAD) keys on.
func TestEncodeEVPNEthernetADPath_PerEVIRoundTrip(t *testing.T) {
	in := bgp.EVPNRoute{
		Type:        bgp.EVPNRouteTypeEthernetAD,
		RD:          "65000:100",
		RTs:         []string{"65000:100"},
		ESI:         [10]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99},
		EthernetTag: 0,
		SRv6SID:     "fd00:2:2:d2::",
		NextHop:     "2001:db8::1",
	}
	path, err := encodeEVPNEthernetADPath(in)
	if err != nil {
		t.Fatalf("encodeEVPNEthernetADPath: %v", err)
	}
	got := decodeEVPNRoute(path)
	if got == nil {
		t.Fatal("decodeEVPNRoute returned nil for an encoded per-EVI RT1")
	}
	if got.Type != bgp.EVPNRouteTypeEthernetAD || got.IsPerES() {
		t.Errorf("decoded as type=%d perES=%v, want a per-EVI RT1", got.Type, got.IsPerES())
	}
	if got.ESI != in.ESI {
		t.Errorf("ESI = %v, want %v", got.ESI, in.ESI)
	}
	if got.EthernetTag != in.EthernetTag {
		t.Errorf("EthernetTag = %d, want %d", got.EthernetTag, in.EthernetTag)
	}
	if got.SRv6SID != in.SRv6SID {
		t.Errorf("SID = %q, want %q", got.SRv6SID, in.SRv6SID)
	}
	if got.RD != in.RD {
		t.Errorf("RD = %q, want %q", got.RD, in.RD)
	}
	if len(got.RTs) != 1 || got.RTs[0] != "65000:100" {
		t.Errorf("RTs = %v, want [65000:100]", got.RTs)
	}
	if got.NextHop != in.NextHop {
		t.Errorf("NextHop = %q, want %q", got.NextHop, in.NextHop)
	}
}

// Encoding a per-ES RT1 must carry the ESI Label extended community, and the
// Single-Active bit must survive the round trip in both polarities: the
// receive side fails closed to single-active when the community is missing,
// so an all-active advertisement that dropped it would silently disable
// aliasing on every peer.
func TestEncodeEVPNEthernetADPath_PerESRoundTrip(t *testing.T) {
	for _, singleActive := range []bool{false, true} {
		in := bgp.EVPNRoute{
			Type:         bgp.EVPNRouteTypeEthernetAD,
			RD:           "65000:100",
			RTs:          []string{"65000:100"},
			ESI:          [10]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99},
			EthernetTag:  bgp.EVPNMaxEthernetTag,
			NextHop:      "2001:db8::1",
			SingleActive: singleActive,
		}
		path, err := encodeEVPNEthernetADPath(in)
		if err != nil {
			t.Fatalf("encodeEVPNEthernetADPath(singleActive=%v): %v", singleActive, err)
		}
		got := decodeEVPNRoute(path)
		if got == nil {
			t.Fatalf("decodeEVPNRoute returned nil for an encoded per-ES RT1 (singleActive=%v)", singleActive)
		}
		if !got.IsPerES() {
			t.Errorf("EthernetTag = %d, want MAX-ET", got.EthernetTag)
		}
		if got.SingleActive != singleActive {
			t.Errorf("SingleActive = %v, want %v", got.SingleActive, singleActive)
		}
		if got.ESI != in.ESI {
			t.Errorf("ESI = %v, want %v", got.ESI, in.ESI)
		}
	}
}

func TestEncodeEVPNEthernetADPath_RejectsBadInput(t *testing.T) {
	base := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeEthernetAD, RD: "65000:100", RTs: []string{"65000:100"},
		ESI:     [10]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99},
		SRv6SID: "fd00:2:2:d2::", NextHop: "2001:db8::1",
	}
	cases := map[string]func(*bgp.EVPNRoute){
		"zero ESI":             func(r *bgp.EVPNRoute) { r.ESI = [10]byte{} },
		"IPv4 next hop":        func(r *bgp.EVPNRoute) { r.NextHop = "10.0.0.1" },
		"unspecified next hop": func(r *bgp.EVPNRoute) { r.NextHop = "::" },
		"bad RD":               func(r *bgp.EVPNRoute) { r.RD = "not-an-rd" },
		"per-EVI without SID":  func(r *bgp.EVPNRoute) { r.SRv6SID = "" },
		"per-EVI IPv4 SID":     func(r *bgp.EVPNRoute) { r.SRv6SID = "10.0.0.1" },
	}
	for name, mut := range cases {
		r := base
		mut(&r)
		if _, err := encodeEVPNEthernetADPath(r); err == nil {
			t.Errorf("%s: expected an error, got nil", name)
		}
	}
}

func TestEncodeEVPNEthernetSegmentPath_RejectsBadInput(t *testing.T) {
	base := bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeEthernetSegment, RD: "65000:1",
		ESI:        [10]byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99},
		ESImportRT: "aa:bb:cc:dd:ee:ff", NextHop: "2001:db8::1",
	}
	cases := map[string]func(*bgp.EVPNRoute){
		"zero ESI":             func(r *bgp.EVPNRoute) { r.ESI = [10]byte{} },
		"IPv4 next hop":        func(r *bgp.EVPNRoute) { r.NextHop = "10.0.0.1" },
		"IPv4-mapped next hop": func(r *bgp.EVPNRoute) { r.NextHop = "::ffff:10.0.0.1" },
		"unspecified next hop": func(r *bgp.EVPNRoute) { r.NextHop = "::" },
		"bad RD":               func(r *bgp.EVPNRoute) { r.RD = "not-an-rd" },
		"empty ES-Import":      func(r *bgp.EVPNRoute) { r.ESImportRT = "" },
		"bad ES-Import":        func(r *bgp.EVPNRoute) { r.ESImportRT = "zz" },
	}
	for name, mut := range cases {
		r := base
		mut(&r)
		if _, err := encodeEVPNEthernetSegmentPath(r); err == nil {
			t.Errorf("%s: expected an error, got nil", name)
		}
	}
}

// An RT2 carries the MAC Mobility extended community only when it has a
// sequence number or is sticky (RFC 7432 Sec. 15.1: a MAC advertised for the
// first time carries none), and the receive path reads back what was sent.
func TestEncodeEVPNMacPath_MACMobility(t *testing.T) {
	for _, tc := range []struct {
		name   string
		seq    uint32
		sticky bool
		carry  bool
	}{
		{"first advertisement", 0, false, false},
		{"taken over", 7, false, true},
		{"sticky", 0, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := bgp.EVPNRoute{
				Type: bgp.EVPNRouteTypeMACIP, RD: "65000:100", RTs: []string{"65000:100"},
				MAC: "aa:bb:cc:00:00:01", SRv6SID: "fd00:2:2:d2::", NextHop: "2001:db8::1",
				MobilitySeq: tc.seq, Sticky: tc.sticky,
			}
			path, err := encodeEVPNMacPath(in)
			if err != nil {
				t.Fatalf("encodeEVPNMacPath: %v", err)
			}
			carried := false
			for _, a := range path.Attrs {
				if ec, ok := a.(*gobgppkt.PathAttributeExtendedCommunities); ok {
					for _, c := range ec.Value {
						_, mm := c.(*gobgppkt.MacMobilityExtended)
						carried = carried || mm
					}
				}
			}
			if carried != tc.carry {
				t.Errorf("MAC Mobility community carried = %v, want %v", carried, tc.carry)
			}
			got := decodeEVPNRoute(path)
			if got.MobilitySeq != tc.seq || got.Sticky != tc.sticky {
				t.Errorf("decoded seq %d sticky %v, want %d %v", got.MobilitySeq, got.Sticky, tc.seq, tc.sticky)
			}
		})
	}
}

func TestRT4DFCommunity(t *testing.T) {
	r := bgp.EVPNRoute{RD: "65000:1", ESI: [10]byte{0, 1, 2, 3, 4, 5, 6}, NextHop: "2001:db8::1", ESImportRT: "01:02:03:04:05:06"}
	for _, enabled := range []bool{false, true} {
		r.DFEC = enabled
		path, err := encodeEVPNEthernetSegmentPath(r)
		if err != nil {
			t.Fatal(err)
		}
		got := decodeEVPNRoute(path)
		if got.DFEC != enabled || got.DFNonDefault || got.ESImportRT != r.ESImportRT {
			t.Fatalf("decoded %+v", got)
		}
		if !enabled {
			continue
		}
		ecs := path.Attrs[1].(*gobgppkt.PathAttributeExtendedCommunities)
		b, err := ecs.Value[1].Serialize()
		if err != nil || !bytes.Equal(b, []byte{6, 6, 0, 0, 0, 0, 0, 0}) {
			t.Fatalf("%x %v", b, err)
		}
		b[2] = 1
		ec, err := gobgppkt.ParseExtended(b)
		if err != nil {
			t.Fatal(err)
		}
		ecs.Value[1] = ec
		if !decodeEVPNRoute(path).DFNonDefault {
			t.Fatal("HRW not recognized")
		}
		ecs.Value = append(ecs.Value, ec)
		if decodeEVPNRoute(path).DFEC {
			t.Fatal("duplicate community accepted")
		}
	}
}
