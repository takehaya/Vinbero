package bgp_test

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// The family names are the strings operators write in vinbero.yml, so every
// built-in one must parse to itself and nothing else may.
func TestParseFamilyBuiltins(t *testing.T) {
	builtins := []string{
		"vpnv4", "vpnv6", "ipv4_unicast", "ipv6_unicast",
		"sr_policy_ipv6", "evpn", "mup_ipv4", "mup_ipv6",
	}
	for _, s := range builtins {
		t.Run(s, func(t *testing.T) {
			f, err := bgp.ParseFamily(s)
			if err != nil {
				t.Fatalf("ParseFamily(%q): %v", s, err)
			}
			if f.String() != s {
				t.Errorf("ParseFamily(%q).String() = %q", s, f.String())
			}
			if !bgp.IsBuiltinFamily(f) || !f.Valid() {
				t.Errorf("%q: IsBuiltinFamily=%v Valid=%v, want both true", s, bgp.IsBuiltinFamily(f), f.Valid())
			}
		})
	}
}

func TestParseFamilyRejectsUnknown(t *testing.T) {
	for _, s := range []string{
		"",
		"VPNV4",        // case-sensitive
		"vpnv4 ",       // no trimming
		"ipv6-unicast", // GoBGP's spelling, not Vinbero's
		"l2vpn-evpn",
		"mup",
	} {
		t.Run(s, func(t *testing.T) {
			f, err := bgp.ParseFamily(s)
			if err == nil {
				t.Fatalf("ParseFamily(%q) = %q, want error", s, f)
			}
			if f != "" {
				t.Errorf("ParseFamily(%q) returned %q alongside the error, want empty", s, f)
			}
			if !strings.Contains(err.Error(), `"`+s+`"`) {
				t.Errorf("error %q does not quote the rejected input %q", err, s)
			}
			if bgp.IsBuiltinFamily(bgp.Family(s)) {
				t.Errorf("IsBuiltinFamily(%q) = true", s)
			}
		})
	}
}

// RFC 8092 Large Communities are three 4-octet unsigned fields; the text form
// is the three decimal values joined by ':'.
func TestParseLargeCommunity(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bgp.LargeCommunity
	}{
		{"all zero", "0:0:0", bgp.LargeCommunity{}},
		{"fields map in order", "1:2:3", bgp.LargeCommunity{GlobalAdmin: 1, LocalData1: 2, LocalData2: 3}},
		{"private ASN admin", "65000:100:4294967294", bgp.LargeCommunity{GlobalAdmin: 65000, LocalData1: 100, LocalData2: 4294967294}},
		{"every field at uint32 max", "4294967295:4294967295:4294967295",
			bgp.LargeCommunity{GlobalAdmin: 4294967295, LocalData1: 4294967295, LocalData2: 4294967295}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := bgp.ParseLargeCommunity(tc.in)
			if err != nil {
				t.Fatalf("ParseLargeCommunity(%q): %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("ParseLargeCommunity(%q) = %+v, want %+v", tc.in, got, tc.want)
			}
			if s := got.String(); s != tc.in {
				t.Errorf("String() = %q, want the input %q back", s, tc.in)
			}
		})
	}
}

func TestParseLargeCommunityRejects(t *testing.T) {
	tests := []struct {
		name string
		in   string
		// wantInMsg is a fragment the error must carry so the operator can
		// tell which part was wrong.
		wantInMsg string
	}{
		{"empty", "", "want GA:LD1:LD2"},
		{"two parts", "1:2", "want GA:LD1:LD2"},
		{"four parts", "1:2:3:4", "want GA:LD1:LD2"},
		{"dotted instead of colons", "1.2.3", "want GA:LD1:LD2"},
		{"empty first part", ":1:2", "part 1"},
		{"empty middle part", "1::3", "part 2"},
		{"empty last part", "1:2:", "part 3"},
		{"global admin above uint32", "4294967296:0:0", "part 1"},
		{"local data 1 above uint32", "0:4294967296:0", "part 2"},
		{"local data 2 above uint32", "0:0:4294967296", "part 3"},
		{"negative", "-1:0:0", "part 1"},
		{"explicit plus sign", "0:+1:0", "part 2"},
		{"hex", "0:0:0x10", "part 3"},
		{"letters", "a:b:c", "part 1"},
		{"leading space", " 1:2:3", "part 1"},
		{"trailing space", "1:2:3 ", "part 3"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := bgp.ParseLargeCommunity(tc.in)
			if err == nil {
				t.Fatalf("ParseLargeCommunity(%q) = %+v, want error", tc.in, got)
			}
			if got != (bgp.LargeCommunity{}) {
				t.Errorf("ParseLargeCommunity(%q) returned %+v alongside the error, want zero", tc.in, got)
			}
			msg := err.Error()
			if !strings.Contains(msg, `"`+tc.in+`"`) {
				t.Errorf("error %q does not quote the input %q", msg, tc.in)
			}
			if !strings.Contains(msg, tc.wantInMsg) {
				t.Errorf("error %q does not mention %q", msg, tc.wantInMsg)
			}
		})
	}
}

func TestLargeCommunityStringRoundTrip(t *testing.T) {
	for _, c := range []bgp.LargeCommunity{
		{},
		{GlobalAdmin: 4294967295},
		{LocalData1: 4294967295},
		{LocalData2: 4294967295},
		{GlobalAdmin: 64512, LocalData1: 7, LocalData2: 65536},
	} {
		s := c.String()
		got, err := bgp.ParseLargeCommunity(s)
		if err != nil {
			t.Errorf("ParseLargeCommunity(%+v.String() = %q): %v", c, s, err)
			continue
		}
		if got != c {
			t.Errorf("round trip of %+v via %q gave %+v", c, s, got)
		}
	}
}

// RFC 9252 §3.2.1: Sub-Sub-TLV type 1 is the SID Structure (managed by
// Vinbero itself), and 0 / 255 are reserved, so a plugin may use 2..254.
func TestValidatePrefixSIDSubSubTLV(t *testing.T) {
	value := func(n int) []byte { return bytes.Repeat([]byte{0xAB}, n) }
	tests := []struct {
		name    string
		tlv     bgp.PrefixSIDSubSubTLV
		wantErr string
	}{
		{"type 0 is reserved", bgp.PrefixSIDSubSubTLV{Type: 0}, "type 0 must be in [2,254]"},
		{"type 1 is the SID structure", bgp.PrefixSIDSubSubTLV{Type: 1, Value: value(6)}, "type 1 must be in [2,254]"},
		{"lowest custom type", bgp.PrefixSIDSubSubTLV{Type: 2}, ""},
		{"mid-range type", bgp.PrefixSIDSubSubTLV{Type: 128, Value: value(4)}, ""},
		{"highest custom type", bgp.PrefixSIDSubSubTLV{Type: 254}, ""},
		{"type 255 is reserved", bgp.PrefixSIDSubSubTLV{Type: 255}, "type 255 must be in [2,254]"},
		{"value at the 256-byte limit", bgp.PrefixSIDSubSubTLV{Type: 9, Value: value(256)}, ""},
		{"value one byte over the limit", bgp.PrefixSIDSubSubTLV{Type: 9, Value: value(257)}, "type 9 value length 257 exceeds limit 256"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := bgp.ValidatePrefixSIDSubSubTLV(tc.tlv)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidatePrefixSIDSubSubTLV(type %d, %d bytes): %v", tc.tlv.Type, len(tc.tlv.Value), err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ValidatePrefixSIDSubSubTLV(type %d, %d bytes) = %v, want error containing %q",
					tc.tlv.Type, len(tc.tlv.Value), err, tc.wantErr)
			}
		})
	}
}

func TestSIDStructureIsZero(t *testing.T) {
	tests := []struct {
		name string
		s    bgp.SIDStructure
		want bool
	}{
		{"zero value", bgp.SIDStructure{}, true},
		{"locator block only", bgp.SIDStructure{LocatorBlockLen: 32}, false},
		{"locator node only", bgp.SIDStructure{LocatorNodeLen: 16}, false},
		{"function only", bgp.SIDStructure{FunctionLen: 16}, false},
		{"argument only", bgp.SIDStructure{ArgumentLen: 8}, false},
		{"transposition length only", bgp.SIDStructure{TranspositionLen: 16}, false},
		{"transposition offset only", bgp.SIDStructure{TranspositionOffset: 64}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.s.IsZero(); got != tc.want {
				t.Errorf("%+v.IsZero() = %v, want %v", tc.s, got, tc.want)
			}
		})
	}
}

// IsUSID decides whether a received service SID may be sent with reduced
// encapsulation: no argument, and block+node+function within one 64-bit
// container half.
func TestSIDStructureIsUSID(t *testing.T) {
	tests := []struct {
		name string
		s    bgp.SIDStructure
		want bool
	}{
		{"F3216 service SID", bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}, true},
		{"F3216 with function transposed into the label",
			bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, TranspositionLen: 16, TranspositionOffset: 48}, true},
		{"exactly 64 bits of block+node", bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16}, true},
		{"65 bits does not fit a container half", bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 1}, false},
		{"classic 40/24/16 SID", bgp.SIDStructure{LocatorBlockLen: 40, LocatorNodeLen: 24, FunctionLen: 16}, false},
		{"an argument disqualifies", bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 16}, false},
		{"zero structure is not a uSID", bgp.SIDStructure{}, false},
		{"lengths that wrap a byte are not small",
			bgp.SIDStructure{LocatorBlockLen: 128, LocatorNodeLen: 128}, false},
		{"three large lengths", bgp.SIDStructure{LocatorBlockLen: 200, LocatorNodeLen: 40, FunctionLen: 16}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.s.IsUSID(); got != tc.want {
				t.Errorf("%+v.IsUSID() = %v, want %v", tc.s, got, tc.want)
			}
		})
	}
}

// RFC 9256 §2.4 recommends Protocol-Origin 10 for PCEP, 20 for BGP and 30
// for local configuration, and the higher value wins the tie-break.
func TestOrigin(t *testing.T) {
	tests := []struct {
		o        bgp.Origin
		wantCode uint8
		wantStr  string
	}{
		{bgp.OriginPCEP, 10, "pcep"},
		{bgp.OriginBGP, 20, "bgp"},
		{bgp.OriginLocal, 30, "local"},
		{bgp.Origin(0), 0, "origin(0)"},
		{bgp.Origin(25), 25, "origin(25)"},
	}
	for _, tc := range tests {
		t.Run(tc.wantStr, func(t *testing.T) {
			if uint8(tc.o) != tc.wantCode {
				t.Errorf("code = %d, want %d", uint8(tc.o), tc.wantCode)
			}
			if got := tc.o.String(); got != tc.wantStr {
				t.Errorf("String() = %q, want %q", got, tc.wantStr)
			}
		})
	}
	if !(bgp.OriginLocal > bgp.OriginBGP && bgp.OriginBGP > bgp.OriginPCEP) {
		t.Error("tie-break order must be local > bgp > pcep")
	}
}

// draft-mpmz-bess-mup-safi §3.1 route type codes.
func TestMUPRouteTypeString(t *testing.T) {
	tests := []struct {
		t        bgp.MUPRouteType
		wantCode uint8
		wantStr  string
	}{
		{bgp.MUPRouteTypeISD, 1, "isd"},
		{bgp.MUPRouteTypeDSD, 2, "dsd"},
		{bgp.MUPRouteTypeT1ST, 3, "t1st"},
		{bgp.MUPRouteTypeT2ST, 4, "t2st"},
		{bgp.MUPRouteType(0), 0, "mup-type(0)"},
		{bgp.MUPRouteType(9), 9, "mup-type(9)"},
	}
	for _, tc := range tests {
		t.Run(tc.wantStr, func(t *testing.T) {
			if uint8(tc.t) != tc.wantCode {
				t.Errorf("code = %d, want %d", uint8(tc.t), tc.wantCode)
			}
			if got := tc.t.String(); got != tc.wantStr {
				t.Errorf("String() = %q, want %q", got, tc.wantStr)
			}
		})
	}
}

// RFC 7432 §7 route type codes and §8.2.1: a per-ES Ethernet A-D route
// carries Ethernet Tag MAX-ET (0xFFFFFFFF).
func TestEVPNRouteIsPerES(t *testing.T) {
	if bgp.EVPNRouteTypeEthernetAD != 1 || bgp.EVPNRouteTypeMACIP != 2 ||
		bgp.EVPNRouteTypeInclusiveMulticast != 3 || bgp.EVPNRouteTypeEthernetSegment != 4 {
		t.Fatal("EVPN route type codes must match RFC 7432 §7")
	}
	if bgp.EVPNMaxEthernetTag != 0xFFFFFFFF {
		t.Fatalf("EVPNMaxEthernetTag = %#x, want MAX-ET 0xFFFFFFFF", bgp.EVPNMaxEthernetTag)
	}
	tests := []struct {
		name string
		r    bgp.EVPNRoute
		want bool
	}{
		{"per-ES Ethernet A-D", bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetAD, EthernetTag: 0xFFFFFFFF}, true},
		{"per-EVI Ethernet A-D, tag 0", bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetAD}, false},
		{"per-EVI Ethernet A-D, tag one below MAX-ET", bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetAD, EthernetTag: 0xFFFFFFFE}, false},
		{"MAC/IP with MAX-ET", bgp.EVPNRoute{Type: bgp.EVPNRouteTypeMACIP, EthernetTag: 0xFFFFFFFF}, false},
		{"inclusive multicast with MAX-ET", bgp.EVPNRoute{Type: bgp.EVPNRouteTypeInclusiveMulticast, EthernetTag: 0xFFFFFFFF}, false},
		{"ethernet segment with MAX-ET", bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetSegment, EthernetTag: 0xFFFFFFFF}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.r.IsPerES(); got != tc.want {
				t.Errorf("IsPerES() = %v, want %v", got, tc.want)
			}
		})
	}
}

// Family reads Prefix for ISD/T1ST, Address for DSD and Endpoint for T2ST,
// and reports ok=false rather than guessing when it cannot classify.
func TestMUPRouteFamilyFieldSelection(t *testing.T) {
	tests := []struct {
		name   string
		mr     bgp.MUPRoute
		want   bgp.Family
		wantOK bool
	}{
		{"ISD reads Prefix, not Address", bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, Prefix: "2001:db8::/48", Address: "10.0.0.1"}, bgp.FamilyMUPIPv6, true},
		{"T1ST reads Prefix, not Endpoint", bgp.MUPRoute{Type: bgp.MUPRouteTypeT1ST, Prefix: "10.1.0.0/24", Endpoint: "2001:db8::1"}, bgp.FamilyMUPIPv4, true},
		{"DSD reads Address, not Prefix", bgp.MUPRoute{Type: bgp.MUPRouteTypeDSD, Address: "2001:db8::2", Prefix: "10.0.0.0/8"}, bgp.FamilyMUPIPv6, true},
		{"DSD v4 address", bgp.MUPRoute{Type: bgp.MUPRouteTypeDSD, Address: "192.0.2.1"}, bgp.FamilyMUPIPv4, true},
		{"T2ST reads Endpoint, not Prefix", bgp.MUPRoute{Type: bgp.MUPRouteTypeT2ST, Endpoint: "2001:db8::3", Prefix: "10.0.0.0/8"}, bgp.FamilyMUPIPv6, true},
		{"T2ST endpoint written as a prefix", bgp.MUPRoute{Type: bgp.MUPRouteTypeT2ST, Endpoint: "192.0.2.0/24"}, bgp.FamilyMUPIPv4, true},
		{"ISD with only Address set", bgp.MUPRoute{Type: bgp.MUPRouteTypeISD, Address: "10.0.0.1"}, "", false},
		{"T2ST with only Prefix set", bgp.MUPRoute{Type: bgp.MUPRouteTypeT2ST, Prefix: "10.0.0.0/8"}, "", false},
		{"unparseable prefix", bgp.MUPRoute{Type: bgp.MUPRouteTypeT1ST, Prefix: "10.0.0.300/24"}, "", false},
		{"unparseable endpoint", bgp.MUPRoute{Type: bgp.MUPRouteTypeT2ST, Endpoint: "gnb-1"}, "", false},
		{"unknown route type", bgp.MUPRoute{Type: bgp.MUPRouteType(5), Prefix: "10.0.0.0/8", Address: "10.0.0.1", Endpoint: "10.0.0.1"}, "", false},
		{"zero route type", bgp.MUPRoute{Prefix: "10.0.0.0/8"}, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tc.mr.Family()
			if ok != tc.wantOK || got != tc.want {
				t.Errorf("Family() = (%q, %v), want (%q, %v)", got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// A withdrawal key must ignore attributes that can change between
// advertisements of the same NLRI, and must separate different NLRIs.
func TestVPNRouteKey(t *testing.T) {
	base := bgp.VPNRoute{
		Family:  bgp.FamilyVPNv6,
		Prefix:  "2001:db8:1::/64",
		RD:      "65000:1",
		RTs:     []string{"65000:1"},
		SRv6SID: "fc00:0:1:e000::",
		NextHop: "2001:db8::1",
		Color:   10,
	}
	want := bgp.RouteKey{Family: bgp.FamilyVPNv6, Prefix: "2001:db8:1::/64", RD: "65000:1"}
	if got := base.Key(); got != want {
		t.Fatalf("Key() = %+v, want %+v", got, want)
	}

	sameNLRI := base
	sameNLRI.RTs = []string{"65000:2"}
	sameNLRI.SRv6SID = "fc00:0:2:e000::"
	sameNLRI.NextHop = "2001:db8::2"
	sameNLRI.Color = 20
	sameNLRI.EndpointBehavior = 0x0012
	sameNLRI.SIDStructure = bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	if sameNLRI.Key() != base.Key() {
		t.Errorf("non-key attributes changed the key: %+v vs %+v", sameNLRI.Key(), base.Key())
	}

	for name, mutate := range map[string]func(*bgp.VPNRoute){
		"family": func(r *bgp.VPNRoute) { r.Family = bgp.FamilyVPNv4 },
		"prefix": func(r *bgp.VPNRoute) { r.Prefix = "2001:db8:2::/64" },
		"rd":     func(r *bgp.VPNRoute) { r.RD = "65000:2" },
	} {
		r := base
		mutate(&r)
		if r.Key() == base.Key() {
			t.Errorf("changing %s did not change the key", name)
		}
	}
}

func TestRouteEventUnknownAttr(t *testing.T) {
	ev := bgp.RouteEvent{UnknownAttrs: []bgp.UnknownAttribute{
		{Type: 253, Flags: 0xC0, Value: []byte{1}},
		{Type: 254, Flags: 0xC0, Value: []byte{2}},
		{Type: 253, Flags: 0xC0, Value: []byte{3}},
	}}
	tests := []struct {
		name      string
		ev        bgp.RouteEvent
		typ       uint8
		wantOK    bool
		wantValue byte
	}{
		{"first of a repeated type", ev, 253, true, 1},
		{"second listed type", ev, 254, true, 2},
		{"absent type", ev, 32, false, 0},
		{"no unknown attributes", bgp.RouteEvent{}, 253, false, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := tc.ev.UnknownAttr(tc.typ)
			if ok != tc.wantOK {
				t.Fatalf("UnknownAttr(%d) ok = %v, want %v", tc.typ, ok, tc.wantOK)
			}
			if !ok {
				if got.Type != 0 || got.Flags != 0 || got.Value != nil {
					t.Errorf("UnknownAttr(%d) = %+v on a miss, want zero", tc.typ, got)
				}
				return
			}
			if got.Type != tc.typ || len(got.Value) != 1 || got.Value[0] != tc.wantValue {
				t.Errorf("UnknownAttr(%d) = %+v, want type %d value [%d]", tc.typ, got, tc.typ, tc.wantValue)
			}
		})
	}
}

func TestValidateSRv6SID(t *testing.T) {
	if got, err := bgp.ValidateSRv6SID("fd00:1:0:0::"); err != nil || got != netip.MustParseAddr("fd00:1::") {
		t.Errorf("ValidateSRv6SID of an IPv6 SID = (%v, %v), want (fd00:1::, nil)", got, err)
	}
	// The zone is not on the wire: the SID goes out as fd00::1.
	if got, err := bgp.ValidateSRv6SID("fd00::1%eth0"); err != nil || got != netip.MustParseAddr("fd00::1%eth0") {
		t.Errorf("ValidateSRv6SID of a zoned SID = (%v, %v), want it as parsed", got, err)
	}
	for _, in := range []string{"", "not-a-sid", "10.1.1.1", "::ffff:10.1.1.1", "::", "::%eth0", "::1", "fe80::1", "fe80::1%eth0", "ff02::1"} {
		if got, err := bgp.ValidateSRv6SID(in); err == nil || got.IsValid() {
			t.Errorf("ValidateSRv6SID(%q) = (%v, %v), want an error", in, got, err)
		}
	}
}

// Callers prefix the source of the value ("next_hop ...", "bgp.global.next_hop
// ..."), so the messages must read after that prefix and must not name the
// field themselves.
func TestValidateIPv6NextHopResultAndMessages(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    netip.Addr
		wantErr string
	}{
		{"documentation address", "2001:db8:ff::1", netip.MustParseAddr("2001:db8:ff::1"), ""},
		{"non-canonical spelling is parsed", "2001:0db8:0000:0000:0000:0000:0000:0001", netip.MustParseAddr("2001:db8::1"), ""},
		{"ULA", "fd00:1::1", netip.MustParseAddr("fd00:1::1"), ""},
		{"empty", "", netip.Addr{}, "is required (a routable IPv6 address)"},
		{"hostname", "pe1.example", netip.Addr{}, `"pe1.example" is not a valid IP address`},
		{"prefix instead of address", "2001:db8::/64", netip.Addr{}, `"2001:db8::/64" is not a valid IP address`},
		{"IPv4", "192.0.2.1", netip.Addr{}, `"192.0.2.1" must be a routable IPv6 address`},
		{"v4-mapped", "::ffff:192.0.2.1", netip.Addr{}, `"::ffff:192.0.2.1" must be a routable IPv6 address`},
		{"unspecified", "::", netip.Addr{}, `"::" must be a routable IPv6 address`},
		{"loopback", "::1", netip.Addr{}, `"::1" must be a routable IPv6 address`},
		{"link-local", "fe80::1", netip.Addr{}, `"fe80::1" must be a routable IPv6 address`},
		{"zoned link-local", "fe80::1%eth0", netip.Addr{}, `"fe80::1%eth0" must be a routable IPv6 address`},
		{"site-scope multicast", "ff05::2", netip.Addr{}, `"ff05::2" must be a routable IPv6 address`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := bgp.ValidateIPv6NextHop(tc.in)
			if got != tc.want {
				t.Errorf("ValidateIPv6NextHop(%q) addr = %v, want %v", tc.in, got, tc.want)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("ValidateIPv6NextHop(%q): %v", tc.in, err)
				}
				return
			}
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("ValidateIPv6NextHop(%q) error = %v, want %q", tc.in, err, tc.wantErr)
			}
			if lower := strings.ToLower(err.Error()); strings.Contains(lower, "next_hop") || strings.Contains(lower, "next hop") {
				t.Errorf("error %q names the field; callers add that prefix", err)
			}
		})
	}
}
