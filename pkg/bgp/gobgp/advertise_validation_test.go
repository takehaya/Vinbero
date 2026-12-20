package gobgp

import (
	"context"
	"reflect"
	"strings"
	"testing"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// A path is filed under the family it names, whatever its NLRI is, so a VPN
// route that names another family must not reach gobgp: in the EVPN table it
// panics in gobgp's goroutine and ends the process.
func TestAdvertiseRefusesNonVPNFamily(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	operator := s.AsProducer(ProducerOperator)

	opaque := bgp.Family("test_opaque_vpn_route")
	registerOpaqueTestFamily(t, opaqueTestSpec(opaque))

	for _, fam := range []bgp.Family{
		bgp.FamilyEVPN, bgp.FamilyIPv6Unicast,
		bgp.FamilySRPolicyIPv6, bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6, opaque,
	} {
		t.Run(string(fam), func(t *testing.T) {
			err := operator.Advertise(context.Background(), bgp.VPNRoute{
				Family: fam, Prefix: "10.0.0.0/24", RD: "65000:1",
				SRv6SID: "fd00::1", NextHop: "2001:db8::1",
			})
			checkValidateError(t, "Advertise", err, "unsupported BGP family")
		})
	}
}

// Validation runs the encoder without installing anything, so it reports the
// same verdict Advertise would reach from its own encoder.
func TestValidateVPNRoute(t *testing.T) {
	base := func() bgp.VPNRoute {
		return bgp.VPNRoute{
			Family:  bgp.FamilyVPNv4,
			Prefix:  "10.0.0.0/24",
			RD:      "65000:100",
			SRv6SID: "fd00:1::",
			NextHop: "2001:db8::1",
		}
	}
	tests := []struct {
		name    string
		mutate  func(*bgp.VPNRoute)
		wantErr string
	}{
		{"valid", func(*bgp.VPNRoute) {}, ""},
		{"unsupported family", func(r *bgp.VPNRoute) { r.Family = "test_unknown_family" }, "unsupported BGP family"},
		{"unparsable RD", func(r *bgp.VPNRoute) { r.RD = "not-an-rd" }, "parse RD"},
		{"unparsable prefix", func(r *bgp.VPNRoute) { r.Prefix = "not-a-prefix" }, "parse prefix"},
		{"VPNv6 prefix", func(r *bgp.VPNRoute) { r.Family = bgp.FamilyVPNv6; r.Prefix = "2001:db8::/64" }, ""},
		{"VPNv6 default route", func(r *bgp.VPNRoute) { r.Family = bgp.FamilyVPNv6; r.Prefix = "::/0" }, ""},
		{"IPv6 prefix in VPNv4", func(r *bgp.VPNRoute) { r.Prefix = "2001:db8::/64" }, "is not IPv4"},
		{"IPv6 default route in VPNv4", func(r *bgp.VPNRoute) { r.Prefix = "::/0" }, "is not IPv4"},
		{"IPv4-mapped prefix in VPNv4", func(r *bgp.VPNRoute) { r.Prefix = "::ffff:10.0.0.0/120" }, "is not IPv4"},
		{"IPv4 prefix in VPNv6", func(r *bgp.VPNRoute) { r.Family = bgp.FamilyVPNv6 }, "is not IPv6"},
		{"IPv4-mapped prefix in VPNv6", func(r *bgp.VPNRoute) { r.Family = bgp.FamilyVPNv6; r.Prefix = "::ffff:10.0.0.0/120" }, "is not IPv6"},
		{"unparsable route target", func(r *bgp.VPNRoute) { r.RTs = []string{"not-a-rt"} }, "parse RT"},
		{"sub-sub-TLVs need a SID", func(r *bgp.VPNRoute) {
			r.SRv6SID = ""
			r.PrefixSIDSubSubTLVs = []bgp.PrefixSIDSubSubTLV{{Type: 5, Value: []byte{1}}}
		}, "require an SRv6 SID"},
		{"unparsable SRv6 SID", func(r *bgp.VPNRoute) { r.SRv6SID = "not-a-sid" }, "parse SRv6 SID"},
		{"IPv4 SRv6 SID", func(r *bgp.VPNRoute) { r.SRv6SID = "10.1.1.1" }, "not a usable IPv6 address"},
		{"IPv4-mapped SRv6 SID", func(r *bgp.VPNRoute) { r.SRv6SID = "::ffff:10.1.1.1" }, "not a usable IPv6 address"},
		{"unspecified SRv6 SID", func(r *bgp.VPNRoute) { r.SRv6SID = "::" }, "not a usable IPv6 address"},
		{"zoned SRv6 SID", func(r *bgp.VPNRoute) { r.SRv6SID = "fd00:1::1%eth0" }, ""},
		{"transposed SID structure", func(r *bgp.VPNRoute) {
			r.SIDStructure = bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, TranspositionLen: 16, TranspositionOffset: 64}
		}, "transposition"},
		{"invalid sub-sub-TLV type", func(r *bgp.VPNRoute) {
			r.PrefixSIDSubSubTLVs = []bgp.PrefixSIDSubSubTLV{{Type: 1, Value: []byte{1}}}
		}, "must be in [2,254]"},
		{"duplicate sub-sub-TLV type", func(r *bgp.VPNRoute) {
			r.PrefixSIDSubSubTLVs = []bgp.PrefixSIDSubSubTLV{{Type: 5, Value: []byte{1}}, {Type: 5, Value: []byte{2}}}
		}, "duplicate Prefix-SID Sub-Sub-TLV type 5"},
		{"too many sub-sub-TLVs", func(r *bgp.VPNRoute) {
			r.PrefixSIDSubSubTLVs = manySubSubTLVs(bgp.MaxPrefixSIDSubSubTLVs + 1)
		}, "limit 16"},
		{"duplicate large community", func(r *bgp.VPNRoute) {
			r.LargeCommunities = []bgp.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 2}, {GlobalAdmin: 65000, LocalData1: 1, LocalData2: 2}}
		}, "duplicate large community 65000:1:2"},
		{"too many large communities", func(r *bgp.VPNRoute) {
			r.LargeCommunities = manyLargeCommunities(bgp.MaxLargeCommunities + 1)
		}, "limit 32"},
		{"unparsable next hop", func(r *bgp.VPNRoute) { r.NextHop = "not-an-address" }, "next hop \"not-an-address\" is not a valid IP address"},
		{"missing next hop", func(r *bgp.VPNRoute) { r.NextHop = "" }, "next hop is required"},
		{"IPv4 next hop", func(r *bgp.VPNRoute) { r.NextHop = "10.1.1.1" }, "must be a routable IPv6 address"},
		{"IPv4-mapped next hop", func(r *bgp.VPNRoute) { r.NextHop = "::ffff:10.1.1.1" }, "must be a routable IPv6 address"},
		{"link-local next hop", func(r *bgp.VPNRoute) { r.NextHop = "fe80::1" }, "must be a routable IPv6 address"},
		{"loopback next hop", func(r *bgp.VPNRoute) { r.NextHop = "::1" }, "must be a routable IPv6 address"},
		{"unspecified next hop", func(r *bgp.VPNRoute) { r.NextHop = "::" }, "must be a routable IPv6 address"},
		{"unspecified IPv4 next hop", func(r *bgp.VPNRoute) { r.NextHop = "0.0.0.0" }, "must be a routable IPv6 address"},
		{"zoned next hop", func(r *bgp.VPNRoute) { r.NextHop = "fd00::1%eth0" }, "must be a routable IPv6 address"},
		{"multicast next hop", func(r *bgp.VPNRoute) { r.NextHop = "ff02::1" }, "must be a routable IPv6 address"},
	}

	s := newTestSession(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := base()
			tc.mutate(&r)
			err := s.ValidateVPNRoute(r)
			checkValidateError(t, "ValidateVPNRoute", err, tc.wantErr)
		})
	}

	if err := s.AsProducer("cplane:test").ValidateVPNRoute(base()); err != nil {
		t.Errorf("ProducerSession.ValidateVPNRoute: %v", err)
	}
}

func TestValidateUnicastRoute(t *testing.T) {
	base := func() bgp.UnicastRoute {
		return bgp.UnicastRoute{Prefix: "2001:db8::/64", NextHop: "fd00::1"}
	}
	tests := []struct {
		name    string
		mutate  func(*bgp.UnicastRoute)
		wantErr string
	}{
		{"valid", func(*bgp.UnicastRoute) {}, ""},
		{"unparsable prefix", func(r *bgp.UnicastRoute) { r.Prefix = "not-a-prefix" }, "parse prefix"},
		{"IPv4 prefix", func(r *bgp.UnicastRoute) { r.Prefix = "10.0.0.0/24" }, "is not IPv6"},
		{"IPv4 default route", func(r *bgp.UnicastRoute) { r.Prefix = "0.0.0.0/0" }, "is not IPv6"},
		{"IPv4-mapped prefix", func(r *bgp.UnicastRoute) { r.Prefix = "::ffff:10.0.0.0/120" }, "is not IPv6"},
		{"unparsable next hop", func(r *bgp.UnicastRoute) { r.NextHop = "not-an-address" }, "next hop \"not-an-address\" is not a valid IP address"},
		{"missing next hop", func(r *bgp.UnicastRoute) { r.NextHop = "" }, "next hop is required"},
		{"IPv4 next hop", func(r *bgp.UnicastRoute) { r.NextHop = "10.1.1.1" }, "must be a routable IPv6 address"},
		{"IPv4-mapped next hop", func(r *bgp.UnicastRoute) { r.NextHop = "::ffff:10.1.1.1" }, "must be a routable IPv6 address"},
		{"link-local next hop", func(r *bgp.UnicastRoute) { r.NextHop = "fe80::1" }, "must be a routable IPv6 address"},
		{"loopback next hop", func(r *bgp.UnicastRoute) { r.NextHop = "::1" }, "must be a routable IPv6 address"},
		{"unspecified next hop", func(r *bgp.UnicastRoute) { r.NextHop = "::" }, "must be a routable IPv6 address"},
		{"unspecified IPv4 next hop", func(r *bgp.UnicastRoute) { r.NextHop = "0.0.0.0" }, "must be a routable IPv6 address"},
		{"zoned next hop", func(r *bgp.UnicastRoute) { r.NextHop = "fd00::1%eth0" }, "must be a routable IPv6 address"},
		{"multicast next hop", func(r *bgp.UnicastRoute) { r.NextHop = "ff02::1" }, "must be a routable IPv6 address"},
		{"duplicate large community", func(r *bgp.UnicastRoute) {
			r.LargeCommunities = []bgp.LargeCommunity{{GlobalAdmin: 1, LocalData1: 2, LocalData2: 3}, {GlobalAdmin: 1, LocalData1: 2, LocalData2: 3}}
		}, "duplicate large community 1:2:3"},
		{"too many large communities", func(r *bgp.UnicastRoute) {
			r.LargeCommunities = manyLargeCommunities(bgp.MaxLargeCommunities + 1)
		}, "limit 32"},
	}

	s := newTestSession(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := base()
			tc.mutate(&r)
			err := s.ValidateUnicastRoute(r)
			checkValidateError(t, "ValidateUnicastRoute", err, tc.wantErr)
		})
	}

	if err := s.AsProducer("cplane:test").ValidateUnicastRoute(base()); err != nil {
		t.Errorf("ProducerSession.ValidateUnicastRoute: %v", err)
	}
}

func checkValidateError(t *testing.T, call string, err error, wantErr string) {
	t.Helper()
	switch {
	case wantErr == "" && err != nil:
		t.Fatalf("%s: unexpected error: %v", call, err)
	case wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)):
		t.Fatalf("%s error = %v, want it to contain %q", call, err, wantErr)
	}
}

func manySubSubTLVs(n int) []bgp.PrefixSIDSubSubTLV {
	out := make([]bgp.PrefixSIDSubSubTLV, n)
	for i := range out {
		out[i] = bgp.PrefixSIDSubSubTLV{Type: uint8(bgp.MinCustomPrefixSIDSubSubTLVType + i), Value: []byte{1}}
	}
	return out
}

func manyLargeCommunities(n int) []bgp.LargeCommunity {
	out := make([]bgp.LargeCommunity, n)
	for i := range out {
		out[i] = bgp.LargeCommunity{GlobalAdmin: 65000, LocalData1: uint32(i), LocalData2: 7}
	}
	return out
}

// A route distinguisher has one wire spelling but many textual ones; the
// canonical form is what identifies a route across advertise and withdraw.
func TestCanonicalRD(t *testing.T) {
	s := newTestSession(t)
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"two-octet AS", "65000:1", "65000:1"},
		{"leading zeros", "065000:0001", "65000:1"},
		{"IP address", "10.0.0.1:100", "10.0.0.1:100"},
		{"four-octet AS", "65000.100:1", "65000.100:1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := s.CanonicalRD(tc.in)
			if err != nil {
				t.Fatalf("CanonicalRD(%q): %v", tc.in, err)
			}
			if got != tc.want {
				t.Errorf("CanonicalRD(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	if _, err := s.CanonicalRD("not-an-rd"); err == nil {
		t.Error("CanonicalRD of an invalid RD should error")
	}
	if got, err := s.AsProducer("cplane:test").CanonicalRD("065000:0001"); err != nil || got != "65000:1" {
		t.Errorf("ProducerSession.CanonicalRD = (%q, %v), want (65000:1, nil)", got, err)
	}
}

// The withdrawal path canonicalizes the key before looking it up, so a caller
// that withdraws with an IPv6 prefix alias, or leaves a stray RD on a unicast
// key, still removes the route it advertised.
func TestWithdrawCanonicalizesUnicastKey(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)

	const prefix = "2001:db8:1::/64"
	if err := s.AdvertiseUnicast(context.Background(), bgp.UnicastRoute{Prefix: prefix, NextHop: "fd00::1"}); err != nil {
		t.Fatalf("AdvertiseUnicast: %v", err)
	}
	key := bgp.RouteKey{Family: bgp.FamilyIPv6Unicast, Prefix: "2001:0db8:0001::1/64", RD: "65000:1"}
	if err := s.Withdraw(context.Background(), key); err != nil {
		t.Fatalf("Withdraw with an aliased prefix: %v", err)
	}
	s.advMu.Lock()
	_, still := s.advertised[bgp.RouteKey{Family: bgp.FamilyIPv6Unicast, Prefix: prefix}]
	s.advMu.Unlock()
	if still {
		t.Error("the route is still tracked after a withdrawal spelled with an alias")
	}
}

// A key that cannot be canonicalized is refused before any lookup, so a
// malformed withdrawal is reported rather than silently treated as absent.
func TestWithdrawRejectsMalformedKey(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)

	if err := s.Withdraw(context.Background(), bgp.RouteKey{Family: bgp.FamilyVPNv4, RD: "not-an-rd", Prefix: "10.0.0.0/24"}); err == nil || !strings.Contains(err.Error(), "parse RD") {
		t.Errorf("Withdraw with an invalid RD = %v, want a parse RD error", err)
	}
	if err := s.Withdraw(context.Background(), bgp.RouteKey{Family: bgp.FamilyVPNv4, RD: "65000:1", Prefix: "not-a-prefix"}); err == nil || !strings.Contains(err.Error(), "parse prefix") {
		t.Errorf("Withdraw with an invalid prefix = %v, want a parse prefix error", err)
	}
}

// A prefix no route of the family can have must not be masked into the key of
// one that is advertised.
func TestWithdrawRefusesPrefixOfAnotherFamily(t *testing.T) {
	ctx := context.Background()
	s := newTestSession(t)
	startTestSession(t, s)
	if err := s.Advertise(ctx, bgp.VPNRoute{
		Family: bgp.FamilyVPNv6, Prefix: "::/0", RD: "65000:1", SRv6SID: "fd00::1", NextHop: "2001:db8::1",
	}); err != nil {
		t.Fatalf("Advertise: %v", err)
	}
	for _, tc := range []struct {
		key     bgp.RouteKey
		wantErr string
	}{
		{bgp.RouteKey{Family: bgp.FamilyVPNv6, RD: "65000:1", Prefix: "::ffff:10.0.0.1/0"}, "is not IPv6"},
		{bgp.RouteKey{Family: bgp.FamilyVPNv4, RD: "65000:1", Prefix: "::/0"}, "is not IPv4"},
		{bgp.RouteKey{Family: bgp.FamilyIPv6Unicast, Prefix: "0.0.0.0/0"}, "is not IPv6"},
	} {
		checkValidateError(t, "Withdraw "+tc.key.Prefix, s.Withdraw(ctx, tc.key), tc.wantErr)
	}
	s.advMu.Lock()
	n := len(s.advertised)
	s.advMu.Unlock()
	if n != 1 {
		t.Errorf("%d routes tracked after the refused withdrawals, want the default route", n)
	}
}

func TestFamilyToAPI(t *testing.T) {
	name := bgp.Family("test_opaque_family_to_api")
	registerOpaqueTestFamily(t, opaqueTestSpec(name))

	tests := []struct {
		family bgp.Family
		afi    gobgpapi.Family_Afi
		safi   gobgpapi.Family_Safi
	}{
		{bgp.FamilyVPNv4, gobgpapi.Family_AFI_IP, gobgpapi.Family_SAFI_MPLS_VPN},
		{bgp.FamilyVPNv6, gobgpapi.Family_AFI_IP6, gobgpapi.Family_SAFI_MPLS_VPN},
		{bgp.FamilyIPv4Unicast, gobgpapi.Family_AFI_IP, gobgpapi.Family_SAFI_UNICAST},
		{bgp.FamilyIPv6Unicast, gobgpapi.Family_AFI_IP6, gobgpapi.Family_SAFI_UNICAST},
		{bgp.FamilySRPolicyIPv6, gobgpapi.Family_AFI_IP6, gobgpapi.Family_SAFI_SR_POLICY},
		{bgp.FamilyEVPN, gobgpapi.Family_AFI_L2VPN, gobgpapi.Family_SAFI_EVPN},
		{bgp.FamilyMUPIPv4, gobgpapi.Family_AFI_IP, gobgpapi.Family_SAFI_MUP},
		{bgp.FamilyMUPIPv6, gobgpapi.Family_AFI_IP6, gobgpapi.Family_SAFI_MUP},
		{name, gobgpapi.Family_Afi(opaqueTestAFI), gobgpapi.Family_Safi(opaqueTestSAFI)},
	}
	for _, tc := range tests {
		t.Run(string(tc.family), func(t *testing.T) {
			got, err := familyToAPI(tc.family)
			if err != nil {
				t.Fatalf("familyToAPI(%q): %v", tc.family, err)
			}
			if got.GetAfi() != tc.afi || got.GetSafi() != tc.safi {
				t.Errorf("familyToAPI(%q) = (%v,%v), want (%v,%v)", tc.family, got.GetAfi(), got.GetSafi(), tc.afi, tc.safi)
			}
		})
	}

	if _, err := familyToAPI("test_unknown_family"); err == nil {
		t.Error("familyToAPI of an unknown family should error")
	}
}

// The route encoders share these two attribute builders; the checks below
// pin their bounds and that a refusal happens instead of a truncated
// attribute.
func TestBuildCustomPrefixSIDSubSubTLVs(t *testing.T) {
	t.Run("keeps order and copies values", func(t *testing.T) {
		in := []bgp.PrefixSIDSubSubTLV{
			{Type: bgp.MinCustomPrefixSIDSubSubTLVType, Value: []byte{1, 2}},
			{Type: bgp.MaxCustomPrefixSIDSubSubTLVType, Value: []byte{3}},
		}
		out, err := buildCustomPrefixSIDSubSubTLVs(in)
		if err != nil {
			t.Fatalf("buildCustomPrefixSIDSubSubTLVs: %v", err)
		}
		if len(out) != len(in) {
			t.Fatalf("got %d TLVs, want %d", len(out), len(in))
		}
		for i, want := range in {
			got, ok := out[i].(*gobgppkt.PrefixSIDUnknownTLV)
			if !ok {
				t.Fatalf("TLV %d is %T, want *PrefixSIDUnknownTLV", i, out[i])
			}
			if uint8(got.Type) != want.Type || got.Length != uint16(len(want.Value)) {
				t.Errorf("TLV %d = type %d length %d, want type %d length %d",
					i, got.Type, got.Length, want.Type, len(want.Value))
			}
			if !reflect.DeepEqual(got.Value, want.Value) {
				t.Errorf("TLV %d value = %v, want %v", i, got.Value, want.Value)
			}
		}
		in[0].Value[0] = 0xff
		if out[0].(*gobgppkt.PrefixSIDUnknownTLV).Value[0] != 1 {
			t.Error("the builder kept a reference to the caller's value")
		}
	})

	if out, err := buildCustomPrefixSIDSubSubTLVs(nil); err != nil || out != nil {
		t.Errorf("buildCustomPrefixSIDSubSubTLVs(nil) = (%v, %v), want (nil, nil)", out, err)
	}

	tests := []struct {
		name    string
		in      []bgp.PrefixSIDSubSubTLV
		wantErr string
	}{
		{"too many", manySubSubTLVs(bgp.MaxPrefixSIDSubSubTLVs + 1), "limit 16"},
		{"reserved type", []bgp.PrefixSIDSubSubTLV{{Type: 1, Value: []byte{1}}}, "must be in [2,254]"},
		{"duplicate type", []bgp.PrefixSIDSubSubTLV{{Type: 5, Value: []byte{1}}, {Type: 5, Value: []byte{2}}}, "duplicate Prefix-SID Sub-Sub-TLV type 5"},
		{"value too long", []bgp.PrefixSIDSubSubTLV{{Type: 5, Value: make([]byte, bgp.MaxPrefixSIDSubSubTLVValueBytes+1)}}, "exceeds limit 256"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildCustomPrefixSIDSubSubTLVs(tc.in); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestBuildLargeCommunitiesAttr(t *testing.T) {
	in := []bgp.LargeCommunity{
		{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 2},
		{GlobalAdmin: 4200000000, LocalData1: 3, LocalData2: 4},
	}
	attr, err := buildLargeCommunitiesAttr(in)
	if err != nil {
		t.Fatalf("buildLargeCommunitiesAttr: %v", err)
	}
	if attr == nil || len(attr.Values) != len(in) {
		t.Fatalf("attribute = %v, want %d values", attr, len(in))
	}
	for i, want := range in {
		if attr.Values[i].ASN != want.GlobalAdmin ||
			attr.Values[i].LocalData1 != want.LocalData1 ||
			attr.Values[i].LocalData2 != want.LocalData2 {
			t.Errorf("value %d = %+v, want %+v", i, attr.Values[i], want)
		}
	}

	if attr, err := buildLargeCommunitiesAttr(nil); err != nil || attr != nil {
		t.Errorf("buildLargeCommunitiesAttr(nil) = (%v, %v), want (nil, nil)", attr, err)
	}

	tests := []struct {
		name    string
		in      []bgp.LargeCommunity
		wantErr string
	}{
		{"too many", manyLargeCommunities(bgp.MaxLargeCommunities + 1), "limit 32"},
		{"duplicate", []bgp.LargeCommunity{{GlobalAdmin: 1, LocalData1: 2, LocalData2: 3}, {GlobalAdmin: 1, LocalData1: 2, LocalData2: 3}}, "duplicate large community 1:2:3"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildLargeCommunitiesAttr(tc.in); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// vinberoFamilyToAPI is the inverse of apiFamilyToVinbero for the families
// the encoder accepts.
func TestVinberoFamilyToAPIExtended(t *testing.T) {
	name := bgp.Family("test_opaque_vinbero_family")
	registerOpaqueTestFamily(t, opaqueTestSpec(name))

	tests := []struct {
		family bgp.Family
		want   gobgppkt.Family
	}{
		{bgp.FamilyEVPN, gobgppkt.RF_EVPN},
		{bgp.FamilyMUPIPv4, gobgppkt.RF_MUP_IPv4},
		{bgp.FamilyMUPIPv6, gobgppkt.RF_MUP_IPv6},
		{name, gobgppkt.NewFamily(opaqueTestAFI, opaqueTestSAFI)},
	}
	for _, tc := range tests {
		t.Run(string(tc.family), func(t *testing.T) {
			got, err := vinberoFamilyToAPI(tc.family)
			if err != nil {
				t.Fatalf("vinberoFamilyToAPI(%q): %v", tc.family, err)
			}
			if got != tc.want {
				t.Errorf("vinberoFamilyToAPI(%q) = %v, want %v", tc.family, got, tc.want)
			}
		})
	}
}
