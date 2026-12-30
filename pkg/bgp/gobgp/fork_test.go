package gobgp

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestGoBGPISDCanonicalPluginPath(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	n := gobgppkt.NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("192.0.2.0/24"))
	want := encodeBGPPath(mupPath(n), false)
	if want.EncodingError != "" || len(want.RouteKey) == 0 {
		t.Fatalf("canonical ISD: %+v", want)
	}
	padded := append(bytes.Clone(want.NLRI), 0)
	padded[3]++ // GoBGP v3.7.0 includes the entire IPv4 address.
	nlri, err := gobgppkt.NLRIFromSlice(gobgppkt.RF_MUP_IPv4, padded)
	if err != nil {
		t.Fatal(err)
	}
	for _, withdraw := range []bool{false, true} {
		got := encodeBGPPath(&apiutil.Path{Family: gobgppkt.RF_MUP_IPv4, Nlri: nlri, Withdrawal: withdraw}, false)
		if got.EncodingError != "" || !bytes.Equal(got.RouteKey, want.RouteKey) || !bytes.Equal(got.NLRI, want.NLRI) {
			t.Errorf("withdraw=%v: got %+v, want key %q and NLRI %x", withdraw, got, want.RouteKey, want.NLRI)
		}
	}
}

func TestGoBGPRemoveRTKeepsValidationState(t *testing.T) {
	s := startPolicyTestSession(t, 65001, "192.0.2.1", -1, false)
	ctx := t.Context()
	if err := s.PutPolicy(ctx, bgp.RoutePolicy{
		Name: "remove-rt",
		Statements: []bgp.PolicyStatement{{Name: "10", Actions: bgp.PolicyActions{
			Disposition:  bgp.RouteDispositionAccept,
			ExtCommunity: &bgp.CommunityModAction{Op: bgp.CommunityModRemove, Values: []string{"rt:65001:200"}},
		}}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicyAssignment(ctx, bgp.PolicyAssignment{
		Target: bgp.PolicyTargetGlobal, Direction: bgp.PolicyDirectionImport,
		Policies: []string{"remove-rt"}, DefaultAction: bgp.RouteDispositionAccept,
	}, false); err != nil {
		t.Fatal(err)
	}
	const prefix = "192.0.2.0/24"
	nlri, err := gobgppkt.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
	if err != nil {
		t.Fatal(err)
	}
	nh, err := gobgppkt.NewPathAttributeNextHop(netip.MustParseAddr("192.0.2.2"))
	if err != nil {
		t.Fatal(err)
	}
	keep := gobgppkt.NewValidationExtended(gobgppkt.VALIDATION_STATE_VALID)
	rt := gobgppkt.NewTwoOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, 65001, 200, true)
	nonTransitive := gobgppkt.NewTwoOctetAsSpecificExtended(gobgppkt.EC_SUBTYPE_ROUTE_TARGET, 65001, 200, false)
	ext := gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{keep, rt, nonTransitive})
	if _, err := s.bgpServer().AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{{
		Family: gobgppkt.RF_IPv4_UC, Nlri: nlri,
		Attrs: []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0), nh, ext},
	}}}); err != nil {
		t.Fatal(err)
	}
	for _, attr := range getRibPath(t, s, gobgppkt.RF_IPv4_UC, prefix).Attrs {
		if got, ok := attr.(*gobgppkt.PathAttributeExtendedCommunities); ok {
			if len(got.Value) != 2 || got.Value[0].String() != keep.String() || got.Value[1] != nonTransitive {
				t.Fatalf("extended communities = %v, want validation and non-transitive RT", got.Value)
			}
			return
		}
	}
	t.Fatal("removing the RT also removed the validation state")
}

func TestGoBGPMRTLiteralDirectory(t *testing.T) {
	t.Chdir(t.TempDir())
	s := startPolicyTestSession(t, 65001, "192.0.2.1", -1, false)
	name := filepath.Join("router-20060102", "updates.dump")
	ctx := t.Context()
	if err := s.bgpServer().EnableMrt(ctx, &gobgpapi.EnableMrtRequest{
		DumpType: gobgpapi.EnableMrtRequest_DUMP_TYPE_UPDATES, Filename: name, RotationInterval: 60,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.bgpServer().DisableMrt(ctx, &gobgpapi.DisableMrtRequest{Filename: name}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(name); err != nil {
		t.Fatal(err)
	}
}

// docs/design/en/srv6_bgp.md states the wire type of an lb: value.
func TestGoBGPLinkBandwidthActionIsTransitive(t *testing.T) {
	act := extCommunityModToAPI(&bgp.CommunityModAction{Op: bgp.CommunityModAdd, Values: []string{"lb:65001:1000"}})
	_, value, _ := strings.Cut(act.Communities[0], ":")
	ec, err := gobgppkt.ParseExtendedCommunity(gobgppkt.EC_SUBTYPE_LINK_BANDWIDTH, value)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ec.Serialize()
	if want := []byte{0x00, 0x04, 0xfd, 0xe9, 0x44, 0x7a, 0, 0}; err != nil || !bytes.Equal(got, want) {
		t.Fatalf("lb:65001:1000 = %x, %v, want %x", got, err, want)
	}
}
