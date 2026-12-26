package gobgp

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestGoBGPISDTrailingByte(t *testing.T) {
	rd := gobgppkt.NewRouteDistinguisherTwoOctetAS(65000, 100)
	n := gobgppkt.NewMUPInterworkSegmentDiscoveryRoute(rd, netip.MustParsePrefix("192.0.2.0/25"))
	wire, err := n.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	wire[3]++ // count the extra byte in this NLRI
	if _, err := gobgppkt.NLRIFromSlice(gobgppkt.RF_MUP_IPv4, append(wire, 0)); err == nil {
		t.Fatal("accepted an ISD with a byte after its prefix")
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
	ext := gobgppkt.NewPathAttributeExtendedCommunities([]gobgppkt.ExtendedCommunityInterface{keep, rt})
	if _, err := s.bgpServer().AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{{
		Family: gobgppkt.RF_IPv4_UC, Nlri: nlri,
		Attrs: []gobgppkt.PathAttributeInterface{gobgppkt.NewPathAttributeOrigin(0), nh, ext},
	}}}); err != nil {
		t.Fatal(err)
	}
	for _, attr := range getRibPath(t, s, gobgppkt.RF_IPv4_UC, prefix).Attrs {
		if got, ok := attr.(*gobgppkt.PathAttributeExtendedCommunities); ok {
			if len(got.Value) != 1 || got.Value[0].String() != keep.String() {
				t.Fatalf("extended communities = %v, want only %v", got.Value, keep)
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
