package gobgppath_test

import (
	"bytes"
	"net/netip"
	"reflect"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

func TestCustomSubSubTLVAndLargeCommunitiesRoundTrip(t *testing.T) {
	for _, badType := range []uint8{0, 1, 255} {
		if _, err := gobgppath.NewCustomSubSubTLV(badType, []byte{1}); err == nil {
			t.Errorf("NewCustomSubSubTLV(%d) succeeded, want error", badType)
		}
	}
	if _, err := gobgppath.NewCustomSubSubTLV(252, make([]byte, 257)); err == nil {
		t.Fatal("oversized Sub-Sub-TLV value succeeded, want error")
	}

	custom, err := gobgppath.NewCustomSubSubTLV(252, []byte{0xde, 0xad, 0xbe, 0xef})
	if err != nil {
		t.Fatal(err)
	}
	st := bgp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 32, 0, 0)
	psid := bgp.NewPathAttributePrefixSID(
		bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L3Service,
			bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00:1:1:1::"), bgp.SRBehavior(0x8001), st, custom),
		),
	)
	lcAttr := bgp.NewPathAttributeLargeCommunities([]*bgp.LargeCommunity{
		bgp.NewLargeCommunity(65000, 100, 200),
	})

	// Round-trip through raw wire serialization (as BGP UPDATE does).
	rawPSID, err := psid.Serialize()
	if err != nil {
		t.Fatalf("serialize PrefixSID: %v", err)
	}
	var decPSID bgp.PathAttributePrefixSID
	if err := decPSID.DecodeFromBytes(rawPSID); err != nil {
		t.Fatalf("decode PrefixSID: %v", err)
	}
	rawLC, err := lcAttr.Serialize()
	if err != nil {
		t.Fatalf("serialize LargeCommunities: %v", err)
	}
	var decLC bgp.PathAttributeLargeCommunities
	if err := decLC.DecodeFromBytes(rawLC); err != nil {
		t.Fatalf("decode LargeCommunities: %v", err)
	}

	attrs := []bgp.PathAttributeInterface{&decPSID, &decLC}
	sid, err := gobgppath.ReadServiceSID(attrs, bgp.TLVTypeSRv6L3Service)
	if err != nil {
		t.Fatalf("ReadServiceSID: %v", err)
	}
	if sid.Behavior != 0x8001 || !sid.HasStructure || sid.Structure.Argument != 32 {
		t.Fatalf("sid = %+v", sid)
	}
	subs, err := gobgppath.ReadCustomSubSubTLVs(attrs, bgp.TLVTypeSRv6L3Service)
	if err != nil {
		t.Fatalf("ReadCustomSubSubTLVs: %v", err)
	}
	if len(subs) != 1 || subs[0].Type != 252 || !bytes.Equal(subs[0].Value, []byte{0xde, 0xad, 0xbe, 0xef}) {
		t.Fatalf("subs = %+v", subs)
	}
	lcs := gobgppath.ReadLargeCommunities(attrs)
	wantLCs := []cplane.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 100, LocalData2: 200}}
	if !reflect.DeepEqual(lcs, wantLCs) {
		t.Fatalf("lcs = %+v, want %+v", lcs, wantLCs)
	}
}
