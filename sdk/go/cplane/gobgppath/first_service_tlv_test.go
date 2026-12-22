package gobgppath

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

// RFC 9252 Sec. 7: every SRv6 Service TLV of a type but the first MUST be
// ignored. An empty first L2 Service TLV leaves the path without a SID or
// custom Sub-Sub-TLVs; the second TLV must not supply them.
func TestReadersIgnoreServiceTLVsAfterTheFirst(t *testing.T) {
	custom, err := NewCustomSubSubTLV(2, []byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	second := bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00::200"), bgp.SRBehavior(0x8001), custom)
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributePrefixSID(
		bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L2Service),
		bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L2Service, second),
	)}
	if got, err := ReadServiceSID(attrs, bgp.TLVTypeSRv6L2Service); !errors.Is(err, ErrMissingSID) {
		t.Errorf("ReadServiceSID = %+v, %v; want ErrMissingSID", got, err)
	}
	if got, err := ReadCustomSubSubTLVs(attrs, bgp.TLVTypeSRv6L2Service); !errors.Is(err, ErrMissingSID) {
		t.Errorf("ReadCustomSubSubTLVs = %v, %v; want ErrMissingSID", got, err)
	}
}
