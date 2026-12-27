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

// RFC 9252 Sec. 3.1: a receiver SHOULD use the first Information Sub-TLV;
// the custom Sub-Sub-TLVs are read from the SID ReadServiceSID reads.
func TestReadersUseTheFirstInformationSubTLV(t *testing.T) {
	mine, err := NewCustomSubSubTLV(2, []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewCustomSubSubTLV(2, []byte{2})
	if err != nil {
		t.Fatal(err)
	}
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributePrefixSID(bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L3Service,
		bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00::1"), bgp.END_DT4, mine),
		bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00::2"), bgp.END_DT4, other),
	))}
	if got, err := ReadServiceSID(attrs, bgp.TLVTypeSRv6L3Service); err != nil || got.Address.String() != "fd00::1" {
		t.Errorf("ReadServiceSID = %+v, %v; want fd00::1", got, err)
	}
	if got, err := ReadCustomSubSubTLVs(attrs, bgp.TLVTypeSRv6L3Service); err != nil || len(got) != 1 || got[0].Value[0] != 1 {
		t.Errorf("ReadCustomSubSubTLVs = %v, %v; want the first SID's", got, err)
	}
	var nilInfo *bgp.SRv6InformationSubTLV
	svc := &bgp.SRv6ServiceTLV{TLV: bgp.TLV{Type: bgp.TLVTypeSRv6L3Service}, SubTLVs: []bgp.PrefixSIDTLVInterface{nilInfo}}
	nilAttrs := []bgp.PathAttributeInterface{&bgp.PathAttributePrefixSID{TLVs: []bgp.PrefixSIDTLVInterface{svc}}}
	if got, err := ReadCustomSubSubTLVs(nilAttrs, bgp.TLVTypeSRv6L3Service); !errors.Is(err, ErrInvalidSID) {
		t.Errorf("ReadCustomSubSubTLVs(nil Sub-TLV) = %v, %v; want ErrInvalidSID", got, err)
	}
}

// The custom Sub-Sub-TLVs of a first SID that ReadServiceSID refuses are not
// returned: a caller pairing them with another SID would apply the wrong
// metadata.
func TestReadCustomSubSubTLVsRefusesWhatReadServiceSIDRefuses(t *testing.T) {
	mine, err := NewCustomSubSubTLV(2, []byte{1})
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewCustomSubSubTLV(2, []byte{2})
	if err != nil {
		t.Fatal(err)
	}
	tooLong := bgp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 80, 0, 0)
	attrs := []bgp.PathAttributeInterface{bgp.NewPathAttributePrefixSID(bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L3Service,
		bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00::1"), bgp.END_DT4, tooLong, mine),
		bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00::2"), bgp.END_DT4, other),
	))}
	_, sidErr := ReadServiceSID(attrs, bgp.TLVTypeSRv6L3Service)
	if !errors.Is(sidErr, ErrInvalidSID) {
		t.Fatalf("ReadServiceSID error = %v; want ErrInvalidSID", sidErr)
	}
	if got, err := ReadCustomSubSubTLVs(attrs, bgp.TLVTypeSRv6L3Service); !errors.Is(err, ErrInvalidSID) || got != nil {
		t.Errorf("ReadCustomSubSubTLVs = %v, %v; want nil, ErrInvalidSID", got, err)
	}
}
