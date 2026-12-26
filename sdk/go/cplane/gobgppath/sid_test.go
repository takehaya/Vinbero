package gobgppath

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

func TestServiceSIDStrictProfile(t *testing.T) {
	makeInfo := func() *bgp.SRv6InformationSubTLV {
		return bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00::1"), bgp.END_DT4, bgp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 0, 0))
	}
	attrs := func(i ...bgp.PrefixSIDTLVInterface) []bgp.PathAttributeInterface {
		return []bgp.PathAttributeInterface{bgp.NewPathAttributePrefixSID(bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L3Service, i...))}
	}
	if _, err := ReadServiceSID(nil, bgp.TLVTypeSRv6L3Service); !errors.Is(err, ErrMissingSID) {
		t.Fatal(err)
	}
	info := makeInfo()
	got, err := ReadServiceSID(attrs(info), bgp.TLVTypeSRv6L3Service)
	if err != nil || !got.HasStructure || got.Structure.Function != 16 || got.Address.String() != "fd00::1" {
		t.Fatalf("SID %+v %v", got, err)
	}
	info.SID[0] = 0
	if got.Address.String() != "fd00::1" {
		t.Fatal("SID projection borrows packet memory")
	}
	// RFC 9252 Sec. 3.1: a receiver SHOULD use the first Information Sub-TLV.
	second := makeInfo()
	second.SID = netip.MustParseAddr("fd00::2").AsSlice()
	if got, err := ReadServiceSID(attrs(makeInfo(), second), bgp.TLVTypeSRv6L3Service); err != nil || got.Address.String() != "fd00::1" {
		t.Fatalf("two SIDs: %+v %v, want the first", got, err)
	}
	if _, err := ReadServiceSID(attrs(makeInfo()), bgp.TLVTypeSRv6L2Service); !errors.Is(err, ErrMissingSID) {
		t.Fatalf("wrong service type %v", err)
	}
	for _, tt := range []struct {
		name string
		st   *bgp.SRv6SIDStructureSubSubTLV
		want error
	}{
		{"overflow", bgp.NewSRv6SIDStructureSubSubTLV(64, 64, 1, 0, 0, 0), ErrInvalidSID},
		{"orphan-offset", bgp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 0, 64), ErrInvalidSID},
		{"transpose", bgp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 16, 48), ErrUnsupportedSID},
	} {
		t.Run(tt.name, func(t *testing.T) {
			i := makeInfo()
			i.SubSubTLVs = []bgp.PrefixSIDTLVInterface{tt.st}
			if _, err := ReadServiceSID(attrs(i), bgp.TLVTypeSRv6L3Service); !errors.Is(err, tt.want) {
				t.Fatalf("got %v want %v", err, tt.want)
			}
		})
	}
	info = makeInfo()
	info.SubSubTLVs = append(info.SubSubTLVs, info.SubSubTLVs[0])
	if _, err := ReadServiceSID(attrs(info), bgp.TLVTypeSRv6L3Service); !errors.Is(err, ErrAmbiguousSID) {
		t.Fatalf("duplicate structure %v", err)
	}
	info = makeInfo()
	info.SID = make([]byte, 16)
	if _, err := ReadServiceSID(attrs(info), bgp.TLVTypeSRv6L3Service); !errors.Is(err, ErrInvalidSID) {
		t.Fatalf("zero SID %v", err)
	}
}

func TestServiceSIDMalformedInputs(t *testing.T) {
	makeInfo := func() *bgp.SRv6InformationSubTLV {
		return bgp.NewSRv6InformationSubTLV(netip.MustParseAddr("fd00::1"), bgp.END_DT4, bgp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 0, 0))
	}
	validAttr := func() *bgp.PathAttributePrefixSID {
		return bgp.NewPathAttributePrefixSID(bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L3Service, makeInfo()))
	}
	t.Run("nil attribute", func(t *testing.T) {
		var nilAttr *bgp.PathAttributePrefixSID
		got, err := ReadServiceSID([]bgp.PathAttributeInterface{nilAttr}, bgp.TLVTypeSRv6L3Service)
		if !errors.Is(err, ErrInvalidSID) || got != (ServiceSID{}) {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("nil attribute after SID", func(t *testing.T) {
		var nilAttr *bgp.PathAttributePrefixSID
		got, err := ReadServiceSID([]bgp.PathAttributeInterface{validAttr(), nilAttr}, bgp.TLVTypeSRv6L3Service)
		if !errors.Is(err, ErrInvalidSID) || got.Address.String() != "fd00::1" {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("foreign service TLV entry", func(t *testing.T) {
		ps := bgp.NewPathAttributePrefixSID(
			bgp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 0, 0),
			bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L3Service, makeInfo()),
		)
		got, err := ReadServiceSID([]bgp.PathAttributeInterface{ps}, bgp.TLVTypeSRv6L3Service)
		if err != nil || got.Address.String() != "fd00::1" {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("nil service TLV", func(t *testing.T) {
		var nilSvc *bgp.SRv6ServiceTLV
		ps := &bgp.PathAttributePrefixSID{TLVs: []bgp.PrefixSIDTLVInterface{nilSvc}}
		got, err := ReadServiceSID([]bgp.PathAttributeInterface{ps}, bgp.TLVTypeSRv6L3Service)
		if !errors.Is(err, ErrInvalidSID) || got != (ServiceSID{}) {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("nil service TLV after SID", func(t *testing.T) {
		var nilSvc *bgp.SRv6ServiceTLV
		ps := &bgp.PathAttributePrefixSID{TLVs: []bgp.PrefixSIDTLVInterface{
			bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L3Service, makeInfo()),
			nilSvc,
		}}
		got, err := ReadServiceSID([]bgp.PathAttributeInterface{ps}, bgp.TLVTypeSRv6L3Service)
		if !errors.Is(err, ErrInvalidSID) || got.Address.String() != "fd00::1" {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("foreign sub-TLV entry", func(t *testing.T) {
		ps := bgp.NewPathAttributePrefixSID(bgp.NewSRv6ServiceTLV(
			bgp.TLVTypeSRv6L3Service,
			bgp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 0, 0),
			makeInfo(),
		))
		got, err := ReadServiceSID([]bgp.PathAttributeInterface{ps}, bgp.TLVTypeSRv6L3Service)
		if err != nil || got.Address.String() != "fd00::1" {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("nil information sub-TLV", func(t *testing.T) {
		var nilInfo *bgp.SRv6InformationSubTLV
		svc := &bgp.SRv6ServiceTLV{TLV: bgp.TLV{Type: bgp.TLVTypeSRv6L3Service}, SubTLVs: []bgp.PrefixSIDTLVInterface{nilInfo}}
		ps := &bgp.PathAttributePrefixSID{TLVs: []bgp.PrefixSIDTLVInterface{svc}}
		got, err := ReadServiceSID([]bgp.PathAttributeInterface{ps}, bgp.TLVTypeSRv6L3Service)
		if !errors.Is(err, ErrInvalidSID) || got != (ServiceSID{}) {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("short SID", func(t *testing.T) {
		info := makeInfo()
		info.SID = make([]byte, 15)
		if _, err := ReadServiceSID(attrsFor(info), bgp.TLVTypeSRv6L3Service); !errors.Is(err, ErrInvalidSID) {
			t.Fatalf("short SID %v", err)
		}
	})
	// RFC 9252 Sec. 3.1: the receiver ignores the SID Flags.
	t.Run("flags set", func(t *testing.T) {
		info := makeInfo()
		info.Flags = 1
		got, err := ReadServiceSID(attrsFor(info), bgp.TLVTypeSRv6L3Service)
		if err != nil || got.Address.String() != "fd00::1" || got.Flags != 1 {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("invalid first SID", func(t *testing.T) {
		first := makeInfo()
		first.SID = make([]byte, 16)
		if _, err := ReadServiceSID(attrsFor(first, makeInfo()), bgp.TLVTypeSRv6L3Service); !errors.Is(err, ErrInvalidSID) {
			t.Fatalf("a later SID stood in for an invalid first one: %v", err)
		}
	})
	t.Run("nil SID structure", func(t *testing.T) {
		info := makeInfo()
		info.SubSubTLVs = []bgp.PrefixSIDTLVInterface{(*bgp.SRv6SIDStructureSubSubTLV)(nil)}
		if _, err := ReadServiceSID(attrsFor(info), bgp.TLVTypeSRv6L3Service); !errors.Is(err, ErrInvalidSID) {
			t.Fatalf("nil structure %v", err)
		}
	})
	t.Run("transposition overflow", func(t *testing.T) {
		info := makeInfo()
		info.SubSubTLVs = []bgp.PrefixSIDTLVInterface{bgp.NewSRv6SIDStructureSubSubTLV(32, 16, 16, 0, 100, 40)}
		if _, err := ReadServiceSID(attrsFor(info), bgp.TLVTypeSRv6L3Service); !errors.Is(err, ErrInvalidSID) {
			t.Fatalf("transposition overflow %v", err)
		}
	})
}

func attrsFor(values ...bgp.PrefixSIDTLVInterface) []bgp.PathAttributeInterface {
	return []bgp.PathAttributeInterface{bgp.NewPathAttributePrefixSID(bgp.NewSRv6ServiceTLV(bgp.TLVTypeSRv6L3Service, values...))}
}
