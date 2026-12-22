package gobgppath

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

var (
	ErrMissingSID     = errors.New("missing_service_sid")
	ErrAmbiguousSID   = errors.New("ambiguous_service_sid")
	ErrInvalidSID     = errors.New("invalid_service_sid")
	ErrUnsupportedSID = errors.New("unsupported_service_sid_profile")
)

// SIDStructure and ServiceSID are value projections suitable for comparison.
type SIDStructure struct {
	LocatorBlock, LocatorNode, Function, Argument uint8
	TranspositionLength, TranspositionOffset      uint8
}
type ServiceSID struct {
	Address      netip.Addr
	Behavior     uint16
	Flags        uint8
	Structure    SIDStructure
	HasStructure bool
}

// ReadServiceSID accepts exactly one service SID and optional SID Structure,
// from the first SRv6 Service TLV of serviceType: RFC 9252 Sec. 7 says every
// later one MUST be ignored. This profile has no MPLS-label input:
// transposition is explicitly unsupported. Unknown TLVs are retained by
// Path, but are not interpreted by this helper.
func ReadServiceSID(attrs []bgp.PathAttributeInterface, serviceType bgp.TLVType) (ServiceSID, error) {
	var scan serviceSIDScan
	for _, a := range attrs {
		ps, ok := a.(*bgp.PathAttributePrefixSID)
		if !ok {
			continue
		}
		if ps == nil {
			return scan.result, ErrInvalidSID
		}
		if err := scan.readServiceSIDInTLVs(ps.TLVs, serviceType); err != nil {
			return scan.result, err
		}
	}
	if scan.count == 0 {
		return ServiceSID{}, ErrMissingSID
	}
	if scan.count != 1 {
		return ServiceSID{}, ErrAmbiguousSID
	}
	return scan.result, scan.firstErr
}

// serviceSIDScan keeps the first Information Sub-TLV result while counting
// every Information Sub-TLV in the first Service TLV of the requested type.
type serviceSIDScan struct {
	result      ServiceSID
	firstErr    error
	count       int
	seenService bool // the first Service TLV of the type has been read
}

// readServiceSIDInTLVs walks the Prefix-SID TLVs, considering only the first
// Service TLV of serviceType.
func (s *serviceSIDScan) readServiceSIDInTLVs(tlvs []bgp.PrefixSIDTLVInterface, serviceType bgp.TLVType) error {
	for _, t := range tlvs {
		svc, ok := t.(*bgp.SRv6ServiceTLV)
		if !ok {
			continue
		}
		if svc == nil {
			return ErrInvalidSID
		}
		if svc.Type != serviceType || s.seenService {
			continue
		}
		s.seenService = true
		s.readServiceSIDInSubTLVs(svc.SubTLVs)
	}
	return nil
}

// readServiceSIDInSubTLVs records the Information Sub-TLVs of one Service
// TLV, keeping the first result and error.
func (s *serviceSIDScan) readServiceSIDInSubTLVs(subTLVs []bgp.PrefixSIDTLVInterface) {
	for _, sub := range subTLVs {
		info, ok := sub.(*bgp.SRv6InformationSubTLV)
		if !ok {
			continue
		}
		s.count++
		sid, err := readSIDInformation(info)
		if s.count == 1 {
			s.result = sid
			s.firstErr = err
		}
	}
}

func readSIDInformation(info *bgp.SRv6InformationSubTLV) (ServiceSID, error) {
	var out ServiceSID
	if info == nil || len(info.SID) != 16 {
		return out, ErrInvalidSID
	}
	addr, _ := netip.AddrFromSlice(info.SID)
	if !addr.Is6() || addr.Is4In6() || !addr.IsGlobalUnicast() {
		return out, ErrInvalidSID
	}
	out.Address, out.Behavior, out.Flags = addr, info.EndpointBehavior, info.Flags
	if info.Flags != 0 {
		return out, fmt.Errorf("%w: flags", ErrUnsupportedSID)
	}
	structure, hasStructure, err := readSIDStructure(info.SubSubTLVs)
	if hasStructure {
		out.Structure = structure
	}
	out.HasStructure = hasStructure
	return out, err
}

// readSIDStructure returns the SID Structure Sub-Sub-TLV of an Information
// Sub-TLV. hasStructure reports whether one was present so the caller can
// tell an absent structure from a zero-valued one.
func readSIDStructure(subSubTLVs []bgp.PrefixSIDTLVInterface) (SIDStructure, bool, error) {
	var structure SIDStructure
	found := false
	for _, sub := range subSubTLVs {
		st, ok := sub.(*bgp.SRv6SIDStructureSubSubTLV)
		if !ok {
			continue
		}
		if st == nil {
			return structure, found, ErrInvalidSID
		}
		if found {
			return structure, found, fmt.Errorf("%w: duplicate SID Structure", ErrAmbiguousSID)
		}
		found = true
		structure = SIDStructure{st.LocatorBlockLength, st.LocatorNodeLength, st.FunctionLength, st.ArgumentLength, st.TranspositionLength, st.TranspositionOffset}
		if err := validateSIDStructure(st); err != nil {
			return structure, found, err
		}
	}
	return structure, found, nil
}

// validateSIDStructure rejects a SID Structure Sub-Sub-TLV that this strict
// profile cannot decode; every field is attacker-controlled.
func validateSIDStructure(st *bgp.SRv6SIDStructureSubSubTLV) error {
	if int(st.LocatorBlockLength)+int(st.LocatorNodeLength)+int(st.FunctionLength)+int(st.ArgumentLength) > 128 {
		return fmt.Errorf("%w: structure exceeds 128 bits", ErrInvalidSID)
	}
	if st.TranspositionLength == 0 && st.TranspositionOffset != 0 {
		return fmt.Errorf("%w: offset without transposition", ErrInvalidSID)
	}
	if int(st.TranspositionLength)+int(st.TranspositionOffset) > 128 {
		return fmt.Errorf("%w: transposition exceeds 128 bits", ErrInvalidSID)
	}
	if st.TranspositionLength != 0 {
		return fmt.Errorf("%w: transposition requires label-aware decoding", ErrUnsupportedSID)
	}
	return nil
}
