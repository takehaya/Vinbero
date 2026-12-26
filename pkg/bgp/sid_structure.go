package bgp

import "github.com/takehaya/vinbero/pkg/locator"

// SIDClass distinguishes classic 128-bit SRv6 SIDs from RFC 9800 compressed
// SID encodings (NEXT-C-SID and REPLACE-C-SID).
type SIDClass uint8

const (
	SIDClassClassic SIDClass = iota
	SIDClassNextCSID
	SIDClassReplaceCSID
)

func (c SIDClass) String() string {
	switch c {
	case SIDClassClassic:
		return "classic"
	case SIDClassNextCSID:
		return "next-csid"
	case SIDClassReplaceCSID:
		return "replace-csid"
	default:
		return "unknown"
	}
}

// SIDStructure is the SRv6 SID layout signalled by the SRv6 SID Structure
// Sub-Sub-TLV (RFC 9252 §3.2.1.1).
type SIDStructure struct {
	LocatorBlockLen     uint8
	LocatorNodeLen      uint8
	FunctionLen         uint8
	ArgumentLen         uint8
	TranspositionLen    uint8
	TranspositionOffset uint8
}

func (s SIDStructure) IsZero() bool {
	return s == SIDStructure{}
}

// RFC 8986 Section 10.2 endpoint behavior codepoints of the decapsulating
// table lookups a MUP DSD signals.
const (
	BehaviorEndDT6  uint16 = 0x0012 // End.DT6
	BehaviorEndDT4  uint16 = 0x0013 // End.DT4
	BehaviorEndDT46 uint16 = 0x0014 // End.DT46
)

// RFC 9800 Section 12.1 Table 1 REPLACE-C-SID SRv6 endpoint behavior
// codepoints originated and consumed by Vinbero.
const (
	BehaviorEndReplaceCSID     uint16 = 0x0065 // End with REPLACE-CSID
	BehaviorEndXReplaceCSID    uint16 = 0x0069 // End.X with REPLACE-CSID
	BehaviorEndTReplaceCSID    uint16 = 0x006D // End.T with REPLACE-CSID
	BehaviorEndDT6ReplaceCSID  uint16 = 0x0076 // End.DT6 with REPLACE-CSID
	BehaviorEndDT4ReplaceCSID  uint16 = 0x0077 // End.DT4 with REPLACE-CSID
	BehaviorEndDT46ReplaceCSID uint16 = 0x0078 // End.DT46 with REPLACE-CSID
	BehaviorEndDT2UReplaceCSID uint16 = 0x007B // End.DT2U with REPLACE-CSID
	BehaviorEndDT2MReplaceCSID uint16 = 0x007C // End.DT2M with REPLACE-CSID
)

// IsReplaceCSIDBehavior reports whether code is one of the RFC 9800 Section
// 12.1 Table 1 REPLACE-C-SID SRv6 endpoint behavior codepoints. NEXT-C-SID
// codepoints (0x002B..0x0032, 0x0034..0x003B, 0x0055..0x0061) and draft-only
// assignments (e.g. 0x0071) are excluded.
func IsReplaceCSIDBehavior(code uint16) bool {
	return (code >= 0x0065 && code <= 0x0070) ||
		(code >= 0x0072 && code <= 0x007C) ||
		(code >= 0x007F && code <= 0x008D)
}

// IsNextCSIDBehavior reports whether code is one of the RFC 9800 Section
// 12.1 Table 1 NEXT-CSID SRv6 endpoint behavior codepoints (End, End.X and
// End.T with their PSP/USP/USD combinations, End.B6.Encaps, End.B6.Encaps.Red,
// End.BM, End.LBS and End.XLBS with NEXT-CSID).
func IsNextCSIDBehavior(code uint16) bool {
	return (code >= 0x002B && code <= 0x0032) ||
		(code >= 0x0034 && code <= 0x003B) ||
		(code >= 0x0055 && code <= 0x0061)
}

// ValidForCompression reports whether the structure meets the three
// conditions of RFC 9800 Section 6.1: LBL is not 0, LNL+FL is not 0, and AL
// is 128-LBL-LNL-FL. A source must treat any other structure as unknown,
// which makes the SID not compressible.
func (s SIDStructure) ValidForCompression() bool {
	lnfl := int(s.LocatorNodeLen) + int(s.FunctionLen)
	return s.LocatorBlockLen != 0 && lnfl != 0 &&
		int(s.ArgumentLen) == 128-int(s.LocatorBlockLen)-lnfl
}

// HasNextCSIDLayout reports whether the block, node and function lengths are
// one of the uniform byte-aligned NEXT-C-SID layouts Vinbero packs and
// shifts: F3216 (32/16), F4816 (48/16) or F3232 (32/32), with a function
// length of 0 or equal to the node length. The argument length is not
// looked at.
func (s SIDStructure) HasNextCSIDLayout() bool {
	if s.FunctionLen != 0 && s.FunctionLen != s.LocatorNodeLen {
		return false
	}
	return (s.LocatorBlockLen == 32 && s.LocatorNodeLen == 16) ||
		(s.LocatorBlockLen == 48 && s.LocatorNodeLen == 16) ||
		(s.LocatorBlockLen == 32 && s.LocatorNodeLen == 32)
}

// Classification classifies the SID using the signalled endpoint behavior
// codepoint and SID Structure Sub-Sub-TLV. It is the shape heuristic the
// service route appliers use to choose H.Encaps.Red; the SR Policy packer
// (pkg/headend) uses its own rule, which needs a C-SID flavor codepoint.
//
//   - RFC 9800 Table 1 REPLACE-C-SID behaviors classify as SIDClassReplaceCSID.
//   - Supported uniform byte-aligned NEXT-C-SID layouts (F3216 32/16, F4816
//     48/16, F3232 32/32, or bare node SIDs with FunctionLen == 0) with
//     ArgumentLen == 0 classify as SIDClassNextCSID.
//   - Everything else classifies as SIDClassClassic.
func (s SIDStructure) Classification(endpointBehavior uint16) SIDClass {
	if IsReplaceCSIDBehavior(endpointBehavior) {
		return SIDClassReplaceCSID
	}
	if s.isNextCSIDStructure() {
		return SIDClassNextCSID
	}
	return SIDClassClassic
}

func (s SIDStructure) isNextCSIDStructure() bool {
	return s.ArgumentLen == 0 && s.HasNextCSIDLayout()
}

// IsUSID reports whether the structure describes a NEXT-C-SID service SID
// (RFC 9800 / RFC 9252).
func (s SIDStructure) IsUSID() bool {
	return s.Classification(0) == SIDClassNextCSID
}

// ServiceSIDStructure describes a built-in End.DT service. RFC 9800
// sections 4.2 and 8 count the whole REPLACE argument, including when
// the locator configuration leaves the tail implicit.
func ServiceSIDStructure(loc locator.Locator) SIDStructure {
	s := SIDStructure{LocatorBlockLen: loc.BlockLen, LocatorNodeLen: loc.NodeLen, FunctionLen: loc.FunctionLen}
	if loc.Behavior == locator.BehaviorReplaceCSID {
		s.ArgumentLen = 128 - loc.BlockLen - loc.NodeLen - loc.FunctionLen
	}
	return s
}
