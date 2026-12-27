package cplane

import (
	"errors"
	"fmt"
	"net/netip"
)

// ErrMissingSIDStructure reports that a route carried no SID Structure
// Sub-Sub-TLV, so the argument bit position cannot be derived safely.
var ErrMissingSIDStructure = errors.New("cplane: route carries no SID Structure")

// IsSRv6NodeAddr reports whether a can be the first segment of a
// HeadendEntry, the outer destination of the packet: an IPv6 address that
// can name a node, which the host requires of segment 0. It refuses an
// IPv4-mapped address, one with a zone, ::, ::1, a multicast and a
// link-local address. The host refuses a whole headend declaration with one
// entry whose first segment is any of these, so a controller that builds an
// entry from a SID a peer sent leaves such a route out instead.
func IsSRv6NodeAddr(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && !a.IsUnspecified() &&
		!a.IsMulticast() && !a.IsLoopback() && !a.IsLinkLocalUnicast()
}

// WithSIDArgument embeds a bit-width argLen (1..64) argument value into
// baseSID immediately after LOC:FUNC (bit offset LBL+LNL+FL, MSB-first,
// RFC 8986 Section 3.1).
//
// Validation is fail-closed: it rejects missing structures, transposed
// layouts, zero locator or function lengths, advertised ArgumentLen smaller
// than argLen (including AL=0, which denotes an argument-less /128 SID that
// would drop packets carrying non-zero argument bits), overflow beyond 128
// bits, argument values wider than argLen bits, and base SIDs that already
// have non-zero bits in [LBL+LNL+FL, 128).
func WithSIDArgument(baseSID netip.Addr, st SIDStructure, argLen uint8, arg uint64) (netip.Addr, error) {
	offset, err := validateSIDArgumentLayout(baseSID, st, argLen)
	if err != nil {
		return netip.Addr{}, err
	}
	if argLen < 64 && (arg>>argLen) != 0 {
		return netip.Addr{}, fmt.Errorf("cplane: argument 0x%x overflows %d bits", arg, argLen)
	}
	b := baseSID.As16()
	if !sidBitsZero(b[:], offset, 128) {
		return netip.Addr{}, fmt.Errorf("cplane: base SID %s has non-zero bits in argument range [%d,128)", baseSID, offset)
	}
	writeSIDBits(b[:], offset, uint(argLen), arg)
	return netip.AddrFrom16(b), nil
}

// ExtractSIDArgument reads the argLen-bit argument value embedded in dstSID
// starting at bit offset LBL+LNL+FL (MSB-first), using the same fail-closed
// layout validation as WithSIDArgument.
func ExtractSIDArgument(dstSID netip.Addr, st SIDStructure, argLen uint8) (uint64, error) {
	offset, err := validateSIDArgumentLayout(dstSID, st, argLen)
	if err != nil {
		return 0, err
	}
	b := dstSID.As16()
	return readSIDBits(b[:], offset, uint(argLen)), nil
}

func validateSIDArgumentLayout(sid netip.Addr, st SIDStructure, argLen uint8) (uint, error) {
	if !sid.IsValid() || !sid.Is6() || sid.Is4In6() || sid.Zone() != "" {
		return 0, fmt.Errorf("cplane: invalid IPv6 SID %q", sid)
	}
	if argLen == 0 || argLen > 64 {
		return 0, fmt.Errorf("cplane: argument width %d must be in [1,64]", argLen)
	}
	if st.IsZero() {
		return 0, ErrMissingSIDStructure
	}
	if st.TranspositionLen != 0 || st.TranspositionOffset != 0 {
		return 0, fmt.Errorf("cplane: transposed SID Structure (%d/%d) is not supported for SID arguments",
			st.TranspositionLen, st.TranspositionOffset)
	}
	locLen := uint(st.LocatorBlockLen) + uint(st.LocatorNodeLen)
	if locLen == 0 {
		return 0, fmt.Errorf("cplane: SID Structure has zero locator length")
	}
	if st.FunctionLen == 0 {
		return 0, fmt.Errorf("cplane: SID Structure has zero function length")
	}
	offset := locLen + uint(st.FunctionLen)
	if offset+uint(st.ArgumentLen) > 128 {
		return 0, fmt.Errorf("cplane: SID Structure bit lengths sum to %d, exceeding 128", offset+uint(st.ArgumentLen))
	}
	if st.ArgumentLen < argLen {
		return 0, fmt.Errorf("cplane: SID Structure argument_len %d is smaller than required %d", st.ArgumentLen, argLen)
	}
	return offset, nil
}

func sidBitsZero(buf []byte, start, end uint) bool {
	for start < end {
		width := min(end-start, 64)
		if readSIDBits(buf, start, width) != 0 {
			return false
		}
		start += width
	}
	return true
}

func writeSIDBits(buf []byte, start, width uint, value uint64) {
	for i := range width {
		bitVal := (value >> (width - 1 - i)) & 0x1
		bitIdx := start + i
		byteIdx := bitIdx / 8
		shift := 7 - bitIdx%8
		buf[byteIdx] &^= 1 << shift
		buf[byteIdx] |= byte(bitVal) << shift
	}
}

func readSIDBits(buf []byte, start, width uint) uint64 {
	var out uint64
	for i := range width {
		bitIdx := start + i
		byteIdx := bitIdx / 8
		shift := 7 - bitIdx%8
		bit := (buf[byteIdx] >> shift) & 0x1
		out = (out << 1) | uint64(bit)
	}
	return out
}
