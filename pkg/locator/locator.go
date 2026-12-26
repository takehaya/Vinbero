// Package locator implements Vinbero's SRv6 locator manager: a pool of
// IPv6 prefixes from which SID function values are allocated, with a
// function allocator and an in-memory binding table that records which
// SID was built from which (locator, function) pair so a Delete can
// return the function to the pool.
//
// It supports RFC 8986 Classic SRv6 locators and RFC 9800 NEXT-C-SID
// (uSID) and REPLACE-C-SID locators. Data-plane behavior is implemented
// separately from the SID structure and allocation handled here.
package locator

import (
	"errors"
	"fmt"
	"net/netip"

	"go.uber.org/zap"
)

// Behavior selects the SID structure semantics. Classic and USID layouts
// are not interchangeable; each locator carries exactly one.
type Behavior uint8

const (
	BehaviorUnspecified Behavior = 0
	BehaviorClassic     Behavior = 1
	BehaviorNextCSID    Behavior = 2
	// BehaviorUSID is kept as an alias for BehaviorNextCSID for existing
	// callers and configs.
	BehaviorUSID                 = BehaviorNextCSID
	BehaviorReplaceCSID Behavior = 3
)

func (b Behavior) String() string {
	switch b {
	case BehaviorClassic:
		return "classic"
	case BehaviorUSID:
		return "usid"
	case BehaviorReplaceCSID:
		return "replace_csid"
	default:
		return "unspecified"
	}
}

// ParseBehavior parses a textual locator behavior name. Both "replace_csid"
// and "replace-csid" are accepted for REPLACE-C-SID locators.
func ParseBehavior(s string) (Behavior, error) {
	switch s {
	case "classic":
		return BehaviorClassic, nil
	case "usid":
		return BehaviorUSID, nil
	case "replace_csid", "replace-csid":
		return BehaviorReplaceCSID, nil
	default:
		return BehaviorUnspecified, fmt.Errorf("unknown behavior %q (want classic|usid|replace_csid)", s)
	}
}

// Locator captures the per-PE SRv6 locator definition: the prefix it
// owns plus the bit layout used to slice SID values out of the
// remaining 128 - block - node bits.
type Locator struct {
	Name        string
	Prefix      netip.Prefix
	BlockLen    uint8
	NodeLen     uint8
	FunctionLen uint8
	ArgumentLen uint8
	Behavior    Behavior

	// FunctionAutoStart / FunctionAutoEnd bound the auto-allocator's
	// search range, inclusive. Manual allocations may pin any value
	// inside [0, 1<<FunctionLen) regardless of these bounds.
	FunctionAutoStart uint32
	FunctionAutoEnd   uint32
}

var (
	// ErrUnimplemented surfaces from BuildSID / ParseSID when the locator
	// uses a Behavior that the current build does not encode.
	ErrUnimplemented = errors.New("locator: behavior not yet implemented")

	// ErrInvalidLocator signals a structural problem with the Locator
	// definition itself (sum of bit lengths != 128, etc.).
	ErrInvalidLocator = errors.New("locator: invalid definition")

	// ErrFunctionOutOfRange signals a function value that does not fit in
	// FunctionLen bits.
	ErrFunctionOutOfRange = errors.New("locator: function value out of range")

	// ErrFunctionReserved signals a function value reserved by the SID
	// format. uSID reserves CSID 0 as the container terminator.
	ErrFunctionReserved = errors.New("locator: function value is reserved")
)

const (
	maxBitmapFunctionLenBits = 24
	maxFunctionLenBits       = 32
)

// Validate checks a locator before it is registered: its structure, and that
// no SID it mints is IPv4-mapped. The SID API refuses to install such a SID
// (bpf.ValidateSIDPrefix), and the data plane never sees it as a destination.
// It does not check uniqueness or runtime conflicts -- the manager handles
// those -- and a prefix holding loopback, link-local or multicast addresses
// is only warned about at registration (warnUnroutable).
func (l *Locator) Validate() error {
	if err := l.ValidateStored(); err != nil {
		return err
	}
	if l.mintsIPv4Mapped() {
		return fmt.Errorf("%w: prefix %s would give IPv4-mapped SIDs", ErrInvalidLocator, l.Prefix)
	}
	return nil
}

// unroutableSIDRanges are the IPv6 ranges whose addresses a peer does not
// route to: ::/127 holds the unspecified and the loopback address.
var unroutableSIDRanges = []struct {
	prefix netip.Prefix
	kind   string
}{
	{netip.MustParsePrefix("::/127"), "unspecified or loopback"},
	{netip.MustParsePrefix("fe80::/10"), "link-local"},
	{netip.MustParsePrefix("ff00::/8"), "multicast"},
}

// warnUnroutable warns when l's prefix holds addresses a peer does not
// route to, so SIDs minted from it may be ones a peer cannot reach (and the
// VPN, MUP and EVPN routes that carry them are refused). It warns and does not refuse: a
// locator registered by an earlier version keeps working.
func (l *Locator) warnUnroutable(lg *zap.Logger) {
	var kinds []string
	for _, r := range unroutableSIDRanges {
		if l.Prefix.Overlaps(r.prefix) {
			kinds = append(kinds, r.kind)
		}
	}
	if len(kinds) == 0 {
		return
	}
	lg.Warn("the locator prefix holds addresses that peers do not route to, so its SIDs may be unreachable "+
		"and VPN, MUP and EVPN routes that carry one are refused; use a global unicast prefix",
		zap.String("locator", l.Name), zap.String("prefix", l.Prefix.String()), zap.Strings("kinds", kinds))
}

// mintsIPv4Mapped reports whether some function value gives a SID in
// ::ffff:0:0/96: any does when the prefix is inside it, and the value with
// the bits of ::ffff:0:0 may when the prefix covers it.
func (l *Locator) mintsIPv4Mapped() bool {
	mapped := netip.AddrFrom4([4]byte{}).As16()
	fn := readBits(mapped[:], uint(l.Prefix.Bits()), uint(l.FunctionLen))
	sid, err := l.BuildSID(uint32(fn))
	return err == nil && sid.Is4In6()
}

// ValidateStored checks the structural invariants alone, for a locator read
// back from a state file: an earlier version registered locators that mint
// IPv4-mapped SIDs, and one of those must not stop the daemon from starting.
func (l *Locator) ValidateStored() error {
	if err := l.validateNameAndPrefix(); err != nil {
		return err
	}
	prefixLen := uint16(l.BlockLen) + uint16(l.NodeLen)
	if prefixLen != uint16(l.Prefix.Bits()) {
		return fmt.Errorf("%w: block_len + node_len (%d) must equal prefix bits (%d)",
			ErrInvalidLocator, prefixLen, l.Prefix.Bits())
	}
	if err := l.validateBehavior(prefixLen); err != nil {
		return err
	}
	return l.validateFunctionAutoRange()
}

// validateNameAndPrefix rejects a locator without a name or without a
// valid IPv6 prefix.
func (l *Locator) validateNameAndPrefix() error {
	if l.Name == "" {
		return fmt.Errorf("%w: name must be non-empty", ErrInvalidLocator)
	}
	if !l.Prefix.IsValid() || !l.Prefix.Addr().Is6() {
		return fmt.Errorf("%w: prefix must be a valid IPv6 prefix", ErrInvalidLocator)
	}
	return nil
}

// validateBehavior checks the bit layout that the selected SID behavior
// requires. prefixLen is block_len + node_len, already known to equal the
// prefix bits.
func (l *Locator) validateBehavior(prefixLen uint16) error {
	switch l.Behavior {
	case BehaviorClassic:
		return l.validateClassicLayout(prefixLen)
	case BehaviorUSID:
		return l.validateUSIDLayout()
	case BehaviorReplaceCSID:
		return l.validateReplaceCSIDLayout()
	default:
		return fmt.Errorf("%w: unsupported behavior %v", ErrInvalidLocator, l.Behavior)
	}
}

// validateClassicLayout checks the RFC 8986 Classic field lengths.
func (l *Locator) validateClassicLayout(prefixLen uint16) error {
	total := prefixLen + uint16(l.FunctionLen) + uint16(l.ArgumentLen)
	if total != 128 {
		return fmt.Errorf("%w: bit lengths must sum to 128 (got %d)", ErrInvalidLocator, total)
	}
	if l.FunctionLen == 0 {
		return fmt.Errorf("%w: function_len must be > 0", ErrInvalidLocator)
	}
	return nil
}

func (l *Locator) validateUSIDLayout() error {
	if _, ok := LookupNextCSIDFormat(l.BlockLen, l.NodeLen, l.FunctionLen, l.ArgumentLen); !ok {
		return fmt.Errorf("%w: unsupported NEXT-C-SID format %d/%d/%d/%d (supported: F3216 32/16/16/0, F4816 48/16/16/0, F3232 32/32/32/0)",
			ErrInvalidLocator, l.BlockLen, l.NodeLen, l.FunctionLen, l.ArgumentLen)
	}
	// The NodeLen bits after BlockLen are this node's own CSID; 0 is the
	// container terminator (RFC 9800 Section 5), so a locator whose node
	// field is zero would mint SIDs starting with the end-of-container marker.
	if l.Prefix.IsValid() && l.Prefix.Addr().Is6() {
		p16 := l.Prefix.Masked().Addr().As16()
		if readBits(p16[:], uint(l.BlockLen), uint(l.NodeLen)) == 0 {
			return fmt.Errorf("%w: uSID locator node CSID must be non-zero", ErrInvalidLocator)
		}
	}
	return nil
}

// validateReplaceCSIDLayout checks RFC 9800 REPLACE-C-SID bit lengths against
// the XDP data-plane invariants (src/endpoint/srv6_endpoint_replace.h):
//   - BlockLen is byte-aligned and >= 8 bits (bl >= 1 byte).
//   - FunctionLen > 0 and NodeLen + FunctionLen is 16 or 32 bits (LNFL).
//   - BlockLen + NodeLen + FunctionLen <= 120 so byte 15 index bits stay
//     disjoint from the C-SID write window.
//   - ArgumentLen is either 0 (implicit argument tail shorthand, like uSID)
//     or fills the remainder to 128 bits with at least ceil(log2(K)) index
//     bits (2 for 32-bit K=4, 3 for 16-bit K=8).
func (l *Locator) validateReplaceCSIDLayout() error {
	if l.BlockLen < 8 || l.BlockLen%8 != 0 {
		return fmt.Errorf("%w: REPLACE-C-SID block_len (%d) must be byte-aligned and >= 8",
			ErrInvalidLocator, l.BlockLen)
	}
	if l.FunctionLen == 0 {
		return fmt.Errorf("%w: function_len must be > 0", ErrInvalidLocator)
	}
	csidLenBits := uint16(l.NodeLen) + uint16(l.FunctionLen)
	if csidLenBits != 16 && csidLenBits != 32 {
		return fmt.Errorf("%w: REPLACE-C-SID node_len + function_len (%d) must be 16 or 32",
			ErrInvalidLocator, csidLenBits)
	}
	if uint16(l.BlockLen)+csidLenBits > 120 {
		return fmt.Errorf("%w: REPLACE-C-SID block_len + node_len + function_len (%d) must be <= 120",
			ErrInvalidLocator, uint16(l.BlockLen)+csidLenBits)
	}
	indexBits := uint16(2)
	if csidLenBits == 16 {
		indexBits = 3
	}
	if l.ArgumentLen != 0 {
		total := uint16(l.BlockLen) + csidLenBits + uint16(l.ArgumentLen)
		if uint16(l.ArgumentLen) < indexBits || total != 128 {
			return fmt.Errorf("%w: REPLACE-C-SID argument_len (%d) must be 0 or >= %d with bit lengths summing to 128 (got %d)",
				ErrInvalidLocator, l.ArgumentLen, indexBits, total)
		}
	}
	return nil
}

// reservesZeroFunction reports whether function == 0 would produce an all-zero
// C-SID (the reserved container terminator in RFC 9800) and must be refused.
func (l *Locator) reservesZeroFunction() bool {
	switch l.Behavior {
	case BehaviorNextCSID:
		return true
	case BehaviorReplaceCSID:
		if l.NodeLen == 0 || !l.Prefix.IsValid() || !l.Prefix.Addr().Is6() {
			return true
		}
		p16 := l.Prefix.Masked().Addr().As16()
		return readBits(p16[:], uint(l.BlockLen), uint(l.NodeLen)) == 0
	default:
		return false
	}
}

// validateFunctionAutoRange rejects a locator whose function_len exceeds
// maxFunctionLenBits, then checks that the auto-allocation bounds fit in
// FunctionLen bits and are ordered.
func (l *Locator) validateFunctionAutoRange() error {
	if l.FunctionLen > maxFunctionLenBits {
		return fmt.Errorf("%w: function_len > %d is not supported",
			ErrInvalidLocator, maxFunctionLenBits)
	}
	max := uint32((uint64(1) << l.FunctionLen) - 1)
	if l.FunctionAutoStart > max {
		return fmt.Errorf("%w: function_auto_start (%d) exceeds function_len max (%d)",
			ErrInvalidLocator, l.FunctionAutoStart, max)
	}
	if l.FunctionAutoEnd > max {
		return fmt.Errorf("%w: function_auto_end (%d) exceeds function_len max (%d)",
			ErrInvalidLocator, l.FunctionAutoEnd, max)
	}
	if l.FunctionAutoEnd < l.FunctionAutoStart {
		return fmt.Errorf("%w: function_auto_end (%d) < function_auto_start (%d)",
			ErrInvalidLocator, l.FunctionAutoEnd, l.FunctionAutoStart)
	}
	return nil
}

// MaxFunction returns the largest value representable in FunctionLen bits.
func (l *Locator) MaxFunction() uint32 {
	return uint32((uint64(1) << l.FunctionLen) - 1)
}

// BuildSID returns the 128-bit SRv6 SID for (locator, function). The
// function bits sit immediately after locator-block + locator-node; the
// argument tail is left zero. For uSID this builds the zero-filled service
// uSID form with a FunctionLen-bit function.
func (l *Locator) BuildSID(function uint32) (netip.Addr, error) {
	if l.Behavior != BehaviorClassic && l.Behavior != BehaviorUSID && l.Behavior != BehaviorReplaceCSID {
		return netip.Addr{}, fmt.Errorf("%w: behavior %v BuildSID", ErrUnimplemented, l.Behavior)
	}
	if l.reservesZeroFunction() && function == 0 {
		return netip.Addr{}, fmt.Errorf("%w: C-SID 0 is the container terminator", ErrFunctionReserved)
	}
	if function > l.MaxFunction() {
		return netip.Addr{}, fmt.Errorf("%w: function %d exceeds %d", ErrFunctionOutOfRange, function, l.MaxFunction())
	}
	addr := l.Prefix.Masked().Addr().As16()
	prefixBits := uint(l.BlockLen) + uint(l.NodeLen)
	writeBits(addr[:], prefixBits, uint(l.FunctionLen), uint64(function))
	out, ok := netip.AddrFromSlice(addr[:])
	if !ok {
		return netip.Addr{}, fmt.Errorf("locator: BuildSID failed to reconstruct address")
	}
	return out, nil
}

// ParseSID is the inverse of BuildSID for a sid that was minted by this
// locator. ok=false means the SID does not fall inside this locator's
// prefix and the caller should try a different locator. ParseSID does
// not consult the binding table.
func (l *Locator) ParseSID(sid netip.Addr) (function uint32, ok bool, err error) {
	if l.Behavior != BehaviorClassic && l.Behavior != BehaviorUSID && l.Behavior != BehaviorReplaceCSID {
		return 0, false, fmt.Errorf("%w: behavior %v ParseSID", ErrUnimplemented, l.Behavior)
	}
	if !sid.Is6() {
		return 0, false, nil
	}
	if !l.Prefix.Contains(sid) {
		return 0, false, nil
	}
	b16 := sid.As16()
	prefixBits := uint(l.BlockLen) + uint(l.NodeLen)
	v := readBits(b16[:], prefixBits, uint(l.FunctionLen))
	switch l.Behavior {
	case BehaviorUSID:
		if !bitsZero(b16[:], prefixBits+uint(l.FunctionLen), 128) {
			return 0, false, nil
		}
		// CSID 0 is the container terminator, so the bare locator prefix
		// is not a service uSID this locator could have minted.
		if v == 0 {
			return 0, false, nil
		}
	case BehaviorReplaceCSID:
		if !bitsZero(b16[:], prefixBits+uint(l.FunctionLen), 128) {
			return 0, false, nil
		}
		// The combined (node || function) C-SID must be non-zero; 0 is the
		// reserved container terminator.
		if readBits(b16[:], uint(l.BlockLen), uint(l.NodeLen)+uint(l.FunctionLen)) == 0 {
			return 0, false, nil
		}
	}
	return uint32(v), true, nil
}

// bitsZero reports whether every bit in [start, end) is zero. Reads are
// chunked because readBits returns at most 64 bits at a time.
func bitsZero(buf []byte, start, end uint) bool {
	for start < end {
		width := min(end-start, 64)
		if readBits(buf, start, width) != 0 {
			return false
		}
		start += width
	}
	return true
}

// writeBits stores value into buf starting at bit offset start, spanning
// width bits. Bits are written MSB-first to match IPv6's natural order.
func writeBits(buf []byte, start, width uint, value uint64) {
	for i := range width {
		bitVal := (value >> (width - 1 - i)) & 0x1
		bitIdx := start + i
		byteIdx := bitIdx / 8
		offset := 7 - bitIdx%8
		// Clear the target bit before setting, so partially-overwriting
		// a non-zero prefix slot does not OR stale data into the result.
		buf[byteIdx] &^= 1 << offset
		buf[byteIdx] |= byte(bitVal) << offset
	}
}

// readBits returns the width bits starting at bit offset start of buf,
// MSB-first.
func readBits(buf []byte, start, width uint) uint64 {
	var out uint64
	for i := range width {
		bitIdx := start + i
		byteIdx := bitIdx / 8
		offset := 7 - bitIdx%8
		bit := (buf[byteIdx] >> offset) & 0x1
		out = (out << 1) | uint64(bit)
	}
	return out
}
