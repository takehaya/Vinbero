package headend

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// SegmentSpec is one uncompressed SRv6 segment together with the RFC 9252 /
// RFC 9830 SID Structure and endpoint behavior codepoint that govern whether
// and how it compresses into a 128-bit container.
type SegmentSpec struct {
	SID       netip.Addr
	Structure bgp.SIDStructure
	Behavior  uint16
}

// PackOptions configures PackSegments.
type PackOptions struct {
	// ForSRPolicyTransport indicates that a 128-bit service SID will be
	// composed after the packed output. Reserve a segment for it by
	// default and report where it could fit in the final container.
	ForSRPolicyTransport bool
	// MaxSegments caps the packed segment count. Values <= 0 default to
	// bpf.MaxSegments (or bpf.MaxSegments - 1 when ForSRPolicyTransport is set).
	MaxSegments int
}

// PackedSegments holds the 128-bit SRH segment list produced by PackSegments.
// Reduced is true when at least one compressed run emitted fewer 128-bit
// entries than its uncompressed input.
type PackedSegments struct {
	Segments []netip.Addr
	Reduced  bool
	Fold     bpf.PolicyFold
}

type packer struct {
	PackedSegments
	transport bool
	saved     int // entries saved by additional NEXT tails
	splits    []replaceSplit
}

// PackSegments encodes the list in forwarding order. NEXT runs end with
// at most one additional structured SID (RFC 9800 Section 6.2 S10-S15).
// REPLACE runs start with a full SID and pack from position K-1 down.
// Both stop at a locator block swap. splitFullRuns handles a REPLACE
// boundary that cannot directly precede a full SID.
func PackSegments(segs []SegmentSpec, opts PackOptions) (PackedSegments, error) {
	if len(segs) == 0 {
		return PackedSegments{}, errors.New("segment list must not be empty")
	}
	maxSegs := effectiveMaxSegments(opts)
	p := packer{transport: opts.ForSRPolicyTransport}
	p.Segments = make([]netip.Addr, 0, min(len(segs), maxSegs))

	for i := 0; i < len(segs); {
		if err := validatePackSID(i, segs[i].SID); err != nil {
			return PackedSegments{}, err
		}
		switch packClass(segs[i]) {
		case bgp.SIDClassClassic:
			p.Segments = append(p.Segments, segs[i].SID)
			i++
		case bgp.SIDClassNextCSID:
			next, compressed := p.packNextCSIDRun(segs, i)
			p.Reduced = p.Reduced || compressed
			i = next
		case bgp.SIDClassReplaceCSID:
			next, compressed, err := p.packReplaceCSIDRun(segs, i)
			if err != nil {
				return PackedSegments{}, err
			}
			p.Reduced = p.Reduced || compressed
			i = next
		}
		if len(p.Segments) > maxSegs {
			return PackedSegments{}, fmt.Errorf("packed segment list has %d entries, exceeds max %d", len(p.Segments), maxSegs)
		}
	}
	p.splitFullRuns(maxSegs)
	return p.PackedSegments, nil
}

func effectiveMaxSegments(opts PackOptions) int {
	if opts.MaxSegments > 0 {
		return opts.MaxSegments
	}
	if opts.ForSRPolicyTransport {
		return bpf.MaxSegments - 1
	}
	return bpf.MaxSegments
}

// packClass decides which compression subroutine of RFC 9800 Section 6.2
// handles spec. Only a C-SID flavor makes a SID compressible: the shape of a
// structure alone does not, because a classic End of a 32/16/16 locator has
// the same shape as a uSID and does not shift. An unset behavior (0) keeps
// the operator's structure as the deciding signal, but only for the
// no-argument form it has always meant.
func packClass(spec SegmentSpec) bgp.SIDClass {
	st := spec.Structure
	switch {
	case bgp.IsReplaceCSIDBehavior(spec.Behavior):
		return bgp.SIDClassReplaceCSID
	case bgp.IsNextCSIDBehavior(spec.Behavior):
		if st.HasNextCSIDLayout() && (st.ArgumentLen == 0 || st.ValidForCompression()) {
			return bgp.SIDClassNextCSID
		}
	case spec.Behavior == 0:
		if st.ArgumentLen == 0 && st.HasNextCSIDLayout() {
			return bgp.SIDClassNextCSID
		}
	}
	return bgp.SIDClassClassic
}

func validatePackSID(idx int, sid netip.Addr) error {
	if !sid.IsValid() || !sid.Is6() || sid.Is4In6() || sid.IsUnspecified() {
		return fmt.Errorf("segment[%d]: SID %q must be a usable IPv6 address", idx, sid)
	}
	return nil
}

func allZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

// isLocatorBlockSwap reports whether code is End.LBS or End.XLBS with the
// NEXT-CSID or REPLACE-CSID flavor (RFC 9800 Section 7). Such an endpoint
// moves the rest of the C-SID sequence onto its target block, so the
// following SIDs no longer share its container even when they share its
// block.
func isLocatorBlockSwap(code uint16) bool {
	switch code {
	case 0x0060, 0x0061, 0x008C, 0x008D:
		return true
	}
	return false
}

// nextCSIDParts splits a NEXT-C-SID SID into its block and uSIDs. ok is
// false when the SID cannot be compressed as its structure describes: a
// zero node or function uSID, or bits set beyond the function (an argument,
// or a container packed already). RFC 9800 Section 6.2 pushes such a SID as
// it is.
func nextCSIDParts(spec SegmentSpec) (blockBytes, csidBytes int, hasFunc bool, raw [16]byte, ok bool) {
	blockBytes = int(spec.Structure.LocatorBlockLen) / 8
	csidBytes = int(spec.Structure.LocatorNodeLen) / 8
	hasFunc = spec.Structure.FunctionLen != 0
	raw = spec.SID.As16()
	if allZeroBytes(raw[blockBytes : blockBytes+csidBytes]) {
		return 0, 0, false, raw, false
	}
	tailStart := blockBytes + csidBytes
	if hasFunc {
		if allZeroBytes(raw[tailStart : tailStart+csidBytes]) {
			return 0, 0, false, raw, false
		}
		tailStart += csidBytes
	}
	if !allZeroBytes(raw[tailStart:]) {
		return 0, 0, false, raw, false
	}
	return blockBytes, csidBytes, hasFunc, raw, true
}

// nextCSIDRunMember reports whether spec continues a NEXT-C-SID run with the
// given block and uSID length, and returns its parts when it does.
func nextCSIDRunMember(spec SegmentSpec, blockBytes, csidBytes int, block []byte) (hasFunc bool, raw [16]byte, ok bool) {
	if validatePackSID(0, spec.SID) != nil || packClass(spec) != bgp.SIDClassNextCSID {
		return false, raw, false
	}
	b, c, hasFunc, raw, ok := nextCSIDParts(spec)
	if !ok || b != blockBytes || c != csidBytes || !bytes.Equal(raw[:blockBytes], block) {
		return false, raw, false
	}
	return hasFunc, raw, true
}

// packNextCSIDRun packs the NEXT-C-SID run starting at segs[start] and
// returns the index after it. A first SID that cannot be split emits
// verbatim as a run of one.
func (p *packer) packNextCSIDRun(segs []SegmentSpec, start int) (int, bool) {
	out := &p.Segments
	blockBytes, csidBytes, firstHasFunc, firstRaw, ok := nextCSIDParts(segs[start])
	if !ok {
		*out = append(*out, segs[start].SID)
		return start + 1, false
	}
	slotsPerContainer := (16 - blockBytes) / csidBytes
	var container [16]byte
	copy(container[:blockBytes], firstRaw[:blockBytes])
	usedSlots := 0
	startOut := len(*out)

	appendSegment := func(raw [16]byte, hasFunc bool) {
		need := 1
		if hasFunc {
			need = 2
		}
		if usedSlots+need > slotsPerContainer {
			*out = append(*out, netip.AddrFrom16(container))
			container = [16]byte{}
			copy(container[:blockBytes], firstRaw[:blockBytes])
			usedSlots = 0
		}
		off := blockBytes + usedSlots*csidBytes
		copy(container[off:off+csidBytes], raw[blockBytes:blockBytes+csidBytes])
		usedSlots++
		if hasFunc {
			off = blockBytes + usedSlots*csidBytes
			copy(container[off:off+csidBytes], raw[blockBytes+csidBytes:blockBytes+2*csidBytes])
			usedSlots++
		}
	}

	appendSegment(firstRaw, firstHasFunc)
	end := start + 1
	for end < len(segs) && !isLocatorBlockSwap(segs[end-1].Behavior) {
		hasFunc, raw, ok := nextCSIDRunMember(segs[end], blockBytes, csidBytes, firstRaw[:blockBytes])
		if !ok {
			break
		}
		appendSegment(raw, hasFunc)
		end++
	}
	used := blockBytes + usedSlots*csidBytes
	if !isLocatorBlockSwap(segs[end-1].Behavior) {
		if end == len(segs) && p.transport && used < 16 {
			p.Fold = bpf.PolicyFold{Offset: uint8(used), KindCSID: uint8(csidBytes), BlockLen: uint8(blockBytes)}
		} else if end < len(segs) {
			if tail, saved := nextRunTail(segs[end], firstRaw[:blockBytes], csidBytes, 16-used); tail != nil {
				copy(container[used:], tail)
				end++
				if saved {
					p.saved++
				}
			}
		}
	}
	if usedSlots > 0 {
		*out = append(*out, netip.AddrFrom16(container))
	}
	emitted := len(*out) - startOut
	return end, emitted < (end - start)
}

// nextRunTail copies the complete advertised suffix, including arguments.
// Shifting then reconstructs the exact SID, even for an opaque behavior.
// The second result says whether this saves an entry over the original
// encoding. Do not steal the first SID of another compressible run.
func nextRunTail(spec SegmentSpec, block []byte, width, free int) ([]byte, bool) {
	st := spec.Structure
	lnf := int(st.LocatorNodeLen) + int(st.FunctionLen)
	bits := lnf + int(st.ArgumentLen)
	if packClass(spec) != bgp.SIDClassClassic || validatePackSID(0, spec.SID) != nil ||
		int(st.LocatorBlockLen) != 8*len(block) || lnf == 0 || bits > 128-8*len(block) {
		return nil, false
	}
	raw := spec.SID.As16()
	tail := raw[len(block):]
	if !bytes.Equal(raw[:len(block)], block) || !zeroAfter(tail, bits) || allZeroBytes(tail) {
		return nil, false
	}
	// Keep the shorter encoding already used for a known End with
	// unused, zero argument bits, even if its advertised AL won't fit.
	if ignoresArgument(spec.Behavior) && int(st.LocatorNodeLen) == 8*width && lnf%8 == 0 &&
		lnf <= free*8 && !allZeroBytes(tail[:width]) && zeroAfter(tail, lnf) {
		return tail[:lnf/8], false
	}
	if bits > free*8 {
		return nil, false
	}
	return tail[:(bits+7)/8], true
}

func zeroAfter(raw []byte, bits int) bool {
	if rem := bits % 8; rem != 0 && raw[bits/8]<<rem != 0 {
		return false
	}
	return allZeroBytes(raw[(bits+7)/8:])
}

func validateReplaceCSIDSpec(idx int, spec SegmentSpec) (blockBytes, csidBytes int, raw [16]byte, err error) {
	if err = validatePackSID(idx, spec.SID); err != nil {
		return 0, 0, raw, err
	}
	st := spec.Structure
	if st.LocatorBlockLen < 8 || st.LocatorBlockLen%8 != 0 {
		return 0, 0, raw, fmt.Errorf("segment[%d]: REPLACE-C-SID block_len %d must be byte-aligned and >= 8",
			idx, st.LocatorBlockLen)
	}
	csidBits := uint16(st.LocatorNodeLen) + uint16(st.FunctionLen)
	if csidBits != 16 && csidBits != 32 {
		return 0, 0, raw, fmt.Errorf("segment[%d]: REPLACE-C-SID csid_len %d (node %d + func %d) must be 16 or 32",
			idx, csidBits, st.LocatorNodeLen, st.FunctionLen)
	}
	if uint16(st.LocatorBlockLen)+csidBits > 120 {
		return 0, 0, raw, fmt.Errorf("segment[%d]: REPLACE-C-SID block_len + csid_len (%d) exceeds 120",
			idx, uint16(st.LocatorBlockLen)+csidBits)
	}
	if uint16(st.LocatorBlockLen)+csidBits+uint16(st.ArgumentLen) > 128 {
		return 0, 0, raw, fmt.Errorf("segment[%d]: REPLACE-C-SID SID structure sum exceeds 128 bits", idx)
	}
	blockBytes = int(st.LocatorBlockLen) / 8
	csidBytes = int(csidBits) / 8
	raw = spec.SID.As16()
	if allZeroBytes(raw[blockBytes : blockBytes+csidBytes]) {
		return 0, 0, raw, fmt.Errorf("segment[%d]: REPLACE-C-SID value must be non-zero", idx)
	}
	idxMask := byte((16 / csidBytes) - 1)
	if raw[15]&idxMask != 0 {
		return 0, 0, raw, fmt.Errorf("segment[%d]: REPLACE-C-SID low index bits (byte 15 & 0x%x) must be zero", idx, idxMask)
	}
	return blockBytes, csidBytes, raw, nil
}

func sameReplaceCSIDRun(spec SegmentSpec, blockBytes, csidBytes int, block []byte) bool {
	if packClass(spec) != bgp.SIDClassReplaceCSID {
		return false
	}
	if int(spec.Structure.LocatorBlockLen) != blockBytes*8 {
		return false
	}
	if int(spec.Structure.LocatorNodeLen)+int(spec.Structure.FunctionLen) != csidBytes*8 {
		return false
	}
	if !spec.SID.IsValid() || !spec.SID.Is6() || spec.SID.Is4In6() || spec.SID.IsUnspecified() {
		return false
	}
	raw := spec.SID.As16()
	return bytes.Equal(raw[:blockBytes], block)
}

// replaceRunTail reports whether spec, the SID right after a REPLACE-C-SID
// run started by first, ends the run as its last C-SID (RFC 9800 Section
// 6.2, S06-S14, and Section 4.2: the last C-SID need not have the flavor).
// Its behavior must be one that ignores the argument, into which the
// endpoint before it writes the container index; it must share first's
// block and structure, have a structure valid for compression (Section 6.1,
// so its node matches it with any argument, Section 5.3) and a zero
// argument.
func replaceRunTail(first, spec SegmentSpec, blockBytes, csidBytes int) ([16]byte, bool) {
	var raw [16]byte
	if !ignoresArgument(spec.Behavior) || spec.Structure != first.Structure ||
		!first.Structure.ValidForCompression() || validatePackSID(0, spec.SID) != nil {
		return raw, false
	}
	raw = spec.SID.As16()
	firstRaw := first.SID.As16()
	if !bytes.Equal(raw[:blockBytes], firstRaw[:blockBytes]) ||
		allZeroBytes(raw[blockBytes:blockBytes+csidBytes]) ||
		!allZeroBytes(raw[blockBytes+csidBytes:]) {
		return raw, false
	}
	return raw, true
}

// ignoresArgument reports whether code is an RFC 8986 endpoint behavior
// without a C-SID flavor that does not read the argument of its SID: End,
// End.X and End.T with their PSP/USP/USD flavors, End.B6.Encaps,
// End.B6.Encaps.Red, End.DX6, End.DX4, End.DT6, End.DT4, End.DT46, End.DX2,
// End.DX2V and End.DT2U. End.DT2M (Arg.FE2), End.BM, the GTP and other
// behaviors with arguments, the unset, opaque and C-SID codepoints are left
// out.
func ignoresArgument(code uint16) bool {
	return (code >= 0x0001 && code <= 0x000C) || code == 0x000E ||
		(code >= 0x0010 && code <= 0x0017) || (code >= 0x001B && code <= 0x0027)
}

func (p *packer) packReplaceCSIDRun(segs []SegmentSpec, start int) (int, bool, error) {
	out := &p.Segments
	blockBytes, csidBytes, firstRaw, err := validateReplaceCSIDSpec(start, segs[start])
	if err != nil {
		return start, false, err
	}
	k := 16 / csidBytes
	startOut := len(*out)
	*out = append(*out, segs[start].SID)

	var container [16]byte
	pos := k - 1
	put := func(raw [16]byte) {
		copy(container[pos*csidBytes:(pos+1)*csidBytes], raw[blockBytes:blockBytes+csidBytes])
		pos--
		if pos < 0 {
			*out = append(*out, netip.AddrFrom16(container))
			container = [16]byte{}
			pos = k - 1
		}
	}
	end := start + 1
	for end < len(segs) && !isLocatorBlockSwap(segs[end-1].Behavior) &&
		sameReplaceCSIDRun(segs[end], blockBytes, csidBytes, firstRaw[:blockBytes]) {
		_, _, raw, err := validateReplaceCSIDSpec(end, segs[end])
		if err != nil {
			return end, false, err
		}
		put(raw)
		end++
	}
	runLen := end - start
	endsWithTail := false
	if end < len(segs) && !isLocatorBlockSwap(segs[end-1].Behavior) {
		if raw, ok := replaceRunTail(segs[start], segs[end], blockBytes, csidBytes); ok {
			put(raw)
			end++
			endsWithTail = true
		}
	}
	if pos < k-1 {
		*out = append(*out, netip.AddrFrom16(container))
	}
	if !endsWithTail && (end < len(segs) || p.transport) {
		// R20 preserves the first SID's non-index argument bits. Never
		// replace them with another SID's argument on a legacy input.
		clean := allZeroBytes(firstRaw[blockBytes+csidBytes:])
		fold := clean && end == len(segs) && !isLocatorBlockSwap(segs[end-1].Behavior) && segs[start].Structure.ValidForCompression()
		if fold {
			// A terminator leaves the whole entry free. A compatible
			// service could take K-1 there without a full restart.
			p.Fold = replaceFold((pos+1)*csidBytes, csidBytes, blockBytes)
			p.Fold.BlockIndex = uint8(startOut)
		}
		if pos == k-1 {
			if runLen > 1 && clean {
				restart := segs[end-2].SID
				raw := restart.As16()
				if allZeroBytes(raw[blockBytes+csidBytes:]) {
					p.splits = append(p.splits, replaceSplit{at: len(*out) - 1, restart: restart, width: csidBytes, block: blockBytes, fold: fold})
				}
			}
			*out = append(*out, netip.IPv6Unspecified())
		}
	}
	emitted := len(*out) - startOut
	return end, emitted < end-start, nil
}

func replaceFold(boundary, width, block int) bpf.PolicyFold {
	return bpf.PolicyFold{Offset: uint8(boundary), KindCSID: bpf.FoldReplace | uint8(width), BlockLen: uint8(block)}
}

type replaceSplit struct {
	at           int // last full packed entry, followed by the legacy terminator
	restart      netip.Addr
	width, block int
	fold         bool
}

// A zero at position 0 causes R06-R10 to load a FULL address, so moving
// only the last C-SID into a new packed entry would misroute the packet.
// Restart with the penultimate SID in full and spill the last into K-1.
// This costs one more entry than the Vinbero terminator. Spend only space
// saved elsewhere in this list, keeping the terminator for singletons
// (no preceding C-SID to restart at) and lists that cannot grow.
func (p *packer) splitFullRuns(limit int) {
	n := min(len(p.splits), p.saved, limit-len(p.Segments))
	if n == 0 {
		return
	}
	out := make([]netip.Addr, 0, len(p.Segments)+n)
	start := 0
	for _, split := range p.splits[:n] {
		out = append(out, p.Segments[start:split.at]...)
		last := p.Segments[split.at].As16()
		var spill [16]byte
		copy(spill[16-split.width:], last[:split.width])
		clear(last[:2*split.width])
		out = append(out, netip.AddrFrom16(last), split.restart, netip.AddrFrom16(spill))
		if split.fold {
			p.Fold = replaceFold(16-split.width, split.width, split.block)
			p.Fold.BlockIndex = uint8(len(out) - 2)
		} else if p.Fold.KindCSID&bpf.FoldReplace != 0 {
			// Each earlier restart adds one entry before the final run.
			p.Fold.BlockIndex++
		}
		start = split.at + 2
	}
	p.Segments = append(out, p.Segments[start:]...)
}
