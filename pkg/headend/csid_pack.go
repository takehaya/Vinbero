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
	// composed after the packed output in the XDP headend. A trailing
	// REPLACE-C-SID run ending at idx == 0 (R == 1 or (R-1)%K == 0) then gets
	// an all-zero terminator container (::) so the final REPLACE endpoint
	// reloads the following 128-bit service SID (a Vinbero extension, see
	// PackSegments), and a zero MaxSegments defaults to bpf.MaxSegments - 1.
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
}

// PackSegments encodes segs into 128-bit SRH segment entries according to
// RFC 9800 Section 6.2, which compresses only SIDs with a C-SID flavor:
//   - A SID is NEXT-C-SID when its behavior is a NEXT-CSID codepoint and its
//     structure has a NEXT-C-SID layout (F3216, F4816, F3232) with an
//     argument length of 0 or 128-LBL-LNL-FL, or when its behavior is unset
//     (0) and its structure has such a layout with no argument. A SID is
//     REPLACE-C-SID when its behavior is a REPLACE-CSID codepoint. Every
//     other SID, a classic End with a uSID-shaped structure included, emits
//     verbatim.
//   - Consecutive NEXT-C-SID SIDs sharing (block, LBL, LNL) pack into uSID
//     containers zero-padded at the tail. A SID without the flavor that
//     follows the run is packed into its last container when its behavior
//     ignores the argument, it has the run's block and node length, its
//     node and function fit the rest of the container and its argument is
//     zero (S10-S14), so the shift before it yields exactly that SID. A
//     run of either flavor ends after
//     an End.LBS or End.XLBS SID. A NEXT-C-SID SID that cannot be
//     split into uSIDs (a zero node or function, or bits set beyond its
//     function) emits verbatim.
//   - Consecutive REPLACE-C-SID SIDs sharing (block, LBL, LNL+FL) emit the
//     first SID verbatim and pack subsequent C-SIDs from position K-1 downward
//     to position 0. A SID without the flavor that follows the run is packed
//     as its last C-SID when its behavior ignores the argument, it shares
//     the first SID's block and structure, the structure is valid for
//     compression (Section 6.1) and its argument is zero (ComCheck of
//     Section 6.2).
//   - When a REPLACE-C-SID run ends with a REPLACE-C-SID SID at idx == 0
//     (R == 1 or (R-1)%K == 0) and another 128-bit SID follows, RFC 9800 has
//     no encoding (Section 6.4 rule 2) and the list as it is cannot be
//     processed either. An all-zero container (::) is then appended, which
//     Vinbero's REPLACE-C-SID endpoints read as "load the next full SID";
//     an endpoint of another implementation does not.
func PackSegments(segs []SegmentSpec, opts PackOptions) (PackedSegments, error) {
	if len(segs) == 0 {
		return PackedSegments{}, errors.New("segment list must not be empty")
	}
	maxSegs := effectiveMaxSegments(opts)
	out := make([]netip.Addr, 0, min(len(segs), maxSegs))
	reduced := false

	for i := 0; i < len(segs); {
		if err := validatePackSID(i, segs[i].SID); err != nil {
			return PackedSegments{}, err
		}
		switch packClass(segs[i]) {
		case bgp.SIDClassClassic:
			out = append(out, segs[i].SID)
			i++
		case bgp.SIDClassNextCSID:
			next, compressed := packNextCSIDRun(segs, i, opts.ForSRPolicyTransport, &out)
			reduced = reduced || compressed
			i = next
		case bgp.SIDClassReplaceCSID:
			next, compressed, err := packReplaceCSIDRun(segs, i, opts.ForSRPolicyTransport, &out)
			if err != nil {
				return PackedSegments{}, err
			}
			reduced = reduced || compressed
			i = next
		}
		if len(out) > maxSegs {
			return PackedSegments{}, fmt.Errorf("packed segment list has %d entries, exceeds max %d", len(out), maxSegs)
		}
	}
	return PackedSegments{Segments: out, Reduced: reduced}, nil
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
func packNextCSIDRun(segs []SegmentSpec, start int, forSRPolicyTransport bool, out *[]netip.Addr) (int, bool) {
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
	if end < len(segs) && !isLocatorBlockSwap(segs[end-1].Behavior) &&
		!pspBeforeUltimate(segs, end, forSRPolicyTransport) {
		used := blockBytes + usedSlots*csidBytes
		if tail, ok := nextRunTail(segs[end], blockBytes, csidBytes, firstRaw[:blockBytes], 16-used); ok {
			copy(container[used:], tail)
			end++
		}
	}
	if usedSlots > 0 {
		*out = append(*out, netip.AddrFrom16(container))
	}
	emitted := len(*out) - startOut
	return end, emitted < (end - start)
}

// pspBeforeUltimate reports whether segs[end] is the ultimate SID of the
// list and segs[end-1] has the PSP flavor. RFC 9800 Section 6.3 rule 2 then
// keeps the ultimate SID out of the container, so that the SRH is popped at
// the penultimate segment.
func pspBeforeUltimate(segs []SegmentSpec, end int, forSRPolicyTransport bool) bool {
	if forSRPolicyTransport || end != len(segs)-1 {
		return false
	}
	switch segs[end-1].Behavior {
	case 0x002C, 0x002E, 0x0030, 0x0032, // End with NEXT-CSID and PSP
		0x0035, 0x0037, 0x0039, 0x003B, // End.X with NEXT-CSID and PSP
		0x0056, 0x0058, 0x005A, 0x005C: // End.T with NEXT-CSID and PSP
		return true
	}
	return false
}

// nextRunTail reports whether spec, the SID right after a NEXT-C-SID run,
// is packed into the run's last container (RFC 9800 Section 6.2, S10-S14),
// and returns its Locator-Node and Function bytes when it is. Its behavior
// must be one that ignores the argument; its block and node length must be
// the run's, its node and function must fit the free bytes of the
// container, and its node must be non-zero and its argument zero. The
// endpoint before it then shifts the container to exactly spec's SID, so
// spec's node matches it as installed. The container ends there: spec does
// not shift, so the SID after it starts a new entry.
func nextRunTail(spec SegmentSpec, blockBytes, csidBytes int, block []byte, free int) ([]byte, bool) {
	st := spec.Structure
	if !ignoresArgument(spec.Behavior) || validatePackSID(0, spec.SID) != nil ||
		int(st.LocatorBlockLen) != blockBytes*8 || int(st.LocatorNodeLen) != csidBytes*8 ||
		st.FunctionLen%8 != 0 ||
		int(st.LocatorBlockLen)+int(st.LocatorNodeLen)+int(st.FunctionLen)+int(st.ArgumentLen) > 128 {
		return nil, false
	}
	tailBytes := csidBytes + int(st.FunctionLen)/8
	if tailBytes > free {
		return nil, false
	}
	raw := spec.SID.As16()
	if !bytes.Equal(raw[:blockBytes], block) ||
		allZeroBytes(raw[blockBytes:blockBytes+csidBytes]) ||
		!allZeroBytes(raw[blockBytes+tailBytes:]) {
		return nil, false
	}
	return raw[blockBytes : blockBytes+tailBytes], true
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

func packReplaceCSIDRun(segs []SegmentSpec, start int, forSRPolicyTransport bool, out *[]netip.Addr) (int, bool, error) {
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
	hasFollowingSID := end < len(segs) || forSRPolicyTransport
	if !endsWithTail && hasFollowingSID && (runLen == 1 || (runLen-1)%k == 0) {
		*out = append(*out, netip.IPv6Unspecified())
	}
	emitted := len(*out) - startOut
	return end, emitted < end-start, nil
}
