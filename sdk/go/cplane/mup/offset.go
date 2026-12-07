package mup

import (
	"errors"
	"fmt"

	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
)

// Argument area sizes (RFC 9433 §6) and the largest byte offset at which
// each still fits in a 128-bit SID.
const (
	// GTP4ArgsLen is the End.M.GTP4.E argument area in bytes: the gNB IPv4
	// address followed by the 5-byte Args.Mob.Session.
	GTP4ArgsLen = 9
	// GTP4MaxArgsOffset is the largest byte offset of the GTP4 argument area.
	GTP4MaxArgsOffset = 16 - GTP4ArgsLen
	// GTP6ArgsLen is the GTP6 argument area in bytes: Args.Mob.Session alone.
	GTP6ArgsLen = 5
	// GTP6MaxArgsOffset is the largest byte offset of the GTP6 argument area.
	GTP6MaxArgsOffset = 16 - GTP6ArgsLen
)

// ErrNoSIDStructure reports that no SID Structure was signalled, so
// ArgsOffset has nothing to derive an offset from. Callers pick their own
// policy for that case.
var ErrNoSIDStructure = errors.New("no SID structure")

// ArgsOffset returns the byte offset at which a service SID's SID Structure
// (RFC 9252 §3.2.1.1) places an argument area of argsLen bytes: the end of
// the locator block, locator node and function, in bytes. The zero
// SIDStructure means none was signalled and returns ErrNoSIDStructure.
// Any other structure is rejected, with an error naming the condition, when
//
//   - it signals transposition;
//   - its locator block and node lengths add up to zero;
//   - its function length is zero. Because a zero argument length is
//     accepted as unsignalled (below), a zero function length may be
//     unsignalled too, and the arguments would then overwrite the function;
//   - block+node+function is not a whole number of bytes, or ends past
//     maxOffset bytes;
//   - its argument length is non-zero and shorter than argsLen bytes. A zero
//     argument length is accepted because some gateways do not signal it.
//
// ArgsOffset does not check that the lengths fit in 128 bits; route decoding
// already rejects a structure that does not.
func ArgsOffset(st gobgppath.SIDStructure, argsLen, maxOffset uint8) (uint8, error) {
	if st == (gobgppath.SIDStructure{}) {
		return 0, ErrNoSIDStructure
	}
	if st.TranspositionLength != 0 || st.TranspositionOffset != 0 {
		return 0, fmt.Errorf("SID structure signals transposition (length %d, offset %d)", st.TranspositionLength, st.TranspositionOffset)
	}
	if st.LocatorBlock == 0 && st.LocatorNode == 0 {
		return 0, fmt.Errorf("SID structure has no locator (block and node lengths are 0)")
	}
	if st.Function == 0 {
		return 0, fmt.Errorf("SID structure has no function (function length is 0)")
	}
	end := int(st.LocatorBlock) + int(st.LocatorNode) + int(st.Function)
	if end%8 != 0 {
		return 0, fmt.Errorf("SID structure function ends at bit %d, not on a byte boundary", end)
	}
	if end/8 > int(maxOffset) {
		return 0, fmt.Errorf("SID structure puts the arguments at byte %d, past the maximum %d", end/8, maxOffset)
	}
	if st.Argument != 0 && int(st.Argument) < int(argsLen)*8 {
		return 0, fmt.Errorf("SID structure argument length %d is shorter than %d bits", st.Argument, int(argsLen)*8)
	}
	return uint8(end / 8), nil
}
