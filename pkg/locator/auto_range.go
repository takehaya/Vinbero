package locator

// The automatic range of a locator whose config or create request names
// neither bound.
//
// A NEXT-C-SID (uSID) locator takes its functions from the LIB, the part of
// the C-SID space whose values mean something only on this node: 0xE000 to
// 0xFDFF for a 16-bit function, 0xE0000000 to 0xFDFFFFFF for a 32-bit one.
// The values below it are the GIB, where the domain numbers its nodes, and a
// function there shadows the node C-SID of the same value: on node b002, a uA
// with function 0x0011 is installed at blk:b002:0011::/64, a longer match than
// the uN blk:b002::/48, so a container [b002, 0011, ...] on its way to node
// 0011 is taken by the uA instead of being shifted on (RFC 9800 Sections 5 and
// 9.2).
// The values from 0xFE00 up are left for functions pinned by hand.
//
// Classic and REPLACE-C-SID locators keep 16 to 65534.
const (
	ClassicFunctionAutoStart uint32 = 0x10
	ClassicFunctionAutoEnd   uint32 = 0xfffe
)

// DefaultFunctionAutoRange returns the automatic range a locator of behavior
// b with functionLen function bits gets when neither bound is set. A function
// narrower than 16 bits ends the range below its largest value, as 65534
// does for 16 bits, so that the range fits the function; one too narrow to
// hold 16 starts the range at 1.
func DefaultFunctionAutoRange(b Behavior, functionLen uint8) (start, end uint32) {
	if lo, hi, ok := libBand(b, functionLen); ok {
		return lo, hi
	}
	if functionLen >= 16 {
		return ClassicFunctionAutoStart, ClassicFunctionAutoEnd
	}
	end = max(uint32(1)<<functionLen-2, 1)
	if end < ClassicFunctionAutoStart {
		return 1, end
	}
	return ClassicFunctionAutoStart, end
}

// libBand returns the default LIB band of a NEXT-C-SID locator: the C-SID
// values that start with the nibble E, and those that start with F below
// 0xFE (for 16 bits). ok is false for any other locator.
func libBand(b Behavior, functionLen uint8) (lo, hi uint32, ok bool) {
	if b != BehaviorNextCSID || functionLen < 8 || functionLen > maxFunctionLenBits {
		return 0, 0, false
	}
	lo = uint32(0xe) << (functionLen - 4)
	hi = uint32((uint64(0xfe) << (functionLen - 8)) - 1)
	return lo, hi, true
}

// GIBFunction reports whether function, in a NEXT-C-SID locator, lies below
// the LIB band, where it can equal the node C-SID of another node of the
// block. It is false for any other locator.
func (l *Locator) GIBFunction(function uint32) bool {
	lo, _, ok := libBand(l.Behavior, l.FunctionLen)
	return ok && function < lo
}

// NodeCSID returns the node C-SID of a NEXT-C-SID locator: the NodeLen bits
// of its prefix after the block. ok is false for any other locator.
func (l *Locator) NodeCSID() (csid uint32, ok bool) {
	if l.Behavior != BehaviorNextCSID || !l.Prefix.IsValid() || !l.Prefix.Addr().Is6() {
		return 0, false
	}
	p16 := l.Prefix.Masked().Addr().As16()
	return uint32(readBits(p16[:], uint(l.BlockLen), uint(l.NodeLen))), true
}

// sameBlock reports whether l and o are NEXT-C-SID locators of one block with
// one C-SID width: the same block length, node and function lengths, and
// block bits. A function of another width cannot equal a node C-SID.
func (l *Locator) sameBlock(o *Locator) bool {
	if l.Behavior != BehaviorNextCSID || o.Behavior != BehaviorNextCSID || l.BlockLen != o.BlockLen ||
		l.NodeLen != o.NodeLen || l.FunctionLen != o.FunctionLen {
		return false
	}
	a, b := l.Prefix.Masked().Addr().As16(), o.Prefix.Masked().Addr().As16()
	return readBits(a[:], 0, uint(l.BlockLen)) == readBits(b[:], 0, uint(l.BlockLen))
}
