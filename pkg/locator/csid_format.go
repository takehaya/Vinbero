package locator

// CSIDFormat describes a byte-aligned Compressed SID bit layout (RFC 9800).
// NEXT-C-SID formats in Vinbero are restricted to the uniform layouts where
// FunctionLen == NodeLen == csid_len_bytes * 8 and ArgumentLen == 0.
type CSIDFormat struct {
	Name        string
	Behavior    Behavior
	BlockLen    uint8
	NodeLen     uint8
	FunctionLen uint8
	ArgumentLen uint8
}

// Uniform NEXT-C-SID formats supported by both the control plane and the
// XDP data plane.
var (
	CSIDFormatF3216 = CSIDFormat{
		Name:        "F3216",
		Behavior:    BehaviorNextCSID,
		BlockLen:    32,
		NodeLen:     16,
		FunctionLen: 16,
		ArgumentLen: 0,
	}
	CSIDFormatF4816 = CSIDFormat{
		Name:        "F4816",
		Behavior:    BehaviorNextCSID,
		BlockLen:    48,
		NodeLen:     16,
		FunctionLen: 16,
		ArgumentLen: 0,
	}
	CSIDFormatF3232 = CSIDFormat{
		Name:        "F3232",
		Behavior:    BehaviorNextCSID,
		BlockLen:    32,
		NodeLen:     32,
		FunctionLen: 32,
		ArgumentLen: 0,
	}
)

var nextCSIDFormats = [...]CSIDFormat{
	CSIDFormatF3216,
	CSIDFormatF4816,
	CSIDFormatF3232,
}

func (f CSIDFormat) BlockLenBytes() uint8 { return f.BlockLen / 8 }

// CSIDLenBytes returns the uniform C-SID (node/function) length in bytes.
func (f CSIDFormat) CSIDLenBytes() uint8 { return f.NodeLen / 8 }

// PrefixBits returns block_len + node_len (the uN/uT trigger prefix length).
func (f CSIDFormat) PrefixBits() uint8 { return f.BlockLen + f.NodeLen }

// FunctionPrefixBits returns block_len + node_len + function_len (the uA
// trigger prefix length).
func (f CSIDFormat) FunctionPrefixBits() uint8 { return f.BlockLen + f.NodeLen + f.FunctionLen }

// LookupNextCSIDFormat returns the matching supported uniform NEXT-C-SID
// format for the given bit lengths.
func LookupNextCSIDFormat(blockLen, nodeLen, functionLen, argumentLen uint8) (CSIDFormat, bool) {
	for _, f := range nextCSIDFormats {
		if f.BlockLen == blockLen && f.NodeLen == nodeLen &&
			f.FunctionLen == functionLen && f.ArgumentLen == argumentLen {
			return f, true
		}
	}
	return CSIDFormat{}, false
}

// LookupNextCSIDFormatByGeometry returns the supported uniform NEXT-C-SID
// format for (blockLen, csidLen) in bits.
func LookupNextCSIDFormatByGeometry(blockLen, csidLen uint8) (CSIDFormat, bool) {
	return LookupNextCSIDFormat(blockLen, csidLen, csidLen, 0)
}

func (l *Locator) CSIDFormat() (CSIDFormat, bool) {
	if l.Behavior != BehaviorNextCSID {
		return CSIDFormat{}, false
	}
	return LookupNextCSIDFormat(l.BlockLen, l.NodeLen, l.FunctionLen, l.ArgumentLen)
}

// ReplaceCSIDLenBits returns the REPLACE-C-SID length (node_len + function_len,
// 16 or 32 bits) for a BehaviorReplaceCSID locator.
func (l *Locator) ReplaceCSIDLenBits() (uint8, bool) {
	if l.Behavior != BehaviorReplaceCSID {
		return 0, false
	}
	csidLen := uint16(l.NodeLen) + uint16(l.FunctionLen)
	if csidLen != 16 && csidLen != 32 {
		return 0, false
	}
	return uint8(csidLen), true
}
