package bgp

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

// IsUSID reports whether the structure describes a NEXT-C-SID service SID
// (RFC 9800 / RFC 9252).
func (s SIDStructure) IsUSID() bool {
	return !s.IsZero() && s.ArgumentLen == 0 &&
		int(s.LocatorBlockLen)+int(s.LocatorNodeLen)+int(s.FunctionLen) <= 64
}
