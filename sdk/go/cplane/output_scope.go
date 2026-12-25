package cplane

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

// MUPOutputScope is the part of an input context's grant that bounds the
// MUP uplinks a composition may hold, as the configure envelope states it.
// The host refuses a whole composition with one uplink outside it, so a
// controller leaves such an uplink out. Like Grants it is advisory: the host
// checks every uplink against the same policy.
type MUPOutputScope struct {
	// DelegatedTypes are the MUP route types (3=ST1, 4=ST2) whose built-in
	// processing the context delegates to the plugin.
	DelegatedTypes []uint32
	// Endpoints are the prefixes an uplink's GTP endpoint must fall in.
	Endpoints []netip.Prefix
	// TEIDs are the TEID prefixes an uplink's TEID prefix must fall in.
	TEIDs []TEIDPrefix
}

// TEIDPrefix is a TEID scope: the first Bits bits of Value, the rest zero.
type TEIDPrefix struct {
	Value uint32
	Bits  uint8
}

// MUP route types as delegate_mup_types names them.
const (
	MUPTypeST1 uint32 = 3
	MUPTypeST2 uint32 = 4
)

// Uplink reports why the host would refuse an uplink for endpoint with the
// TEID prefix teid/bits in this context, or "" when the scope allows it.
// teid is masked to bits first, as the host masks it.
func (s *MUPOutputScope) Uplink(endpoint netip.Addr, teid uint32, bits uint8) string {
	if !slices.Contains(s.DelegatedTypes, MUPTypeST2) {
		return "ST2 is not delegated to this context"
	}
	if !endpoint.Is4() || !endpoint.IsGlobalUnicast() {
		return "GTP4 endpoint required"
	}
	if !slices.ContainsFunc(s.Endpoints, func(p netip.Prefix) bool { return p.Contains(endpoint) }) {
		return "endpoint outside the context's endpoint_prefixes"
	}
	if bits > 32 {
		return "invalid TEID prefix length"
	}
	teid &= prefixMask(bits)
	if !slices.ContainsFunc(s.TEIDs, func(g TEIDPrefix) bool { return g.Bits <= bits && teid&prefixMask(g.Bits) == g.Value }) {
		return "TEID outside the context's teid_prefixes"
	}
	return ""
}

func prefixMask(bits uint8) uint32 {
	if bits == 0 {
		return 0
	}
	return ^uint32(0) << (32 - bits)
}

func decodeMUPOutputScope(data []byte) (MUPOutputScope, error) {
	var s MUPOutputScope
	err := decodeMessage(data, func(d *wire.Decoder) bool {
		switch d.Field {
		case 1:
			return appendUint32s(&s.DelegatedTypes, d)
		case 2, 3:
			if d.Type != wire.Bytes {
				return false
			}
			return s.appendScope(d.Field, string(d.Bytes)) == nil
		}
		return true
	})
	if err != nil {
		return MUPOutputScope{}, fmt.Errorf("MUP output scope: %w", err)
	}
	return s, nil
}

// appendScope parses one endpoint (field 2) or TEID (field 3) prefix in the
// canonical form the host writes; anything else is refused rather than
// guessed at, since a misread scope would leave out what the host allows.
func (s *MUPOutputScope) appendScope(field int, raw string) error {
	if field == 2 {
		p, err := netip.ParsePrefix(raw)
		if err != nil || p != p.Masked() {
			return fmt.Errorf("endpoint prefix %q", raw)
		}
		s.Endpoints = append(s.Endpoints, p)
		return nil
	}
	value, bits, ok := strings.Cut(raw, "/")
	v, err1 := strconv.ParseUint(value, 10, 32)
	b, err2 := strconv.ParseUint(bits, 10, 8)
	if !ok || err1 != nil || err2 != nil || b > 32 || uint32(v)&prefixMask(uint8(b)) != uint32(v) {
		return fmt.Errorf("TEID prefix %q", raw)
	}
	s.TEIDs = append(s.TEIDs, TEIDPrefix{Value: uint32(v), Bits: uint8(b)})
	return nil
}
