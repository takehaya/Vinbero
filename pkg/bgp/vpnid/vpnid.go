// Package vpnid parses and prints route distinguishers (RFC 4364 §4.2) and
// the route targets of the extended communities attribute (RFC 4360,
// RFC 5668).
//
// Both are an administrator and a number it assigned, in the same three
// types with the same 6-byte layout, and operators write both the same way,
// so one parser serves every place that takes one: the config file, the API,
// the BGP encoder and the input grants of control-plane plugins. The package
// imports nothing of vinbero, so each of them can use it.
package vpnid

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"strconv"
	"strings"
)

// The types, which are the type field of a route distinguisher and the high
// type octet of a transitive route target alike.
const (
	typeTwoOctetAS  = 0
	typeIPv4        = 1
	typeFourOctetAS = 2
)

// subTypeRouteTarget is the low type octet of a route target (RFC 4360 §4).
const subTypeRouteTarget = 0x02

// ID is a parsed route distinguisher or route target. Two IDs are equal
// exactly when they are the same value on the wire.
type ID struct {
	typ  uint8
	body [6]byte
}

// Parse reads the text form of a route distinguisher or a route target:
//
//   - AS:value, the AS in decimal. An AS up to 65535 takes a value of up to 32
//     bits; a larger one is a 4-octet AS, which leaves 16 bits for the value.
//   - high.low:value, a 4-octet AS in the dotted notation of RFC 5396, with a
//     16-bit value.
//   - A.B.C.D:value, an IPv4 address with a 16-bit value.
//
// A number that does not fit is refused, never cut to the field it goes in.
// Leading zeros of an AS number or a value are accepted: String drops them.
func Parse(s string) (ID, error) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return ID{}, fmt.Errorf("%q: want AS:value or IPv4:value", s)
	}
	admin, value := s[:i], s[i+1:]
	if strings.IndexByte(admin, ':') >= 0 {
		return ID{}, fmt.Errorf("%q: the administrator must be an AS number or an IPv4 address; an IPv6 one does not fit", s)
	}
	var id ID
	bits := 16
	switch strings.Count(admin, ".") {
	case 0:
		as, err := parseNumber(admin, 32, "AS number")
		if err != nil {
			return ID{}, fmt.Errorf("%q: %w", s, err)
		}
		if as <= math.MaxUint16 {
			id.typ, bits = typeTwoOctetAS, 32
			binary.BigEndian.PutUint16(id.body[:2], uint16(as))
			break
		}
		id.typ = typeFourOctetAS
		binary.BigEndian.PutUint32(id.body[:4], as)
	case 1:
		high, low, _ := strings.Cut(admin, ".")
		for j, half := range []string{high, low} {
			n, err := parseNumber(half, 16, "half of the dotted AS number")
			if err != nil {
				return ID{}, fmt.Errorf("%q: %w", s, err)
			}
			binary.BigEndian.PutUint16(id.body[2*j:], uint16(n))
		}
		id.typ = typeFourOctetAS
	default:
		addr, err := netip.ParseAddr(admin)
		if err != nil || !addr.Is4() {
			return ID{}, fmt.Errorf("%q: %q is not an IPv4 address", s, admin)
		}
		id.typ = typeIPv4
		copy(id.body[:4], addr.AsSlice())
	}
	what := "value"
	if bits == 16 {
		what = "value after a 4-octet AS or an IPv4 address"
	}
	n, err := parseNumber(value, bits, what)
	if err != nil {
		return ID{}, fmt.Errorf("%q: %w", s, err)
	}
	if bits == 32 {
		binary.BigEndian.PutUint32(id.body[2:], n)
	} else {
		binary.BigEndian.PutUint16(id.body[4:], uint16(n))
	}
	return id, nil
}

func parseNumber(s string, bits int, what string) (uint32, error) {
	n, err := strconv.ParseUint(s, 10, bits)
	if errors.Is(err, strconv.ErrRange) {
		return 0, fmt.Errorf("%s %s is larger than %d", what, s, uint64(1)<<bits-1)
	}
	if err != nil {
		return 0, fmt.Errorf("%s %q is not a decimal number", what, s)
	}
	return uint32(n), nil
}

// String is the canonical form, the one vinbero prints received values in and
// compares them by. Different wire values have different canonical forms.
func (id ID) String() string {
	switch id.typ {
	case typeTwoOctetAS:
		return fmt.Sprintf("%d:%d", binary.BigEndian.Uint16(id.body[:2]), binary.BigEndian.Uint32(id.body[2:]))
	case typeIPv4:
		return fmt.Sprintf("%s:%d", netip.AddrFrom4([4]byte(id.body[:4])), binary.BigEndian.Uint16(id.body[4:]))
	default:
		return FormatFourOctetAS(binary.BigEndian.Uint32(id.body[:4]), binary.BigEndian.Uint16(id.body[4:]))
	}
}

// FormatFourOctetAS is the canonical form of a 4-octet AS value: the AS in
// decimal, as an operator writes it. An AS that fits 2 octets is dotted
// (0.65000:1) instead, because 65000:1 is the 2-octet AS value, which is
// another one on the wire.
func FormatFourOctetAS(as uint32, value uint16) string {
	if as <= math.MaxUint16 {
		return fmt.Sprintf("0.%d:%d", as, value)
	}
	return fmt.Sprintf("%d:%d", as, value)
}

// RouteDistinguisher is the 8-byte encoding of a route distinguisher.
func (id ID) RouteDistinguisher() [8]byte {
	b := [8]byte{1: id.typ}
	copy(b[2:], id.body[:])
	return b
}

// RouteTarget is the 8-byte encoding of a route target extended community.
func (id ID) RouteTarget() [8]byte {
	b := [8]byte{id.typ, subTypeRouteTarget}
	copy(b[2:], id.body[:])
	return b
}

// Canonical returns s in its canonical form, and s itself when it does not
// parse: a caller comparing values it did not validate still compares the
// ones it can.
func Canonical(s string) string {
	id, err := Parse(s)
	if err != nil {
		return s
	}
	return id.String()
}

// ValidateRouteTarget checks a route target an operator wrote. Beyond what
// Parse refuses it refuses leading zeros, which are more likely a typo than a
// spelling: 65000:01 is an error, not 65000:1.
func ValidateRouteTarget(s string) error {
	if _, err := Parse(s); err != nil {
		return err
	}
	for _, n := range strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '.' }) {
		if len(n) > 1 && n[0] == '0' {
			return fmt.Errorf("%q: %q has leading zeros", s, n)
		}
	}
	return nil
}

// CanonicalRouteTarget returns s in its canonical form if ValidateRouteTarget
// accepts it, and s itself otherwise. 65000:01 stays as it is and equals no
// other route target: taken for 65000:1, a typo in a saved binding would start
// to import routes, and one in a removal would remove the real entry.
func CanonicalRouteTarget(s string) string {
	if ValidateRouteTarget(s) != nil {
		return s
	}
	return Canonical(s)
}
