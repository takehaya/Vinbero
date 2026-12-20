package server

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/btf"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// EncodePluginAux serialises a JSON payload against a plugin's aux struct
// layout described by BTF. The buffer it returns is sized to the struct
// size reported in BTF (zero-padded to match the C layout). Callers must
// verify len(result) <= SidAuxPluginRawMax; structs larger than that are
// rejected at plugin load time by the BTF validator.
//
// Supported BTF types:
//   - Struct: JSON object, field names must match exactly
//   - Typedef: dispatched on typedef name first (well-known vinbero
//     typedefs get string parsers), otherwise unwrapped
//   - Int (signed + unsigned, 1/2/4/8 bytes): JSON number or string
//     ("42", "0x2a"); big endian values are out of scope — BPF is host
//     native
//   - Array: JSON array (length must match Nelems), or hex string when
//     the element type is u8
//
// Unsupported (rejected with an explicit error): Union, Pointer, Enum,
// bitfields, anonymous nested types with no JSON mapping.
//
// Well-known typedefs/structs (see sdk/c/include/vinbero/types.h):
//
//	vinbero_mac_t          "aa:bb:cc:dd:ee:ff"
//	vinbero_ipv4_t         "10.0.0.1"
//	vinbero_ipv6_t         "fc00::1"
//	vinbero_ipv4_prefix_t  "10.0.0.0/24"
//	vinbero_ipv6_prefix_t  "fc00::/48"
func EncodePluginAux(t *btf.Struct, payload map[string]any) ([]byte, error) {
	if t == nil {
		return nil, fmt.Errorf("plugin aux type is nil")
	}
	// Registration checks this too; the functions below rely on it to end, and
	// to write no more bytes than the field has.
	if err := bpf.ValidatePluginAuxLayout(t); err != nil {
		return nil, fmt.Errorf("plugin aux type %s: %w", t.Name, err)
	}
	buf := make([]byte, t.Size)
	if err := encodeStruct(buf, 0, t, payload); err != nil {
		return nil, err
	}
	return buf, nil
}

// decodePluginAuxJSON decodes the one JSON object an aux payload consists of.
// null is refused because it decodes to no fields at all, which would zero the
// aux, and so is anything after the object, which would be ignored.
func decodePluginAuxJSON(js string) (map[string]any, error) {
	dec := json.NewDecoder(strings.NewReader(js))
	dec.UseNumber()
	var payload map[string]any
	if err := dec.Decode(&payload); err != nil {
		return nil, fmt.Errorf("not a valid JSON object: %w", err)
	}
	if payload == nil {
		return nil, fmt.Errorf("not a JSON object: null")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("more data after the JSON object")
	}
	return payload, nil
}

// encodeStruct writes a JSON object into the struct's byte layout.
// structFieldPath is threaded through for error messages ("src.addr"
// instead of just "addr").
func encodeStruct(buf []byte, base uint32, s *btf.Struct, payload map[string]any) error {
	// Well-known composite types with string shorthand.
	switch s.Name {
	case "vinbero_ipv4_prefix_t", "vinbero_ipv6_prefix_t":
		// Accept either a string ("10.0.0.0/24") injected by the caller
		// or an object with explicit prefix_len / addr fields. The
		// string form reaches us only when the parent dispatched to
		// encodePrefixString; here we handle the object form.
		return encodePrefixStructObject(buf, base, s, payload)
	}

	known := make(map[string]bool, len(s.Members))
	for _, m := range s.Members {
		known[m.Name] = true
	}
	for name := range payload {
		if !known[name] {
			return fmt.Errorf("unknown field %q in struct %q (expected one of: %s)",
				name, s.Name, fieldNameList(s))
		}
	}

	for _, m := range s.Members {
		off, err := memberOffset(base, m)
		if err != nil {
			return err
		}
		val, present := payload[m.Name]
		if !present {
			// Leave zero — matches C {0} initialisation.
			continue
		}
		if err := encodeType(buf, off, m.Type, val); err != nil {
			return fmt.Errorf("field %q: %w", m.Name, err)
		}
	}
	return nil
}

// memberOffset returns the byte at which m starts in a struct at base. Every
// write to a member goes from there, so a bitfield or a member that starts
// inside a byte is refused rather than written from the byte before it.
func memberOffset(base uint32, m btf.Member) (uint32, error) {
	if m.BitfieldSize != 0 {
		return 0, fmt.Errorf("field %q: bitfields are not supported", m.Name)
	}
	if m.Offset%8 != 0 {
		return 0, fmt.Errorf("field %q: non-byte-aligned offset", m.Name)
	}
	return base + uint32(m.Offset/8), nil
}

// encodeType dispatches on the BTF type kind.
func encodeType(buf []byte, off uint32, t btf.Type, val any) error {
	// Typedef dispatch: inspect the typedef NAME before unwrapping so that
	// well-known vinbero aliases get the special parsers.
	if td, ok := t.(*btf.Typedef); ok {
		switch td.Name {
		case "vinbero_mac_t":
			return encodeMAC(buf, off, td.Type, val)
		case "vinbero_ipv4_t":
			return encodeIPv4(buf, off, td.Type, val)
		case "vinbero_ipv6_t":
			return encodeIPv6(buf, off, td.Type, val)
		}
		return encodeType(buf, off, td.Type, val)
	}

	if vol, ok := t.(*btf.Volatile); ok {
		return encodeType(buf, off, vol.Type, val)
	}
	if c, ok := t.(*btf.Const); ok {
		return encodeType(buf, off, c.Type, val)
	}

	switch tt := t.(type) {
	case *btf.Int:
		return encodeInt(buf, off, tt, val)
	case *btf.Array:
		return encodeArray(buf, off, tt, val)
	case *btf.Struct:
		// Well-known struct shorthand: a JSON string that the whole
		// struct accepts (prefix types).
		if s, isStr := val.(string); isStr {
			switch tt.Name {
			case "vinbero_ipv4_prefix_t":
				return encodeIPv4PrefixString(buf, off, tt, s)
			case "vinbero_ipv6_prefix_t":
				return encodeIPv6PrefixString(buf, off, tt, s)
			}
			return fmt.Errorf("struct %q does not accept a string; expected an object", tt.Name)
		}
		obj, ok := val.(map[string]any)
		if !ok {
			return fmt.Errorf("expected object for struct %q, got %T", tt.Name, val)
		}
		return encodeStruct(buf, off, tt, obj)
	case *btf.Union:
		return fmt.Errorf("unions are not supported")
	case *btf.Enum:
		return fmt.Errorf("enums are not supported in this MVP encoder")
	case *btf.Pointer:
		return fmt.Errorf("pointers are not supported")
	}
	return fmt.Errorf("unsupported BTF type %T", t)
}

// putField copies a field's bytes into the aux buffer. Every write goes
// through it.
func putField(buf []byte, off uint32, data []byte) error {
	if uint64(off)+uint64(len(data)) > uint64(len(buf)) {
		return fmt.Errorf("%d bytes at offset %d do not fit in the %d-byte aux struct", len(data), off, len(buf))
	}
	copy(buf[off:], data)
	return nil
}

func encodeInt(buf []byte, off uint32, t *btf.Int, val any) error {
	signed := t.Encoding == btf.Signed
	if t.Size == 8 {
		bits, err := int64FieldBits(val, signed)
		if err != nil {
			return err
		}
		return putField(buf, off, binary.NativeEndian.AppendUint64(nil, bits))
	}
	u, _, err := toInt64(val)
	if err != nil {
		return err
	}
	if t.Size != 1 && t.Size != 2 && t.Size != 4 {
		return fmt.Errorf("unsupported int size %d", t.Size)
	}
	if err := checkIntRange(u, uint(t.Size)*8, signed); err != nil {
		return err
	}
	switch t.Size {
	case 1:
		return putField(buf, off, []byte{byte(u)})
	case 2:
		return putField(buf, off, binary.NativeEndian.AppendUint16(nil, uint16(u)))
	default:
		return putField(buf, off, binary.NativeEndian.AppendUint32(nil, uint32(u)))
	}
}

// checkIntRange returns an error when u is outside the range of a bits-wide
// integer, signed or unsigned. bits is 8, 16 or 32; a 64-bit field takes any
// int64 and is not checked.
func checkIntRange(u int64, bits uint, signed bool) error {
	if signed {
		lo, hi := -(int64(1) << (bits - 1)), int64(1)<<(bits-1)-1
		if u < lo || u > hi {
			return fmt.Errorf("value %d does not fit in int%d", u, bits)
		}
		return nil
	}
	if u < 0 || u > int64(1)<<bits-1 {
		return fmt.Errorf("value %d does not fit in uint%d", u, bits)
	}
	return nil
}

// int64FieldBits converts val for a 64-bit field. A JSON number is converted
// by jsonNumberBits, and an unsigned field takes a numeric string up to
// 2^64-1; every other value goes through toInt64, and its bits are written as
// they are (a negative value in an unsigned field keeps its two's complement
// form).
func int64FieldBits(val any, signed bool) (uint64, error) {
	switch v := val.(type) {
	case json.Number:
		return jsonNumberBits(v, signed)
	case string:
		if u, err := parseUintString(v); err == nil && !signed {
			return u, nil
		}
	}
	u, _, err := toInt64(val)
	return uint64(u), err
}

// jsonNumberBits converts a JSON number for a 64-bit field: an int64 in two's
// complement, or, for an unsigned field, up to 2^64-1.
func jsonNumberBits(n json.Number, signed bool) (uint64, error) {
	digits, err := jsonIntegerDigits(n)
	if errors.Is(err, errIntegerTooLong) {
		return 0, wideNotFit(n, signed)
	}
	if err != nil {
		return 0, err
	}
	if i, err := strconv.ParseInt(digits, 10, 64); err == nil {
		return uint64(i), nil
	}
	if u, err := strconv.ParseUint(digits, 10, 64); err == nil && !signed {
		return u, nil
	}
	return 0, wideNotFit(n, signed)
}

var errIntegerTooLong = errors.New("more than 20 digits")

// jsonIntegerDigits writes the JSON number n as the decimal digits of the
// integer it stands for, with a leading minus sign when it is negative:
// "1.5e3" becomes "1500". It is exact, where float64 would round
// "9007199254740993.0" to 2^53 and drop a fraction below its precision. A
// fraction that is left over is refused, and an integer of more than 20
// digits, beyond any 64-bit field, is reported as errIntegerTooLong.
func jsonIntegerDigits(n json.Number) (string, error) {
	text, negative := strings.CutPrefix(string(n), "-")
	mantissa, exponent, hasExponent := strings.Cut(strings.ToLower(text), "e")
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := whole + fraction
	if digits == "" || strings.Trim(digits, "0123456789") != "" {
		return "", fmt.Errorf("invalid number %q", n)
	}
	digits = strings.TrimLeft(digits, "0")
	if digits == "" {
		return "0", nil
	}
	shift := -len(fraction)
	if hasExponent {
		e, err := strconv.Atoi(exponent)
		switch {
		case errors.Is(err, strconv.ErrRange) && strings.HasPrefix(exponent, "-"):
			return "", fmt.Errorf("expected integer, got fractional %v", n)
		// The digits stand for at least 10^(e-len(fraction)), so this
		// refuses only values past 20 digits and keeps shift from wrapping.
		case errors.Is(err, strconv.ErrRange) || err == nil && e > 20+len(fraction):
			return "", errIntegerTooLong
		case err != nil:
			return "", fmt.Errorf("invalid number %q", n)
		}
		shift += max(e, -len(text))
	}
	significant := strings.TrimRight(digits, "0")
	shift += len(digits) - len(significant)
	if shift < 0 {
		return "", fmt.Errorf("expected integer, got fractional %v", n)
	}
	if len(significant)+shift > 20 {
		return "", errIntegerTooLong
	}
	digits = significant + strings.Repeat("0", shift)
	if negative {
		digits = "-" + digits
	}
	return digits, nil
}

func wideNotFit(n json.Number, signed bool) error {
	if signed {
		return fmt.Errorf("value %s does not fit in int64", n)
	}
	return fmt.Errorf("value %s does not fit in uint64", n)
}

func encodeArray(buf []byte, off uint32, a *btf.Array, val any) error {
	// u8 arrays accept a hex string as a shortcut.
	if isU8(a.Type) {
		if s, ok := val.(string); ok {
			return encodeU8ArrayFromString(buf, off, a.Nelems, s)
		}
	}
	arr, ok := val.([]any)
	if !ok {
		return fmt.Errorf("expected array, got %T", val)
	}
	if uint32(len(arr)) != a.Nelems {
		return fmt.Errorf("array length mismatch: got %d, want %d", len(arr), a.Nelems)
	}
	elemSize, err := sizeOf(a.Type)
	if err != nil {
		return err
	}
	for i, elem := range arr {
		if err := encodeType(buf, off+uint32(i)*elemSize, a.Type, elem); err != nil {
			return fmt.Errorf("[%d]: %w", i, err)
		}
	}
	return nil
}

// encodeU8ArrayFromString accepts either contiguous hex ("aabbccddeeff")
// or colon-separated hex pairs. Odd-length hex is rejected.
func encodeU8ArrayFromString(buf []byte, off, nelems uint32, s string) error {
	cleaned := strings.ReplaceAll(strings.ReplaceAll(s, ":", ""), "-", "")
	raw, err := hex.DecodeString(cleaned)
	if err != nil {
		return fmt.Errorf("invalid hex string: %w", err)
	}
	if uint32(len(raw)) != nelems {
		return fmt.Errorf("hex string decodes to %d bytes, want %d", len(raw), nelems)
	}
	return putField(buf, off, raw)
}

// encodeMAC writes 6 bytes from a MAC string like "aa:bb:cc:dd:ee:ff".
// Falls back to hex for compatibility with the plain-array shortcut.
func encodeMAC(buf []byte, off uint32, underlying btf.Type, val any) error {
	if !isByteArrayOfLen(underlying, 6) {
		return fmt.Errorf("vinbero_mac_t must be [6]u8")
	}
	s, ok := val.(string)
	if !ok {
		// Allow JSON array of 6 integers as a fallback.
		return encodeArray(buf, off, mustArray(underlying), val)
	}
	hw, err := net.ParseMAC(s)
	if err != nil {
		// Accept contiguous hex as last resort.
		if err2 := encodeU8ArrayFromString(buf, off, 6, s); err2 == nil {
			return nil
		}
		return fmt.Errorf("invalid MAC %q: %w", s, err)
	}
	if len(hw) != 6 {
		return fmt.Errorf("MAC %q has %d bytes, expected 6", s, len(hw))
	}
	return putField(buf, off, hw)
}

func encodeIPv4(buf []byte, off uint32, underlying btf.Type, val any) error {
	if !isByteArrayOfLen(underlying, 4) {
		return fmt.Errorf("vinbero_ipv4_t must be [4]u8")
	}
	s, ok := val.(string)
	if !ok {
		return encodeArray(buf, off, mustArray(underlying), val)
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return fmt.Errorf("invalid IPv4 %q", s)
	}
	v4 := ip.To4()
	if v4 == nil {
		return fmt.Errorf("not an IPv4 address: %q", s)
	}
	return putField(buf, off, v4)
}

func encodeIPv6(buf []byte, off uint32, underlying btf.Type, val any) error {
	if !isByteArrayOfLen(underlying, 16) {
		return fmt.Errorf("vinbero_ipv6_t must be [16]u8")
	}
	s, ok := val.(string)
	if !ok {
		return encodeArray(buf, off, mustArray(underlying), val)
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return fmt.Errorf("invalid IPv6 %q", s)
	}
	v6 := ip.To16()
	if v6 == nil {
		return fmt.Errorf("not an IPv6 address: %q", s)
	}
	// Distinguish IPv4-mapped from real IPv6 when the user explicitly
	// wrote an IPv4 literal; those fit in To4() but should not land in
	// a vinbero_ipv6_t field.
	if ip.To4() != nil && !strings.Contains(s, ":") {
		return fmt.Errorf("address %q is IPv4, not IPv6", s)
	}
	return putField(buf, off, v6)
}

// encodeIPv4PrefixString / encodeIPv6PrefixString parse a CIDR string
// and scatter it into the prefix struct's fields. The struct is defined
// in sdk/c/include/vinbero/types.h with layout:
//
//	prefix_len u8
//	_pad       u8[N]   // 3 for IPv4, 7 for IPv6
//	addr       [4|16]u8
func encodeIPv4PrefixString(buf []byte, off uint32, s *btf.Struct, cidr string) error {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return fmt.Errorf("invalid IPv4 prefix %q: %w", cidr, err)
	}
	if !p.Addr().Is4() {
		return fmt.Errorf("prefix %q is not IPv4", cidr)
	}
	if p.Bits() < 0 || p.Bits() > 32 {
		return fmt.Errorf("prefix length %d out of range for IPv4", p.Bits())
	}
	a4 := p.Addr().As4()
	return writePrefixFields(buf, off, s, uint8(p.Bits()), a4[:])
}

func encodeIPv6PrefixString(buf []byte, off uint32, s *btf.Struct, cidr string) error {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return fmt.Errorf("invalid IPv6 prefix %q: %w", cidr, err)
	}
	if !p.Addr().Is6() || p.Addr().Is4In6() {
		return fmt.Errorf("prefix %q is not IPv6", cidr)
	}
	if p.Bits() < 0 || p.Bits() > 128 {
		return fmt.Errorf("prefix length %d out of range for IPv6", p.Bits())
	}
	a16 := p.Addr().As16()
	return writePrefixFields(buf, off, s, uint8(p.Bits()), a16[:])
}

// writePrefixFields writes prefix_len + addr into the struct layout,
// leaving _pad zeroed. It locates fields by name so layout changes in
// types.h stay backward compatible.
func writePrefixFields(buf []byte, base uint32, s *btf.Struct, prefixLen uint8, addr []byte) error {
	var plenOff, addrOff uint32
	var haveLen, haveAddr bool
	for _, m := range s.Members {
		var err error
		switch m.Name {
		case "prefix_len":
			plenOff, err = memberOffset(base, m)
			haveLen = true
		case "addr":
			addrOff, err = memberOffset(base, m)
			haveAddr = true
		}
		if err != nil {
			return err
		}
	}
	if !haveLen || !haveAddr {
		return fmt.Errorf("struct %q missing prefix_len or addr member", s.Name)
	}
	if err := putField(buf, plenOff, []byte{prefixLen}); err != nil {
		return err
	}
	return putField(buf, addrOff, addr)
}

// encodePrefixStructObject handles the object form {"prefix_len": ..,
// "addr": "1.2.3.4"} for users that opt out of the string shorthand. It
// needs what the string form always has: both fields, and a length within the
// address. Left at 0, prefix_len would match every address, and past the
// address's length a plugin matches none.
// It reuses the generic struct walker by re-dispatching each field.
func encodePrefixStructObject(buf []byte, base uint32, s *btf.Struct, payload map[string]any) error {
	for k := range payload {
		if k != "prefix_len" && k != "addr" {
			return fmt.Errorf("unknown field %q in %s", k, s.Name)
		}
	}
	for _, k := range []string{"prefix_len", "addr"} {
		if _, ok := payload[k]; !ok {
			return fmt.Errorf("%s needs field %q", s.Name, k)
		}
	}
	maxLen := int64(128)
	if s.Name == "vinbero_ipv4_prefix_t" {
		maxLen = 32
	}
	prefixLen, _, err := toInt64(payload["prefix_len"])
	if err != nil {
		return fmt.Errorf("field %q: %w", "prefix_len", err)
	}
	if prefixLen < 0 || prefixLen > maxLen {
		return fmt.Errorf("field %q: %d is out of range 0 to %d", "prefix_len", prefixLen, maxLen)
	}
	for _, m := range s.Members {
		val, ok := payload[m.Name]
		if !ok {
			continue // padding
		}
		off, err := memberOffset(base, m)
		if err != nil {
			return err
		}
		if err := encodeType(buf, off, m.Type, val); err != nil {
			return fmt.Errorf("field %q: %w", m.Name, err)
		}
	}
	return nil
}

// ---- helpers ---------------------------------------------------------

// isU8 reports whether t is an unsigned 1-byte integer. Like the check at
// registration (bpf.ValidatePluginAuxLayout), these helpers see through every
// typedef and qualifier, so that a type it accepts is also encoded.
func isU8(t btf.Type) bool {
	i, ok := btf.UnderlyingType(t).(*btf.Int)
	return ok && i.Size == 1 && i.Encoding != btf.Signed
}

func isByteArrayOfLen(t btf.Type, n uint32) bool {
	a := mustArray(t)
	return a != nil && a.Nelems == n && isU8(a.Type)
}

func mustArray(t btf.Type) *btf.Array {
	a, _ := btf.UnderlyingType(t).(*btf.Array)
	return a
}

func sizeOf(t btf.Type) (uint32, error) {
	switch tt := t.(type) {
	case *btf.Int:
		return tt.Size, nil
	case *btf.Struct:
		return tt.Size, nil
	case *btf.Array:
		es, err := sizeOf(tt.Type)
		if err != nil {
			return 0, err
		}
		return es * tt.Nelems, nil
	case *btf.Typedef:
		return sizeOf(tt.Type)
	case *btf.Volatile:
		return sizeOf(tt.Type)
	case *btf.Const:
		return sizeOf(tt.Type)
	}
	return 0, fmt.Errorf("cannot compute size of %T", t)
}

// toInt64 accepts JSON numbers (json.Number, as decodePluginAuxJSON decodes
// them; a float64 or Go integer is also taken) and numeric strings ("42",
// "0x2a", "-1") within the int64 range. Returns value + whether the source
// was negative so callers can bounds-check signed vs unsigned.
func toInt64(val any) (int64, bool, error) {
	switch v := val.(type) {
	case json.Number:
		digits, err := jsonIntegerDigits(v)
		if err != nil && !errors.Is(err, errIntegerTooLong) {
			return 0, false, err
		}
		i, err := strconv.ParseInt(digits, 10, 64)
		if err != nil {
			return 0, false, fmt.Errorf("value %s does not fit in int64", v)
		}
		return i, i < 0, nil
	case float64:
		if v != float64(int64(v)) {
			return 0, false, fmt.Errorf("expected integer, got fractional %v", v)
		}
		return int64(v), v < 0, nil
	case int:
		return int64(v), v < 0, nil
	case int64:
		return v, v < 0, nil
	case string:
		i, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err == nil {
			return i, i < 0, nil
		}
		u, err := parseUintString(v)
		if err != nil {
			return 0, false, err
		}
		if u > math.MaxInt64 {
			return 0, false, fmt.Errorf("value %s does not fit in int64", strings.TrimSpace(v))
		}
		return int64(u), false, nil
	}
	return 0, false, fmt.Errorf("expected number or numeric string, got %T", val)
}

// parseUintString parses "42" or "0x2a", up to 2^64-1.
func parseUintString(v string) (uint64, error) {
	s := strings.TrimSpace(v)
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		u, err := strconv.ParseUint(s[2:], 16, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid hex integer %q: %w", v, err)
		}
		return u, nil
	}
	u, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid integer %q", v)
	}
	return u, nil
}

func fieldNameList(s *btf.Struct) string {
	names := make([]string, 0, len(s.Members))
	for _, m := range s.Members {
		names = append(names, m.Name)
	}
	return strings.Join(names, ", ")
}
