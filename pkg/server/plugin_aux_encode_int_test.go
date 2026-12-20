package server

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
)

// nativeBytes returns v's low size bytes in host order, as encodeInt writes
// them.
func nativeBytes(size int, v uint64) []byte {
	b := make([]byte, 8)
	binary.NativeEndian.PutUint64(b, v)
	if binary.NativeEndian.Uint16([]byte{1, 0}) == 1 {
		return b[:size]
	}
	return b[8-size:]
}

// TestEncodeIntRanges pins the range each integer size and signedness
// accepts, the error for a value just outside it, and the bytes written.
func TestEncodeIntRanges(t *testing.T) {
	signed, unsigned := btf.Signed, btf.Unsigned
	cases := []struct {
		name    string
		size    uint32
		enc     btf.IntEncoding
		val     any
		want    []byte
		wantErr string
	}{
		{"s8 min", 1, signed, json.Number("-128"), []byte{0x80}, ""},
		{"s8 max", 1, signed, json.Number("127"), []byte{0x7f}, ""},
		{"s8 below", 1, signed, json.Number("-129"), nil, "value -129 does not fit in int8"},
		{"s8 above", 1, signed, json.Number("128"), nil, "value 128 does not fit in int8"},
		{"u8 min", 1, unsigned, json.Number("0"), []byte{0}, ""},
		{"u8 max", 1, unsigned, json.Number("255"), []byte{0xff}, ""},
		{"u8 negative", 1, unsigned, json.Number("-1"), nil, "value -1 does not fit in uint8"},
		{"u8 above", 1, unsigned, json.Number("256"), nil, "value 256 does not fit in uint8"},
		{"bool encoding is unsigned", 1, btf.Bool, json.Number("255"), []byte{0xff}, ""},
		{"char encoding rejects negative", 1, btf.Char, json.Number("-1"), nil, "value -1 does not fit in uint8"},
		{"s16 min", 2, signed, json.Number("-32768"), nativeBytes(2, 0x8000), ""},
		{"s16 max", 2, signed, json.Number("32767"), nativeBytes(2, 0x7fff), ""},
		{"s16 below", 2, signed, json.Number("-32769"), nil, "value -32769 does not fit in int16"},
		{"s16 above", 2, signed, json.Number("32768"), nil, "value 32768 does not fit in int16"},
		{"u16 max", 2, unsigned, "0xffff", nativeBytes(2, 0xffff), ""},
		{"u16 negative", 2, unsigned, -1, nil, "value -1 does not fit in uint16"},
		{"u16 above", 2, unsigned, json.Number("65536"), nil, "value 65536 does not fit in uint16"},
		{"s32 min", 4, signed, json.Number("-2147483648"), nativeBytes(4, 0x80000000), ""},
		{"s32 max", 4, signed, json.Number("2147483647"), nativeBytes(4, 0x7fffffff), ""},
		{"s32 below", 4, signed, json.Number("-2147483649"), nil, "value -2147483649 does not fit in int32"},
		{"s32 above", 4, signed, json.Number("2147483648"), nil, "value 2147483648 does not fit in int32"},
		{"u32 max", 4, unsigned, json.Number("4294967295"), nativeBytes(4, 0xffffffff), ""},
		{"u32 negative", 4, unsigned, json.Number("-1"), nil, "value -1 does not fit in uint32"},
		{"u32 above", 4, unsigned, json.Number("4294967296"), nil, "value 4294967296 does not fit in uint32"},
		{"u64 max", 8, unsigned, "18446744073709551615", nativeBytes(8, 0xffffffffffffffff), ""},
		{"u64 negative is not range-checked", 8, unsigned, json.Number("-1"), nativeBytes(8, 0xffffffffffffffff), ""},
		{"s64 min", 8, signed, int64(-1 << 63), nativeBytes(8, 1<<63), ""},
		{"u64 hex max", 8, unsigned, "0xffffffffffffffff", nativeBytes(8, 0xffffffffffffffff), ""},
		{"u64 negative string is not range-checked", 8, unsigned, "-1", nativeBytes(8, 0xffffffffffffffff), ""},
		{"u64 string above", 8, unsigned, "18446744073709551616", nil, `invalid integer "18446744073709551616"`},
		// Past int64, a string would wrap to a negative number.
		{"s64 string above", 8, signed, "9223372036854775808", nil, "value 9223372036854775808 does not fit in int64"},
		{"s64 hex above", 8, signed, "0xffffffffffffffff", nil, "value 0xffffffffffffffff does not fit in int64"},
		{"s64 hex max", 8, signed, "0x7fffffffffffffff", nativeBytes(8, 1<<63-1), ""},
		{"s64 min string", 8, signed, "-9223372036854775808", nativeBytes(8, 1<<63), ""},
		{"s32 string above int64", 4, signed, "18446744073709551615", nil, "value 18446744073709551615 does not fit in int64"},
		{"s32 hex above int64", 4, signed, "0xffffffffffffffff", nil, "value 0xffffffffffffffff does not fit in int64"},
		{"s16 string above int64", 2, signed, "18446744073709551615", nil, "value 18446744073709551615 does not fit in int64"},
		{"s8 string above int64", 1, signed, "18446744073709551615", nil, "value 18446744073709551615 does not fit in int64"},
		{"u32 string above int64", 4, unsigned, "18446744073709551615", nil, "value 18446744073709551615 does not fit in int64"},
		{"size 3 unsupported", 3, unsigned, json.Number("1"), nil, "unsupported int size 3"},
		{"size 0 unsupported", 0, unsigned, json.Number("1"), nil, "unsupported int size 0"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			buf := bytes.Repeat([]byte{0xee}, 10)
			err := encodeInt(buf, 1, &btf.Int{Size: c.size, Encoding: c.enc}, c.val)
			if c.wantErr != "" {
				if err == nil || err.Error() != c.wantErr {
					t.Fatalf("error = %v, want %q", err, c.wantErr)
				}
				if !bytes.Equal(buf, bytes.Repeat([]byte{0xee}, 10)) {
					t.Fatalf("rejected value wrote %x", buf)
				}
				return
			}
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			want := append(append([]byte{0xee}, c.want...), bytes.Repeat([]byte{0xee}, 9-len(c.want))...)
			if !bytes.Equal(buf, want) {
				t.Fatalf("buffer = %x, want %x", buf, want)
			}
		})
	}
}

// TestEncodeIntRejectsBeforeWriting pins that a field past the end of the
// buffer writes nothing, at every size, and that the value is converted before
// the size is checked.
func TestEncodeIntRejectsBeforeWriting(t *testing.T) {
	buf := make([]byte, 4)
	for _, size := range []uint32{1, 2, 4, 8} {
		for _, off := range []uint32{5 - min(size, 4), math.MaxUint32} {
			err := encodeInt(buf, off, &btf.Int{Size: size}, json.Number("1"))
			if err == nil || !strings.Contains(err.Error(), "do not fit in the 4-byte aux struct") {
				t.Fatalf("size %d at %d: %v", size, off, err)
			}
			if !bytes.Equal(buf, make([]byte, 4)) {
				t.Fatalf("size %d at %d wrote %x", size, off, buf)
			}
		}
	}
	if err := encodeInt(buf, 0, &btf.Int{Size: 3}, "not a number"); err == nil || err.Error() != `invalid integer "not a number"` {
		t.Fatalf("conversion error before size check: %v", err)
	}
}

// TestEncodeInt64BeyondInt64 pins how a 64-bit field takes a JSON number that
// json.Number.Int64 cannot parse: an unsigned field takes up to 2^64-1, also
// written with a fraction or an exponent, and values outside the field's
// range are rejected with an error that names the range rather than calling
// the number fractional.
func TestEncodeInt64BeyondInt64(t *testing.T) {
	signed, unsigned := btf.Signed, btf.Unsigned
	cases := []struct {
		name    string
		enc     btf.IntEncoding
		val     json.Number
		want    uint64
		wantErr string
	}{
		{"u64 2^63", unsigned, "9223372036854775808", 1 << 63, ""},
		{"u64 max", unsigned, "18446744073709551615", 1<<64 - 1, ""},
		{"u64 2^64", unsigned, "18446744073709551616", 0, "value 18446744073709551616 does not fit in uint64"},
		{"u64 below int64", unsigned, "-9223372036854775809000", 0, "value -9223372036854775809000 does not fit in uint64"},
		{"u64 exponent above int64", unsigned, "1e19", 1e19, ""},
		{"u64 max with an exponent", unsigned, "1.8446744073709551615e19", 1<<64 - 1, ""},
		{"u64 exponent above uint64", unsigned, "1e20", 0, "value 1e20 does not fit in uint64"},
		{"u64 exponent in int64 range", unsigned, "1e3", 1000, ""},
		{"u64 fraction", unsigned, "1.5", 0, "expected integer, got fractional 1.5"},
		{"s64 2^63", signed, "9223372036854775808", 0, "value 9223372036854775808 does not fit in int64"},
		{"s64 2^64-1", signed, "18446744073709551615", 0, "value 18446744073709551615 does not fit in int64"},
		{"s64 fraction at int64 max", signed, "9223372036854775807.0", 1<<63 - 1, ""},
		{"s64 min with a fraction", signed, "-9223372036854775808.0", 1 << 63, ""},
		{"s64 min with an exponent", signed, "-9223372036854775808e0", 1 << 63, ""},
		{"s64 exponent below int64", signed, "-9.3e18", 0, "value -9.3e18 does not fit in int64"},
		{"s64 max", signed, "9223372036854775807", 1<<63 - 1, ""},
		// float64 rounds these to -2^63.
		{"s64 just below int64", signed, "-9223372036854775809", 0, "value -9223372036854775809 does not fit in int64"},
		{"u64 just below int64", unsigned, "-9223372036854775809", 0, "value -9223372036854775809 does not fit in uint64"},
		{"s64 exponent just below int64", signed, "-9.2233720368547758090e18", 0, "value -9.2233720368547758090e18 does not fit in int64"},
		{"s64 fraction just above -2^63", signed, "-9.2233720368547758075e18", 0, "expected integer, got fractional -9.2233720368547758075e18"},
		{"s64 exponent at -2^62", signed, "-4.611686018427387904e18", 3 << 62, ""}, // two's complement
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			buf := bytes.Repeat([]byte{0xee}, 10)
			err := encodeInt(buf, 1, &btf.Int{Size: 8, Encoding: c.enc}, c.val)
			if c.wantErr != "" {
				if err == nil || err.Error() != c.wantErr {
					t.Fatalf("error = %v, want %q", err, c.wantErr)
				}
				if !bytes.Equal(buf, bytes.Repeat([]byte{0xee}, 10)) {
					t.Fatalf("rejected value wrote %x", buf)
				}
				return
			}
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if got := binary.NativeEndian.Uint64(buf[1:9]); got != c.want {
				t.Fatalf("read back %d, want %d", got, c.want)
			}
			if buf[0] != 0xee || buf[9] != 0xee {
				t.Fatalf("write outside the field: %x", buf)
			}
		})
	}
}

// TestEncodeIntExactFromJSONNumber pins that a JSON number written with a
// fraction or an exponent is converted exactly: float64 would round the first
// past 2^53 and drop the fraction of the second.
func TestEncodeIntExactFromJSONNumber(t *testing.T) {
	signed, unsigned := btf.Signed, btf.Unsigned
	cases := []struct {
		name    string
		size    uint32
		enc     btf.IntEncoding
		val     json.Number
		want    uint64
		wantErr string
	}{
		{"past 2^53 with a fraction", 8, unsigned, "9007199254740993.0", 9007199254740993, ""},
		{"past 2^53 with an exponent", 8, signed, "9007199254740993e0", 9007199254740993, ""},
		{"fraction below float64 precision", 4, unsigned, "1.0000000000000001", 0, "expected integer, got fractional 1.0000000000000001"},
		{"fraction that an exponent cancels", 2, unsigned, "1.5e1", 15, ""},
		{"capital exponent", 4, signed, "-2E3", nativeUint(4, -2000), ""},
		{"negative exponent", 4, unsigned, "1500e-2", 15, ""},
		{"negative exponent leaving a fraction", 4, unsigned, "5e-1", 0, "expected integer, got fractional 5e-1"},
		{"zero with any exponent", 4, unsigned, "0.0e999999999999999999999", 0, ""},
		{"negative zero", 1, signed, "-0", 0, ""},
		{"huge exponent", 4, unsigned, "1e999999999999999999999", 0, "value 1e999999999999999999999 does not fit in int64"},
		{"huge negative exponent", 8, unsigned, "1e-999999999999999999999", 0, "expected integer, got fractional 1e-999999999999999999999"},
		{"huge exponent in a 64-bit field", 8, signed, "1e999999999999999999999", 0, "value 1e999999999999999999999 does not fit in int64"},
		{"21 digits", 8, unsigned, "1e20", 0, "value 1e20 does not fit in uint64"},
		{"exponent past 20 that the fraction takes back", 8, unsigned, "0.000000000000000000001e21", 1, ""},
		{"exponent past 20 in int64 range", 8, signed, "0.001e21", 1e18, ""},
		{"exponent past 20 in a small field", 4, unsigned, "0.00000000000000000001e21", 10, ""},
		{"exponent past 20 and past uint64", 8, unsigned, "0.1e21", 0, "value 0.1e21 does not fit in uint64"},
		{"exponent past a small field", 1, unsigned, "2.56e2", 0, "value 256 does not fit in uint8"},
		{"exponent past int64 in a small field", 4, signed, "1e19", 0, "value 1e19 does not fit in int64"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			buf := bytes.Repeat([]byte{0xee}, 10)
			err := encodeInt(buf, 1, &btf.Int{Size: c.size, Encoding: c.enc}, c.val)
			if c.wantErr != "" {
				if err == nil || err.Error() != c.wantErr {
					t.Fatalf("error = %v, want %q", err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if got := buf[1 : 1+c.size]; !bytes.Equal(got, nativeBytes(int(c.size), c.want)) {
				t.Fatalf("buffer = %x, want %x", got, nativeBytes(int(c.size), c.want))
			}
		})
	}
}

// nativeUint returns the two's complement bits of a negative value in a
// size-byte field.
func nativeUint(size int, v int64) uint64 {
	return uint64(v) & (1<<(8*size) - 1)
}

// TestEncodePluginAuxUint64FromJSON decodes a payload the way the PluginAux
// and SID function RPCs do (decodePluginAuxJSON) and checks that a __u64
// member receives the full uint64 range, also past 2^53.
func TestEncodePluginAuxUint64FromJSON(t *testing.T) {
	st := &btf.Struct{
		Name: "u64_aux",
		Size: 8,
		Members: []btf.Member{
			{Name: "v", Type: &btf.Int{Name: "__u64", Size: 8, Encoding: btf.Unsigned}},
		},
	}
	for _, want := range []uint64{0, 1<<53 + 1, 1<<63 - 1, 1 << 63, 1<<64 - 1} {
		payload, err := decodePluginAuxJSON(`{"v":` + strconv.FormatUint(want, 10) + `}`)
		if err != nil {
			t.Fatal(err)
		}
		buf, err := EncodePluginAux(st, payload)
		if err != nil {
			t.Fatalf("v=%d: %v", want, err)
		}
		if got := binary.NativeEndian.Uint64(buf); got != want {
			t.Fatalf("read back %d, want %d", got, want)
		}
	}
}
