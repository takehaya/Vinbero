package server

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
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

// TestEncodeIntRejectsBeforeConverting pins the checks that run before the
// size switch: the buffer bound first, then the value conversion.
func TestEncodeIntRejectsBeforeConverting(t *testing.T) {
	buf := make([]byte, 4)
	if err := encodeInt(buf, 1, &btf.Int{Size: 4}, "not a number"); err == nil || err.Error() != "int write past buffer end" {
		t.Fatalf("past end: %v", err)
	}
	if err := encodeInt(buf, 0, &btf.Int{Size: 3}, "not a number"); err == nil || err.Error() != `invalid integer "not a number"` {
		t.Fatalf("conversion error before size check: %v", err)
	}
}
