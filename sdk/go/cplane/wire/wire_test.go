package wire_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
	"google.golang.org/protobuf/encoding/protowire"
)

func appendVarintField(b []byte, num protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(b, num, protowire.VarintType), v)
}

func appendBytesField(b []byte, num protowire.Number, v []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(b, num, protowire.BytesType), v)
}

func appendFixed32Field(b []byte, num protowire.Number, v uint32) []byte {
	return protowire.AppendFixed32(protowire.AppendTag(b, num, protowire.Fixed32Type), v)
}

func appendFixed64Field(b []byte, num protowire.Number, v uint64) []byte {
	return protowire.AppendFixed64(protowire.AppendTag(b, num, protowire.Fixed64Type), v)
}

func TestConsumeVarint(t *testing.T) {
	t.Run("valid values match protowire", func(t *testing.T) {
		values := []uint64{0, 1, 127, 128, 300, 1<<21 - 1, 1 << 21, 1 << 28, 1<<35 - 1, 1 << 63, math.MaxUint64}
		for _, want := range values {
			t.Run(fmt.Sprintf("%d", want), func(t *testing.T) {
				enc := protowire.AppendVarint(nil, want)
				in := append(append([]byte(nil), enc...), 0x2a)
				got, n := wire.ConsumeVarint(in)
				if got != want || n != len(enc) {
					t.Fatalf("ConsumeVarint(%x) = (%d, %d), want (%d, %d)", in, got, n, want, len(enc))
				}
				pv, pn := protowire.ConsumeVarint(enc)
				if got != pv || n != pn {
					t.Fatalf("ConsumeVarint(%x) = (%d, %d), protowire = (%d, %d)", enc, got, n, pv, pn)
				}
			})
		}
	})

	t.Run("overlong encoding of zero is accepted", func(t *testing.T) {
		in := append(bytes.Repeat([]byte{0x80}, 9), 0x00)
		got, n := wire.ConsumeVarint(in)
		pv, pn := protowire.ConsumeVarint(in)
		if got != 0 || n != 10 {
			t.Fatalf("ConsumeVarint(%x) = (%d, %d), want (0, 10)", in, got, n)
		}
		if got != pv || n != pn {
			t.Fatalf("ConsumeVarint(%x) = (%d, %d), protowire = (%d, %d)", in, got, n, pv, pn)
		}
	})

	t.Run("malformed input returns zero length", func(t *testing.T) {
		cases := []struct {
			name string
			in   []byte
		}{
			{"empty", nil},
			{"continuation only", []byte{0x80}},
			{"nine continuation bytes", bytes.Repeat([]byte{0x80}, 9)},
			{"ten continuation bytes", bytes.Repeat([]byte{0x80}, 10)},
			{"overflowing tenth byte", append(bytes.Repeat([]byte{0xff}, 9), 0x02)},
		}
		for _, tt := range cases {
			t.Run(tt.name, func(t *testing.T) {
				if v, n := wire.ConsumeVarint(tt.in); v != 0 || n != 0 {
					t.Fatalf("ConsumeVarint(%x) = (%d, %d), want (0, 0)", tt.in, v, n)
				}
				if _, n := protowire.ConsumeVarint(tt.in); n >= 0 {
					t.Fatalf("test input %x is a valid protobuf varint", tt.in)
				}
			})
		}
	})
}

func TestEncoderMatchesProtowire(t *testing.T) {
	successiveWant := appendVarintField(nil, 1, 1)
	successiveWant = appendBytesField(successiveWant, 2, []byte("a"))
	successiveWant = appendBytesField(successiveWant, 3, []byte{0xff})
	successiveWant = appendBytesField(successiveWant, 4, nil)

	cases := []struct {
		name  string
		write func(*wire.Encoder)
		want  []byte
	}{
		{
			name:  "zero uint is omitted",
			write: func(e *wire.Encoder) { e.Uint(1, 0) },
			want:  nil,
		},
		{
			name:  "uint one",
			write: func(e *wire.Encoder) { e.Uint(1, 1) },
			want:  appendVarintField(nil, 1, 1),
		},
		{
			name:  "uint 127",
			write: func(e *wire.Encoder) { e.Uint(1, 127) },
			want:  appendVarintField(nil, 1, 127),
		},
		{
			name:  "uint 128",
			write: func(e *wire.Encoder) { e.Uint(1, 128) },
			want:  appendVarintField(nil, 1, 128),
		},
		{
			name:  "uint max value",
			write: func(e *wire.Encoder) { e.Uint(1, math.MaxUint64) },
			want:  appendVarintField(nil, 1, math.MaxUint64),
		},
		{
			name:  "uint at field 15",
			write: func(e *wire.Encoder) { e.Uint(15, 1) },
			want:  appendVarintField(nil, 15, 1),
		},
		{
			name:  "uint at field 16",
			write: func(e *wire.Encoder) { e.Uint(16, 1) },
			want:  appendVarintField(nil, 16, 1),
		},
		{
			name:  "uint at field 2047",
			write: func(e *wire.Encoder) { e.Uint(2047, 1) },
			want:  appendVarintField(nil, 2047, 1),
		},
		{
			name:  "uint at the maximum field",
			write: func(e *wire.Encoder) { e.Uint(int(protowire.MaxValidNumber), math.MaxUint64) },
			want:  appendVarintField(nil, protowire.MaxValidNumber, math.MaxUint64),
		},
		{
			name:  "empty string is omitted",
			write: func(e *wire.Encoder) { e.String(1, "") },
			want:  nil,
		},
		{
			name:  "string",
			write: func(e *wire.Encoder) { e.String(1, "hello") },
			want:  appendBytesField(nil, 1, []byte("hello")),
		},
		{
			name:  "string with multibyte characters",
			write: func(e *wire.Encoder) { e.String(1, "é") },
			want:  appendBytesField(nil, 1, []byte("é")),
		},
		{
			name:  "string at field 16",
			write: func(e *wire.Encoder) { e.String(16, "hello") },
			want:  appendBytesField(nil, 16, []byte("hello")),
		},
		{
			name:  "nil bytes are omitted",
			write: func(e *wire.Encoder) { e.Bytes(1, nil) },
			want:  nil,
		},
		{
			name:  "empty bytes are omitted",
			write: func(e *wire.Encoder) { e.Bytes(1, []byte{}) },
			want:  nil,
		},
		{
			name:  "bytes",
			write: func(e *wire.Encoder) { e.Bytes(1, []byte{0, 1, 2}) },
			want:  appendBytesField(nil, 1, []byte{0, 1, 2}),
		},
		{
			name:  "bytes at field 16",
			write: func(e *wire.Encoder) { e.Bytes(16, []byte{0xff}) },
			want:  appendBytesField(nil, 16, []byte{0xff}),
		},
		{
			name:  "empty message is written",
			write: func(e *wire.Encoder) { e.Message(1, nil) },
			want:  appendBytesField(nil, 1, nil),
		},
		{
			name:  "empty message slice is written",
			write: func(e *wire.Encoder) { e.Message(1, []byte{}) },
			want:  appendBytesField(nil, 1, nil),
		},
		{
			name:  "message",
			write: func(e *wire.Encoder) { e.Message(16, []byte("x")) },
			want:  appendBytesField(nil, 16, []byte("x")),
		},
		{
			name:  "message at the maximum field",
			write: func(e *wire.Encoder) { e.Message(int(protowire.MaxValidNumber), []byte("y")) },
			want:  appendBytesField(nil, protowire.MaxValidNumber, []byte("y")),
		},
		{
			name: "successive writes concatenate",
			write: func(e *wire.Encoder) {
				e.Uint(1, 1)
				e.String(2, "a")
				e.Bytes(3, []byte{0xff})
				e.Message(4, nil)
			},
			want: successiveWant,
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			var e wire.Encoder
			tt.write(&e)
			if !bytes.Equal(e, tt.want) {
				t.Fatalf("encoded %x, want %x", []byte(e), tt.want)
			}
		})
	}
}

type wantField struct {
	field    int
	typ      int
	uint     uint64
	bytes    []byte
	hasBytes bool
}

func checkFields(t *testing.T, msg []byte, want []wantField) {
	t.Helper()
	d := wire.NewDecoder(msg)
	for i, w := range want {
		if !d.Next() {
			t.Fatalf("field %d: Next() = false, err = %v", i, d.Err())
		}
		if d.Field != w.field || d.Type != w.typ {
			t.Fatalf("field %d = (number %d, type %d), want (%d, %d)", i, d.Field, d.Type, w.field, w.typ)
		}
		if d.Uint != w.uint {
			t.Fatalf("field %d (number %d) uint = %d, want %d", i, w.field, d.Uint, w.uint)
		}
		if w.hasBytes && !bytes.Equal(d.Bytes, w.bytes) {
			t.Fatalf("field %d (number %d) bytes = %x, want %x", i, w.field, d.Bytes, w.bytes)
		}
	}
	if d.Next() {
		t.Fatalf("unexpected extra field %d (type %d)", d.Field, d.Type)
	}
	if err := d.Err(); err != nil {
		t.Fatalf("Err() = %v, want nil", err)
	}
}

func TestDecoderFields(t *testing.T) {
	mixed := appendVarintField(nil, 1, 1)
	mixed = appendBytesField(mixed, 2, []byte("ab"))
	mixed = appendFixed32Field(mixed, 3, 0x01020304)
	mixed = appendFixed64Field(mixed, 4, 0x0102030405060708)
	mixed = appendVarintField(mixed, 16, 300)

	unknown := appendVarintField(nil, 100, 9)
	unknown = appendBytesField(unknown, 200, []byte("x"))

	cases := []struct {
		name string
		msg  []byte
		want []wantField
	}{
		{
			name: "empty message",
			msg:  nil,
			want: nil,
		},
		{
			name: "varint zero",
			msg:  appendVarintField(nil, 1, 0),
			want: []wantField{{field: 1, typ: wire.Varint}},
		},
		{
			name: "varint at field 15",
			msg:  appendVarintField(nil, 15, 1),
			want: []wantField{{field: 15, typ: wire.Varint, uint: 1}},
		},
		{
			name: "varint at field 16",
			msg:  appendVarintField(nil, 16, 128),
			want: []wantField{{field: 16, typ: wire.Varint, uint: 128}},
		},
		{
			name: "varint at field 2047",
			msg:  appendVarintField(nil, 2047, 2048),
			want: []wantField{{field: 2047, typ: wire.Varint, uint: 2048}},
		},
		{
			name: "maximum value at the maximum field",
			msg:  appendVarintField(nil, protowire.MaxValidNumber, math.MaxUint64),
			want: []wantField{{field: int(protowire.MaxValidNumber), typ: wire.Varint, uint: math.MaxUint64}},
		},
		{
			name: "empty bytes",
			msg:  appendBytesField(nil, 1, nil),
			want: []wantField{{field: 1, typ: wire.Bytes, bytes: []byte{}, hasBytes: true}},
		},
		{
			name: "bytes payload",
			msg:  appendBytesField(nil, 16, []byte("hello")),
			want: []wantField{{field: 16, typ: wire.Bytes, bytes: []byte("hello"), hasBytes: true}},
		},
		{
			name: "fixed32",
			msg:  appendFixed32Field(nil, 1, 0x01020304),
			want: []wantField{{
				field:    1,
				typ:      wire.Fixed32,
				bytes:    binary.LittleEndian.AppendUint32(nil, 0x01020304),
				hasBytes: true,
			}},
		},
		{
			name: "fixed64",
			msg:  appendFixed64Field(nil, 2047, 0x0102030405060708),
			want: []wantField{{
				field:    2047,
				typ:      wire.Fixed64,
				bytes:    binary.LittleEndian.AppendUint64(nil, 0x0102030405060708),
				hasBytes: true,
			}},
		},
		{
			name: "mixed wire types",
			msg:  mixed,
			want: []wantField{
				{field: 1, typ: wire.Varint, uint: 1},
				{field: 2, typ: wire.Bytes, bytes: []byte("ab"), hasBytes: true},
				{field: 3, typ: wire.Fixed32, bytes: binary.LittleEndian.AppendUint32(nil, 0x01020304), hasBytes: true},
				{field: 4, typ: wire.Fixed64, bytes: binary.LittleEndian.AppendUint64(nil, 0x0102030405060708), hasBytes: true},
				{field: 16, typ: wire.Varint, uint: 300},
			},
		},
		{
			name: "unknown fields are walked",
			msg:  unknown,
			want: []wantField{
				{field: 100, typ: wire.Varint, uint: 9},
				{field: 200, typ: wire.Bytes, bytes: []byte("x"), hasBytes: true},
			},
		},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			checkFields(t, tt.msg, tt.want)
		})
	}
}

func TestDecoderRejectsUnsupportedFields(t *testing.T) {
	// Deprecated protobuf groups are well formed for protowire but the package
	// documents that it does not support them.
	group := protowire.AppendTag(nil, 1, protowire.StartGroupType)
	group = appendVarintField(group, 2, 1)
	group = protowire.AppendTag(group, 1, protowire.EndGroupType)

	cases := []struct {
		name string
		in   []byte
	}{
		{"start group", group},
		{"end group", protowire.AppendTag(nil, 1, protowire.EndGroupType)},
		{"reserved wire type 6", protowire.AppendTag(nil, 1, protowire.Type(6))},
		{"reserved wire type 7", protowire.AppendTag(nil, 1, protowire.Type(7))},
		{"field number zero", appendVarintField(nil, 0, 1)},
		// The protobuf format limits field numbers to 2^29-1.
		{"field number above the maximum", appendVarintField(nil, protowire.MaxValidNumber+1, 1)},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			d := wire.NewDecoder(tt.in)
			if d.Next() {
				t.Fatalf("Next() = true for number %d, type %d", d.Field, d.Type)
			}
			if !errors.Is(d.Err(), wire.ErrMalformed) {
				t.Fatalf("Err() = %v, want %v", d.Err(), wire.ErrMalformed)
			}
			if d.Next() {
				t.Fatalf("Next() = true after an error")
			}
			if !errors.Is(d.Err(), wire.ErrMalformed) {
				t.Fatalf("Err() = %v after a second Next, want %v", d.Err(), wire.ErrMalformed)
			}
		})
	}
}

func TestDecoderMalformed(t *testing.T) {
	validThenTruncated := appendVarintField(nil, 1, 1)
	validThenTruncated = append(validThenTruncated, protowire.AppendTag(nil, 2, protowire.BytesType)...)
	validThenTruncated = append(validThenTruncated, 5, 'a', 'b')

	cases := []struct {
		name       string
		in         []byte
		wantFields int
		wantErr    bool
	}{
		{"empty input", nil, 0, false},
		{"tag only varint", protowire.AppendTag(nil, 1, protowire.VarintType), 0, true},
		{"tag only bytes", protowire.AppendTag(nil, 1, protowire.BytesType), 0, true},
		{"tag only fixed32", protowire.AppendTag(nil, 1, protowire.Fixed32Type), 0, true},
		{"tag only fixed64", protowire.AppendTag(nil, 1, protowire.Fixed64Type), 0, true},
		{"truncated varint value", append(protowire.AppendTag(nil, 1, protowire.VarintType), 0x80), 0, true},
		{"varint value overflows", append(protowire.AppendTag(nil, 1, protowire.VarintType), append(bytes.Repeat([]byte{0xff}, 9), 0x02)...), 0, true},
		{"varint longer than ten bytes", append(protowire.AppendTag(nil, 1, protowire.VarintType), bytes.Repeat([]byte{0x80}, 11)...), 0, true},
		{"truncated bytes length", append(protowire.AppendTag(nil, 1, protowire.BytesType), 0x80), 0, true},
		{"bytes length past the end", append(append(protowire.AppendTag(nil, 1, protowire.BytesType), 5), 'a', 'b', 'c'), 0, true},
		{"bytes length is max uint64", append(append(protowire.AppendTag(nil, 1, protowire.BytesType), protowire.AppendVarint(nil, math.MaxUint64)...), 'a'), 0, true},
		{"truncated fixed32", append(protowire.AppendTag(nil, 1, protowire.Fixed32Type), 1, 2, 3), 0, true},
		{"truncated fixed64", append(protowire.AppendTag(nil, 1, protowire.Fixed64Type), 1, 2, 3, 4, 5, 6, 7), 0, true},
		{"valid field before a truncated bytes field", validThenTruncated, 1, true},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			d := wire.NewDecoder(tt.in)
			read := 0
			for d.Next() {
				read++
				if read > len(tt.in)+1 {
					t.Fatalf("decoder did not advance past the input")
				}
			}
			if read != tt.wantFields {
				t.Fatalf("read %d fields, want %d", read, tt.wantFields)
			}
			if tt.wantErr {
				if !errors.Is(d.Err(), wire.ErrMalformed) {
					t.Fatalf("Err() = %v, want %v", d.Err(), wire.ErrMalformed)
				}
			} else if d.Err() != nil {
				t.Fatalf("Err() = %v, want nil", d.Err())
			}
			if d.Next() {
				t.Fatalf("Next() = true after the input ended")
			}
			if tt.wantErr && !errors.Is(d.Err(), wire.ErrMalformed) {
				t.Fatalf("Err() = %v after a second Next, want %v", d.Err(), wire.ErrMalformed)
			}
		})
	}
}

func TestDecoderBytesBorrowsInput(t *testing.T) {
	msg := appendBytesField(nil, 1, []byte("abc"))
	d := wire.NewDecoder(msg)
	if !d.Next() {
		t.Fatalf("Next() = false, err = %v", d.Err())
	}
	payload := d.Bytes
	msg[len(msg)-1] = 'z'
	if string(payload) != "abz" {
		t.Fatalf("payload = %q, want the borrowed input to be visible", payload)
	}
}

func TestRoundTrip(t *testing.T) {
	nestedWire := appendVarintField(nil, 1, 7)

	var nested wire.Encoder
	nested.Uint(1, 7)
	nested.String(2, "")

	var body wire.Encoder
	body.Uint(1, 0)
	body.Uint(2, 300)
	body.String(3, "vpn")
	body.Bytes(4, []byte{0xde, 0xad})
	body.Message(5, nested)
	body.Message(6, nil)

	var msg wire.Encoder
	msg.Message(9, body)

	d := wire.NewDecoder(msg)
	if !d.Next() {
		t.Fatalf("Next() = false, err = %v", d.Err())
	}
	if d.Field != 9 || d.Type != wire.Bytes {
		t.Fatalf("envelope = (number %d, type %d), want (9, %d)", d.Field, d.Type, wire.Bytes)
	}
	if d.Next() {
		t.Fatalf("unexpected extra envelope field %d", d.Field)
	}
	if d.Err() != nil {
		t.Fatalf("Err() = %v, want nil", d.Err())
	}

	checkFields(t, d.Bytes, []wantField{
		{field: 2, typ: wire.Varint, uint: 300},
		{field: 3, typ: wire.Bytes, bytes: []byte("vpn"), hasBytes: true},
		{field: 4, typ: wire.Bytes, bytes: []byte{0xde, 0xad}, hasBytes: true},
		{field: 5, typ: wire.Bytes, bytes: nestedWire, hasBytes: true},
		{field: 6, typ: wire.Bytes, bytes: []byte{}, hasBytes: true},
	})
	checkFields(t, nestedWire, []wantField{{field: 1, typ: wire.Varint, uint: 7}})
}

func decoderSeeds() [][]byte {
	valid := appendVarintField(nil, 1, 1)
	valid = appendBytesField(valid, 2, []byte("hello"))
	valid = appendFixed32Field(valid, 3, 0x01020304)
	valid = appendFixed64Field(valid, 2047, 0x0102030405060708)
	valid = appendVarintField(valid, protowire.MaxValidNumber, math.MaxUint64)

	group := protowire.AppendTag(nil, 1, protowire.StartGroupType)
	group = appendVarintField(group, 2, 1)
	group = protowire.AppendTag(group, 1, protowire.EndGroupType)

	truncatedBytes := append(protowire.AppendTag(nil, 1, protowire.BytesType), 5, 'a', 'b')
	truncatedVarint := append(protowire.AppendTag(nil, 1, protowire.VarintType), 0x80)
	overlongVarint := append(protowire.AppendTag(nil, 1, protowire.VarintType), bytes.Repeat([]byte{0x80}, 11)...)

	return [][]byte{
		nil,
		{},
		appendVarintField(nil, 1, 0),
		valid,
		truncatedVarint,
		overlongVarint,
		truncatedBytes,
		group,
		protowire.AppendTag(nil, 1, protowire.Type(6)),
		protowire.AppendTag(nil, 1, protowire.EndGroupType),
		appendFixed32Field(nil, 1, 0),
		appendFixed64Field(nil, 2, math.MaxUint64),
		appendVarintField(nil, 0, 1),
		appendVarintField(nil, protowire.MaxValidNumber+1, 1),
	}
}

func FuzzDecoder(f *testing.F) {
	for _, seed := range decoderSeeds() {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		d := wire.NewDecoder(data)
		off := 0
		for {
			num, typ, n := protowire.ConsumeField(data[off:])
			// Groups are accepted by protowire but documented as unsupported,
			// and numbers past 2^29-1 are outside the protobuf format.
			supported := n >= 0 && num.IsValid() &&
				typ != protowire.StartGroupType && typ != protowire.EndGroupType
			ok := d.Next()
			if !supported {
				if ok {
					t.Fatalf("decoder accepted an invalid field at %d: number %d, type %d, data %x", off, num, typ, data)
				}
				if d.Err() == nil && off != len(data) {
					t.Fatalf("decoder stopped without an error at %d of %d, data %x", off, len(data), data)
				}
				return
			}
			if !ok {
				t.Fatalf("decoder rejected a valid field at %d: number %d, type %d, err %v, data %x", off, num, typ, d.Err(), data)
			}
			if off+n > len(data) {
				t.Fatalf("field at %d spans %d bytes past the input of %d", off, off+n-len(data), len(data))
			}
			if d.Field != int(num) || d.Type != int(typ) {
				t.Fatalf("field at %d = (number %d, type %d), want (%d, %d), data %x", off, d.Field, d.Type, num, typ, data)
			}

			tagNum, tagType, tagLen := protowire.ConsumeTag(data[off:])
			if tagNum != num || tagType != typ {
				t.Fatalf("protowire tag at %d = (%d, %d), want (%d, %d), data %x", off, tagNum, tagType, num, typ, data)
			}
			rest := data[off+tagLen : off+n]
			switch typ {
			case protowire.VarintType:
				v, vn := protowire.ConsumeVarint(rest)
				if vn != len(rest) || d.Uint != v {
					t.Fatalf("varint at %d = (%d, %d), want %d over %d bytes, data %x", off, d.Uint, vn, v, len(rest), data)
				}
			case protowire.BytesType:
				v, vn := protowire.ConsumeBytes(rest)
				if vn != len(rest) || !bytes.Equal(d.Bytes, v) {
					t.Fatalf("bytes at %d = %x (%d bytes), want %x, data %x", off, d.Bytes, vn, v, data)
				}
			case protowire.Fixed32Type:
				v, vn := protowire.ConsumeFixed32(rest)
				if vn != len(rest) || len(d.Bytes) != 4 || binary.LittleEndian.Uint32(d.Bytes) != v {
					t.Fatalf("fixed32 at %d = %x, want %#x, data %x", off, d.Bytes, v, data)
				}
			case protowire.Fixed64Type:
				v, vn := protowire.ConsumeFixed64(rest)
				if vn != len(rest) || len(d.Bytes) != 8 || binary.LittleEndian.Uint64(d.Bytes) != v {
					t.Fatalf("fixed64 at %d = %x, want %#x, data %x", off, d.Bytes, v, data)
				}
			}
			off += n
		}
	})
}
