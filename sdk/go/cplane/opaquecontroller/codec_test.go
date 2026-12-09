package opaquecontroller_test

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane/opaquecontroller"
)

// sliceSessionSpec is the framing the package doc gives for slice_session_v4
// (AFI 1 / SAFI 220): one route-type byte, a one-byte payload length, a
// 15-byte key and the RD at offset 2. The daemon frames received and
// advertised NLRIs with it.
var sliceSessionSpec = bgp.OpaqueFamilySpec{
	Name: "slice_session_v4", AFI: 1, SAFI: 220,
	HeaderBeforeLen: 1, LengthFieldLen: 1, KeyBytes: 15,
	HasRD: true, RDOffset: 2,
}

func TestEncodeSliceSessionNLRIWireLayout(t *testing.T) {
	tests := []struct {
		name string
		in   opaquecontroller.SliceSessionNLRI
		want []byte
	}{
		{"documented example",
			opaquecontroller.SliceSessionNLRI{Prefix: netip.MustParsePrefix("10.200.1.0/24"), QFI: 9, SessionArg: 0x33334444},
			[]byte{1, 18, 0, 0, 0, 0, 0, 0, 0, 0, 24, 10, 200, 1, 0, 9, 0x33, 0x33, 0x44, 0x44}},
		{"host bits are masked off",
			opaquecontroller.SliceSessionNLRI{Prefix: netip.MustParsePrefix("10.200.1.7/24"), QFI: 1, SessionArg: 1},
			[]byte{1, 18, 0, 0, 0, 0, 0, 0, 0, 0, 24, 10, 200, 1, 0, 1, 0, 0, 0, 1}},
		{"host route",
			opaquecontroller.SliceSessionNLRI{Prefix: netip.MustParsePrefix("192.0.2.33/32")},
			[]byte{1, 18, 0, 0, 0, 0, 0, 0, 0, 0, 32, 192, 0, 2, 33, 0, 0, 0, 0, 0}},
		{"default route",
			opaquecontroller.SliceSessionNLRI{Prefix: netip.MustParsePrefix("203.0.113.9/0"), QFI: 63, SessionArg: 0x80000000},
			[]byte{1, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 63, 0x80, 0, 0, 0}},
		{"all-ones QFI and argument",
			opaquecontroller.SliceSessionNLRI{Prefix: netip.MustParsePrefix("10.0.0.0/8"), QFI: 0xff, SessionArg: 0xffffffff},
			[]byte{1, 18, 0, 0, 0, 0, 0, 0, 0, 0, 8, 10, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := opaquecontroller.EncodeSliceSessionNLRI(tc.in)
			if err != nil {
				t.Fatalf("EncodeSliceSessionNLRI(%+v): %v", tc.in, err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Errorf("EncodeSliceSessionNLRI(%+v)\n got % x\nwant % x", tc.in, got, tc.want)
			}
		})
	}
}

func TestEncodeSliceSessionNLRIRejectsNonIPv4(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prefix netip.Prefix
	}{
		{"zero prefix", netip.Prefix{}},
		{"IPv6", netip.MustParsePrefix("2001:db8::/64")},
		{"IPv4-mapped IPv6", netip.MustParsePrefix("::ffff:10.0.0.0/104")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := opaquecontroller.EncodeSliceSessionNLRI(opaquecontroller.SliceSessionNLRI{Prefix: tc.prefix})
			if err == nil || !strings.HasPrefix(err.Error(), "opaquecontroller: invalid IPv4 prefix") {
				t.Fatalf("EncodeSliceSessionNLRI(%v) = (% x, %v), want invalid IPv4 prefix error", tc.prefix, got, err)
			}
			if got != nil {
				t.Errorf("returned % x with the error", got)
			}
		})
	}
}

func TestDecodeSliceSessionNLRI(t *testing.T) {
	// The documented example with the RD a host stamps into [2:10).
	stamped := []byte{1, 18, 0, 0, 0xfd, 0xe8, 0, 0, 0, 100, 24, 10, 200, 1, 0, 9, 0x33, 0x33, 0x44, 0x44}
	example := opaquecontroller.SliceSessionNLRI{Prefix: netip.MustParsePrefix("10.200.1.0/24"), QFI: 9, SessionArg: 0x33334444}
	with := func(f func([]byte) []byte) []byte { return f(bytes.Clone(stamped)) }

	tests := []struct {
		name    string
		raw     []byte
		want    opaquecontroller.SliceSessionNLRI
		wantErr string
	}{
		{"stamped RD is not part of the session", stamped, example, ""},
		{"optional extension bytes after the session",
			with(func(b []byte) []byte { b[1] = 21; return append(b, 0xaa, 0xbb, 0xcc) }), example, ""},
		{"host bits on the wire are masked",
			with(func(b []byte) []byte { b[14] = 7; return b }), example, ""},
		{"prefix length 32", with(func(b []byte) []byte { b[10] = 32; b[14] = 7; return b }),
			opaquecontroller.SliceSessionNLRI{Prefix: netip.MustParsePrefix("10.200.1.7/32"), QFI: 9, SessionArg: 0x33334444}, ""},
		{"prefix length 0", with(func(b []byte) []byte { b[10] = 0; return b }),
			opaquecontroller.SliceSessionNLRI{Prefix: netip.MustParsePrefix("0.0.0.0/0"), QFI: 9, SessionArg: 0x33334444}, ""},

		{"one byte short", stamped[:19], opaquecontroller.SliceSessionNLRI{}, "opaquecontroller: NLRI too short (19 < 20)"},
		{"empty", nil, opaquecontroller.SliceSessionNLRI{}, "opaquecontroller: NLRI too short (0 < 20)"},
		{"another route type", with(func(b []byte) []byte { b[0] = 2; return b }), opaquecontroller.SliceSessionNLRI{},
			"opaquecontroller: unexpected route type 2"},
		{"length field one short", with(func(b []byte) []byte { b[1] = 17; return b }), opaquecontroller.SliceSessionNLRI{},
			"opaquecontroller: NLRI length field mismatch (17+2 != 20)"},
		{"trailing byte not covered by the length field", with(func(b []byte) []byte { return append(b, 0) }),
			opaquecontroller.SliceSessionNLRI{}, "opaquecontroller: NLRI length field mismatch (18+2 != 21)"},
		{"prefix length 33", with(func(b []byte) []byte { b[10] = 33; return b }), opaquecontroller.SliceSessionNLRI{},
			"opaquecontroller: invalid IPv4 prefix length 33"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := opaquecontroller.DecodeSliceSessionNLRI(tc.raw)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("DecodeSliceSessionNLRI(% x) = (%+v, %v), want error %q", tc.raw, got, err, tc.wantErr)
				}
				if got != (opaquecontroller.SliceSessionNLRI{}) {
					t.Errorf("returned %+v with the error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("DecodeSliceSessionNLRI(% x): %v", tc.raw, err)
			}
			if got != tc.want {
				t.Errorf("DecodeSliceSessionNLRI(% x) = %+v, want %+v", tc.raw, got, tc.want)
			}
		})
	}
}

func TestSliceSessionNLRIRoundTrip(t *testing.T) {
	for _, in := range []opaquecontroller.SliceSessionNLRI{
		{Prefix: netip.MustParsePrefix("10.200.1.0/24"), QFI: 9, SessionArg: 0x33334444},
		{Prefix: netip.MustParsePrefix("0.0.0.0/0")},
		{Prefix: netip.MustParsePrefix("255.255.255.255/32"), QFI: 0xff, SessionArg: 0xffffffff},
		{Prefix: netip.MustParsePrefix("172.16.0.0/12"), QFI: 1, SessionArg: 0x00010000},
	} {
		raw, err := opaquecontroller.EncodeSliceSessionNLRI(in)
		if err != nil {
			t.Fatalf("encode %+v: %v", in, err)
		}
		got, err := opaquecontroller.DecodeSliceSessionNLRI(raw)
		if err != nil || got != in {
			t.Errorf("Decode(Encode(%+v)) = (%+v, %v)", in, got, err)
		}
	}
}

// The documented framing must be one the daemon accepts, and under it the
// session identity is (route type, RD, prefix): QFI and the session argument
// are parameters that replace a route in place rather than add one.
func TestSliceSessionNLRIFramesUnderDocumentedSpec(t *testing.T) {
	if err := bgp.ValidateOpaqueFamilySpec(sliceSessionSpec); err != nil {
		t.Fatalf("documented spec rejected by the daemon: %v", err)
	}
	encode := func(prefix string, qfi uint8, arg uint32) []byte {
		raw, err := opaquecontroller.EncodeSliceSessionNLRI(opaquecontroller.SliceSessionNLRI{
			Prefix: netip.MustParsePrefix(prefix), QFI: qfi, SessionArg: arg})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	key := func(raw []byte) []byte {
		k, err := bgp.FrameOpaqueBytes(sliceSessionSpec, raw)
		if err != nil {
			t.Fatalf("daemon framer rejected % x: %v", raw, err)
		}
		return k
	}
	base := encode("10.200.1.0/24", 9, 0x33334444)
	if got, want := key(base), append([]byte{1}, base[2:15]...); !bytes.Equal(got, want) {
		t.Fatalf("key % x, want route type + RD + prefix % x", got, want)
	}
	if !bytes.Equal(key(encode("10.200.1.0/24", 1, 7)), key(base)) {
		t.Error("QFI / session argument changed the session key")
	}
	if bytes.Equal(key(encode("10.200.2.0/24", 9, 0x33334444)), key(base)) {
		t.Error("a different prefix produced the same key")
	}
	if bytes.Equal(key(encode("10.200.1.0/25", 9, 0x33334444)), key(base)) {
		t.Error("a different prefix length produced the same key")
	}
	rd := bytes.Clone(base)
	rd[9] = 1
	if bytes.Equal(key(rd), key(base)) {
		t.Error("a different RD produced the same key")
	}
}
