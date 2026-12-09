package packet

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/google/gopacket"
)

// serializeSrv6Layer serializes an SRH.
func serializeSrv6Layer(t *testing.T, layer *Srv6Layer, opts gopacket.SerializeOptions) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, opts, layer); err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return buf.Bytes()
}

// TestSrv6LayerSerialize pins the wire format of the SRH: RFC 8754 Routing
// Type 4, Hdr Ext Len in 8-octet units excluding the first 8 octets, and the
// segment list written in header order (Segment List[0] is the last segment of
// the path).
func TestSrv6LayerSerialize(t *testing.T) {
	tests := []struct {
		name  string
		layer Srv6Layer
		want  string
	}{
		{
			// One segment: 8-octet fixed part plus 16 octets, Hdr Ext Len = 2.
			name: "single segment",
			layer: Srv6Layer{
				NextHeader:   58, // ICMPv6
				HdrExtLen:    2,
				RoutingType:  4,
				SegmentsLeft: 1,
				LastEntry:    0,
				Tag:          0x1234,
				Segments:     []netip.Addr{netip.MustParseAddr("2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff")},
			},
			want: "3a02040100001234" + "20010db8aaaabbbbccccddddeeeeffff",
		},
		{
			// Two segments: 8 + 32 octets, Hdr Ext Len = 4.
			name: "two segments",
			layer: Srv6Layer{
				NextHeader:   143, // IPPROTO_ETHERNET
				HdrExtLen:    4,
				RoutingType:  4,
				SegmentsLeft: 1,
				LastEntry:    1,
				Flags:        0x01,
				Tag:          0x1234,
				Segments: []netip.Addr{
					netip.MustParseAddr("2001:db8:2::1"),
					netip.MustParseAddr("2001:db8:1::1"),
				},
			},
			want: "8f04040101011234" +
				"20010db8000200000000000000000001" +
				"20010db8000100000000000000000001",
		},
	}

	for _, tt := range tests {
		// SerializeTo sizes the header from HdrExtLen, so FixLengths has
		// nothing to change.
		for _, fixLengths := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fix_lengths=%t", tt.name, fixLengths), func(t *testing.T) {
				got := serializeSrv6Layer(t, &tt.layer, gopacket.SerializeOptions{FixLengths: fixLengths})
				if gotHex := hex.EncodeToString(got); gotHex != tt.want {
					t.Errorf("wire = %s, want %s", gotHex, tt.want)
				}
			})
		}
	}
}

// TestSrv6LayerDecode checks the SRH fields and the segment list decoded from
// spec-shaped wire bytes.
func TestSrv6LayerDecode(t *testing.T) {
	tests := []struct {
		name             string
		wire             string
		wantNextHeader   uint8
		wantHdrExtLen    uint8
		wantSegmentsLeft uint8
		wantLastEntry    uint8
		wantFlags        uint8
		wantTag          uint16
		wantSegments     []netip.Addr
	}{
		{
			name:             "single segment",
			wire:             "3a02040100001234" + "20010db8aaaabbbbccccddddeeeeffff",
			wantNextHeader:   58,
			wantHdrExtLen:    2,
			wantSegmentsLeft: 1,
			wantLastEntry:    0,
			wantTag:          0x1234,
			wantSegments:     []netip.Addr{netip.MustParseAddr("2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff")},
		},
		{
			name:             "two segments",
			wire:             "8f04040101011234" + "20010db8000200000000000000000001" + "20010db8000100000000000000000001",
			wantNextHeader:   143,
			wantHdrExtLen:    4,
			wantSegmentsLeft: 1,
			wantLastEntry:    1,
			wantFlags:        0x01,
			wantTag:          0x1234,
			wantSegments: []netip.Addr{
				netip.MustParseAddr("2001:db8:2::1"),
				netip.MustParseAddr("2001:db8:1::1"),
			},
		},
		{
			// Flags is non-zero and differs from Last Entry, so a decoder that
			// reads Flags from the wrong octet cannot match both fields.
			name:             "single segment with Flags set",
			wire:             "3a02040100011234" + "20010db8aaaabbbbccccddddeeeeffff",
			wantNextHeader:   58,
			wantHdrExtLen:    2,
			wantSegmentsLeft: 1,
			wantLastEntry:    0,
			wantFlags:        0x01,
			wantTag:          0x1234,
			wantSegments:     []netip.Addr{netip.MustParseAddr("2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff")},
		},
		{
			// Last Entry, not Hdr Ext Len, determines the number of segments;
			// the remaining octets are TLV space and must not be decoded as
			// segments.
			name:             "single segment followed by TLV space",
			wire:             "3a04040000000000" + "20010db8000000000000000000000001" + "00000000000000000000000000000000",
			wantNextHeader:   58,
			wantHdrExtLen:    4,
			wantSegmentsLeft: 0,
			wantLastEntry:    0,
			wantSegments:     []netip.Addr{netip.MustParseAddr("2001:db8::1")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			layer := &Srv6Layer{}
			if err := layer.DecodeFromBytes(mustDecodeHex(t, tt.wire), gopacket.NilDecodeFeedback); err != nil {
				t.Fatalf("DecodeFromBytes: %v", err)
			}
			if layer.NextHeader != tt.wantNextHeader {
				t.Errorf("NextHeader = %d, want %d", layer.NextHeader, tt.wantNextHeader)
			}
			if layer.HdrExtLen != tt.wantHdrExtLen {
				t.Errorf("HdrExtLen = %d, want %d", layer.HdrExtLen, tt.wantHdrExtLen)
			}
			if layer.RoutingType != 4 {
				t.Errorf("RoutingType = %d, want 4", layer.RoutingType)
			}
			if layer.SegmentsLeft != tt.wantSegmentsLeft {
				t.Errorf("SegmentsLeft = %d, want %d", layer.SegmentsLeft, tt.wantSegmentsLeft)
			}
			if layer.LastEntry != tt.wantLastEntry {
				t.Errorf("LastEntry = %d, want %d", layer.LastEntry, tt.wantLastEntry)
			}
			if layer.Flags != tt.wantFlags {
				t.Errorf("Flags = 0x%02X, want 0x%02X", layer.Flags, tt.wantFlags)
			}
			if layer.Tag != tt.wantTag {
				t.Errorf("Tag = 0x%04X, want 0x%04X", layer.Tag, tt.wantTag)
			}
			if !slices.Equal(layer.Segments, tt.wantSegments) {
				t.Errorf("Segments = %v, want %v", layer.Segments, tt.wantSegments)
			}
			if got := layer.NextLayerType(); got != gopacket.LayerTypePayload {
				t.Errorf("NextLayerType = %v, want %v", got, gopacket.LayerTypePayload)
			}
		})
	}
}

// TestSrv6LayerRoundTrip requires serialization after decoding to reproduce the
// original wire bytes and field values.
func TestSrv6LayerRoundTrip(t *testing.T) {
	tests := []struct {
		name  string
		layer Srv6Layer
	}{
		{
			name: "single segment",
			layer: Srv6Layer{
				NextHeader:   58,
				HdrExtLen:    2,
				RoutingType:  4,
				SegmentsLeft: 1,
				LastEntry:    0,
				Tag:          0x1234,
				Segments:     []netip.Addr{netip.MustParseAddr("2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff")},
			},
		},
		{
			name: "two segments",
			layer: Srv6Layer{
				NextHeader:   143,
				HdrExtLen:    4,
				RoutingType:  4,
				SegmentsLeft: 1,
				LastEntry:    1,
				Flags:        0x01,
				Tag:          0x1234,
				Segments: []netip.Addr{
					netip.MustParseAddr("2001:db8:2::1"),
					netip.MustParseAddr("2001:db8:1::1"),
				},
			},
		},
	}

	opts := gopacket.SerializeOptions{FixLengths: true}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wire := serializeSrv6Layer(t, &tt.layer, opts)

			decoded := &Srv6Layer{}
			if err := decoded.DecodeFromBytes(wire, gopacket.NilDecodeFeedback); err != nil {
				t.Fatalf("DecodeFromBytes: %v", err)
			}
			if decoded.NextHeader != tt.layer.NextHeader || decoded.HdrExtLen != tt.layer.HdrExtLen ||
				decoded.RoutingType != tt.layer.RoutingType || decoded.SegmentsLeft != tt.layer.SegmentsLeft ||
				decoded.LastEntry != tt.layer.LastEntry || decoded.Flags != tt.layer.Flags ||
				decoded.Tag != tt.layer.Tag {
				t.Errorf("decoded header = %+v, want %+v", decoded, &tt.layer)
			}
			if !slices.Equal(decoded.Segments, tt.layer.Segments) {
				t.Errorf("Segments = %v, want %v", decoded.Segments, tt.layer.Segments)
			}

			if reencoded := serializeSrv6Layer(t, decoded, opts); !bytes.Equal(reencoded, wire) {
				t.Errorf("re-encoded wire = %x, want %x", reencoded, wire)
			}
		})
	}
}

// TestSrv6LayerDecodeErrors covers malformed inputs shorter than the 8-octet
// fixed part, which the decoder must reject with an error.
func TestSrv6LayerDecodeErrors(t *testing.T) {
	tests := []struct {
		name string
		wire string
	}{
		{
			name: "empty input",
			wire: "",
		},
		{
			name: "shorter than the fixed part",
			wire: "3a020401000000",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			layer := &Srv6Layer{}
			if err := layer.DecodeFromBytes(mustDecodeHex(t, tt.wire), gopacket.NilDecodeFeedback); err == nil {
				t.Fatalf("DecodeFromBytes(%s) returned nil error", tt.wire)
			}
		})
	}
}

// recordingDecodeFeedback records whether the decoder reported truncation.
type recordingDecodeFeedback struct {
	truncated bool
}

func (f *recordingDecodeFeedback) SetTruncated() { f.truncated = true }

// decodeSrv6WithoutPanic runs DecodeFromBytes and turns a panic into a test
// failure so a bounds bug is reported instead of aborting the test binary.
func decodeSrv6WithoutPanic(t *testing.T, data []byte, df gopacket.DecodeFeedback) (layer *Srv6Layer, err error) {
	t.Helper()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("DecodeFromBytes panicked on %x: %v", data, r)
		}
	}()
	layer = &Srv6Layer{}
	err = layer.DecodeFromBytes(data, df)
	return layer, err
}

// TestSrv6LayerDecodeSegmentListBounds checks that the decoder rejects an SRH
// whose data ends before the segment list named by Last Entry, and that it
// decodes exactly Last Entry+1 segments when the data is long enough.
func TestSrv6LayerDecodeSegmentListBounds(t *testing.T) {
	// srh builds an 8-octet fixed part followed by count 16-octet segments.
	srh := func(lastEntry uint8, count int) []byte {
		out := make([]byte, 8, 8+16*count)
		out[0] = 0x3a             // Next Header
		out[1] = uint8(count * 2) // Hdr Ext Len in 8-octet units minus the fixed part
		out[2] = 4                // Routing Type
		out[4] = lastEntry
		for j := 0; j < count; j++ {
			seg := make([]byte, 16)
			seg[0], seg[1], seg[2], seg[3] = 0x20, 0x01, 0x0d, 0xb8
			binary.BigEndian.PutUint32(seg[12:], uint32(j+1))
			out = append(out, seg...)
		}
		return out
	}

	tests := []struct {
		name         string
		wire         []byte
		wantErr      bool
		wantSegments int
	}{
		{
			name:    "fixed part only, last entry zero",
			wire:    mustDecodeHex(t, "3a00040000000000"),
			wantErr: true,
		},
		{
			name:    "fixed part only with hdr ext len, last entry zero",
			wire:    mustDecodeHex(t, "3a02040100000000"),
			wantErr: true,
		},
		{
			name:         "last entry 0 with one segment",
			wire:         srh(0, 1),
			wantSegments: 1,
		},
		{
			name:    "last entry 1 with one segment",
			wire:    srh(1, 1),
			wantErr: true,
		},
		{
			name:         "last entry 1 with two segments",
			wire:         srh(1, 2),
			wantSegments: 2,
		},
		{
			name:    "last entry 255 with 255 segments",
			wire:    srh(255, 255),
			wantErr: true,
		},
		{
			name:         "last entry 255 with 256 segments",
			wire:         srh(255, 256),
			wantSegments: 256,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			df := &recordingDecodeFeedback{}
			layer, err := decodeSrv6WithoutPanic(t, tt.wire, df)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("DecodeFromBytes returned nil error")
				}
				if !df.truncated {
					t.Errorf("decoder did not call SetTruncated")
				}
				return
			}
			if err != nil {
				t.Fatalf("DecodeFromBytes: %v", err)
			}
			if got := len(layer.Segments); got != tt.wantSegments {
				t.Errorf("len(Segments) = %d, want %d", got, tt.wantSegments)
			}
		})
	}
}

// TestSrv6LayerRegisteredDecoder exercises the layer through the gopacket
// decoder registered for Srv6LayerType.
func TestSrv6LayerRegisteredDecoder(t *testing.T) {
	wire := mustDecodeHex(t, "3a02040100001234"+"20010db8aaaabbbbccccddddeeeeffff")

	p := gopacket.NewPacket(wire, Srv6LayerType, gopacket.Default)
	if errLayer := p.ErrorLayer(); errLayer != nil {
		t.Fatalf("packet decode error: %v", errLayer.Error())
	}
	layer, ok := p.Layer(Srv6LayerType).(*Srv6Layer)
	if !ok {
		t.Fatalf("layer %v not found in packet", Srv6LayerType)
	}
	if layer.SegmentsLeft != 1 || layer.LastEntry != 0 || layer.Tag != 0x1234 {
		t.Errorf("decoded SegmentsLeft/LastEntry/Tag = %d/%d/0x%04X, want 1/0/0x1234",
			layer.SegmentsLeft, layer.LastEntry, layer.Tag)
	}
	if !slices.Equal(layer.Segments, []netip.Addr{netip.MustParseAddr("2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff")}) {
		t.Errorf("Segments = %v", layer.Segments)
	}
}
