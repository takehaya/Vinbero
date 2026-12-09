package packet

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// mustDecodeHex converts a hex string to bytes, failing the test on invalid input.
func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("invalid hex %q: %v", s, err)
	}
	return b
}

// serializeGTPULayer serializes a GTP-U header followed by an optional payload.
func serializeGTPULayer(t *testing.T, layer *GTPULayer, payload []byte, opts gopacket.SerializeOptions) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	toSerialize := []gopacket.SerializableLayer{layer}
	if len(payload) > 0 {
		toSerialize = append(toSerialize, gopacket.Payload(payload))
	}
	if err := gopacket.SerializeLayers(buf, opts, toSerialize...); err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return buf.Bytes()
}

// TestGTPULayerSerialize pins the wire format of the GTP-U header:
// the mandatory 8 octets, the 4-octet optional header selected by the E flag,
// and the PDU Session Container extension header (3GPP TS 29.281, TS 38.415).
func TestGTPULayerSerialize(t *testing.T) {
	tests := []struct {
		name    string
		layer   GTPULayer
		payload []byte
		want    string
	}{
		{
			name:  "mandatory header only",
			layer: GTPULayer{TEID: 0x01020304},
			want:  "30ff000001020304",
		},
		{
			name:    "mandatory header and payload",
			layer:   GTPULayer{TEID: 0x01020304},
			payload: []byte{0xde, 0xad, 0xbe, 0xef},
			want:    "30ff000401020304deadbeef",
		},
		{
			// E flag set; optional header next-extension-type 0x85 selects the
			// PDU Session Container, whose QFI sits in the low 6 bits.
			name:    "PDU session container with QFI",
			layer:   GTPULayer{TEID: 0x01020304, QFI: 9},
			payload: []byte{0xde, 0xad, 0xbe, 0xef},
			want:    "34ff000c010203040000008501000900deadbeef",
		},
		{
			// RQI is bit 6 of the QFI octet (0x09 | 0x40).
			name:  "PDU session container with QFI and RQI",
			layer: GTPULayer{TEID: 0x01020304, QFI: 9, RQI: 1},
			want:  "34ff0008010203040000008501004900",
		},
		{
			// RQI alone selects the PDU Session Container even when QFI is 0.
			name:  "PDU session container with RQI and QFI zero",
			layer: GTPULayer{TEID: 0x01020304, QFI: 0, RQI: 1},
			want:  "34ff0008010203040000008501004000",
		},
		{
			// QFI is a 6-bit field; 63 must be written as 0x3f without truncation.
			name:  "PDU session container with QFI 63",
			layer: GTPULayer{TEID: 0x01020304, QFI: 63},
			want:  "34ff0008010203040000008501003f00",
		},
	}

	for _, tt := range tests {
		// SerializeTo always writes the computed Message Length, so FixLengths
		// must not change the bytes.
		for _, fixLengths := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/fix_lengths=%t", tt.name, fixLengths), func(t *testing.T) {
				got := serializeGTPULayer(t, &tt.layer, tt.payload, gopacket.SerializeOptions{FixLengths: fixLengths})
				if gotHex := hex.EncodeToString(got); gotHex != tt.want {
					t.Errorf("wire = %s, want %s", gotHex, tt.want)
				}
			})
		}
	}
}

// TestGTPULayerDecode checks the fields and header/payload boundary of a
// decoded GTP-U header against spec-shaped wire bytes.
func TestGTPULayerDecode(t *testing.T) {
	tests := []struct {
		name        string
		wire        string
		wantTEID    uint32
		wantQFI     uint8
		wantRQI     uint8
		wantHeader  string
		wantPayload string
	}{
		{
			name:       "mandatory header only",
			wire:       "30ff000001020304",
			wantTEID:   0x01020304,
			wantHeader: "30ff000001020304",
		},
		{
			// Flag 0x32 sets S, so the optional header follows the TEID and is
			// counted in the Message Length (0x0008 = 4 optional + 4 payload).
			name:        "sequence number flag adds the optional header",
			wire:        "32ff00080102030412340000deadbeef",
			wantTEID:    0x01020304,
			wantHeader:  "32ff00080102030412340000",
			wantPayload: "deadbeef",
		},
		{
			name:        "PDU session container with QFI",
			wire:        "34ff000c010203040000008501000900deadbeef",
			wantTEID:    0x01020304,
			wantQFI:     9,
			wantHeader:  "34ff000c010203040000008501000900",
			wantPayload: "deadbeef",
		},
		{
			name:       "PDU session container with QFI and RQI",
			wire:       "34ff0008010203040000008501004900",
			wantTEID:   0x01020304,
			wantQFI:    9,
			wantRQI:    1,
			wantHeader: "34ff0008010203040000008501004900",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			layer := &GTPULayer{}
			if err := layer.DecodeFromBytes(mustDecodeHex(t, tt.wire), gopacket.NilDecodeFeedback); err != nil {
				t.Fatalf("DecodeFromBytes: %v", err)
			}
			if layer.TEID != tt.wantTEID {
				t.Errorf("TEID = 0x%08X, want 0x%08X", layer.TEID, tt.wantTEID)
			}
			if layer.QFI != tt.wantQFI {
				t.Errorf("QFI = %d, want %d", layer.QFI, tt.wantQFI)
			}
			if layer.RQI != tt.wantRQI {
				t.Errorf("RQI = %d, want %d", layer.RQI, tt.wantRQI)
			}
			if got := hex.EncodeToString(layer.Contents); got != tt.wantHeader {
				t.Errorf("Contents = %s, want %s", got, tt.wantHeader)
			}
			if got := hex.EncodeToString(layer.Payload); got != tt.wantPayload {
				t.Errorf("Payload = %s, want %s", got, tt.wantPayload)
			}
			if got := layer.NextLayerType(); got != gopacket.LayerTypePayload {
				t.Errorf("NextLayerType = %v, want %v", got, gopacket.LayerTypePayload)
			}
		})
	}
}

// TestGTPULayerRoundTrip requires serialization after decoding to reproduce the
// original wire bytes and field values.
func TestGTPULayerRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		layer   GTPULayer
		payload []byte
	}{
		{
			name:  "mandatory header only",
			layer: GTPULayer{TEID: 0x11223344},
		},
		{
			name:    "mandatory header and payload",
			layer:   GTPULayer{TEID: 0x11223344},
			payload: []byte("inner"),
		},
		{
			name:    "PDU session container with QFI",
			layer:   GTPULayer{TEID: 0x11223344, QFI: 9},
			payload: []byte("inner"),
		},
		{
			name:    "PDU session container with QFI and RQI",
			layer:   GTPULayer{TEID: 0x11223344, QFI: 9, RQI: 1},
			payload: []byte("inner"),
		},
	}

	opts := gopacket.SerializeOptions{FixLengths: true}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wire := serializeGTPULayer(t, &tt.layer, tt.payload, opts)

			decoded := &GTPULayer{}
			if err := decoded.DecodeFromBytes(wire, gopacket.NilDecodeFeedback); err != nil {
				t.Fatalf("DecodeFromBytes: %v", err)
			}
			if decoded.TEID != tt.layer.TEID {
				t.Errorf("TEID = 0x%08X, want 0x%08X", decoded.TEID, tt.layer.TEID)
			}
			if decoded.QFI != tt.layer.QFI {
				t.Errorf("QFI = %d, want %d", decoded.QFI, tt.layer.QFI)
			}
			if decoded.RQI != tt.layer.RQI {
				t.Errorf("RQI = %d, want %d", decoded.RQI, tt.layer.RQI)
			}
			if !bytes.Equal(decoded.Payload, tt.payload) {
				t.Errorf("Payload = %x, want %x", decoded.Payload, tt.payload)
			}

			if reencoded := serializeGTPULayer(t, decoded, decoded.Payload, opts); !bytes.Equal(reencoded, wire) {
				t.Errorf("re-encoded wire = %x, want %x", reencoded, wire)
			}
		})
	}
}

// TestGTPULayerDecodeErrors covers malformed inputs that the decoder must reject
// with an error instead of panicking or silently accepting them.
func TestGTPULayerDecodeErrors(t *testing.T) {
	tests := []struct {
		name string
		wire string
	}{
		{
			name: "shorter than the mandatory header",
			wire: "30ff0000010203",
		},
		{
			name: "optional header truncated",
			wire: "34ff000401020304",
		},
		{
			// An 8- to 11-octet input with any of E, S or PN set cannot hold
			// the 4-octet optional header and must be rejected without panicking.
			name: "optional header truncated at 8 bytes with E flag",
			wire: "34ff000001020304",
		},
		{
			name: "optional header truncated at 9 bytes with S flag",
			wire: "32ff00000102030400",
		},
		{
			name: "optional header truncated at 10 bytes with PN flag",
			wire: "31ff0000010203040000",
		},
		{
			name: "optional header truncated at 11 bytes with E, S and PN flags",
			wire: "37ff000001020304000000",
		},
		{
			name: "extension header length zero",
			wire: "34ff0008010203040000008500000000",
		},
		{
			name: "extension header longer than the data",
			wire: "34ff0008010203040000008502000000",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			layer := &GTPULayer{}
			if err := layer.DecodeFromBytes(mustDecodeHex(t, tt.wire), gopacket.NilDecodeFeedback); err == nil {
				t.Fatalf("DecodeFromBytes(%s) returned nil error", tt.wire)
			}
		})
	}
}

// TestGTPULayerAgreesWithGopacket decodes the same wire bytes with this layer
// and with gopacket's GTPv1U, and requires the fields both expose to agree.
func TestGTPULayerAgreesWithGopacket(t *testing.T) {
	tests := []struct {
		name string
		wire string
	}{
		{
			name: "mandatory header only",
			wire: "30ff000001020304",
		},
		{
			name: "sequence number flag adds the optional header",
			wire: "32ff00080102030412340000deadbeef",
		},
		{
			name: "PDU session container with QFI",
			wire: "34ff000c010203040000008501000900deadbeef",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wire := mustDecodeHex(t, tt.wire)

			ours := &GTPULayer{}
			if err := ours.DecodeFromBytes(wire, gopacket.NilDecodeFeedback); err != nil {
				t.Fatalf("GTPULayer.DecodeFromBytes: %v", err)
			}
			theirs := &layers.GTPv1U{}
			if err := theirs.DecodeFromBytes(wire, gopacket.NilDecodeFeedback); err != nil {
				t.Fatalf("GTPv1U.DecodeFromBytes: %v", err)
			}

			if ours.TEID != theirs.TEID {
				t.Errorf("TEID = 0x%08X, gopacket = 0x%08X", ours.TEID, theirs.TEID)
			}
			if !bytes.Equal(ours.Contents, theirs.Contents) {
				t.Errorf("Contents = %x, gopacket = %x", ours.Contents, theirs.Contents)
			}
			if !bytes.Equal(ours.Payload, theirs.Payload) {
				t.Errorf("Payload = %x, gopacket = %x", ours.Payload, theirs.Payload)
			}
		})
	}
}

// TestGTPULayerRegisteredDecoder exercises the layer through the gopacket
// decoder registered for GTPULayerType.
func TestGTPULayerRegisteredDecoder(t *testing.T) {
	wire := mustDecodeHex(t, "34ff000c010203040000008501000900deadbeef")

	p := gopacket.NewPacket(wire, GTPULayerType, gopacket.Default)
	if errLayer := p.ErrorLayer(); errLayer != nil {
		t.Fatalf("packet decode error: %v", errLayer.Error())
	}
	layer, ok := p.Layer(GTPULayerType).(*GTPULayer)
	if !ok {
		t.Fatalf("layer %v not found in packet", GTPULayerType)
	}
	if layer.TEID != 0x01020304 || layer.QFI != 9 || layer.RQI != 0 {
		t.Errorf("decoded TEID/QFI/RQI = 0x%08X/%d/%d, want 0x01020304/9/0", layer.TEID, layer.QFI, layer.RQI)
	}
}
