package cplane_test

import (
	"errors"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/proto"
)

func TestCompositionForwardsUplinksEVPNAndAdvertisements(t *testing.T) {
	set := cplane.Composition{
		Revision: 12345,
		Headends: []cplane.ForwardingHeadend{{Context: "l3", Entry: cplane.HeadendEntry{TriggerPrefix: "10.0.0.0/24", Segments: []string{"fd00::1"}}}},
		Uplinks: []cplane.MUPUplink{
			{Context: "mup", Endpoint: "192.0.2.1", TEID: 0xffffffff, TEIDBits: 32, Segments: []string{"fd00::2", "fd00::3"}, SrcAddr: "fd00::4"},
			{Context: "mup2", Endpoint: "192.0.2.2", TEID: 7, TEIDBits: 24, SrcAddr: "fd00::5"},
		},
		EVPN: []cplane.EVPNForward{
			{Context: "l2", MAC: "02:00:00:00:00:01", Segments: []string{"fd00::6"}, SrcAddr: "fd00::7", RemoteSrc: "fd00::8", Flood: true},
			{Context: "l2b", MAC: "02:00:00:00:00:02", SrcAddr: "fd00::9"},
		},
		Advertisements: []cplane.RawAdvertisement{{
			Context: "adv", VRF: "vpn-a",
			Path: &cplane.BGPPath{
				Codec: cplane.BGPPathCodec, AFI: 1, SAFI: 128,
				NLRI:       []byte{0x18, 0x0a, 0x00, 0x00},
				Attributes: [][]byte{{0x40, 0x01, 0x01, 0x00}},
			},
		}},
	}
	rec := &recordingHost{}
	client := &cplane.Client{Host: featureRecordingHost{rec, cplane.FeatureHeadendVRF}, MaxChunkBytes: 96}
	if err := client.ApplyComposition(set); err != nil {
		t.Fatal(err)
	}
	if rec.commits != 1 || rec.aborts != 0 || len(rec.chunks) < 2 {
		t.Fatalf("transaction: %+v", rec)
	}
	actual := &v1.PluginApplyChunk{}
	for _, chunk := range rec.chunks {
		if len(chunk) > client.MaxChunkBytes {
			t.Fatalf("chunk is %d bytes, limit %d", len(chunk), client.MaxChunkBytes)
		}
		decoded := &v1.PluginApplyChunk{}
		if err := proto.Unmarshal(chunk, decoded); err != nil {
			t.Fatal(err)
		}
		proto.Merge(actual, decoded)
	}
	want := &v1.PluginApplyChunk{
		DesiredRevision: 12345,
		ForwardingHeadends: []*v1.PluginForwardingHeadend{{
			Context: "l3",
			Entry:   &v1.PluginHeadendEntry{TriggerPrefix: "10.0.0.0/24", Segments: []string{"fd00::1"}},
		}},
		MupUplinks: []*v1.PluginMupUplink{
			{Context: "mup", Endpoint: "192.0.2.1", Teid: 0xffffffff, TeidBits: 32, Segments: []string{"fd00::2", "fd00::3"}, SrcAddr: "fd00::4"},
			{Context: "mup2", Endpoint: "192.0.2.2", Teid: 7, TeidBits: 24, SrcAddr: "fd00::5"},
		},
		EvpnForwards: []*v1.PluginEvpnForward{
			{Context: "l2", Mac: "02:00:00:00:00:01", Segments: []string{"fd00::6"}, SrcAddr: "fd00::7", RemoteSrc: "fd00::8", Flood: true},
			{Context: "l2b", Mac: "02:00:00:00:00:02", SrcAddr: "fd00::9"},
		},
		BgpAdvertisements: []*v1.PluginBgpAdvertisement{{
			Context: "adv", Vrf: "vpn-a",
			Path: &v1.PluginBGPPath{
				Codec: cplane.BGPPathCodec, Afi: 1, Safi: 128,
				Nlri:       []byte{0x18, 0x0a, 0x00, 0x00},
				Attributes: [][]byte{{0x40, 0x01, 0x01, 0x00}},
			},
		}},
	}
	if !proto.Equal(actual, want) {
		t.Fatalf("composition = %v, want %v", actual, want)
	}
}

func TestApplyCompositionRejectsIncompleteSets(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  cplane.Composition
		want string
	}{
		{"zero revision", cplane.Composition{Headends: []cplane.ForwardingHeadend{{Context: "c"}}}, "nonzero input revision required"},
		{"advertisement without a path", cplane.Composition{Revision: 1, Advertisements: []cplane.RawAdvertisement{{Context: "c"}}}, "missing advertised path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingHost{}
			err := (&cplane.Client{Host: rec}).ApplyComposition(tc.set)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if rec.begins != 0 || len(rec.chunks) != 0 {
				t.Fatalf("a refused set reached the host: %+v", rec)
			}
		})
	}
}

// rawAdvertisement pushes one raw attribute to a host that reports no
// optional features, so the only gate in play is the scoped-metadata one.
func applyRawAttributes(t *testing.T, features uint64, attrs ...[]byte) error {
	t.Helper()
	rec := &recordingHost{}
	client := &cplane.Client{Host: featureRecordingHost{rec, features}}
	err := client.ApplyComposition(cplane.Composition{
		Revision: 1,
		Advertisements: []cplane.RawAdvertisement{{
			Context: "adv", VRF: "vpn-a",
			Path: &cplane.BGPPath{Codec: cplane.BGPPathCodec, AFI: 1, SAFI: 128, Attributes: attrs},
		}},
	})
	if err != nil {
		return err
	}
	if rec.commits != 1 {
		t.Fatalf("set was not committed: %+v", rec)
	}
	return nil
}

func largeCommunityAttr(extendedLength bool) []byte {
	value := []byte{0, 0, 0xfd, 0xe8, 0, 0, 0, 1, 0, 0, 0, 2}
	if extendedLength {
		// Extended-length flag (0x10) plus a two-byte length.
		return append([]byte{0xd0, 32, 0, byte(len(value))}, value...)
	}
	return append([]byte{0xc0, 32, byte(len(value))}, value...)
}

func TestRawScopedMetadataIsDetectedInEitherLengthForm(t *testing.T) {
	for _, extended := range []bool{false, true} {
		attr := largeCommunityAttr(extended)
		if err := applyRawAttributes(t, 0, attr); !errors.Is(err, cplane.ErrNoScopedBGPMetadata) {
			t.Fatalf("extended=%v: err = %v, want ErrNoScopedBGPMetadata", extended, err)
		}
		if err := applyRawAttributes(t, cplane.FeatureScopedBGPMetadata, attr); err != nil {
			t.Fatalf("extended=%v with the feature: %v", extended, err)
		}
	}
}

// Attributes that carry no custom metadata, including ones too short or
// truncated to parse, must not be mistaken for scoped metadata.
func TestRawAttributesWithoutCustomMetadataPassTheGate(t *testing.T) {
	origin := []byte{0x40, 0x01, 0x01, 0x00}
	med := []byte{0x80, 0x04, 0x04, 0, 0, 0, 10}
	unknownCode := []byte{0xc0, 30, 0x01, 0x00}
	prefixSID := func(body []byte) []byte {
		return append([]byte{0xc0, 40, byte(len(body))}, body...)
	}
	// A service TLV whose declared TLV length runs past the attribute.
	truncatedTLV := prefixSID([]byte{5, 0, 100, 0})
	// A service TLV whose Sub-TLV length runs past the TLV value.
	truncatedSubTLV := prefixSID([]byte{5, 0, 6, 0, 1, 0, 100, 0, 0})
	for _, tc := range []struct {
		name  string
		attrs [][]byte
	}{
		{"single-byte attribute", [][]byte{{0xc0}}},
		{"extended flag without a length", [][]byte{{0xd0, 32}}},
		{"extended flag in a three-byte attribute", [][]byte{{0xd0, 32, 0}}},
		{"declared length beyond the buffer", [][]byte{{0xc0, 32, 10, 1, 2}}},
		{"attribute with an unrelated code", [][]byte{origin, med, unknownCode}},
		{"Prefix-SID with a truncated TLV", [][]byte{truncatedTLV}},
		{"Prefix-SID with a truncated Sub-TLV", [][]byte{truncatedSubTLV}},
		{"Prefix-SID without any TLV", [][]byte{prefixSID(nil)}},
		{"Prefix-SID with a body shorter than a TLV header", [][]byte{prefixSID([]byte{5, 0})}},
		{"Prefix-SID info Sub-TLV without Sub-Sub-TLVs", [][]byte{buildRawPrefixSIDAttr()}},
		{"Prefix-SID info Sub-TLV with a truncated Sub-Sub-TLV", [][]byte{buildRawPrefixSIDAttr([]byte{252, 0, 5, 0xde})}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := applyRawAttributes(t, 0, tc.attrs...); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
		})
	}
}

func TestCompositionRequestsMUPWithdrawals(t *testing.T) {
	rec := &recordingHost{}
	c := &cplane.Client{Host: rec}
	if err := c.ApplyComposition(cplane.Composition{Revision: 1, PruneMUPOnRefusal: true}); err != nil {
		t.Fatal(err)
	}
	m := &v1.PluginApplyChunk{}
	if err := proto.Unmarshal(rec.chunks[0], m); err != nil || !m.PruneMupOnRefusal {
		t.Fatalf("missing MUP withdrawal request: %v", err)
	}
}
