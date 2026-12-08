package cplane_test

import (
	"errors"
	"reflect"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/proto"
)

func TestParseLargeCommunity(t *testing.T) {
	lc, err := cplane.ParseLargeCommunity("65000:100:200")
	if err != nil {
		t.Fatalf("ParseLargeCommunity: %v", err)
	}
	want := cplane.LargeCommunity{GlobalAdmin: 65000, LocalData1: 100, LocalData2: 200}
	if lc != want || lc.String() != "65000:100:200" {
		t.Fatalf("got %+v (%q), want %+v", lc, lc.String(), want)
	}
	for _, bad := range []string{"", "65000:1", "65000:1:2:3", "4294967296:1:2", "abc:1:2"} {
		if _, err := cplane.ParseLargeCommunity(bad); err == nil {
			t.Errorf("ParseLargeCommunity(%q) succeeded, want error", bad)
		}
	}
}

func TestScopedBGPMetadataFeatureGateAndCodec(t *testing.T) {
	t.Run("refuses metadata without FeatureScopedBGPMetadata", func(t *testing.T) {
		rec := &recordingHost{}
		client := &cplane.Client{Host: featureRecordingHost{
			recordingHost: rec,
			features:      cplane.FeatureLocalSIDArgument,
		}}
		err := client.ApplyAdvertise([]cplane.AdvertisedRoute{{
			Family: "vpnv4", VRF: "vpn-a", Prefix: "10.0.0.0/24",
			SRv6SID: "fd00:1:1:1::", NextHop: "2001:db8::1",
			PrefixSIDSubSubTLVs: []cplane.PrefixSIDSubSubTLV{{Type: 252, Value: []byte{0xde, 0xad}}},
		}})
		if !errors.Is(err, cplane.ErrNoScopedBGPMetadata) {
			t.Fatalf("err = %v, want ErrNoScopedBGPMetadata", err)
		}
		if rec.begins != 0 {
			t.Fatalf("Begin called %d times, want 0", rec.begins)
		}

		err = client.ApplyAdvertise([]cplane.AdvertisedRoute{{
			Family: "ipv6_unicast", Prefix: "fd00:1::/48", NextHop: "2001:db8::1",
			LargeCommunities: []cplane.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 2}},
		}})
		if !errors.Is(err, cplane.ErrNoScopedBGPMetadata) {
			t.Fatalf("large community err = %v, want ErrNoScopedBGPMetadata", err)
		}
	})

	t.Run("encodes metadata matching PluginApplyChunk protobuf", func(t *testing.T) {
		rec := &recordingHost{}
		client := &cplane.Client{Host: featureRecordingHost{
			recordingHost: rec,
			features:      cplane.FeatureScopedBGPMetadata,
		}}
		if err := client.ApplyAdvertise([]cplane.AdvertisedRoute{{
			Family: "vpnv4", VRF: "vpn-a", Prefix: "10.0.0.0/24",
			SRv6SID: "fd00:1:1:1::", EndpointBehavior: 0x8001, NextHop: "2001:db8::1",
			PrefixSIDSubSubTLVs: []cplane.PrefixSIDSubSubTLV{{Type: 252, Value: []byte{0xde, 0xad, 0xbe, 0xef}}},
			LargeCommunities:    []cplane.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 100, LocalData2: 200}},
		}}); err != nil {
			t.Fatalf("ApplyAdvertise: %v", err)
		}
		var chunk v1.PluginApplyChunk
		if err := proto.Unmarshal(rec.chunks[0], &chunk); err != nil {
			t.Fatal(err)
		}
		want := &v1.PluginApplyChunk{AdvertisedRoutes: []*v1.PluginAdvertisedRoute{{
			Family: "vpnv4", Vrf: "vpn-a", Prefix: "10.0.0.0/24",
			Srv6Sid: "fd00:1:1:1::", EndpointBehavior: 0x8001, NextHop: "2001:db8::1",
			PrefixSidSubSubTlvs: []*v1.PluginPrefixSidSubSubTlv{{Type: 252, Value: []byte{0xde, 0xad, 0xbe, 0xef}}},
			LargeCommunities:    []*v1.PluginLargeCommunity{{GlobalAdmin: 65000, LocalData1: 100, LocalData2: 200}},
		}}}
		if !proto.Equal(&chunk, want) {
			t.Fatalf("chunk = %v, want %v", &chunk, want)
		}
	})

	t.Run("decodes metadata on Route and Grants", func(t *testing.T) {
		batch := &v1.PluginEventBatch{Events: []*v1.PluginEvent{{
			Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE,
			Route: &v1.PluginRoute{
				Family: "vpnv4", Prefix: "10.0.0.0/24", Srv6Sid: "fd00:1:1:1::",
				PrefixSidSubSubTlvs: []*v1.PluginPrefixSidSubSubTlv{{Type: 252, Value: []byte{0xca, 0xfe}}},
				LargeCommunities:    []*v1.PluginLargeCommunity{{GlobalAdmin: 65000, LocalData1: 7, LocalData2: 8}},
			},
		}}}
		raw, err := proto.Marshal(batch)
		if err != nil {
			t.Fatal(err)
		}
		events, err := cplane.DecodeEvents(raw)
		if err != nil {
			t.Fatal(err)
		}
		clear(raw)
		wantSubs := []cplane.PrefixSIDSubSubTLV{{Type: 252, Value: []byte{0xca, 0xfe}}}
		wantLCs := []cplane.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 7, LocalData2: 8}}
		if !reflect.DeepEqual(events[0].Route.PrefixSIDSubSubTLVs, wantSubs) {
			t.Fatalf("subs = %+v, want %+v", events[0].Route.PrefixSIDSubSubTLVs, wantSubs)
		}
		if !reflect.DeepEqual(events[0].Route.LargeCommunities, wantLCs) {
			t.Fatalf("lcs = %+v, want %+v", events[0].Route.LargeCommunities, wantLCs)
		}

		gBytes, err := proto.Marshal(&v1.PluginGrants{
			Version:              1,
			PrefixSidSubSubTlvs:  []uint32{252, 254},
			LargeCommunityAdmins: []uint32{65000, 4200000001},
		})
		if err != nil {
			t.Fatal(err)
		}
		g, err := cplane.DecodeGrants(gBytes)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(g.PrefixSIDSubSubTLVs, []uint32{252, 254}) {
			t.Fatalf("grants PrefixSIDSubSubTLVs = %v", g.PrefixSIDSubSubTLVs)
		}
		if !reflect.DeepEqual(g.LargeCommunityAdmins, []uint32{65000, 4200000001}) {
			t.Fatalf("grants LargeCommunityAdmins = %v", g.LargeCommunityAdmins)
		}
	})
}

func buildRawPrefixSIDAttr(subSubTLVs ...[]byte) []byte {
	var ss []byte
	for _, s := range subSubTLVs {
		ss = append(ss, s...)
	}
	// SRv6 Information Sub-TLV (type=1): 21-byte fixed body + subSubTLVs
	infoLen := 21 + len(ss)
	info := make([]byte, 3+infoLen)
	info[0] = 1
	info[1] = byte(infoLen >> 8)
	info[2] = byte(infoLen)
	copy(info[3+21:], ss)
	// SRv6 L3 Service TLV (type=5): 1 reserved byte + info
	svcLen := 1 + len(info)
	svc := make([]byte, 3+svcLen)
	svc[0] = 5
	svc[1] = byte(svcLen >> 8)
	svc[2] = byte(svcLen)
	copy(svc[4:], info)
	// Path Attribute PREFIX_SID (flags=0xc0, code=40, 1-byte len)
	attr := make([]byte, 3+len(svc))
	attr[0] = 0xc0
	attr[1] = 40
	attr[2] = byte(len(svc))
	copy(attr[3:], svc)
	return attr
}

func TestApplyCompositionScopedBGPMetadataFeatureGate(t *testing.T) {
	// Standard SID Structure Sub-Sub-TLV (type=1, len=6)
	sidStructSubSub := []byte{1, 0, 6, 32, 16, 16, 32, 0, 0}
	// Custom Sub-Sub-TLV (type=252, len=2, val=0xde 0xad)
	customSubSub := []byte{252, 0, 2, 0xde, 0xad}
	// RFC 8092 LARGE_COMMUNITIES attribute (flags=0xc0, code=32, len=12)
	largeCommAttr := []byte{0xc0, 32, 12, 0, 0, 0xfd, 0xe8, 0, 0, 0, 1, 0, 0, 0, 2}

	t.Run("refuses raw Large Communities without FeatureScopedBGPMetadata", func(t *testing.T) {
		rec := &recordingHost{}
		client := &cplane.Client{Host: featureRecordingHost{
			recordingHost: rec,
			features:      cplane.FeatureBGPPath | cplane.FeatureInputContexts,
		}}
		err := client.ApplyComposition(cplane.Composition{
			Revision: 1,
			Advertisements: []cplane.RawAdvertisement{{
				Context: "ctx", VRF: "vpn-a",
				Path: &cplane.BGPPath{Codec: cplane.BGPPathCodec, AFI: 1, SAFI: 128, Attributes: [][]byte{largeCommAttr}},
			}},
		})
		if !errors.Is(err, cplane.ErrNoScopedBGPMetadata) {
			t.Fatalf("err = %v, want ErrNoScopedBGPMetadata", err)
		}
		if rec.begins != 0 {
			t.Fatalf("Begin called %d times, want 0", rec.begins)
		}
	})

	t.Run("refuses raw custom Prefix-SID Sub-Sub-TLV without FeatureScopedBGPMetadata", func(t *testing.T) {
		rec := &recordingHost{}
		client := &cplane.Client{Host: featureRecordingHost{
			recordingHost: rec,
			features:      cplane.FeatureBGPPath | cplane.FeatureInputContexts,
		}}
		err := client.ApplyComposition(cplane.Composition{
			Revision: 1,
			Advertisements: []cplane.RawAdvertisement{{
				Context: "ctx", VRF: "vpn-a",
				Path: &cplane.BGPPath{Codec: cplane.BGPPathCodec, AFI: 1, SAFI: 128, Attributes: [][]byte{buildRawPrefixSIDAttr(sidStructSubSub, customSubSub)}},
			}},
		})
		if !errors.Is(err, cplane.ErrNoScopedBGPMetadata) {
			t.Fatalf("err = %v, want ErrNoScopedBGPMetadata", err)
		}
		if rec.begins != 0 {
			t.Fatalf("Begin called %d times, want 0", rec.begins)
		}
	})

	t.Run("allows standard SID Structure only without FeatureScopedBGPMetadata", func(t *testing.T) {
		rec := &recordingHost{}
		client := &cplane.Client{Host: featureRecordingHost{
			recordingHost: rec,
			features:      cplane.FeatureBGPPath | cplane.FeatureInputContexts,
		}}
		if err := client.ApplyComposition(cplane.Composition{
			Revision: 1,
			Advertisements: []cplane.RawAdvertisement{{
				Context: "ctx", VRF: "vpn-a",
				Path: &cplane.BGPPath{Codec: cplane.BGPPathCodec, AFI: 1, SAFI: 128, Attributes: [][]byte{buildRawPrefixSIDAttr(sidStructSubSub)}},
			}},
		}); err != nil {
			t.Fatalf("ApplyComposition with SID Structure only: %v", err)
		}
		if rec.begins != 1 {
			t.Fatalf("Begin called %d times, want 1", rec.begins)
		}
	})

	t.Run("allows raw metadata when FeatureScopedBGPMetadata is reported", func(t *testing.T) {
		rec := &recordingHost{}
		client := &cplane.Client{Host: featureRecordingHost{
			recordingHost: rec,
			features:      cplane.FeatureBGPPath | cplane.FeatureInputContexts | cplane.FeatureScopedBGPMetadata,
		}}
		if err := client.ApplyComposition(cplane.Composition{
			Revision: 1,
			Advertisements: []cplane.RawAdvertisement{{
				Context: "ctx", VRF: "vpn-a",
				Path: &cplane.BGPPath{Codec: cplane.BGPPathCodec, AFI: 1, SAFI: 128, Attributes: [][]byte{buildRawPrefixSIDAttr(customSubSub), largeCommAttr}},
			}},
		}); err != nil {
			t.Fatalf("ApplyComposition with FeatureScopedBGPMetadata: %v", err)
		}
		if rec.begins != 1 {
			t.Fatalf("Begin called %d times, want 1", rec.begins)
		}
	})
}
