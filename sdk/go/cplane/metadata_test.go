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
