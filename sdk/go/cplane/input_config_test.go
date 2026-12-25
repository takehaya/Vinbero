package cplane_test

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

const inputFeatures = cplane.FeatureBGPPath | cplane.FeatureInputContexts

func TestDecodeInputConfigMatchesHostProtobuf(t *testing.T) {
	payload := []byte(`{"context":"l2"}`)
	data, err := proto.Marshal(&v1.PluginInputConfig{
		Version: 1,
		Payload: payload,
		Codec:   cplane.BGPPathCodec,
		Contexts: []*v1.PluginInputContext{
			{Name: "l2", Families: []string{"evpn"}},
			{Name: "v4", Families: []string{"vpnv4", "ipv4_unicast"}},
			{Name: "mobile", Families: []string{"mup_ipv4"}, MupOutput: &v1.PluginMupOutputScope{
				DelegateMupTypes: []uint32{3, 4},
				EndpointPrefixes: []string{"192.0.2.0/24", "2001:db8::/32"},
				TeidPrefixes:     []string{"0/0", "268435456/4"},
			}},
			{Name: "none", Families: []string{"mup_ipv4"}, MupOutput: &v1.PluginMupOutputScope{}},
		},
		MaxPaths:      1024,
		CallTimeoutMs: 2000,
	})
	if err != nil {
		t.Fatal(err)
	}
	// A field a newer host adds must not stop the guest.
	data = protowire.AppendTag(data, 100, protowire.BytesType)
	data = protowire.AppendString(data, "future")

	got, err := cplane.DecodeInputConfig(data, inputFeatures)
	if err != nil {
		t.Fatal(err)
	}
	clear(data)
	want := cplane.InputConfig{
		Version: 1,
		// Payload is copied out of the borrowed buffer.
		Payload: payload,
		Codec:   cplane.BGPPathCodec,
		Contexts: []cplane.InputContext{
			{Name: "l2", Families: []string{"evpn"}},
			{Name: "v4", Families: []string{"vpnv4", "ipv4_unicast"}},
			// Present, unlike the nil of a host that does not say.
			{Name: "mobile", Families: []string{"mup_ipv4"}, MUPOutput: &cplane.MUPOutputScope{
				DelegatedTypes: []uint32{3, 4},
				Endpoints:      []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")},
				TEIDs:          []cplane.TEIDPrefix{{Value: 0, Bits: 0}, {Value: 0x10000000, Bits: 4}},
			}},
			{Name: "none", Families: []string{"mup_ipv4"}, MUPOutput: &cplane.MUPOutputScope{}},
		},
		MaxPaths:      1024,
		CallTimeoutMs: 2000,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("config = %+v, want %+v", got, want)
	}
}

// The maximum path count is the input policy's stated bound; the boundary
// value is accepted and one above it is refused.
func TestDecodeInputConfigMaxPathsBoundary(t *testing.T) {
	encode := func(maxPaths uint32) []byte {
		data, err := proto.Marshal(&v1.PluginInputConfig{
			Version:  1,
			Codec:    cplane.BGPPathCodec,
			Contexts: []*v1.PluginInputContext{{Name: "c", Families: []string{"vpnv4"}}},
			MaxPaths: maxPaths,
		})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if got, err := cplane.DecodeInputConfig(encode(cplane.MaxInputPaths), inputFeatures); err != nil || got.MaxPaths != cplane.MaxInputPaths {
		t.Fatalf("max_paths at the limit = %d, %v", got.MaxPaths, err)
	}
	if _, err := cplane.DecodeInputConfig(encode(cplane.MaxInputPaths+1), inputFeatures); err == nil || !strings.Contains(err.Error(), "max_paths") {
		t.Fatalf("max_paths above the limit = %v, want a max_paths error", err)
	}
}

func inputConfigMessage(t *testing.T, msg *v1.PluginInputConfig) []byte {
	t.Helper()
	data, err := proto.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestDecodeInputConfigRejectsUnusableConfig(t *testing.T) {
	validContexts := []*v1.PluginInputContext{{Name: "c", Families: []string{"vpnv4"}}}
	for _, tc := range []struct {
		name     string
		features uint64
		data     []byte
		want     string
	}{
		{
			name:     "features without BGP paths",
			features: cplane.FeatureInputContexts,
			data:     inputConfigMessage(t, &v1.PluginInputConfig{Version: 1, Codec: cplane.BGPPathCodec, Contexts: validContexts}),
			want:     "context-filtered BGP inputs unavailable",
		},
		{
			name:     "features without input contexts",
			features: cplane.FeatureBGPPath,
			data:     inputConfigMessage(t, &v1.PluginInputConfig{Version: 1, Codec: cplane.BGPPathCodec, Contexts: validContexts}),
			want:     "context-filtered BGP inputs unavailable",
		},
		{
			name:     "no features",
			features: 0,
			data:     inputConfigMessage(t, &v1.PluginInputConfig{Version: 1, Codec: cplane.BGPPathCodec, Contexts: validContexts}),
			want:     "context-filtered BGP inputs unavailable",
		},
		{
			name:     "version zero",
			features: inputFeatures,
			data:     inputConfigMessage(t, &v1.PluginInputConfig{Codec: cplane.BGPPathCodec, Contexts: validContexts}),
			want:     "unsupported input version 0",
		},
		{
			name:     "future version",
			features: inputFeatures,
			data:     inputConfigMessage(t, &v1.PluginInputConfig{Version: 2, Codec: cplane.BGPPathCodec, Contexts: validContexts}),
			want:     "unsupported input version 2",
		},
		{
			name:     "codec differs from the guest",
			features: inputFeatures,
			data:     inputConfigMessage(t, &v1.PluginInputConfig{Version: 1, Codec: "gobgp-v3/binary", Contexts: validContexts}),
			want:     "codec",
		},
		{
			name:     "codec missing",
			features: inputFeatures,
			data:     inputConfigMessage(t, &v1.PluginInputConfig{Version: 1, Contexts: validContexts}),
			want:     "codec",
		},
		{
			name:     "context without a name",
			features: inputFeatures,
			data: inputConfigMessage(t, &v1.PluginInputConfig{Version: 1, Codec: cplane.BGPPathCodec,
				Contexts: []*v1.PluginInputContext{{Families: []string{"vpnv4"}}}}),
			want: "invalid input context",
		},
		{
			name:     "duplicate context name",
			features: inputFeatures,
			data: inputConfigMessage(t, &v1.PluginInputConfig{Version: 1, Codec: cplane.BGPPathCodec,
				Contexts: []*v1.PluginInputContext{{Name: "c", Families: []string{"vpnv4"}}, {Name: "c", Families: []string{"vpnv6"}}}}),
			want: "invalid input context",
		},
		{
			name:     "context without families",
			features: inputFeatures,
			data: inputConfigMessage(t, &v1.PluginInputConfig{Version: 1, Codec: cplane.BGPPathCodec,
				Contexts: []*v1.PluginInputContext{{Name: "c"}}}),
			want: "invalid input context",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := cplane.DecodeInputConfig(tc.data, tc.features)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("DecodeInputConfig = %+v, %v; want an error containing %q", got, err, tc.want)
			}
			if !reflect.DeepEqual(got, cplane.InputConfig{}) {
				t.Fatalf("a refused config returned %+v, want the zero value", got)
			}
		})
	}
}

func TestDecodeInputConfigRejectsMalformedFields(t *testing.T) {
	valid := inputConfigMessage(t, &v1.PluginInputConfig{
		Version: 1, Codec: cplane.BGPPathCodec,
		Contexts: []*v1.PluginInputContext{{Name: "c", Families: []string{"vpnv4"}}},
	})
	withField := func(num protowire.Number, typ protowire.Type, value uint64) []byte {
		data := protowire.AppendTag(append([]byte(nil), valid...), num, typ)
		if typ == protowire.VarintType {
			return protowire.AppendVarint(data, value)
		}
		return protowire.AppendBytes(data, protowire.AppendVarint(nil, value))
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"version as bytes", withField(1, protowire.BytesType, 1)},
		{"payload as varint", withField(2, protowire.VarintType, 1)},
		{"codec as varint", withField(3, protowire.VarintType, 1)},
		{"contexts as varint", withField(4, protowire.VarintType, 1)},
		{"max_paths as bytes", withField(5, protowire.BytesType, 1)},
		{"max_paths beyond uint32", withField(5, protowire.VarintType, 1<<32)},
		{"call_timeout_ms as bytes", withField(6, protowire.BytesType, 1)},
		{"call_timeout_ms beyond uint32", withField(6, protowire.VarintType, 1<<32)},
		{"truncated context name", func() []byte {
			// Context message field 1 declared as bytes but cut short.
			nested := []byte{0x0a, 0x05, 'a'}
			data := protowire.AppendTag(append([]byte(nil), valid...), 4, protowire.BytesType)
			return protowire.AppendBytes(data, nested)
		}()},
		{"context family as varint", func() []byte {
			nested := protowire.AppendTag(nil, 2, protowire.VarintType)
			nested = protowire.AppendVarint(nested, 7)
			data := protowire.AppendTag(append([]byte(nil), valid...), 4, protowire.BytesType)
			return protowire.AppendBytes(data, nested)
		}()},
		{"context name as varint", func() []byte {
			nested := protowire.AppendTag(nil, 1, protowire.VarintType)
			nested = protowire.AppendVarint(nested, 7)
			data := protowire.AppendTag(append([]byte(nil), valid...), 4, protowire.BytesType)
			return protowire.AppendBytes(data, nested)
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := cplane.DecodeInputConfig(tc.data, inputFeatures); err == nil {
				t.Fatalf("accepted %s: %+v", tc.name, got)
			}
		})
	}
}

// The guest reads the MUP output scope only in the form the host writes; a
// value it would have to guess at fails configure instead of narrowing or
// widening what the controller writes.
func TestDecodeInputConfigRefusesMalformedMUPOutputScope(t *testing.T) {
	for _, scope := range []*v1.PluginMupOutputScope{
		{EndpointPrefixes: []string{"192.0.2.1/24"}}, // not masked
		{EndpointPrefixes: []string{"192.0.2.1"}},    // not a prefix
		{TeidPrefixes: []string{"0x100/24"}},         // not decimal
		{TeidPrefixes: []string{"1/4"}},              // not masked
		{TeidPrefixes: []string{"0/33"}},             // too long
		{TeidPrefixes: []string{"4294967296/32"}},    // too large
		{TeidPrefixes: []string{"0"}},                // no length
		{DelegateMupTypes: []uint32{3}, TeidPrefixes: []string{"/"}},
	} {
		data, err := proto.Marshal(&v1.PluginInputConfig{Version: 1, Codec: cplane.BGPPathCodec,
			Contexts: []*v1.PluginInputContext{{Name: "c", Families: []string{"mup_ipv4"}, MupOutput: scope}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cplane.DecodeInputConfig(data, inputFeatures); err == nil {
			t.Errorf("scope %v accepted", scope)
		}
	}
}

// Uplink refuses what normalizeMupUplink refuses before it looks at the
// endpoint scope: an endpoint that is not a global unicast IPv4 address
// falls in a scope that names it and is still refused by the host.
func TestMUPOutputScopeUplinkNeedsAGTP4Endpoint(t *testing.T) {
	s := &cplane.MUPOutputScope{DelegatedTypes: []uint32{cplane.MUPTypeST2},
		Endpoints: []netip.Prefix{netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("0.0.0.0/0")},
		TEIDs:     []cplane.TEIDPrefix{{}}}
	for _, endpoint := range []string{"2001:db8::1", "224.0.0.1", "169.254.0.1", "127.0.0.1", "0.0.0.0"} {
		if got := s.Uplink(netip.MustParseAddr(endpoint), 1, 32); got != "GTP4 endpoint required" {
			t.Errorf("Uplink(%s) = %q, want GTP4 endpoint required", endpoint, got)
		}
	}
	if got := s.Uplink(netip.MustParseAddr("192.0.2.1"), 1, 32); got != "" {
		t.Errorf("Uplink(192.0.2.1) = %q, want it allowed", got)
	}
}
