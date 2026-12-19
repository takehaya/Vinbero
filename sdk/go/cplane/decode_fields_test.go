package cplane_test

import (
	"reflect"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func batchWithEvent(event []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), event)
}

func batchWithRoute(route []byte) []byte {
	event := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), uint64(v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE))
	event = protowire.AppendBytes(protowire.AppendTag(event, 3, protowire.BytesType), route)
	return batchWithEvent(event)
}

func varintMsg(field protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, field, protowire.VarintType), v)
}

func bytesMsg(field protowire.Number, v []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, field, protowire.BytesType), v)
}

// Route fields beyond the flattened legacy set (full BGP path, conductor
// contexts, SID Structure, custom Sub-Sub-TLVs, Large Communities and the
// opaque family identity) decode into the typed Route and own their buffers.
func TestDecodeRouteExtendedFieldsMatchHostProtobuf(t *testing.T) {
	batch := &v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE,
		Route: &v1.PluginRoute{
			Family: "vpnv6", Prefix: "2001:db8::/64",
			Contexts: []string{"l2", "v4"},
			SidStructure: &v1.PluginSidStructure{
				LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16,
				ArgumentLen: 32, TranspositionLen: 8, TranspositionOffset: 64,
			},
			PrefixSidSubSubTlvs: []*v1.PluginPrefixSidSubSubTlv{{Type: 252, Value: []byte{0xca, 0xfe}}},
			LargeCommunities:    []*v1.PluginLargeCommunity{{GlobalAdmin: 4200000001, LocalData1: 2, LocalData2: 3}},
			OpaqueNlri:          []byte{0x05, 0x01, 0x02, 0x03, 0x04},
			OpaqueRouteKey:      []byte{0x00, 0x05, 0x01},
			BgpPath: &v1.PluginBGPPath{
				Codec: cplane.BGPPathCodec, Afi: 2, Safi: 1,
				Nlri: []byte{0x40, 0x20, 0x01, 0x0d, 0xb8}, RouteKey: []byte{0x00, 0x40},
				Attributes: [][]byte{{0x40, 0x01, 0x01, 0x00}},
			},
		},
	}}}
	data, err := proto.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	events, err := cplane.DecodeEvents(data)
	if err != nil {
		t.Fatal(err)
	}
	clear(data)
	want := cplane.Route{
		Family: "vpnv6", Prefix: "2001:db8::/64",
		Contexts: []string{"l2", "v4"},
		SIDStructure: cplane.SIDStructure{
			LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16,
			ArgumentLen: 32, TranspositionLen: 8, TranspositionOffset: 64,
		},
		PrefixSIDSubSubTLVs: []cplane.PrefixSIDSubSubTLV{{Type: 252, Value: []byte{0xca, 0xfe}}},
		LargeCommunities:    []cplane.LargeCommunity{{GlobalAdmin: 4200000001, LocalData1: 2, LocalData2: 3}},
		OpaqueNLRI:          []byte{0x05, 0x01, 0x02, 0x03, 0x04},
		OpaqueRouteKey:      []byte{0x00, 0x05, 0x01},
		BGPPath: &cplane.BGPPath{
			Codec: cplane.BGPPathCodec, AFI: 2, SAFI: 1,
			NLRI: []byte{0x40, 0x20, 0x01, 0x0d, 0xb8}, RouteKey: []byte{0x00, 0x40},
			Attributes: [][]byte{{0x40, 0x01, 0x01, 0x00}},
		},
	}
	if !reflect.DeepEqual(events[0].Route, want) {
		t.Fatalf("route = %+v, want %+v", events[0].Route, want)
	}
}

// A malformed field anywhere in a batch fails the whole batch; the caller
// must never act on a truncated replay.
func TestDecodeEventsRejectsMalformedNestedFields(t *testing.T) {
	validRoute, err := proto.Marshal(&v1.PluginRoute{Family: "vpnv4", Prefix: "10.0.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	routeField := func(field protowire.Number, typ protowire.Type, raw []byte) []byte {
		return protowire.AppendBytes(protowire.AppendTag(append([]byte(nil), validRoute...), field, typ), raw)
	}
	eventWith := func(field protowire.Number, typ protowire.Type, raw []byte) []byte {
		event := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), uint64(v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE))
		event = protowire.AppendBytes(protowire.AppendTag(event, field, typ), raw)
		return batchWithEvent(event)
	}
	eventVarint := func(field protowire.Number, v uint64) []byte {
		event := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), uint64(v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE))
		event = protowire.AppendVarint(protowire.AppendTag(event, field, protowire.VarintType), v)
		return batchWithEvent(event)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"route family as varint", batchWithRoute(varintMsg(1, 1))},
		{"batch entry as varint", protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1)},
		{"route withdraw as bytes", batchWithRoute(routeField(2, protowire.BytesType, []byte{1}))},
		{"route path ID as bytes", batchWithRoute(routeField(4, protowire.BytesType, []byte{1}))},
		{"route color as bytes", batchWithRoute(routeField(11, protowire.BytesType, []byte{1}))},
		{"route ESI as varint", batchWithRoute(varintMsg(15, 1))},
		{"route unknown attribute as varint", batchWithRoute(varintMsg(16, 1))},
		{"route BGP path as varint", batchWithRoute(varintMsg(17, 1))},
		{"route context as varint", batchWithRoute(varintMsg(18, 1))},
		{"route SID Structure as varint", batchWithRoute(varintMsg(19, 1))},
		{"route Sub-Sub-TLV as varint", batchWithRoute(varintMsg(20, 1))},
		{"route Large Community as varint", batchWithRoute(varintMsg(21, 1))},
		{"route opaque NLRI as varint", batchWithRoute(varintMsg(22, 1))},
		{"route opaque key as varint", batchWithRoute(varintMsg(23, 1))},
		{"SID Structure field beyond a byte", batchWithRoute(routeField(19, protowire.BytesType, varintMsg(1, 1<<8)))},
		{"Sub-Sub-TLV type beyond a byte", batchWithRoute(routeField(20, protowire.BytesType, varintMsg(1, 1<<8)))},
		{"Sub-Sub-TLV value as varint", batchWithRoute(routeField(20, protowire.BytesType, varintMsg(2, 1)))},
		{"unknown attribute type beyond uint32", batchWithRoute(routeField(16, protowire.BytesType, varintMsg(1, 1<<32)))},
		{"unknown attribute type as bytes", batchWithRoute(routeField(16, protowire.BytesType, bytesMsg(1, []byte{1})))},
		{"unknown attribute flags beyond uint32", batchWithRoute(routeField(16, protowire.BytesType, varintMsg(2, 1<<32)))},
		{"unknown attribute flags as bytes", batchWithRoute(routeField(16, protowire.BytesType, bytesMsg(2, []byte{1})))},
		{"unknown attribute value as varint", batchWithRoute(routeField(16, protowire.BytesType, varintMsg(3, 1)))},
		{"large community beyond uint32", batchWithRoute(routeField(21, protowire.BytesType, varintMsg(1, 1<<32)))},
		{"event kind as bytes", eventWith(1, protowire.BytesType, []byte{1})},
		{"event kind beyond uint32", eventVarint(1, 1<<32)},
		{"event sequence as bytes", eventWith(2, protowire.BytesType, []byte{1})},
		{"event route as varint", eventWith(3, protowire.VarintType, []byte{1})},
		{"event MAC as varint", eventWith(4, protowire.VarintType, []byte{1})},
		{"event replay source as varint", eventWith(5, protowire.VarintType, []byte{1})},
		{"event local SID as varint", eventWith(7, protowire.VarintType, []byte{1})},
		{"MAC BD ID as bytes", batchWithEvent(bytesMsg(4, protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), []byte{1})))},
		{"MAC BD ID beyond uint32", batchWithEvent(bytesMsg(4, varintMsg(1, 1<<32)))},
		{"MAC without MAC as varint", batchWithEvent(bytesMsg(4, varintMsg(2, 1)))},
		{"MAC added as bytes", batchWithEvent(bytesMsg(4, bytesMsg(3, []byte{1})))},
		{"local SID name as varint", batchWithEvent(bytesMsg(7, varintMsg(1, 1)))},
		{"local SID address as varint", batchWithEvent(bytesMsg(7, varintMsg(2, 1)))},
		{"local SID locator as varint", batchWithEvent(bytesMsg(7, varintMsg(3, 1)))},
		{"local SID structure as varint", batchWithEvent(bytesMsg(7, varintMsg(4, 1)))},
		{"local SID structure field beyond a byte", batchWithEvent(bytesMsg(7, bytesMsg(4, varintMsg(4, 1<<8))))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if events, err := cplane.DecodeEvents(tc.data); err == nil || events != nil {
				t.Fatalf("accepted %s", tc.name)
			}
		})
	}
}

// Fields a newer host adds inside the nested metadata messages are skipped
// without changing the values the guest knows.
func TestDecodeNestedMetadataSkipsUnknownFields(t *testing.T) {
	route := protowire.AppendBytes(protowire.AppendTag(nil, 19, protowire.BytesType), varintMsg(9, 1))
	route = protowire.AppendBytes(protowire.AppendTag(route, 21, protowire.BytesType), varintMsg(9, 1))
	events, err := cplane.DecodeEvents(batchWithRoute(route))
	if err != nil {
		t.Fatal(err)
	}
	got := events[0].Route
	if !got.SIDStructure.IsZero() {
		t.Fatalf("SID structure = %+v, want zero", got.SIDStructure)
	}
	if len(got.LargeCommunities) != 1 || got.LargeCommunities[0] != (cplane.LargeCommunity{}) {
		t.Fatalf("large communities = %+v", got.LargeCommunities)
	}
}
