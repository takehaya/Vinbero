package cplane_test

import (
	"reflect"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func routeBatch(t *testing.T, route *v1.PluginRoute) []byte {
	t.Helper()
	data, err := proto.Marshal(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{
		Kind:     v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE,
		Sequence: 11,
		Route:    route,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// wrapBGPPath puts a hand-built PluginBGPPath body into a route event and a
// batch, for fields the generated protobuf type cannot express.
func wrapBGPPath(path []byte) []byte {
	route := protowire.AppendBytes(protowire.AppendTag(nil, 17, protowire.BytesType), path)
	event := protowire.AppendBytes(protowire.AppendTag(nil, 3, protowire.BytesType), route)
	return protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), event)
}

func wrapBGPMetadata(meta []byte) []byte {
	return wrapBGPPath(protowire.AppendBytes(protowire.AppendTag(nil, 7, protowire.BytesType), meta))
}

func TestDecodeBGPPathAndMetadataMatchHostProtobuf(t *testing.T) {
	for _, tc := range []struct {
		name string
		best *bool
		want *bool
	}{
		{"best reported true", proto.Bool(true), proto.Bool(true)},
		{"best reported false stays distinct from absent", proto.Bool(false), proto.Bool(false)},
		{"best absent is nil", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := &v1.PluginBGPPath{
				Codec:         cplane.BGPPathCodec,
				Afi:           1,
				Safi:          128,
				Nlri:          []byte{0x18, 0x0a, 0x00, 0x00, 0x00},
				RouteKey:      []byte{0x01, 0x18, 0x0a},
				Attributes:    [][]byte{{0x40, 0x01, 0x01, 0x00}, {0xc0, 0x20, 0x06, 0, 0, 0xfd, 0xe8, 0, 0, 0, 1}},
				EncodingError: "attribute 253 unparsable",
				Metadata: &v1.PluginBGPPathMetadata{
					Age:                1700000000,
					PeerAsn:            65000,
					PeerRouterId:       "192.0.2.1",
					Stale:              true,
					IsFromExternal:     true,
					NoImplicitWithdraw: true,
					IsNexthopInvalid:   true,
					LocalPathId:        7,
					Best:               tc.best,
				},
			}
			data := routeBatch(t, &v1.PluginRoute{Family: "vpnv4", Prefix: "10.0.0.0/24", BgpPath: path})
			events, err := cplane.DecodeEvents(data)
			if err != nil {
				t.Fatal(err)
			}
			clear(data)
			want := &cplane.BGPPath{
				Codec:         cplane.BGPPathCodec,
				AFI:           1,
				SAFI:          128,
				NLRI:          []byte{0x18, 0x0a, 0x00, 0x00, 0x00},
				RouteKey:      []byte{0x01, 0x18, 0x0a},
				Attributes:    [][]byte{{0x40, 0x01, 0x01, 0x00}, {0xc0, 0x20, 0x06, 0, 0, 0xfd, 0xe8, 0, 0, 0, 1}},
				EncodingError: "attribute 253 unparsable",
				Metadata: cplane.BGPPathMetadata{
					Age:                1700000000,
					PeerASN:            65000,
					PeerRouterID:       "192.0.2.1",
					Stale:              true,
					IsFromExternal:     true,
					NoImplicitWithdraw: true,
					IsNexthopInvalid:   true,
					LocalPathID:        7,
					Best:               tc.want,
				},
			}
			if len(events) != 1 {
				t.Fatalf("decoded %d events", len(events))
			}
			if !reflect.DeepEqual(events[0].Route.BGPPath, want) {
				t.Fatalf("path = %+v, want %+v", events[0].Route.BGPPath, want)
			}
		})
	}
}

// Unknown metadata fields from a newer host are skipped, and a metadata
// message carrying only the peer router ID still yields that ID with no
// best-path verdict.
func TestDecodeBGPMetadataSkipsUnknownFields(t *testing.T) {
	meta := protowire.AppendString(protowire.AppendTag(nil, 3, protowire.BytesType), "2001:db8::1")
	meta = protowire.AppendVarint(protowire.AppendTag(meta, 10, protowire.VarintType), 99)

	events, err := cplane.DecodeEvents(wrapBGPMetadata(meta))
	if err != nil {
		t.Fatal(err)
	}
	got := events[0].Route.BGPPath
	if got == nil || got.Metadata.PeerRouterID != "2001:db8::1" || got.Metadata.Best != nil {
		t.Fatalf("metadata = %+v", got)
	}
}

func TestBGPPathRejectsValuesBeyondTheirWireType(t *testing.T) {
	malformedField := func(field protowire.Number, typ protowire.Type, value uint64) []byte {
		var b []byte
		b = protowire.AppendTag(b, field, typ)
		switch typ {
		case protowire.VarintType:
			b = protowire.AppendVarint(b, value)
		case protowire.Fixed32Type:
			b = protowire.AppendFixed32(b, uint32(value))
		default:
			b = protowire.AppendBytes(b, []byte{1})
		}
		return b
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"peer ASN beyond uint32", wrapBGPMetadata(malformedField(2, protowire.VarintType, 1<<32))},
		{"local path ID beyond uint32", wrapBGPMetadata(malformedField(8, protowire.VarintType, 1<<32))},
		{"peer router ID as varint", wrapBGPMetadata(malformedField(3, protowire.VarintType, 1))},
		{"age as fixed32", wrapBGPMetadata(malformedField(1, protowire.Fixed32Type, 1))},
		{"codec as varint", wrapBGPPath(varintMsg(1, 1))},
		{"NLRI as varint", wrapBGPPath(varintMsg(4, 1))},
		{"attributes as varint", wrapBGPPath(varintMsg(5, 1))},
		{"encoding error as varint", wrapBGPPath(varintMsg(6, 1))},
		{"route key as varint", wrapBGPPath(varintMsg(8, 1))},
		{"metadata as varint", wrapBGPPath(varintMsg(7, 1))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if events, err := cplane.DecodeEvents(tc.data); err == nil || events != nil {
				t.Fatalf("accepted %s", tc.name)
			}
		})
	}
}
