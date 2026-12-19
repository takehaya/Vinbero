package cplane_test

import (
	"reflect"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

func TestGrantsOpaqueFamiliesAndPackedIntegers(t *testing.T) {
	data, err := proto.Marshal(&v1.PluginGrants{
		Version:              1,
		OpaqueFamilies:       []string{"slice_session_v4", "slice_session_v6"},
		PrefixSidSubSubTlvs:  []uint32{252, 253},
		LargeCommunityAdmins: []uint32{65000},
	})
	if err != nil {
		t.Fatal(err)
	}
	got, err := cplane.DecodeGrants(data)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.OpaqueFamilies, []string{"slice_session_v4", "slice_session_v6"}) {
		t.Fatalf("opaque families = %v", got.OpaqueFamilies)
	}
	if !reflect.DeepEqual(got.PrefixSIDSubSubTLVs, []uint32{252, 253}) || !reflect.DeepEqual(got.LargeCommunityAdmins, []uint32{65000}) {
		t.Fatalf("metadata grants = %+v", got)
	}
}

func TestGrantsRejectMalformedIntegerFields(t *testing.T) {
	version := protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1)
	packed := func(field protowire.Number, values ...uint64) []byte {
		var body []byte
		for _, v := range values {
			body = protowire.AppendVarint(body, v)
		}
		return protowire.AppendBytes(protowire.AppendTag(append([]byte(nil), version...), field, protowire.BytesType), body)
	}
	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"packed value beyond uint32", packed(4, 1, 1<<32)},
		{"unpacked value beyond uint32", protowire.AppendVarint(protowire.AppendTag(append([]byte(nil), version...), 4, protowire.VarintType), 1<<32)},
		{"packed field with a truncated varint", func() []byte {
			body := []byte{0x80}
			return protowire.AppendBytes(protowire.AppendTag(append([]byte(nil), version...), 4, protowire.BytesType), body)
		}()},
		{"integer field in an unsupported wire type", protowire.AppendFixed32(protowire.AppendTag(append([]byte(nil), version...), 8, protowire.Fixed32Type), 2)},
		{"version as bytes", protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), []byte{1})},
		{"string field as a varint", protowire.AppendVarint(protowire.AppendTag(append([]byte(nil), version...), 2, protowire.VarintType), 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := cplane.DecodeGrants(tc.data); err == nil {
				t.Fatalf("accepted %s: %+v", tc.name, got)
			}
		})
	}
}
