package cplaneharness

import (
	"context"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane"
	"google.golang.org/protobuf/proto"
)

func TestQueryFixtureScope(t *testing.T) {
	var calls int
	r := &recorder{query: func(_ context.Context, q *v1.PluginQuery, _ int) (*v1.PluginQueryResult, int64) {
		calls++
		return &v1.PluginQueryResult{Packets: uint64(q.GetSlotStats().Slot)}, 0
	}}
	data, err := proto.Marshal(&v1.PluginQuery{Request: &v1.PluginQuery_SlotStats{SlotStats: &v1.PluginSlotQuery{Type: "endpoint", Slot: 32}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, code := r.Query(t.Context(), data, 100); code != cplane.QueryDenied || calls != 0 {
		t.Fatal(code, calls)
	}
	r.scope.EndpointSlots = []uint32{32}
	b, code := r.Query(t.Context(), data, 100)
	var got v1.PluginQueryResult
	if code != 0 || calls != 1 || proto.Unmarshal(b, &got) != nil || got.Packets != 32 {
		t.Fatal(code, calls, b)
	}
}

func TestQueryPolicyLists(t *testing.T) {
	lists := []*v1.PluginSegmentList{
		{Segments: []string{"fd00::3"}, Weight: 7},
		{Segments: []string{"fd00::1", "fd00::2"}, Weight: 3},
	}
	want := &v1.PluginQueryResult{Origin: "local", Lists: lists, Segments: lists[0].Segments}
	r := &recorder{query: func(_ context.Context, _ *v1.PluginQuery, _ int) (*v1.PluginQueryResult, int64) {
		return want, 0
	}}
	r.scope.SRPolicyColors = []string{"10"}
	r.scope.SRPolicyEndpoints = []string{"2001:db8::/64"}
	req, err := proto.Marshal(&v1.PluginQuery{Request: &v1.PluginQuery_SrPolicy{SrPolicy: &v1.PluginPolicyQuery{Color: 10, Endpoint: "2001:db8::1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, code := r.Query(t.Context(), req, proto.Size(want)-1); code != cplane.QueryInvalid {
		t.Fatal(code)
	}
	b, code := r.Query(t.Context(), req, proto.Size(want))
	var got v1.PluginQueryResult
	if code != 0 || proto.Unmarshal(b, &got) != nil || !proto.Equal(&got, want) {
		t.Fatal(code, &got)
	}
}
