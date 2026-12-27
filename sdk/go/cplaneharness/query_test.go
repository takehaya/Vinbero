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
