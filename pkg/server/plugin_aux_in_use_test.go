package server

import (
	"context"
	"slices"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// PluginAuxFree refuses an index a SID refers to with FailedPrecondition;
// PluginAuxPurge keeps it, frees the rest and reports it.
func TestPluginAux_FreeAndPurgeKeepAnIndexInUse(t *testing.T) {
	ctx := context.Background()
	m := headendRPCMapOps(t)
	s := NewPluginServer(m, nil, bpf.ROEnforceWarn, zap.NewNop())
	const slot = bpf.EndpointPluginBase
	var idx [2]uint32
	for i := range idx {
		resp, err := s.PluginAuxAlloc(ctx, connect.NewRequest(&v1.PluginAuxAllocRequest{
			MapType: bpf.MapTypeEndpoint, Slot: slot, Payload: &v1.PluginAuxAllocRequest_Raw{Raw: []byte{1}}}))
		if err != nil {
			t.Fatal(err)
		}
		idx[i] = resp.Msg.Index
	}
	const prefix = "fd00:1:a13::1/128"
	if err := m.CreateSidFunctionWithAuxIndex(prefix, &bpf.SidFunctionEntry{Action: slot, AuxIndex: uint16(idx[0])},
		bpf.AuxOwnerPluginTag(bpf.MapTypeEndpoint, slot), bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	free := func() error {
		_, err := s.PluginAuxFree(ctx, connect.NewRequest(&v1.PluginAuxFreeRequest{
			MapType: bpf.MapTypeEndpoint, Slot: slot, Index: idx[0]}))
		return err
	}
	if err := free(); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("free of an index in use: %v, want FailedPrecondition", err)
	}
	resp, err := s.PluginAuxPurge(ctx, connect.NewRequest(&v1.PluginAuxPurgeRequest{MapType: bpf.MapTypeEndpoint, Slot: slot}))
	if err != nil || resp.Msg.PurgedCount != 1 || !slices.Equal(resp.Msg.InUseIndices, idx[:1]) {
		t.Fatalf("purge = %v, %v; want 1 purged and index %d kept", resp, err, idx[0])
	}
	if err := m.DeleteSidFunction(prefix, bpf.OwnerRPC); err != nil {
		t.Fatal(err)
	}
	if err := free(); err != nil {
		t.Fatalf("free once the SID is gone: %v", err)
	}
}
