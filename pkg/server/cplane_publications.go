package server

import (
	"context"
	stdmaps "maps"
	"slices"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// CplanePluginPublications takes a single snapshot before sending anything.
// Even 128 maximum-size pairs fit in a message smaller than 1 MiB.
func (s *PluginServer) CplanePluginPublications(_ context.Context, req *connect.Request[v1.CplanePluginPublicationsRequest], stream *connect.ServerStream[v1.CplanePluginPublicationsResponse]) error {
	if err := s.cplaneReady(); err != nil {
		return err
	}
	name := req.Msg.GetName()
	if err := bpf.ValidatePluginBundleName(name); err != nil {
		return connect.NewError(connect.CodeInvalidArgument, err)
	}
	state, values := s.cplane.Publications(name)
	keys := slices.Sorted(stdmaps.Keys(values))
	for {
		page := &v1.CplanePluginPublicationsResponse{State: state}
		n := min(len(keys), 128)
		for _, k := range keys[:n] {
			page.Publications = append(page.Publications, &v1.PluginPublication{Key: []byte(k), Value: []byte(values[k])})
		}
		if err := stream.Send(page); err != nil {
			return err
		}
		keys = keys[n:]
		if len(keys) == 0 {
			return nil
		}
	}
}
