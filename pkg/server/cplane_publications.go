package server

import (
	"context"
	"errors"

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
	active := s.publicationStreams.Add(1)
	defer s.publicationStreams.Add(-1)
	if active > 8 {
		return connect.NewError(connect.CodeResourceExhausted, errors.New("too many publication streams"))
	}
	state, values := s.cplane.Publications(name)
	page := &v1.CplanePluginPublicationsResponse{State: state}
	for k, v := range values {
		if len(page.Publications) == 128 {
			if err := stream.Send(page); err != nil {
				return err
			}
			page = &v1.CplanePluginPublicationsResponse{State: state}
		}
		page.Publications = append(page.Publications, &v1.PluginPublication{Key: []byte(k), Value: []byte(v)})
	}
	return stream.Send(page)
}
