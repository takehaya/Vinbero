package cli

import (
	"context"
	"net/http"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

type publicationRPC struct {
	rpc[v1.CplanePluginPublicationsRequest, v1.CplanePluginPublicationsResponse]
}

func (r *publicationRPC) route(mux *http.ServeMux) {
	const path = vinberov1connect.PluginServiceCplanePluginPublicationsProcedure
	mux.Handle(path, connect.NewServerStreamHandler(path, func(_ context.Context, req *connect.Request[v1.CplanePluginPublicationsRequest], s *connect.ServerStream[v1.CplanePluginPublicationsResponse]) error {
		r.got = req.Msg
		for _, k := range []string{"\xff\n", "\t"} {
			if err := s.Send(&v1.CplanePluginPublicationsResponse{State: "current", Publications: []*v1.PluginPublication{{Key: []byte(k), Value: []byte("\x1b[31m\r")}}}); err != nil {
				return err
			}
		}
		return nil
	}))
}

func TestPublishCLI(t *testing.T) {
	r := &publicationRPC{}
	out, _, err := vinberoCLI(t, r)("plugin", "cplane", "publications", "--name", "sample")
	if err != nil {
		t.Fatal(err)
	}
	if r.got.GetName() != "sample" || out != "current\n"+`"\xff\n" "\x1b[31m\r"`+"\n"+`"\t" "\x1b[31m\r"`+"\n" {
		t.Fatalf("name %q, output %q", r.got.GetName(), out)
	}
}
