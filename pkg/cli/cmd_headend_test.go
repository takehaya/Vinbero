package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

type stubHeadendL2 struct {
	vinberov1connect.UnimplementedHeadendL2ServiceHandler
	resp *v1.HeadendL2DeleteResponse
}

func (s *stubHeadendL2) HeadendL2Delete(context.Context, *connect.Request[v1.HeadendL2DeleteRequest]) (*connect.Response[v1.HeadendL2DeleteResponse], error) {
	return connect.NewResponse(s.resp), nil
}

// A per-target error fails the command instead of exiting 0 with no output.
func TestHeadendL2DeleteReportsErrors(t *testing.T) {
	stub := &stubHeadendL2{}
	mux := http.NewServeMux()
	mux.Handle(vinberov1connect.NewHeadendL2ServiceHandler(stub))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	args := []string{"vinbero", "-s", srv.URL, "headend-l2", "delete", "--interface", "eth9", "--vlan-id", "0"}

	stub.resp = &v1.HeadendL2DeleteResponse{
		Errors: []*v1.OperationError{{TriggerPrefix: "eth9:vlan_0", Reason: "boom"}},
	}
	if err := NewApp().Run(args); err == nil {
		t.Error("delete reported success for a per-target error")
	}

	stub.resp = &v1.HeadendL2DeleteResponse{
		Deleted: []*v1.HeadendL2DeleteTarget{{InterfaceName: "eth9"}},
	}
	if err := NewApp().Run(args); err != nil {
		t.Errorf("delete failed without an error: %v", err)
	}
}

// A per-prefix error from headend-v4 / headend-v6 delete fails the command,
// while a successful delete keeps its "Deleted: <prefixes>" line.
func TestHeadendDeleteReportsErrors(t *testing.T) {
	hv4 := &rpc[v1.Headendv4DeleteRequest, v1.Headendv4DeleteResponse]{procedure: vinberov1connect.Headendv4ServiceHeadendv4DeleteProcedure}
	hv6 := &rpc[v1.Headendv6DeleteRequest, v1.Headendv6DeleteResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6DeleteProcedure}
	run := vinberoCLI(t, hv4, hv6)
	for _, tc := range []struct {
		name string
		args []string
		set  func(deleted bool)
	}{
		{name: "headend-v4", args: []string{"headend-v4", "delete", "--trigger-prefix", "fc00::1/128"},
			set: func(deleted bool) {
				if deleted {
					hv4.resp = &v1.Headendv4DeleteResponse{DeletedTriggerPrefixes: []string{"fc00::1/128"}}
					return
				}
				hv4.resp = &v1.Headendv4DeleteResponse{Errors: []*v1.OperationError{{TriggerPrefix: "fc00::1/128", Reason: "refused"}}}
			}},
		{name: "headend-v6", args: []string{"headend-v6", "delete", "--trigger-prefix", "fc00::1/128"},
			set: func(deleted bool) {
				if deleted {
					hv6.resp = &v1.Headendv6DeleteResponse{DeletedTriggerPrefixes: []string{"fc00::1/128"}}
					return
				}
				hv6.resp = &v1.Headendv6DeleteResponse{Errors: []*v1.OperationError{{TriggerPrefix: "fc00::1/128", Reason: "refused"}}}
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.set(true)
			out, _, err := run(tc.args...)
			if err != nil || out != "Deleted: fc00::1/128\n" {
				t.Errorf("success: out=%q err=%v", out, err)
			}
			tc.set(false)
			out, errOut, err := run(tc.args...)
			if err == nil {
				t.Errorf("refused delete exited 0: stdout=%q stderr=%q", out, errOut)
			}
			if out != "" || errOut != "Error [fc00::1/128]: refused\n" {
				t.Errorf("refused delete: stdout=%q stderr=%q", out, errOut)
			}
		})
	}
}
