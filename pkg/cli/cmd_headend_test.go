package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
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

// The create commands send no segments when --segments is omitted or
// empty, which the F-TEID modes, the plugin slots and a circuit in a
// bridge domain take. An empty element of a list is sent as it is; the
// server decides whether the mode reads it. This tests what is sent.
func TestHeadendCreateSegments(t *testing.T) {
	hv4 := &rpc[v1.Headendv4CreateRequest, v1.Headendv4CreateResponse]{procedure: vinberov1connect.Headendv4ServiceHeadendv4CreateProcedure}
	hv6 := &rpc[v1.Headendv6CreateRequest, v1.Headendv6CreateResponse]{procedure: vinberov1connect.Headendv6ServiceHeadendv6CreateProcedure}
	hl2 := &rpc[v1.HeadendL2CreateRequest, v1.HeadendL2CreateResponse]{procedure: vinberov1connect.HeadendL2ServiceHeadendL2CreateProcedure}
	run := vinberoCLI(t, hv4, hv6, hl2)
	for _, cmd := range []struct {
		name string
		args []string
		got  func() []string
	}{
		{"headend-v4", []string{"headend-v4", "create", "--trigger-prefix", "10.0.0.0/8", "--src-addr", "fc00::1", "--mode", "H_M_GTP4_D_TEID"},
			func() []string { return hv4.got.Headendv4S[0].Segments }},
		{"headend-v6", []string{"headend-v6", "create", "--trigger-prefix", "2001:db8::/32", "--src-addr", "fc00::1", "--mode", "16"},
			func() []string { return hv6.got.Headendv6S[0].Segments }},
		{"headend-l2", []string{"headend-l2", "create", "--interface", "eth1", "--vlan-id", "100", "--src-addr", "fc00::1", "--bd-id", "100"},
			func() []string { return hl2.got.HeadendL2S[0].Segments }},
	} {
		for _, tc := range []struct {
			flag []string
			want []string
		}{
			{nil, nil},
			{[]string{"--segments", ""}, nil},
			{[]string{"--segments", "fc00::2,fc00::3"}, []string{"fc00::2", "fc00::3"}},
			{[]string{"--segments", "fc00::2,"}, []string{"fc00::2", ""}},
		} {
			if _, errOut, err := run(append(slices.Clone(cmd.args), tc.flag...)...); err != nil {
				t.Errorf("%s %q: %v %s", cmd.name, tc.flag, err, errOut)
				continue
			}
			if got := cmd.got(); !slices.Equal(got, tc.want) {
				t.Errorf("%s %q sent segments %q, want %q", cmd.name, tc.flag, got, tc.want)
			}
		}
	}
}
