package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/demux"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"go.uber.org/zap"
)

type backendCapture struct {
	fakeCplane
	reg cplane.Registration
}

func (f *backendCapture) Register(_ context.Context, r cplane.Registration) error {
	f.reg = r
	return nil
}
func TestCplaneNativeRegistrationTransport(t *testing.T) {
	f := &backendCapture{}
	s := &PluginServer{cplane: f, logger: zap.NewNop()}
	_, err := s.CplanePluginRegister(context.Background(), connect.NewRequest(&v1.CplanePluginRegisterRequest{Name: "composition", Backend: "native", NativeId: "mup-composition", NativeVersion: "1"}))
	if err != nil {
		t.Fatal(err)
	}
	if f.reg.Backend != "native" || f.reg.NativeID != "mup-composition" || f.reg.NativeVersion != "1" || len(f.reg.Module) != 0 {
		t.Fatalf("native request lost: %+v", f.reg)
	}
	if code := connect.CodeOf(cplaneRPCError(cplane.ErrNativeDisabled)); code != connect.CodePermissionDenied {
		t.Fatal(code)
	}
	if code := connect.CodeOf(cplaneRPCError(wasm.ErrAdmission)); code != connect.CodeInvalidArgument {
		t.Fatal(code)
	}
}

// A request that names a family no plugin receives is the caller's to fix, so
// it is an invalid argument wherever it is refused: in the family list, in an
// input grant, which only the manager reads, and by the demux. A daemon that
// runs no native controllers says so only for a request that is right otherwise.
func TestCplaneRegisterUndeliveredFamilyIsInvalidArgument(t *testing.T) {
	var s *PluginServer
	for _, native := range []bool{false, true} {
		m, err := cplane.NewManager(cplane.ManagerConfig{AllowNative: native, Headend: struct{ cplane.HeadendMapOps }{}})
		if err != nil {
			t.Fatal(err)
		}
		defer m.Close(context.Background())
		s = &PluginServer{cplane: m, logger: zap.NewNop()}
		for name, req := range map[string]*v1.CplanePluginRegisterRequest{
			"family list": {Families: []string{"evpn", "ipv4_unicast"}},
			"input grant": {Input: &v1.CplaneInputPolicy{Version: 1, Contexts: []*v1.CplaneInputContext{{
				Name: "c", Grants: []*v1.CplaneInputGrant{{
					Families: []string{"ipv4_unicast"}, Prefixes: []string{"10.0.0.0/8"}, Peers: []string{"192.0.2.1"},
				}},
			}}}},
		} {
			t.Run(fmt.Sprintf("%s, native controllers %v", name, native), func(t *testing.T) {
				req.Name, req.Backend = "bgp-observer", "native"
				_, err := s.CplanePluginRegister(context.Background(), connect.NewRequest(req))
				if connect.CodeOf(err) != connect.CodeInvalidArgument || !errors.Is(err, bgp.ErrFamilyNotDelivered) {
					t.Fatalf("register = %v, want an invalid argument naming the family", err)
				}
			})
		}
		if native {
			continue
		}
		// Nothing is wrong with this one but the daemon's own policy.
		_, err = s.CplanePluginRegister(context.Background(), connect.NewRequest(&v1.CplanePluginRegisterRequest{
			Name: "bgp-observer", Backend: "native", Families: []string{"evpn"},
		}))
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("native plugin on a daemon without native controllers = %v", err)
		}
	}

	_, err := demux.New(nil, nil, nil).Register("p", []bgp.Family{bgp.FamilyIPv4Unicast}, func(bgp.RouteEvent) {})
	if code := connect.CodeOf(cplaneRPCError(err)); code != connect.CodeInvalidArgument {
		t.Fatalf("demux refusal %v maps to %v", err, code)
	}

	// The hint for a misspelled family offers only families that are accepted.
	_, err = s.CplanePluginRegister(context.Background(), connect.NewRequest(&v1.CplanePluginRegisterRequest{
		Name: "bgp-observer", Backend: "native", Families: []string{"vpn4"},
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "vpnv4|") || strings.Contains(err.Error(), "ipv4_unicast") {
		t.Fatalf("misspelled family: %v", err)
	}
}
