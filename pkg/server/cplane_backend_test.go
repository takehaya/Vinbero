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
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"go.uber.org/zap"
)

type backendCapture struct {
	fakeCplane
	reg        cplane.Registration
	forcedName string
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

// Whatever is wrong with a registration's request reaches the caller as an
// invalid argument, not as a failure of the daemon. What another registration
// holds is a failed precondition.
func TestCplaneRegisterRefusalCodes(t *testing.T) {
	m, err := cplane.NewManager(cplane.ManagerConfig{AllowNative: true, Headend: struct{ cplane.HeadendMapOps }{}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(context.Background())
	s := &PluginServer{cplane: m, logger: zap.NewNop()}
	input := func(change func(*v1.CplaneInputPolicy, *v1.CplaneInputContext, *v1.CplaneInputGrant)) *v1.CplanePluginRegisterRequest {
		g := &v1.CplaneInputGrant{Families: []string{"mup_ipv4", "evpn"}, RouteTargets: []string{"65000:1"}}
		c := &v1.CplaneInputContext{Name: "c", Grants: []*v1.CplaneInputGrant{g}}
		p := &v1.CplaneInputPolicy{Version: 1, Contexts: []*v1.CplaneInputContext{c}}
		change(p, c, g)
		return &v1.CplanePluginRegisterRequest{Input: p}
	}
	type (
		policy  = *v1.CplaneInputPolicy
		inputCt = *v1.CplaneInputContext
		grant   = *v1.CplaneInputGrant
	)
	for _, tc := range []struct {
		name string
		req  *v1.CplanePluginRegisterRequest
		want string
	}{
		{"grant without route targets", input(func(_ policy, _ inputCt, g grant) { g.RouteTargets = nil }), "needs route targets"},
		{"unknown family in a grant", input(func(_ policy, _ inputCt, g grant) { g.Families = []string{"nonsense"} }), "unknown"},
		{"malformed route target", input(func(_ policy, _ inputCt, g grant) { g.RouteTargets = []string{"nonsense"} }), "route target"},
		{"malformed prefix", input(func(_ policy, _ inputCt, g grant) { g.Prefixes = []string{"bad-prefix"} }), "bad-prefix"},
		{"malformed peer", input(func(_ policy, _ inputCt, g grant) { g.Peers = []string{"bad-peer"} }), "bad-peer"},
		{"malformed endpoint", input(func(_ policy, c inputCt, _ grant) { c.EndpointPrefixes = []string{"bad-endpoint"} }), "bad-endpoint"},
		{"malformed TEID", input(func(_ policy, c inputCt, _ grant) { c.TeidPrefixes = []string{"1/33"} }), "invalid TEID prefix"},
		{"undelegable MUP type", input(func(_ policy, c inputCt, _ grant) { c.DelegateMupTypes = []uint32{1} }), "only MUP ST1/ST2"},
		{"EVPN without a bridge domain", input(func(_ policy, c inputCt, _ grant) { c.DelegateEvpn = true }), "needs a bridge domain"},
		{"delegation without the capability", input(func(_ policy, c inputCt, _ grant) { c.DelegateMupTypes = []uint32{3} }), "requires mup capability"},
		{"policy version", input(func(p policy, _ inputCt, _ grant) { p.Version = 2 }), "version 1"},
		{"path limit", input(func(p policy, _ inputCt, _ grant) { p.MaxPaths = 1 << 30 }), "max_paths exceeds"},
		{"batch limit", input(func(p policy, _ inputCt, _ grant) { p.MaxBatchEvents = 17 }), "max_batch_events"},
		{"stale time", input(func(p policy, _ inputCt, _ grant) { p.StaleSeconds = 31 }), "stale_seconds must be"},
		{"stale time beyond the SID hold", input(func(p policy, _ inputCt, _ grant) { p.StaleSeconds = 30 }), "sid_hold_time_sec"},
		{"plugin name", &v1.CplanePluginRegisterRequest{Name: "a/b"}, "invalid plugin bundle name"},
		{"scope short of the capabilities", &v1.CplanePluginRegisterRequest{Capabilities: []string{"headend"},
			Scope: &v1.CplanePluginScope{Locators: []string{"main"}}}, "scope does not cover"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := tc.req
			if req.Name == "" {
				req.Name = "bgp-observer"
			}
			req.Backend, req.NativeId = "native", "bgp-observer"
			_, err := s.CplanePluginRegister(context.Background(), connect.NewRequest(req))
			var invalid *cplane.InvalidRegistrationError
			if connect.CodeOf(err) != connect.CodeInvalidArgument || !errors.As(err, &invalid) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("register = %v, want an invalid argument: %s", err, tc.want)
			}
		})
	}
	// The store's own refusal of a name is the caller's to fix too.
	if code := connect.CodeOf(cplaneRPCError(bpf.ValidatePluginBundleName("a b"))); code != connect.CodeInvalidArgument {
		t.Errorf("a name that cannot be stored maps to %v", code)
	}
	for _, err := range []error{cplane.ErrInputPolicyHeld, cplane.ErrGrantHeld} {
		if code := connect.CodeOf(cplaneRPCError(fmt.Errorf("register: %w", err))); code != connect.CodeFailedPrecondition {
			t.Errorf("%v maps to %v", err, code)
		}
	}
	if code := connect.CodeOf(cplaneRPCError(errors.New("map write failed"))); code != connect.CodeInternal {
		t.Errorf("a daemon failure maps to %v", code)
	}
}

// A Forget the manager refuses names the cause in its code: a plugin that
// still runs or holds state is a failed precondition, a name that is not an
// unrestored plugin is not found, and the daemon's own failures, such as
// removing the plugin from the store, are internal.
func TestCplaneForgetErrorCodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want connect.Code
	}{
		{"running", fmt.Errorf("cplane: %w: \"p\" is running", cplane.ErrPluginInUse), connect.CodeFailedPrecondition},
		{"not unrestored", fmt.Errorf("cplane: %w: \"p\"", cplane.ErrPluginNotRegistered), connect.CodeNotFound},
		{"store removal failed", errors.New("cplane: remove plugin \"p\" from the store: read-only file system"), connect.CodeInternal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &PluginServer{cplane: &fakeCplane{forgetErr: tc.err}, logger: zap.NewNop()}
			_, err := s.CplanePluginForget(context.Background(), connect.NewRequest(&v1.CplanePluginForgetRequest{Name: "p"}))
			if connect.CodeOf(err) != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("forget = %v (%v), want %v", err, connect.CodeOf(err), tc.want)
			}
		})
	}
}

func (f *backendCapture) ForceForget(name string) error {
	f.forcedName = name
	return f.forgetErr
}

func TestCplaneForgetForceIsOptIn(t *testing.T) {
	no, yes := false, true
	for _, force := range []*bool{nil, &no, &yes} {
		f := &backendCapture{}
		s := &PluginServer{cplane: f, logger: zap.NewNop()}
		req := &v1.CplanePluginForgetRequest{Name: "p", Force: force}
		_, err := s.CplanePluginForget(context.Background(), connect.NewRequest(req))
		if err != nil || (f.forcedName == "p") != req.GetForce() {
			t.Errorf("force=%t: forced plugin %q, err %v", req.GetForce(), f.forcedName, err)
		}
	}
}

// A manager implementing only the original interface must still serve
// normal requests. It cannot safely interpret a request to force removal.
func TestCplaneForgetWithLegacyManager(t *testing.T) {
	s := &PluginServer{cplane: &fakeCplane{}, logger: zap.NewNop()}
	req := &v1.CplanePluginForgetRequest{Name: "p"}
	if _, err := s.CplanePluginForget(context.Background(), connect.NewRequest(req)); err != nil {
		t.Fatal(err)
	}
	force := true
	req.Force = &force
	if _, err := s.CplanePluginForget(context.Background(), connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("forced forget without backend support: %v", err)
	}
}
