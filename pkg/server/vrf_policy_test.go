package server

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// A request that does not say whether default-deny is on is refused, with the
// policy, the data plane and the saved policy left as they were. Turning it
// off takes an explicit false.
func TestVrfSetPolicyNeedsDefaultDeny(t *testing.T) {
	ctx := context.Background()
	s, prog := newTestVrfServer()
	set := func(p *v1.VrfPolicy) error {
		_, err := s.VrfSetPolicy(ctx, connect.NewRequest(&v1.VrfSetPolicyRequest{Policy: p}))
		return err
	}
	shown := func() *v1.VrfPolicy {
		resp, err := s.VrfShow(ctx, connect.NewRequest(&v1.VrfShowRequest{SkipMemberCheck: true}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg.GetPolicy()
	}
	if err := set(&v1.VrfPolicy{DefaultDeny: proto.Bool(true)}); err != nil {
		t.Fatal(err)
	}
	for name, p := range map[string]*v1.VrfPolicy{
		"no policy": nil, "empty policy": {}, "deny_action only": {DenyAction: "pass"},
	} {
		if err := set(p); connect.CodeOf(err) != connect.CodeInvalidArgument {
			t.Errorf("%s: %v, want InvalidArgument", name, err)
		}
		if got := shown(); !got.GetDefaultDeny() || got.GetDenyAction() != "drop" || !prog.defaultDeny {
			t.Errorf("%s changed the policy to %v (data plane default-deny %t)", name, got, prog.defaultDeny)
		}
	}
	if err := set(&v1.VrfPolicy{DefaultDeny: proto.Bool(false)}); err != nil {
		t.Fatal(err)
	}
	if got := shown(); got.DefaultDeny == nil || got.GetDefaultDeny() || prog.defaultDeny {
		t.Errorf("policy = %v, want default_deny reported as false", got)
	}
}
