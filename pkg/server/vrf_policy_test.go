package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// A request that does not say whether default-deny is on is refused, with the
// policy, the data plane and the saved policy left as they were. Turning it
// off takes an explicit false.
func TestVrfSetPolicyNeedsDefaultDeny(t *testing.T) {
	ctx := context.Background()
	s, prog := newTestVrfServer()
	var saved []vrf.Policy
	s.SetPolicyStore(func(p vrf.Policy) error { saved = append(saved, p); return nil })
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
		if len(saved) != 1 {
			t.Fatalf("%s saved a policy: %v", name, saved)
		}
	}
	if err := set(&v1.VrfPolicy{DefaultDeny: proto.Bool(false)}); err != nil {
		t.Fatal(err)
	}
	if got := shown(); got.DefaultDeny == nil || got.GetDefaultDeny() || prog.defaultDeny {
		t.Errorf("policy = %v, want default_deny reported as false", got)
	}
}

// VrfShow does not report a policy that is set but not saved yet: the save
// can fail and take it back, and the CLI writes back what it read here.
func TestVrfShowWaitsForThePolicyToBeSaved(t *testing.T) {
	ctx := context.Background()
	s, _ := newTestVrfServer()
	set := func(deny bool) error {
		_, err := s.VrfSetPolicy(ctx, connect.NewRequest(&v1.VrfSetPolicyRequest{Policy: &v1.VrfPolicy{DefaultDeny: &deny}}))
		return err
	}
	if err := set(true); err != nil {
		t.Fatal(err)
	}
	saving, fail := make(chan struct{}), make(chan struct{})
	s.SetPolicyStore(func(vrf.Policy) error {
		close(saving)
		<-fail
		return errors.New("disk full")
	})
	setErr, shown := make(chan error, 1), make(chan bool, 1)
	go func() { setErr <- set(false) }()
	<-saving
	go func() {
		resp, err := s.VrfShow(ctx, connect.NewRequest(&v1.VrfShowRequest{SkipMemberCheck: true}))
		shown <- err == nil && resp.Msg.GetPolicy().GetDefaultDeny()
	}()
	// Give a VrfShow that does not wait the time to read the unsaved policy.
	time.Sleep(50 * time.Millisecond)
	close(fail)
	if err := <-setErr; err == nil {
		t.Error("VrfSetPolicy succeeded although the save failed")
	}
	if !<-shown {
		t.Error("VrfShow reported the policy whose save failed")
	}
}
