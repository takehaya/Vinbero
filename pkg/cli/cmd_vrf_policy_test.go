package cli

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// VrfSetPolicy replaces the whole policy, so a command line without
// --default-deny sends the setting the daemon has, whichever it is. One
// without --deny-action sends the documented default, not the stored action.
func TestVrfPolicyKeepsDefaultDeny(t *testing.T) {
	for _, current := range []bool{true, false} {
		r := newVrfRPCs()
		r.show.resp = &v1.VrfShowResponse{Policy: &v1.VrfPolicy{DefaultDeny: proto.Bool(current), DenyAction: "pass"}}
		set := func(deny bool, action string) proto.Message {
			return &v1.VrfSetPolicyRequest{Policy: &v1.VrfPolicy{DefaultDeny: proto.Bool(deny), DenyAction: action}}
		}
		checkRequests(t, r.all(), []requestCase{
			{name: "deny-action alone", rpc: r.policy, args: []string{"vrf", "policy", "--deny-action", "drop"}, want: set(current, "drop")},
			{name: "deny-action pass", rpc: r.policy, args: []string{"vrf", "policy", "--deny-action", "pass"}, want: set(current, "pass")},
			{name: "both flags", rpc: r.policy, args: []string{"vrf", "policy", "--default-deny", "--deny-action", "pass"}, want: set(true, "pass")},
			{name: "turned on", rpc: r.policy, args: []string{"vrf", "policy", "--default-deny"}, want: set(true, "drop")},
			{name: "turned off", rpc: r.policy, args: []string{"vrf", "policy", "--default-deny=false"}, want: set(false, "drop")},
		})
	}
}

// A command line that names no setting, and one whose omitted setting cannot
// be read, change nothing.
func TestVrfPolicySendsNothingItDoesNotKnow(t *testing.T) {
	r := newVrfRPCs()
	for _, tc := range []struct {
		name    string
		showErr error
		args    []string
		wantErr string
	}{
		{"no flag", nil, []string{"vrf", "policy"}, "nothing to set"},
		{"no policy reported", nil, []string{"vrf", "policy", "--deny-action", "pass"}, "did not report its current policy"},
		{"show fails", errors.New("show unavailable"), []string{"vrf", "policy", "--deny-action", "pass"}, "show unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r.show.err = tc.showErr
			_, _, err := vinberoCLI(t, r.all()...)(tc.args...)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("err = %v, want one containing %q", err, tc.wantErr)
			}
			if r.policy.request() != nil {
				t.Errorf("sent %v", r.policy.request())
			}
		})
	}
}
