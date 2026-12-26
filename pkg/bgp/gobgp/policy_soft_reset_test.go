package gobgp

import (
	"context"
	"errors"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// The soft reset after an assignment change fails when the peer has left
// GoBGP since the change (a dynamic neighbor whose session ended; a static
// peer cannot leave while the change holds adminMu). Its error must say that
// the change took effect,
// so that the caller records it instead of treating it as not made.
func TestPolicySoftResetErrorSaysTheChangeTookEffect(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	err := s.softResetPolicyDirection(context.Background(), s.bgpServer(), "198.51.100.99", bgp.PolicyDirectionImport)
	if err == nil {
		t.Fatal("soft reset of a peer GoBGP does not have succeeded")
	}
	if !errors.Is(err, bgp.ErrPolicySoftResetFailed) {
		t.Fatalf("soft reset error = %v, want it to wrap ErrPolicySoftResetFailed", err)
	}
}
