package server

import (
	"errors"
	"fmt"
	"testing"

	"connectrpc.com/connect"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// An IRB attach refused because the bridge cannot carry a gateway is the
// operator's to fix (another bridge domain), not an internal failure.
func TestMapIRBAttachErrorClosedBridge(t *testing.T) {
	err := fmt.Errorf("vrf %q: %w on bridge %s: %w", "evi-100", vrf.ErrIRBConfigure, "br-l2",
		fmt.Errorf("bridge br-l2 is the bridge of a vinbero CNI L2 network: %w", netresource.ErrIRBBridgeClosed))
	if got := connect.CodeOf(mapIRBAttachError(err)); got != connect.CodeFailedPrecondition {
		t.Fatalf("code = %v, want FailedPrecondition", got)
	}
	if got := connect.CodeOf(mapIRBAttachError(fmt.Errorf("%w: %w", vrf.ErrIRBConfigure, errors.New("boom")))); got != connect.CodeInternal {
		t.Fatalf("another configure failure: code = %v, want Internal", got)
	}
}
