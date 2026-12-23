package apply

import (
	"net/netip"
	"time"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// RestartPeer is a peer a restarted daemon waits for, and the families whose
// End-of-RIB marker it waits for from that peer.
type RestartPeer struct {
	Peer     netip.Addr
	Families []bgp.Family
}

type restartWait struct {
	peer   netip.Addr
	family bgp.Family
}

// RestartSync decides when the forwarding state an earlier run left is
// removed (RFC 4724 Section 4.1): once every peer has sent the End-of-RIB
// marker of every family it waits for, or once the restart time runs out
// after Arm, whichever comes first. A peer that never comes up, or never sends
// the marker (one without the Graceful Restart Capability, which gobgp sends
// the marker to only when the capability was negotiated), is waited for until
// the restart time runs out.
//
// The sweep does not run before Arm, which the daemon calls once its start is
// complete: what the sweep removes depends on what every component took back
// from the earlier run (the exporter's SIDs), and the routes may well all
// arrive before that. It runs at most once, and never after Stop.
type RestartSync struct {
	RestartStateMachine
}

// NewRestartSync starts waiting for peers; the timer that ends the wait
// timeout after starts at Arm, so the time the daemon takes to start (and
// to add the peers) does not count against them. sweep runs once, with why
// it ran and how long after NewRestartSync, on the goroutine that delivered
// the last marker, the timer's, or Arm's. It must not call back into the
// RestartSync.
func NewRestartSync(peers []RestartPeer, timeout time.Duration, sweep func(reason string, elapsed time.Duration), logger *zap.Logger) *RestartSync {
	r := NewDeferredRestartSync(timeout, sweep, logger)
	r.Configure(peers, false)
	return r
}

// NewDeferredRestartSync creates a RestartSync whose peer wait set is supplied
// later via Configure (typically right after AddPeer resolves unnumbered
// link-local addresses). Any End-of-RIB markers delivered before Configure are
// buffered so markers arriving between AddPeer and Configure are never missed.
func NewDeferredRestartSync(timeout time.Duration, sweep func(reason string, elapsed time.Duration), logger *zap.Logger) *RestartSync {
	return &RestartSync{
		RestartStateMachine: *NewDeferredRestartStateMachine(timeout, sweep, logger),
	}
}
