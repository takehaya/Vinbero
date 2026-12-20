package apply

import (
	"fmt"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// TrackedWriteError reports writes or removals of state the applier tracks
// that ReconcileTracked could not make. The state is kept, so another
// ReconcileTracked pass retries them; no loc-rib replay is needed.
type TrackedWriteError struct {
	VPN, MUP, EVPN int // VPN prefixes, MUP sessions, EVPN routes, peers and segments
	Unicast        int // unicast prefixes whose kernel route is pending (removal or install)
}

// Failed is how many entries are still failing.
func (e *TrackedWriteError) Failed() int { return e.VPN + e.MUP + e.EVPN + e.Unicast }

func (e *TrackedWriteError) Error() string {
	return fmt.Sprintf("writes or removals failed for %d VPN prefixes, %d MUP sessions, %d EVPN entries and %d unicast routes",
		e.VPN, e.MUP, e.EVPN, e.Unicast)
}

// UnwrittenRoutesError reports routes a replay delivered but could not write at
// once (EVPN routes). It asks for another replay of Family. The tracked pass
// retries the same routes, so some may be written by the time it is returned.
type UnwrittenRoutesError struct {
	Family bgp.Family
	Routes int
}

func (e *UnwrittenRoutesError) Error() string {
	return fmt.Sprintf("data-plane writes failed for %d %s routes during the replay", e.Routes, e.Family)
}
