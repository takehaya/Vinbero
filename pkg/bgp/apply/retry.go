package apply

import "fmt"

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
