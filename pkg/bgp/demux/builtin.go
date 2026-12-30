package demux

import (
	"net/netip"
	"slices"
	"sync"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// builtinView serializes delivery-state transitions with their resulting
// callbacks. Its lock also orders on-demand replay against live events.
type builtinView struct {
	mu      sync.Mutex
	state   builtinDeliveryState
	claimed func(bgp.RouteEvent) bool
	handler bgp.RouteHandler
}

type builtinScan struct {
	view  *builtinView
	state *builtinScanState
}

func (v *builtinView) beginScan() *builtinScan {
	v.mu.Lock()
	defer v.mu.Unlock()
	return &builtinScan{view: v, state: v.state.beginScan()}
}

func (s *builtinScan) close() {
	s.view.mu.Lock()
	defer s.view.mu.Unlock()
	s.view.state.endScan(s.state)
}

func (s *builtinScan) retract(ev bgp.RouteEvent) {
	v := s.view
	v.mu.Lock()
	defer v.mu.Unlock()
	v.dispatchLocked(v.state.retract(s.state, ev, v.claimed))
}

// Only the walk appends keys. A live event can complete a pending plan,
// so check it under the view lock and release the lock between groups.
func (s *builtinScan) finish() {
	for _, key := range s.state.keys {
		s.finishGroup(key)
	}
}

func (s *builtinScan) finishGroup(key string) {
	v := s.view
	v.mu.Lock()
	defer v.mu.Unlock()
	v.dispatchLocked(v.state.finishRetraction(s.state, key, v.claimed))
}

func (d *Demux) newBuiltinView(h bgp.RouteHandler) *builtinView {
	state := newBuiltinDeliveryState(forwardingKey)
	state.vrfs = d.vpnPlacement
	state.epoch = d.claimEpoch
	return &builtinView{state: state, handler: h, claimed: d.routeClaimed}
}

// claimEpoch names a state of the claims routeClaimed answers from: the
// registry's generation and the demux's own, which counts registry swaps and
// delegation changes.
type claimEpoch struct {
	registry uint64
	demux    uint64
}

// claimEpoch reports the current epoch, and whether equal epochs give equal
// answers. They do not while a delegation is installed: its matcher can read
// state the demux does not see, such as the VRFs' import route targets.
func (d *Demux) claimEpoch() (claimEpoch, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return claimEpoch{registry: d.claims.generation(), demux: d.claimGen}, len(d.delegations) == 0
}

// vpnPlacement is the VRFs the built-in applier places a VPN or EVPN RT5 path
// in, and false when that is unknown: another family, or no resolver installed.
func (d *Demux) vpnPlacement(ev bgp.RouteEvent) ([]uint32, bool) {
	d.mu.RLock()
	resolveVPN := d.importVRFs
	resolveEVPNL3 := d.evpnL3ImportVRFs
	d.mu.RUnlock()
	if ev.VPN != nil && resolveVPN != nil {
		return resolveVPN(ev.VPN), true
	}
	if ev.EVPN != nil && ev.EVPN.Type == bgp.EVPNRouteTypeIPPrefix && resolveEVPNL3 != nil {
		return resolveEVPNL3(ev.EVPN), true
	}
	return nil, false
}

func forwardingKey(ev bgp.RouteEvent) string {
	if ev.VPN != nil {
		return join("vpn-prefix", string(ev.Family), ev.VPN.Prefix)
	}
	if ev.EVPN != nil && ev.EVPN.Type == bgp.EVPNRouteTypeIPPrefix {
		if pfx, err := netip.ParsePrefix(ev.EVPN.Prefix); err == nil {
			addr := pfx.Addr().Unmap()
			fam := bgp.FamilyVPNv6
			if addr.Is4() {
				fam = bgp.FamilyVPNv4
			}
			norm := netip.PrefixFrom(addr, pfx.Bits()).Masked().String()
			return join("vpn-prefix", string(fam), norm)
		}
	}
	return nlriKey(ev)
}

// refresh uses current paths after a claim rollback, never an older snapshot
// that could reintroduce a path withdrawn during registration.
func (v *builtinView) refresh() {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, key := range v.state.keys() {
		v.dispatchLocked(v.state.refresh(key, v.claimed))
	}
}

// release re-plans, group by group, what the claims on codepoints withheld
// once they are released. Each group's actions are dispatched before the
// next is evaluated.
func (v *builtinView) release(codepoints map[uint16]struct{}) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, key := range v.state.keys() {
		v.dispatchLocked(v.state.releaseGroup(key, codepoints, v.claimed))
	}
}

func (c *consumer) viewFor(family bgp.Family) *builtinView {
	if family == bgp.FamilyIPv4Unicast || family == bgp.FamilyIPv6Unicast {
		return c.unicast
	}
	return c.view
}

// replayFamilies fixes the read set before choosing the locks. A scope
// or route handler can reuse the caller's slice during the replay.
func (c *consumer) replayFamilies(families []bgp.Family) []bgp.Family {
	if len(families) != 0 {
		return slices.Clone(families)
	}
	want := bgp.WildcardFamilies()
	if c.builtin {
		want = append(want, bgp.FamilyIPv4Unicast)
	}
	return want
}

// lockReplay keeps the tracked families together even for a single-family
// replay. VPN and EVPN RT5 can share a prefix, and the applier suppresses
// tracked retries throughout the scope. Unicast has its own retry pass.
// Take the tracked view first whenever both are needed.
func (c *consumer) lockReplay(want []bgp.Family) func() {
	c.view.mu.Lock()
	if !slices.Contains(want, bgp.FamilyIPv4Unicast) && !slices.Contains(want, bgp.FamilyIPv6Unicast) {
		return c.view.mu.Unlock
	}
	c.unicast.mu.Lock()
	return func() {
		c.unicast.mu.Unlock()
		c.view.mu.Unlock()
	}
}

func (v *builtinView) handleWithClaim(ev bgp.RouteEvent, claimedWithdraw bool) {
	// The built-in handler must not recursively invoke this same view.
	v.mu.Lock()
	defer v.mu.Unlock()
	v.handleLocked(ev, claimedWithdraw)
}

func (v *builtinView) handleLocked(ev bgp.RouteEvent, claimedWithdraw bool) {
	v.dispatchLocked(v.state.handle(ev, claimedWithdraw, v.claimed))
}

func (v *builtinView) dispatchLocked(actions []bgp.RouteEvent) {
	for _, ev := range actions {
		v.handler(ev)
	}
}
