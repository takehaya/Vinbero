package apply

import (
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// opaqueEndpointBehavior is the codepoint an advertiser uses to hide a SID's
// behavior (RFC 9252 Sec. 3.1). It and 0 (not signalled) say nothing about
// the behavior, so they are not unrecognized behaviors.
const opaqueEndpointBehavior = 0xFFFF

// WithBuiltinEndpointBehaviors gives the applier the endpoint behaviors it
// recognizes. RFC 9252 Sec. 3.2.1 says a receiver MUST ignore a SID that has
// an argument (a non-zero Argument length) and an unrecognized behavior: it
// cannot know where the argument goes or what it means. Without this option
// the applier accepts every behavior other than a claimed one (see
// SetClaimedEndpointBehaviors).
func WithBuiltinEndpointBehaviors(codepoints []uint16) Option {
	return func(a *Applier) {
		a.builtinBehaviors = make(map[uint16]struct{}, len(codepoints))
		for _, c := range codepoints {
			a.builtinBehaviors[c] = struct{}{}
		}
	}
}

// SetClaimedEndpointBehaviors gives the applier the plugins' claims; call it
// before routes arrive. A route whose behavior a plugin claims goes to the
// plugin, but the L3 Service SID of an IRB RT2 has a behavior of its own,
// which the route does not go by. A claimed codepoint there is the plugin's
// and not the IANA behavior of that value, so the applier does not
// recognize it even when it is in the recognized set. A claim made or
// released later applies to such a SID when its route is delivered again.
func (a *Applier) SetClaimedEndpointBehaviors(claimed func(uint16) bool) {
	if claimed == nil {
		a.claimedBehavior.Store(nil)
		return
	}
	a.claimedBehavior.Store(&claimed)
}

// recognizesBehavior reports whether the applier knows behavior b.
func (a *Applier) recognizesBehavior(b uint16) bool {
	if b == 0 || b == opaqueEndpointBehavior {
		return true
	}
	if claimed := a.claimedBehavior.Load(); claimed != nil && (*claimed)(b) {
		return false
	}
	if a.builtinBehaviors == nil {
		return true
	}
	_, ok := a.builtinBehaviors[b]
	return ok
}

// ignoreArgumentSIDOfUnknownBehavior returns ev with its service SID removed
// when the SID has an argument and a behavior the applier does not
// recognize, so the route is handled like one with no usable SID (an
// earlier path the route installed is removed). The route is copied: the
// event's route is shared with other consumers.
func (a *Applier) ignoreArgumentSIDOfUnknownBehavior(ev bgp.RouteEvent) bgp.RouteEvent {
	if ev.IsWithdraw {
		return ev
	}
	if ev.EVPN != nil {
		return a.ignoreEVPNArgumentSIDOfUnknownBehavior(ev)
	}
	if a.recognizesBehavior(ev.EndpointBehavior) {
		return ev
	}
	switch {
	case ev.VPN != nil && ev.VPN.SIDStructure.ArgumentLen != 0:
		vr := *ev.VPN
		a.logIgnoredArgumentSID(ev, vr.SRv6SID, ev.EndpointBehavior, vr.SIDStructure)
		vr.SRv6SID, vr.SIDStructure, vr.EndpointBehavior = "", bgp.SIDStructure{}, 0
		ev.VPN = &vr
	case ev.MUP != nil && ev.MUP.SIDStructure.ArgumentLen != 0 && !mupDownlinkSID(ev.MUP):
		r := *ev.MUP
		a.logIgnoredArgumentSID(ev, r.SRv6SID, ev.EndpointBehavior, r.SIDStructure)
		r.SRv6SID, r.SIDStructure, r.EndpointBehavior = "", bgp.SIDStructure{}, 0
		ev.MUP = &r
	}
	return ev
}

// ignoreEVPNArgumentSIDOfUnknownBehavior applies the unknown-behavior-with-
// argument rule independently to an EVPN route's L2 Service SID (RT1/RT2/RT3)
// and L3 Service SID (RT5 and IRB RT2): an IRB RT2 can carry both TLVs with
// different behaviors, so recognizing one must not bypass checking the other.
func (a *Applier) ignoreEVPNArgumentSIDOfUnknownBehavior(ev bgp.RouteEvent) bgp.RouteEvent {
	r := *ev.EVPN
	changed := false
	l2Behavior := r.EndpointBehavior
	if l2Behavior == 0 && r.Type != bgp.EVPNRouteTypeIPPrefix {
		l2Behavior = ev.EndpointBehavior
	}
	if r.SIDStructure.ArgumentLen != 0 && !a.recognizesBehavior(l2Behavior) {
		a.logIgnoredArgumentSID(ev, r.SRv6SID, l2Behavior, r.SIDStructure)
		r.SRv6SID, r.SIDStructure, r.EndpointBehavior, r.RemoteSrc = "", bgp.SIDStructure{}, 0, ""
		changed = true
	}
	l3Behavior := r.L3EndpointBehavior
	if l3Behavior == 0 && r.Type == bgp.EVPNRouteTypeIPPrefix {
		l3Behavior = ev.EndpointBehavior
	}
	if r.L3SIDStructure.ArgumentLen != 0 && !a.recognizesBehavior(l3Behavior) {
		a.logIgnoredArgumentSID(ev, r.L3SRv6SID, l3Behavior, r.L3SIDStructure)
		r.L3SRv6SID, r.L3SIDStructure, r.L3EndpointBehavior = "", bgp.SIDStructure{}, 0
		changed = true
	}
	if !changed {
		return ev
	}
	ev.EVPN = &r
	return ev
}

func (a *Applier) logIgnoredArgumentSID(ev bgp.RouteEvent, sid string, behavior uint16, st bgp.SIDStructure) {
	log := a.logger.Warn
	if a.replaying.Load() {
		log = a.logger.Debug
	}
	log("ignoring an SRv6 SID with an argument and an unrecognized endpoint behavior",
		zap.String("family", string(ev.Family)), zap.String("sid", sid),
		zap.Uint16("endpoint_behavior", behavior), zap.Uint8("argument_len", st.ArgumentLen))
}

// mupDownlinkSID reports whether r's SID is a downlink one: an ISD's, or a
// T1ST's own. The downlink layout already refuses every behavior but the
// End.M.GTP4.E / End.M.GTP6.E it needs (and 0 or opaque), and a refused ISD
// keeps blocking a shorter one; removing its SID here would let the shorter
// ISD take over instead.
func mupDownlinkSID(r *bgp.MUPRoute) bool {
	return r.Type == bgp.MUPRouteTypeISD || r.Type == bgp.MUPRouteTypeT1ST
}
