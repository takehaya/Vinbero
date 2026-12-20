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
// cannot know where the argument goes or what it means. A behavior a plugin
// claims is recognized too, but its routes never reach the applier. Without
// this option the applier accepts every behavior.
func WithBuiltinEndpointBehaviors(codepoints []uint16) Option {
	return func(a *Applier) {
		a.builtinBehaviors = make(map[uint16]struct{}, len(codepoints))
		for _, c := range codepoints {
			a.builtinBehaviors[c] = struct{}{}
		}
	}
}

// recognizesBehavior reports whether the applier knows behavior b.
func (a *Applier) recognizesBehavior(b uint16) bool {
	if a.builtinBehaviors == nil || b == 0 || b == opaqueEndpointBehavior {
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
	if ev.IsWithdraw || a.recognizesBehavior(ev.EndpointBehavior) {
		return ev
	}
	switch {
	case ev.VPN != nil && ev.VPN.SIDStructure.ArgumentLen != 0:
		vr := *ev.VPN
		a.logIgnoredArgumentSID(ev, vr.SRv6SID, vr.SIDStructure)
		vr.SRv6SID, vr.SIDStructure = "", bgp.SIDStructure{}
		ev.VPN = &vr
	case ev.EVPN != nil && ev.EVPN.SIDStructure.ArgumentLen != 0:
		r := *ev.EVPN
		a.logIgnoredArgumentSID(ev, r.SRv6SID, r.SIDStructure)
		r.SRv6SID, r.SIDStructure, r.RemoteSrc = "", bgp.SIDStructure{}, ""
		ev.EVPN = &r
	case ev.MUP != nil && ev.MUP.SIDStructure.ArgumentLen != 0 && !mupDownlinkSID(ev.MUP):
		r := *ev.MUP
		a.logIgnoredArgumentSID(ev, r.SRv6SID, r.SIDStructure)
		r.SRv6SID, r.SIDStructure, r.EndpointBehavior = "", bgp.SIDStructure{}, 0
		ev.MUP = &r
	}
	return ev
}

func (a *Applier) logIgnoredArgumentSID(ev bgp.RouteEvent, sid string, st bgp.SIDStructure) {
	log := a.logger.Warn
	if a.replaying.Load() {
		log = a.logger.Debug
	}
	log("ignoring an SRv6 SID with an argument and an unrecognized endpoint behavior",
		zap.String("family", string(ev.Family)), zap.String("sid", sid),
		zap.Uint16("endpoint_behavior", ev.EndpointBehavior), zap.Uint8("argument_len", st.ArgumentLen))
}

// mupDownlinkSID reports whether r's SID is a downlink one: an ISD's, or a
// T1ST's own. The downlink layout already refuses every behavior but the
// End.M.GTP4.E / End.M.GTP6.E it needs (and 0 or opaque), and a refused ISD
// keeps blocking a shorter one; removing its SID here would let the shorter
// ISD take over instead.
func mupDownlinkSID(r *bgp.MUPRoute) bool {
	return r.Type == bgp.MUPRouteTypeISD || r.Type == bgp.MUPRouteTypeT1ST
}
