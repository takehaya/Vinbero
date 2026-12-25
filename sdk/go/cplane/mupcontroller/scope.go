package mupcontroller

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

// outputScope is what the registration lets this controller's composition
// hold. The host refuses a whole composition that holds one entry outside
// it, so one session outside the scope would otherwise stop every later
// update. The checks are the host's per-entry checks for the entries this
// controller builds: a downlink is an H.Encaps entry, so its trigger prefix
// and, outside the global VRF, its VRF must be granted; an uplink also needs
// the mup capability, its gate /32 in the headend scope and the context's
// endpoint and TEID scope.
type outputScope struct {
	headend, mup bool
	prefixes     []netip.Prefix
	vrfs         []string
	// mupOutput is nil when the host does not state the context's uplink
	// scope; the ST2 delegation, endpoint and TEID checks are then left to
	// the host.
	mupOutput *cplane.MUPOutputScope
}

func newOutputScope(input cplane.InputConfig, context string, grants cplane.Grants) outputScope {
	s := outputScope{
		headend:  slices.Contains(grants.Capabilities, cplane.CapabilityHeadend),
		mup:      slices.Contains(grants.Capabilities, cplane.CapabilityMUP),
		prefixes: grants.HeadendPrefixes,
		vrfs:     grants.VRFs,
	}
	for _, c := range input.Contexts {
		if c.Name == context {
			s.mupOutput = c.MUPOutput
		}
	}
	return s
}

// headendKey reports why the host would refuse a headend entry keyed on
// trigger, or "". A key is within a granted prefix of its family that is
// no longer than it.
func (s outputScope) headendKey(trigger netip.Prefix) string {
	if !s.headend {
		return "no headend capability"
	}
	for _, g := range s.prefixes {
		if g.Addr().Is4() == trigger.Addr().Is4() && g.Bits() <= trigger.Bits() && g.Contains(trigger.Addr()) {
			return ""
		}
	}
	return "outside the headend scope"
}

func (s outputScope) downlink(h cplane.ForwardingHeadend) string {
	trigger, err := netip.ParsePrefix(h.Entry.TriggerPrefix)
	if err != nil {
		return err.Error()
	}
	// The global VRF needs no grant, under either of its names.
	if vrf := h.Entry.VRF; vrf != "" && vrf != "global" && !slices.Contains(s.vrfs, vrf) {
		return "VRF " + vrf + " outside the granted VRFs"
	}
	return s.headendKey(trigger.Masked())
}

func (s outputScope) uplink(u cplane.MUPUplink) string {
	endpoint, err := netip.ParseAddr(u.Endpoint)
	if err != nil {
		return err.Error()
	}
	if !s.mup {
		return "no mup capability"
	}
	if reason := s.headendKey(netip.PrefixFrom(endpoint, 32)); reason != "" {
		return "gate " + reason
	}
	if s.mupOutput == nil {
		return ""
	}
	return s.mupOutput.Uplink(endpoint, u.TEID, u.TEIDBits)
}

// maxLeftOutLogs is how many of the entries one revision newly leaves out
// are logged one by one. The host passes a plugin at most 64 log lines a
// second, so the rest go in one line with their number.
const maxLeftOutLogs = 8

// dropOutOfScope removes the entries the host would refuse. An entry is
// logged when it is first left out, not at every revision that still leaves
// it out; leftOut holds the keys of the last revision, so a key that comes
// back after it was gone is logged again. The work per entry is a walk of
// the granted prefixes and does not grow with the number of sessions.
func (c *Controller) dropOutOfScope(set *cplane.Composition) {
	now := map[string]bool{}
	fresh := 0
	leave := func(key, reason string) bool {
		if reason == "" {
			return false
		}
		if !c.leftOut[key] {
			if fresh++; fresh <= maxLeftOutLogs {
				c.log(cplane.LogWarn, key+" left out: "+reason)
			}
		}
		now[key] = true
		return true
	}
	set.Headends = slices.DeleteFunc(set.Headends, func(h cplane.ForwardingHeadend) bool {
		return leave("downlink "+h.Entry.TriggerPrefix, c.scope.downlink(h))
	})
	set.Uplinks = slices.DeleteFunc(set.Uplinks, func(u cplane.MUPUplink) bool {
		return leave(fmt.Sprintf("uplink %s/%d/%d", u.Endpoint, u.TEID, u.TEIDBits), c.scope.uplink(u))
	})
	if fresh > maxLeftOutLogs {
		c.log(cplane.LogWarn, fmt.Sprintf("%d more entries left out of the granted scope", fresh-maxLeftOutLogs))
	}
	c.leftOut = now
}
