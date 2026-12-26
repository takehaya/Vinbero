package export

import (
	"net/netip"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
)

// sidSource is the locator an L3 VRF's End.DT4 / End.DT6 / End.DT46 SIDs were
// cut from, as it was then: a locator deleted with force and registered again
// under the same name may have another prefix or layout.
type sidSource struct {
	prefix    netip.Prefix
	behavior  locator.Behavior
	structure bgp.SIDStructure
}

func sourceOf(loc locator.Locator) sidSource {
	return sidSource{prefix: loc.Prefix.Masked(), behavior: loc.Behavior, structure: bgp.ServiceSIDStructure(loc)}
}

// l3SourceOf returns the locator st's SIDs were cut from, for the SID
// Structure and behavior of what names them: the one recorded at the mint,
// or, for a state that has none, the locator registered now under the
// binding's default_locator.
func (e *Exporter) l3SourceOf(st *vrfState) (sidSource, bool) {
	if st.source.prefix.IsValid() {
		return st.source, true
	}
	if loc, ok := e.locators.Get(st.binding.DefaultLocator); ok {
		return sourceOf(loc), true
	}
	return sidSource{}, false
}

// l3LocatorMovedLocked reports whether the locator named name is
// registered with another prefix or layout than st's SIDs were cut from.
// The caller holds e.mu.
func (e *Exporter) l3LocatorMovedLocked(st *vrfState, name string) bool {
	loc, ok := e.locators.Get(name)
	return ok && sourceOf(loc) != st.source
}

// l3SIDsCurrentLocked reports whether st's SIDs are still SIDs of the
// locator named name: it is registered with the prefix and layout they were
// cut from, and the locator manager records each as allocated from it. A
// locator registered again with another prefix or layout keeps neither, and
// one registered again as it was takes the installed SIDs back
// (AddLocatorAndClaim). A VRF whose SIDs are not current is enabled again,
// which mints SIDs of the locator as it is now. The caller holds e.mu.
func (e *Exporter) l3SIDsCurrentLocked(st *vrfState, name string) bool {
	loc, ok := e.locators.Get(name)
	if !ok || sourceOf(loc) != st.source {
		return false
	}
	for _, sid := range []netip.Addr{st.v4SID, st.v6SID, st.dt46SID} {
		if !sid.IsValid() {
			continue
		}
		if bound, ok := e.locators.BindingOf(sid); !ok || bound.LocatorName != name || !st.source.prefix.Contains(sid) {
			return false
		}
	}
	return true
}
