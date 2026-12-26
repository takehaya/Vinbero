package locator

import "net/netip"

// ClaimLocator selects the longest locator that builds addr. For uA and
// REPLACE, prefer a compressed locator among those canonical candidates.
func ClaimLocator(cands []Locator, addr netip.Addr, claiming bool) (Locator, uint32, bool) {
	var best Locator
	var function uint32
	var preferred bool
	for _, loc := range cands {
		fn, ok := loc.CanonicalFunction(addr)
		if !ok {
			continue
		}
		prefer := claiming && (loc.Behavior == BehaviorUSID || loc.Behavior == BehaviorReplaceCSID)
		if preferred && !prefer || prefer == preferred && best.Prefix.Bits() >= loc.Prefix.Bits() {
			continue
		}
		best, function, preferred = loc, fn, prefer
	}
	return best, function, best.Prefix.IsValid()
}

// CanonicalFunction excludes addresses with argument bits set.
func (loc Locator) CanonicalFunction(addr netip.Addr) (uint32, bool) {
	fn, ok, err := loc.ParseSID(addr)
	if err != nil || !ok {
		return 0, false
	}
	built, err := loc.BuildSID(fn)
	return fn, err == nil && built == addr
}
