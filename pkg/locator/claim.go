package locator

import "net/netip"

// ClaimLocator returns, among cands, the locator whose function a SID at
// addr holds, and that function. claiming picks the most specific
// NEXT-C-SID or REPLACE-C-SID locator that builds addr canonically: uA and
// the /64-shaped REPLACE-CSID behaviors take a function CSID from it, so a
// classic locator nested inside it must not win the longest match and leave
// that allocator free to reissue the CSID. Otherwise, and for a claiming SID
// that no compressed-SID locator builds, the most specific locator whose
// BuildSID of the function addr names is addr itself. A SID that no locator
// builds is nobody's claim.
func ClaimLocator(cands []Locator, addr netip.Addr, claiming bool) (Locator, uint32, bool) {
	if claiming {
		if loc, ok := longestCSIDContaining(cands, addr); ok {
			if fn, built, err := canonicalFunction(loc, addr); err == nil && built {
				return loc, fn, true
			}
		}
	}
	var best Locator
	var bestFn uint32
	found := false
	for _, cand := range cands {
		fn, built, err := canonicalFunction(cand, addr)
		if err != nil || !built {
			continue
		}
		if !found || cand.Prefix.Bits() > best.Prefix.Bits() {
			best, bestFn, found = cand, fn, true
		}
	}
	return best, bestFn, found
}

// canonicalFunction returns the function of the SID at addr in loc when loc
// builds exactly that address from it.
func canonicalFunction(loc Locator, addr netip.Addr) (uint32, bool, error) {
	fn, ok, err := loc.ParseSID(addr)
	if err != nil || !ok {
		return 0, false, err
	}
	built, err := loc.BuildSID(fn)
	if err != nil || built != addr {
		return 0, false, err
	}
	return fn, true, nil
}

// longestCSIDContaining returns the most specific NEXT-C-SID or
// REPLACE-C-SID locator whose prefix contains addr.
func longestCSIDContaining(cands []Locator, addr netip.Addr) (Locator, bool) {
	var best Locator
	found := false
	for _, loc := range cands {
		if (loc.Behavior != BehaviorUSID && loc.Behavior != BehaviorReplaceCSID) || !loc.Prefix.Contains(addr) {
			continue
		}
		if !found || loc.Prefix.Bits() > best.Prefix.Bits() {
			best, found = loc, true
		}
	}
	return best, found
}
