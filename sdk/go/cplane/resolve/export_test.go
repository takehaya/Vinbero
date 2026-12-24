package resolve

import "net/netip"

// ProbeLookups reports the right-index lookups of p's last evaluation.
func ProbeLookups[L comparable, R comparable](p *Plan[L, R]) int { return p.probe.lookups }

// ProbeRetained reports whether p still holds index buckets or cache storage.
func ProbeRetained[L comparable, R comparable](p *Plan[L, R]) bool {
	pr := &p.probe
	return pr.starts != nil || pr.arena != nil || pr.lengths[0] != nil || pr.lengths[1] != nil
}

// SetProbeCacheBuckets lowers the probe cache bound for a test and returns the
// function that restores it.
func SetProbeCacheBuckets(n int) func() {
	old := probeCacheBuckets
	probeCacheBuckets = n
	return func() { probeCacheBuckets = old }
}

// ProbeStart reports where a probe whose index holds the given prefixes
// places address's buckets, and how many addresses it then caches.
func ProbeStart(prefixes []netip.Prefix, address netip.Addr) (start, cached int) {
	var p prefixProbe
	for _, prefix := range prefixes {
		p.record(prefix)
	}
	p.seal()
	return p.start(address), len(p.starts)
}
