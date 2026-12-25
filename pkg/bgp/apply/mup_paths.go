package apply

import (
	"slices"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// The paths of one MUP NLRI.
//
// Every neighbor's path is delivered, and gobgp does not send the others
// again when one is withdrawn, so, as for unicast and EVPN routes, the
// applier keeps the path each source (a neighbor, and with ADD-PATH one of
// its paths) announces for a MUP NLRI and acts on the one that comes first:
// non-stale paths before LLGR_STALE ones (RFC 9494 §4.4), then by peer
// address and ADD-PATH identifier (comparePathSources). An UPDATE replaces
// its source's earlier path only; a withdraw, or an UPDATE the applier does
// not act on, drops its source's path only, and the NLRI's state goes with
// its last path. Two route reflectors sending the same route are two paths,
// so a withdraw from one of them leaves the route in place.
//
// The path that comes first is kept apart from the others, so an NLRI with
// one path, nearly every one, holds no slice. The others are sorted and
// bounded by maxMUPPathsPerKey, so the work one path does depends on how
// many paths its NLRI has, not on the size of the table.

// maxMUPPathsPerKey bounds the paths kept for one MUP NLRI, as
// maxPathsPerDest does for a VPN prefix, against a peer that floods
// ADD-PATH identifiers. At the bound a path that comes after every kept one
// is not recorded, and one that comes before the last pushes that one out.
// Neither is delivered again when room is freed later: like a route a full
// MUP table refused, it comes back with its next advertisement or the MUP
// loc-rib replay.
const maxMUPPathsPerKey = 32

// mupPathOrigin is where a path of a MUP NLRI came from, and whether it is
// LLGR_STALE: what orders the paths of one NLRI.
type mupPathOrigin struct {
	source    bgp.PathSource
	llgrStale bool
}

func (o mupPathOrigin) pathOrigin() mupPathOrigin { return o }

// mupPathed is a path of a MUP NLRI as one of the tables keeps it.
type mupPathed interface{ pathOrigin() mupPathOrigin }

// compareMUPPaths orders the paths of one MUP NLRI, the first being the one
// the applier acts on.
func compareMUPPaths(a, b mupPathOrigin) int {
	if a.llgrStale != b.llgrStale {
		if !a.llgrStale {
			return -1
		}
		return 1
	}
	return comparePathSources(a.source, b.source)
}

// putMUPPath records p as its source's path of an NLRI that has at least one
// path: *first, the one that comes first, and *others, the rest in order. It
// replaces the path p's source announced before. ok is false when the
// NLRI is at maxMUPPathsPerKey and p, from a new source, comes after every
// kept path; it is not recorded then. dropped is the path pushed out to make
// room for p, if any.
func putMUPPath[P mupPathed](first *P, others *[]P, p P) (dropped *P, ok bool) {
	src := p.pathOrigin().source
	if (*first).pathOrigin().source == src {
		*first = p
		promoteMUPPath(first, others)
		return nil, true
	}
	if i := indexMUPPath(*others, src); i >= 0 {
		*others = slices.Delete(*others, i, i+1)
	} else if 1+len(*others) >= maxMUPPathsPerKey {
		last := (*others)[len(*others)-1]
		if compareMUPPaths(p.pathOrigin(), last.pathOrigin()) > 0 {
			return nil, false
		}
		*others = slices.Delete(*others, len(*others)-1, len(*others))
		dropped = &last
	}
	if compareMUPPaths(p.pathOrigin(), (*first).pathOrigin()) < 0 {
		p, *first = *first, p
	}
	insertMUPPath(others, p)
	return dropped, true
}

// dropMUPPath forgets src's path of an NLRI. found reports whether src had
// one; empty that it was the NLRI's last, in which case *first is left as it
// was for the caller to remove the NLRI's state with.
func dropMUPPath[P mupPathed](first *P, others *[]P, src bgp.PathSource) (found, empty bool) {
	if (*first).pathOrigin().source == src {
		if len(*others) == 0 {
			return true, true
		}
		*first = (*others)[0]
		*others = trimMUPPaths(slices.Delete(*others, 0, 1))
		return true, false
	}
	i := indexMUPPath(*others, src)
	if i < 0 {
		return false, false
	}
	*others = trimMUPPaths(slices.Delete(*others, i, i+1))
	return true, false
}

// promoteMUPPath brings the first of *others ahead of *first when it comes
// before it: a path that became LLGR_STALE gives way to a fresh one.
func promoteMUPPath[P mupPathed](first *P, others *[]P) {
	if len(*others) == 0 || compareMUPPaths((*others)[0].pathOrigin(), (*first).pathOrigin()) >= 0 {
		return
	}
	old := *first
	*first = (*others)[0]
	*others = slices.Delete(*others, 0, 1)
	insertMUPPath(others, old)
}

func insertMUPPath[P mupPathed](others *[]P, p P) {
	i, _ := slices.BinarySearchFunc(*others, p, func(x, y P) int {
		return compareMUPPaths(x.pathOrigin(), y.pathOrigin())
	})
	*others = slices.Insert(*others, i, p)
}

// indexMUPPath finds src's path among the others of an NLRI. The order puts
// staleness ahead of the source, so it scans; there are few.
func indexMUPPath[P mupPathed](others []P, src bgp.PathSource) int {
	return slices.IndexFunc(others, func(p P) bool { return p.pathOrigin().source == src })
}

// trimMUPPaths lets an NLRI left with one path hold no slice again.
func trimMUPPaths[P any](others []P) []P {
	if len(others) == 0 {
		return nil
	}
	return others
}

// keepMUPPaths drops the paths of an NLRI keep refuses, and reports
// whether none is left; *first is then left as it was.
func keepMUPPaths[P mupPathed](first *P, others *[]P, keep func(P) bool) (dropped []P, empty bool) {
	kept := (*others)[:0]
	for _, p := range *others {
		if keep(p) {
			kept = append(kept, p)
		} else {
			dropped = append(dropped, p)
		}
	}
	clear((*others)[len(kept):])
	*others = trimMUPPaths(kept)
	if keep(*first) {
		return dropped, false
	}
	dropped = append(dropped, *first)
	if len(*others) == 0 {
		return dropped, true
	}
	*first = (*others)[0]
	*others = trimMUPPaths(slices.Delete(*others, 0, 1))
	return dropped, false
}
