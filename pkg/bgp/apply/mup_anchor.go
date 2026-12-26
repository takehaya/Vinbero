package apply

import (
	"container/heap"
	"net/netip"
)

// A downlink that needs a GTP4 anchor looks up its TEID in its RD's
// binary prefix tree. Each node holds the IPv4 endpoints of exactly that
// prefix. Leaves also hold all the downlinks seeking that TEID. A change
// follows at most 32 edges, plus the paths to any affected downlinks.
type mupRDIndex struct {
	t1st map[mupT1STKey]struct{} // all downlinks, for a binding change
	root *mupTEIDNode
}

type mupTEIDNode struct {
	child   [2]*mupTEIDNode
	anchors mupAnchors
	seekers map[mupT1STKey]struct{}
	// open means at least one seeker here depends on an ancestor for
	// its anchor. A more specific anchor hides the whole subtree.
	open bool
}

// An uplink remembers its position so removing it need not search even
// when many uplinks share one prefix (including two with the same endpoint).
type mupAnchor struct {
	ep    netip.Addr
	index int
	stale bool
}

type mupAnchors []*mupAnchor

func (h mupAnchors) Len() int { return len(h) }
func (h mupAnchors) Less(i, j int) bool {
	if h[i].stale != h[j].stale {
		return !h[i].stale
	}
	return h[i].ep.Less(h[j].ep)
}
func (h mupAnchors) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index, h[j].index = i, j
}
func (h *mupAnchors) Push(v any) {
	a := v.(*mupAnchor)
	a.index = len(*h)
	*h = append(*h, a)
}
func (h *mupAnchors) Pop() any {
	last := len(*h) - 1
	a := (*h)[last]
	(*h)[last] = nil
	*h = (*h)[:last]
	return a
}

func (n *mupTEIDNode) first(fallback netip.Addr) netip.Addr {
	if len(n.anchors) != 0 {
		return n.anchors[0].ep
	}
	return fallback
}

func (n *mupTEIDNode) exposed() bool { return n != nil && n.open }

// edit visits one prefix, passing the best less-specific endpoint to f.
// On the way back it prunes empty nodes and records which branches a
// change higher up can affect. The high bit is the next edge at each step.
func (n *mupTEIDNode) edit(teid uint32, bits uint8, fallback netip.Addr, f func(*mupTEIDNode, netip.Addr)) *mupTEIDNode {
	if n == nil {
		n = &mupTEIDNode{}
	}
	if bits == 0 {
		f(n, fallback)
	} else {
		i := teid >> 31
		n.child[i] = n.child[i].edit(teid<<1, bits-1, n.first(fallback), f)
	}
	if len(n.anchors) == 0 && len(n.seekers) == 0 && n.child == [2]*mupTEIDNode{} {
		return nil
	}
	n.open = len(n.anchors) == 0 && (len(n.seekers) > 0 || n.child[0].exposed() || n.child[1].exposed())
	return n
}

// affected returns only the downlinks that use this prefix or its fallback.
func (n *mupTEIDNode) affected(keys []mupT1STKey) []mupT1STKey {
	for k := range n.seekers {
		keys = append(keys, k)
	}
	for _, c := range n.child {
		if c.exposed() {
			keys = c.affected(keys)
		}
	}
	return keys
}

// mupRD returns rd's index, made when create is set.
func (a *Applier) mupRD(rd string, create bool) *mupRDIndex {
	x := a.mupByRD[rd]
	if x == nil && create {
		x = &mupRDIndex{}
		if a.mupByRD == nil {
			a.mupByRD = make(map[string]*mupRDIndex)
		}
		a.mupByRD[rd] = x
	}
	return x
}

func (a *Applier) dropMUPRDIfEmpty(rd string, x *mupRDIndex) {
	if len(x.t1st) == 0 && x.root == nil {
		delete(a.mupByRD, rd)
	}
}

// mupT2STAnchor returns the UPF IPv4 anchor for a downlink of rd with the
// given TEID: the longest covering prefix, then fresh before LLGR_STALE,
// then the lowest endpoint.
func (a *Applier) mupT2STAnchor(rd string, teid uint32) (netip.Addr, bool) {
	var best netip.Addr
	if x := a.mupByRD[rd]; x != nil {
		for n := x.root; n != nil; {
			best = n.first(best)
			n = n.child[teid>>31]
			teid <<= 1
		}
	}
	return best, best.IsValid()
}

// editMUPAnchor compares the effective address, including the fallback,
// before visiting any seekers. Changing the winning prefix alone does
// not change the source embedded in the downlink.
func (a *Applier) editMUPAnchor(key mupT2STKey, change func(*mupAnchors)) []mupT1STKey {
	x := a.mupRD(key.rd, true)
	var moved []mupT1STKey
	x.root = x.root.edit(key.teid, key.teidLen, netip.Addr{}, func(n *mupTEIDNode, fallback netip.Addr) {
		before := n.first(fallback)
		change(&n.anchors)
		if before == n.first(fallback) {
			return
		}
		if _, ok := a.mupGTP4SrcPrefixForRD(key.rd); ok {
			moved = n.affected(nil)
		}
	})
	a.dropMUPRDIfEmpty(key.rd, x)
	return moved
}

func (a *Applier) addMUPT2STAnchor(key mupT2STKey, st *mupSessionState) []mupT1STKey {
	ep := st.endpoint
	if key.teidLen > 32 || !ep.Is4() || st.anchor != nil {
		return nil
	}
	st.anchor = &mupAnchor{ep: ep, stale: st.llgrStale}
	return a.editMUPAnchor(key, func(h *mupAnchors) { heap.Push(h, st.anchor) })
}

func (a *Applier) dropMUPT2STAnchor(key mupT2STKey, st *mupSessionState) []mupT1STKey {
	if st.anchor == nil {
		return nil
	}
	i := st.anchor.index
	st.anchor = nil
	return a.editMUPAnchor(key, func(h *mupAnchors) { heap.Remove(h, i) })
}

// Update the existing anchor in place. Removing and adding it would
// expose a temporary fallback even when the winning address stays put.
func (a *Applier) refileMUPT2STAnchor(key mupT2STKey, st *mupSessionState) []mupT1STKey {
	if st.anchor == nil || st.anchor.stale == st.llgrStale {
		return nil
	}
	return a.editMUPAnchor(key, func(h *mupAnchors) {
		st.anchor.stale = st.llgrStale
		heap.Fix(h, st.anchor.index)
	})
}

// mupT1STSeeks reports whether the GTP4 source embed of a downlink takes its
// anchor from a T2ST: a GTP4 session without a usable IPv4 Source Address
// (mupGTP4DownlinkSrc).
func mupT1STSeeks(st *mupSessionState) bool {
	if !st.endpoint.Is4() {
		return false
	}
	_, own := mupT1STSourceV4(&st.route)
	return !own
}

// indexMUPT1ST files a new downlink under its RD.
func (a *Applier) indexMUPT1ST(key mupT1STKey, st *mupSessionState) {
	x := a.mupRD(key.rd, true)
	if x.t1st == nil {
		x.t1st = make(map[mupT1STKey]struct{})
	}
	x.t1st[key] = struct{}{}
	a.reseekMUPT1ST(key, st)
}

// reseekMUPT1ST files the downlink again among its RD's seekers after the
// route it is (the path that comes first) may have changed. Every change of
// that route is followed by an evaluation of the session, which calls this.
func (a *Applier) reseekMUPT1ST(key mupT1STKey, st *mupSessionState) {
	seeks := mupT1STSeeks(st)
	teid := st.route.TEID
	if seeks == st.seeking && (!seeks || teid == st.seekTEID) {
		return
	}
	x := a.mupRD(key.rd, false)
	if x == nil {
		return
	}
	if st.seeking {
		x.unfileSeeker(key, st.seekTEID)
	}
	st.seeking, st.seekTEID = seeks, teid
	if !seeks {
		return
	}
	x.root = x.root.edit(teid, 32, netip.Addr{}, func(n *mupTEIDNode, _ netip.Addr) {
		if n.seekers == nil {
			n.seekers = make(map[mupT1STKey]struct{})
		}
		n.seekers[key] = struct{}{}
	})
}

func (x *mupRDIndex) unfileSeeker(key mupT1STKey, teid uint32) {
	x.root = x.root.edit(teid, 32, netip.Addr{}, func(n *mupTEIDNode, _ netip.Addr) {
		delete(n.seekers, key)
	})
}

// unindexMUPT1ST takes a downlink that is forgotten out of its RD's index.
func (a *Applier) unindexMUPT1ST(key mupT1STKey, st *mupSessionState) {
	x := a.mupRD(key.rd, false)
	if x == nil {
		return
	}
	if st.seeking {
		x.unfileSeeker(key, st.seekTEID)
		st.seeking = false
	}
	delete(x.t1st, key)
	a.dropMUPRDIfEmpty(key.rd, x)
}

// reconcileMUPT1STGroupsOf evaluates the groups of the given downlinks, each
// once.
func (a *Applier) reconcileMUPT1STGroupsOf(keys []mupT1STKey) {
	if len(keys) == 0 {
		return
	}
	seen := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		g := mupT1STGroupOf(k)
		if _, ok := seen[g]; ok {
			continue
		}
		seen[g] = struct{}{}
		a.reconcileMUPT1STGroup(g)
	}
}
