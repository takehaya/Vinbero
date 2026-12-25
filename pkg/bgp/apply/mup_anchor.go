package apply

import (
	"net/netip"
	"slices"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// The GTP4 downlink source embed (mupGTP4DownlinkSrc) takes the UPF IPv4
// anchor of a downlink without a usable IPv4 Source Address from the T2STs of
// its RD: the IPv4 endpoint of the one whose TEID prefix covers the
// downlink's TEID, the longest prefix first, and among equals one that is not
// LLGR_STALE (RFC 9494 §4.4) before a stale one, then the lowest endpoint.
// mupRDIndex keeps what that choice needs per RD, so that choosing an anchor
// costs the same however many sessions the RD has, and finding the downlinks
// whose anchor an uplink changes looks only at those its TEID prefix covers:
//
//   - anchors holds the endpoints of the RD's T2STs (withdrawn ones are no
//     anchor) by TEID prefix, parsed and in that order, so the anchor for a
//     TEID is the first endpoint of the longest prefix that has one.
//   - seekers holds the downlinks whose source embed looks for an anchor by
//     the same TEID prefixes, for each prefix length an uplink of the RD has
//     had, so the downlinks an uplink of one TEID prefix may anchor are one
//     lookup.
//   - t1st holds every downlink of the RD, for a change of its binding.
//
// An uplink that is advertised again changes nothing here, so it evaluates no
// downlink; one that arrives or goes evaluates only the downlinks whose anchor
// it changes.
type mupRDIndex struct {
	t1st map[mupT1STKey]struct{}
	// anchors maps a TEID prefix to the endpoints of the T2STs with that
	// prefix, one per T2ST (two TEIDs that differ past the prefix length
	// can share an endpoint), in the order compareMUPAnchors gives.
	// anchorLens counts the T2STs per prefix length.
	anchors    map[mupTEIDPrefix][]mupAnchor
	anchorLens [33]int
	// seekTEID is the TEID of each downlink that seeks an anchor; seekers
	// files them by TEID prefix for each length in seekLens.
	seekTEID map[mupT1STKey]uint32
	seekers  map[mupTEIDPrefix]map[mupT1STKey]struct{}
	seekLens uint64
}

// mupTEIDPrefix is the first bits bits of a TEID (the rest zero).
type mupTEIDPrefix struct {
	teid uint32
	bits uint8
}

// mupAnchor is the endpoint of a T2ST as an anchor, and whether the T2ST
// is LLGR_STALE.
type mupAnchor struct {
	stale bool
	ep    netip.Addr
}

func compareMUPAnchors(x, y mupAnchor) int {
	if x.stale != y.stale {
		if x.stale {
			return 1
		}
		return -1
	}
	return x.ep.Compare(y.ep)
}

func newMUPTEIDPrefix(teid uint32, bits uint8) mupTEIDPrefix {
	return mupTEIDPrefix{teid: maskMUPTEID(teid, bits), bits: bits}
}

func (x *mupRDIndex) empty() bool {
	return len(x.t1st) == 0 && len(x.anchors) == 0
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
	if x.empty() {
		delete(a.mupByRD, rd)
	}
}

// mupT2STAnchor returns the UPF IPv4 anchor for a downlink of rd with the
// given TEID: the first endpoint (compareMUPAnchors) among the T2STs of the
// longest TEID prefix that covers it.
func (a *Applier) mupT2STAnchor(rd string, teid uint32) (netip.Addr, bool) {
	x := a.mupByRD[rd]
	if x == nil {
		return netip.Addr{}, false
	}
	return x.anchorFor(teid, 0)
}

// anchorFor is mupT2STAnchor among the prefixes of at least minBits bits.
func (x *mupRDIndex) anchorFor(teid uint32, minBits uint8) (netip.Addr, bool) {
	for bits := 32; bits >= int(minBits); bits-- {
		if x.anchorLens[bits] == 0 {
			continue
		}
		if eps := x.anchors[newMUPTEIDPrefix(teid, uint8(bits))]; len(eps) > 0 {
			return eps[0].ep, true
		}
	}
	return netip.Addr{}, false
}

// mupT2STAnchorAddr returns the endpoint a T2ST anchors downlinks with:
// only IPv4 endpoints of a TEID prefix of at most 32 bits are anchors.
func mupT2STAnchorAddr(key mupT2STKey) (netip.Addr, bool) {
	if key.teidLen > 32 {
		return netip.Addr{}, false
	}
	ep, err := netip.ParseAddr(key.endpoint)
	if err != nil || !ep.Is4() {
		return netip.Addr{}, false
	}
	return ep, true
}

// addMUPT2STAnchor files a T2ST that is not withdrawn among its RD's
// anchors, once. It returns the downlinks whose anchor this changes.
func (a *Applier) addMUPT2STAnchor(key mupT2STKey, st *mupSessionState) []mupT1STKey {
	ep, ok := mupT2STAnchorAddr(key)
	if !ok || st.anchorFiled {
		return nil
	}
	st.anchorFiled, st.anchorStale = true, st.llgrStale
	x := a.mupRD(key.rd, true)
	if x.anchors == nil {
		x.anchors = make(map[mupTEIDPrefix][]mupAnchor)
	}
	p := newMUPTEIDPrefix(key.teid, key.teidLen)
	eps := x.anchors[p]
	an := mupAnchor{stale: st.llgrStale, ep: ep}
	i, found := slices.BinarySearchFunc(eps, an, compareMUPAnchors)
	x.anchors[p] = slices.Insert(eps, i, an)
	x.anchorLens[p.bits]++
	if i > 0 || found {
		return nil // the first endpoint of the prefix stays
	}
	return a.mupAnchorMoved(key.rd, x, p)
}

// dropMUPT2STAnchor takes a T2ST out of its RD's anchors, when it is filed.
// It returns the downlinks whose anchor this changes.
func (a *Applier) dropMUPT2STAnchor(key mupT2STKey, st *mupSessionState) []mupT1STKey {
	if !st.anchorFiled {
		return nil
	}
	st.anchorFiled = false
	ep, _ := mupT2STAnchorAddr(key)
	an := mupAnchor{stale: st.anchorStale, ep: ep}
	x := a.mupRD(key.rd, false)
	p := newMUPTEIDPrefix(key.teid, key.teidLen)
	eps := x.anchors[p]
	i, found := slices.BinarySearchFunc(eps, an, compareMUPAnchors)
	if !found {
		return nil
	}
	eps = slices.Delete(eps, i, i+1)
	x.anchorLens[p.bits]--
	if len(eps) == 0 {
		delete(x.anchors, p)
	} else {
		x.anchors[p] = eps
	}
	var moved []mupT1STKey
	if i == 0 && (len(eps) == 0 || eps[0] != an) {
		moved = a.mupAnchorMoved(key.rd, x, p)
	}
	a.dropMUPRDIfEmpty(key.rd, x)
	return moved
}

// refileMUPT2STAnchor files a T2ST among its RD's anchors again after the
// path that comes first changed between LLGR_STALE and fresh. It returns the
// downlinks whose anchor this changes.
func (a *Applier) refileMUPT2STAnchor(key mupT2STKey, st *mupSessionState) []mupT1STKey {
	if !st.anchorFiled || st.anchorStale == st.llgrStale {
		return nil
	}
	moved := a.dropMUPT2STAnchor(key, st)
	return append(moved, a.addMUPT2STAnchor(key, st)...)
}

// mupAnchorMoved returns the downlinks of rd that take their anchor from the
// TEID prefix p, whose first endpoint has just changed: those p covers and
// no longer prefix with an endpoint covers. Only downlinks whose RD's binding
// embeds the anchor are looked at; a binding change evaluates every
// downlink of the RD (ReconcileMUPGTP4SrcForRD).
func (a *Applier) mupAnchorMoved(rd string, x *mupRDIndex, p mupTEIDPrefix) []mupT1STKey {
	if _, ok := a.mupGTP4SrcPrefixForRD(rd); !ok {
		return nil
	}
	x.fileSeekers(p.bits)
	var moved []mupT1STKey
	for k := range x.seekers[p] {
		if _, longer := x.anchorFor(x.seekTEID[k], p.bits+1); !longer {
			moved = append(moved, k)
		}
	}
	return moved
}

// fileSeekers files every seeking downlink of the RD under its bits-bit
// TEID prefix, the first time an uplink of that prefix length changes the
// anchors. The files are kept while the RD has downlinks, so a prefix
// length costs this walk once.
func (x *mupRDIndex) fileSeekers(bits uint8) {
	if x.seekLens&(1<<bits) != 0 {
		return
	}
	x.seekLens |= 1 << bits
	for k, teid := range x.seekTEID {
		x.fileSeeker(k, newMUPTEIDPrefix(teid, bits))
	}
}

func (x *mupRDIndex) fileSeeker(k mupT1STKey, p mupTEIDPrefix) {
	if x.seekers == nil {
		x.seekers = make(map[mupTEIDPrefix]map[mupT1STKey]struct{})
	}
	addToSet(&x.seekers, p, k)
}

// mupT1STSeeks reports whether the GTP4 source embed of a downlink takes its
// anchor from a T2ST: a GTP4 session without a usable IPv4 Source Address
// (mupGTP4DownlinkSrc).
func mupT1STSeeks(r *bgp.MUPRoute) bool {
	if ep, err := netip.ParseAddr(r.Endpoint); err != nil || !ep.Is4() {
		return false
	}
	_, own := mupT1STSourceV4(r)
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
	seeks := mupT1STSeeks(&st.route)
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
	if x.seekTEID == nil {
		x.seekTEID = make(map[mupT1STKey]uint32)
	}
	x.seekTEID[key] = teid
	for bits := range uint8(33) {
		if x.seekLens&(1<<bits) != 0 {
			x.fileSeeker(key, newMUPTEIDPrefix(teid, bits))
		}
	}
}

func (x *mupRDIndex) unfileSeeker(key mupT1STKey, teid uint32) {
	delete(x.seekTEID, key)
	for bits := range uint8(33) {
		if x.seekLens&(1<<bits) != 0 {
			removeFromSet(x.seekers, newMUPTEIDPrefix(teid, bits), key)
		}
	}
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
	if len(x.t1st) == 0 {
		// No downlink is left to seek: the files go with them, and are
		// made again for the prefix lengths that change next.
		x.seekers, x.seekLens = nil, 0
	}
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
