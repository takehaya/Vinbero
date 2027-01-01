package apply

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// evpnRouteKey identifies an RT1, RT2 or RT3 NLRI by the fields BGP compares
// (RFC 7432 §7.1 to §7.3). The fields a route type does not use stay zero, and
// so does an ESI that is an attribute of the route and not part of its key.
type evpnRouteKey struct {
	typ  bgp.EVPNRouteType
	rd   string
	etag uint32
	esi  [bpf.ESILen]byte // RT1
	mac  string           // RT2
	ip   string           // RT2: host address; RT3: originating router
}

func evpnRouteKeyOf(r *bgp.EVPNRoute) evpnRouteKey {
	k := evpnRouteKey{typ: r.Type, rd: r.RD, etag: r.EthernetTag}
	switch r.Type {
	case bgp.EVPNRouteTypeEthernetAD:
		k.esi = r.ESI
	case bgp.EVPNRouteTypeMACIP:
		k.mac, k.ip = r.MAC, r.IPAddr
	case bgp.EVPNRouteTypeInclusiveMulticast:
		k.ip = r.IPAddr
	}
	return k
}

func (k evpnRouteKey) perES() bool {
	return k.typ == bgp.EVPNRouteTypeEthernetAD && k.etag == bgp.EVPNMaxEthernetTag
}

// The ledger key of each route type.
func (k evpnRouteKey) fdb() evpnFdbKey {
	return evpnFdbKey{rd: k.rd, etag: k.etag, mac: k.mac, ip: k.ip}
}
func (k evpnRouteKey) mcast() evpnMcastKey {
	return evpnMcastKey{rd: k.rd, etag: k.etag, origin: k.ip}
}

func (k evpnFdbKey) route() evpnRouteKey {
	return evpnRouteKey{typ: bgp.EVPNRouteTypeMACIP, rd: k.rd, etag: k.etag, mac: k.mac, ip: k.ip}
}

// evpnPath is the route one source (a neighbor, and with ADD-PATH one of its
// paths) announces for an NLRI.
type evpnPath struct {
	source    bgp.PathSource
	route     *bgp.EVPNRoute
	llgrStale bool
}

type esADEntry struct {
	singleActive bool
	llgrStale    bool
}

// comparePathSources orders the paths of an NLRI by preference: by peer
// address, then by ADD-PATH identifier. The order does not depend on which
// path arrived last. BGP's own preference (LOCAL_PREF, AS path, MED) is not
// looked at: a received EVPN or unicast route does not carry it.
func comparePathSources(a, b bgp.PathSource) int {
	return cmp.Or(a.Peer.Compare(b.Peer), cmp.Compare(a.PathID, b.PathID))
}

func (t *evpnTable) findPath(k evpnRouteKey, src bgp.PathSource) (int, bool) {
	return slices.BinarySearchFunc(t.paths[k], src, func(p evpnPath, s bgp.PathSource) int {
		return comparePathSources(p.source, s)
	})
}

// replacePath records r as the route src announces for k, or that src announces
// none when r is nil, and returns the one it announced before (nil without one).
func (a *Applier) replacePath(k evpnRouteKey, src bgp.PathSource, r *bgp.EVPNRoute, llgrStale bool) *bgp.EVPNRoute {
	t := a.evpn
	var old *bgp.EVPNRoute
	i, known := t.findPath(k, src)
	if known {
		old = t.paths[k][i].route
	}
	switch {
	case known && r != nil:
		t.paths[k][i].route = r
		t.paths[k][i].llgrStale = llgrStale
	case known:
		t.paths[k] = slices.Delete(t.paths[k], i, i+1)
		if len(t.paths[k]) == 0 {
			delete(t.paths, k)
			delete(t.places, k)
			trimDrainedIndex(&t.paths, &t.large.paths)
			trimDrainedIndex(&t.places, &t.large.places)
			t.countAD(k, -1)
			if k.typ == bgp.EVPNRouteTypeEthernetAD {
				a.retryAfterReleaseLocked(adTable(k))
			}
		}
	case r != nil:
		if len(t.paths[k]) == 0 {
			t.countAD(k, 1)
		}
		t.paths[k] = slices.Insert(t.paths[k], i, evpnPath{source: src, route: r, llgrStale: llgrStale})
	}
	// Count the replacement first. Replaying the only path must never
	// leave its mark unprotected, even briefly, above the history limit.
	t.indexRT2(k, r, 1)
	t.indexRT2(k, old, -1)
	return old
}

// countAD counts the Ethernet A-D NLRIs with a path, for adTableFull.
func (t *evpnTable) countAD(k evpnRouteKey, n int) {
	switch {
	case k.perES():
		t.perESRoutes += n
	case k.typ == bgp.EVPNRouteTypeEthernetAD:
		t.perEVIRoutes += n
	}
}

// adTableFull reports whether k is an Ethernet A-D NLRI without a path and
// there is no room for another one. Further paths of a known NLRI do not
// count: a second route reflector must not halve the table.
func (t *evpnTable) adTableFull(k evpnRouteKey) bool {
	if len(t.paths[k]) > 0 {
		return false
	}
	if k.perES() {
		return t.perESRoutes >= maxTrackedESADs
	}
	return t.perEVIRoutes >= maxTrackedEviADs
}

// esMemberOf is the attachment r is about, and whether it names one: a
// single-homed MAC has no ESI.
func esMemberOf(r *bgp.EVPNRoute) (esMemberKey, bool) {
	return esMemberKey{esi: r.ESI, pe: r.NextHop}, r.ESI != ([bpf.ESILen]byte{}) && r.NextHop != ""
}

// indexRT2 counts the path without walking the other sources of k.
func (t *evpnTable) indexRT2(k evpnRouteKey, r *bgp.EVPNRoute, delta int) {
	if r == nil || k.typ != bgp.EVPNRouteTypeMACIP {
		return
	}
	m, ok := esMemberOf(r)
	if !ok {
		return
	}
	if delta > 0 {
		if t.rt2ByES[m] == nil {
			t.rt2ByES[m] = make(map[evpnRouteKey]int)
			if e := t.esWithdrawn[m]; e != nil {
				t.esHistory.Remove(e)
				t.protectDeparture(m)
			}
		}
		t.rt2ByES[m][k]++
		return
	}
	if t.rt2ByES[m][k] > 1 {
		t.rt2ByES[m][k]--
		return
	}
	delete(t.rt2ByES[m], k)
	if len(t.rt2ByES[m]) == 0 {
		delete(t.rt2ByES, m)
		// After the last path, keep the mark for a late RT2 or a
		// plugin release only if it fits in the history budget.
		if t.clearDeparture(m) && len(t.esWithdrawn) < maxTrackedESADs {
			t.esWithdrawn[m] = t.esHistory.PushBack(m)
		}
	}
}

// departed reports whether r is an RT2 over an attachment its PE withdrew.
func (t *evpnTable) departed(r *bgp.EVPNRoute) bool {
	if r.Type != bgp.EVPNRouteTypeMACIP {
		return false
	}
	_, gone := t.esWithdrawn[esMemberKey{esi: r.ESI, pe: r.NextHop}]
	return gone
}

// applyEVPNPath records or forgets the path ev's source sent for an RT1, RT2
// or RT3 and brings the NLRI's state in line with the paths that are left.
//
// Every neighbor's path is delivered, and gobgp does not send the others again
// when one is withdrawn, so a withdrawal removes the state only with the last
// path. An UPDATE replaces its source's earlier path, so an unusable one ends
// that path whatever next hop it names, and leaves the other sources' alone.
// Caller holds evpnMu.
func (a *Applier) applyEVPNPath(ev bgp.RouteEvent) {
	k, r := evpnRouteKeyOf(ev.EVPN), ev.EVPN
	withdrawnPE, bdID := "", uint16(0)
	var err error
	if ev.IsWithdraw {
		r, withdrawnPE = nil, ev.EVPN.NextHop
	} else if bdID, err = a.resolveEVPNRoute(k, r); err != nil {
		a.logEVPNUnusable(ev, err)
		r = nil
	} else if k.typ == bgp.EVPNRouteTypeEthernetAD && a.evpn.adTableFull(k) {
		// Only an otherwise usable new NLRI needs another chance.
		if a.refuseCapacityLocked(adTable(k), bgp.FamilyEVPN) {
			a.logEVPNUnusable(ev, errors.New("the Ethernet A-D table is full"))
		}
		return
	}
	change := placeKept
	if k.typ == bgp.EVPNRouteTypeMACIP && r != nil {
		change = a.placeChange(k, r, bdID)
	}
	old := a.replacePath(k, ev.Source, r, ev.LLGRStale)
	switch {
	case k.perES():
		a.syncEVPNPerES(k, ev.Source, old, r, withdrawnPE, ev.LLGRStale)
	case k.typ == bgp.EVPNRouteTypeEthernetAD:
		a.syncEVPNPerEVI(evpnEviADKey{rd: k.rd, esi: k.esi, etag: k.etag, source: ev.Source}, r, bdID, ev.LLGRStale)
	default:
		if change != placeKept {
			a.changePlace(k, r, bdID, change)
		}
		a.syncEVPNRoute(k)
	}
}

// logEVPNUnusable logs why the route of ev is dropped. Routes no bridge
// domain imports are only counted while QuietVPNDenials runs: a loc-rib
// replay delivers every route of the other EVIs a route reflector carries.
// An RT2 whose bridge-domain part matches no local binding while an L3 VRF
// here installs its IRB host route logs at Debug instead of warning that the
// whole route is unusable. Caller holds evpnMu.
func (a *Applier) logEVPNUnusable(ev bgp.RouteEvent, err error) {
	if a.evpn.quiet && errors.Is(err, errEVPNNotImported) {
		a.evpn.quietDenied++
		return
	}
	r := ev.EVPN
	fields := []zap.Field{
		zap.Uint8("route_type", uint8(r.Type)), zap.String("rd", r.RD), zap.String("mac", r.MAC),
		zap.String("next_hop", r.NextHop), zap.Stringer("source", ev.Source), zap.Error(err),
	}
	if errors.Is(err, errEVPNNotImported) && a.installsEVPNIRBHostRoute(r, ev.ExcludedVRFs) {
		a.logger.Debug("EVPN RT2 matches no bridge-domain binding; dropping only its bridge-domain part and the one its source sent before", fields...)
		return
	}
	a.logger.Warn("EVPN route is not usable; dropping it and the one its source sent before", fields...)
}

// placeChange is what r, about to be recorded for the RT2 k, does to k's place
// if it becomes the path that counts. A copy of what is known keeps the place.
// When the import of what is known moved to bridge domain bdID, r, delivered
// again for it, moves the place there: r has the target that gave k its place,
// or that of the path that counts now (another source's copy may have taken
// over since). Anything else is news of where the host is.
func (a *Applier) placeChange(k evpnRouteKey, r *bgp.EVPNRoute, bdID uint16) placeChangeKind {
	before, beforeBD := a.announcedEVPNPath(k)
	known := before != nil && beforeBD == bdID && sameL2Target(before, r)
	if place, placed := a.evpn.places[k]; placed && place.bdID != bdID && (known || sameL2Target(place.route, r)) {
		return placeMoved
	}
	if known {
		return placeKept
	}
	return placeNews
}

// placeChangeKind is what an RT2 path does to the place of its route.
type placeChangeKind uint8

const (
	placeKept placeChangeKind = iota
	placeMoved
	placeNews
)

// changePlace applies change, the effect placeChange gave r on k's place, if
// r is the path of k that counts now. Another source's copy, which is not
// installed, neither moves the place nor is news.
func (a *Applier) changePlace(k evpnRouteKey, r *bgp.EVPNRoute, bdID uint16, change placeChangeKind) {
	if now, _ := a.announcedEVPNPath(k); now != r {
		return
	}
	if change == placeMoved {
		place := a.evpn.places[k]
		place.bdID = bdID
		a.evpn.places[k] = place
		return
	}
	a.evpn.lastPlace++
	a.evpn.places[k] = macPlace{seq: a.evpn.lastPlace, bdID: bdID, route: r}
}

// sameL2Target reports whether two RT2s send their MAC to the same place.
func sameL2Target(x, y *bgp.EVPNRoute) bool {
	return x.SRv6SID == y.SRv6SID && x.ESI == y.ESI && x.NextHop == y.NextHop
}

// errEVPNNotImported is the reason resolveEVPNRoute gives for a route whose
// route targets no bridge-domain binding imports.
var errEVPNNotImported = errors.New("match no bridge-domain binding")

// resolveEVPNRoute checks that r, a route of NLRI k, can be acted on, and
// returns the bridge domain it is for (0 for a per-ES Ethernet A-D, which is
// not imported into one).
func (a *Applier) resolveEVPNRoute(k evpnRouteKey, r *bgp.EVPNRoute) (uint16, error) {
	switch r.Type {
	case bgp.EVPNRouteTypeMACIP:
		if r.MAC == "" {
			return 0, errors.New("it has no MAC")
		}
	case bgp.EVPNRouteTypeEthernetAD:
		// Without a next hop it names no PE, so there is no saying whose
		// contribution it is.
		if r.ESI == ([bpf.ESILen]byte{}) || r.NextHop == "" {
			return 0, errors.New("it has no ESI or no next hop")
		}
	}
	if k.perES() {
		return 0, nil
	}
	bdID, ok := a.matchEVPNBD(r.RTs)
	if !ok {
		return 0, fmt.Errorf("route targets %v: %w", r.RTs, errEVPNNotImported)
	}
	if !isUsableSRv6SID(r.SRv6SID) {
		return 0, fmt.Errorf("SID %q is not a usable IPv6 SID", r.SRv6SID)
	}
	return bdID, nil
}

// announcedEVPNPath picks the path of k that counts: the first one in order
// that can be acted on. Non-stale paths precede LLGR_STALE paths (RFC 9494
// §4.4). A recorded path that no binding imports any more is passed over, and
// an RT2 over an attachment its PE withdrew comes after all others. It looks
// at routes only, not at what is installed.
func (a *Applier) announcedEVPNPath(k evpnRouteKey) (*bgp.EVPNRoute, uint16) {
	var best *bgp.EVPNRoute
	var bestBD uint16
	bestRank := 4
	for _, p := range a.evpn.paths[k] {
		bdID, err := a.resolveEVPNRoute(k, p.route)
		if err != nil {
			continue
		}
		rank := 0
		if a.evpn.departed(p.route) {
			rank += 2
		}
		if p.llgrStale {
			rank++
		}
		if rank < bestRank {
			best, bestBD, bestRank = p.route, bdID, rank
			if rank == 0 {
				return best, bestBD
			}
		}
	}
	return best, bestBD
}

// evpnTarget is a path that can be acted on and the bridge domain it is for.
type evpnTarget struct {
	route     *bgp.EVPNRoute
	bdID      uint16
	llgrStale bool
}

// installableEVPNPaths lists the paths of k to install, the preferred one first
// (see announcedEVPNPath). Non-stale paths precede LLGR_STALE paths within both
// usable and covered groups. One over an attachment its PE withdrew is in it
// only if the segment's aliasing group still forwards for the MAC, after all
// others.
func (a *Applier) installableEVPNPaths(k evpnRouteKey) []evpnTarget {
	var buckets [4][]evpnTarget
	for _, p := range a.evpn.paths[k] {
		bdID, err := a.resolveEVPNRoute(k, p.route)
		if err != nil {
			continue
		}
		t := evpnTarget{route: p.route, bdID: bdID, llgrStale: p.llgrStale}
		staleOff := 0
		if p.llgrStale {
			staleOff = 1
		}
		if !a.evpn.departed(p.route) {
			buckets[staleOff] = append(buckets[staleOff], t)
		} else if a.esGroupCovers(esDestKey{bdID: bdID, esi: p.route.ESI}) {
			buckets[2+staleOff] = append(buckets[2+staleOff], t)
		}
	}
	n := len(buckets[0]) + len(buckets[1]) + len(buckets[2]) + len(buckets[3])
	out := make([]evpnTarget, 0, n)
	for _, b := range buckets {
		out = append(out, b...)
	}
	return out
}

// syncEVPNRoute installs the preferred path of the RT2 or RT3 k, or the next one
// in order while that one cannot be (there is no free peer index, say), and
// removes k's state when it has none.
//
// BGP sends nothing more when a write fails here, so the route goes to
// routePending for the tracked pass. Caller holds evpnMu.
func (a *Applier) syncEVPNRoute(k evpnRouteKey) esOutcome {
	out := a.writeEVPNRoute(k)
	if out == esFailed {
		a.evpn.routePending[k] = struct{}{}
		a.evpn.writeFailed = true
		return out
	}
	delete(a.evpn.routePending, k)
	return out
}

func (a *Applier) writeEVPNRoute(k evpnRouteKey) esOutcome {
	paths := a.installableEVPNPaths(k)
	switch {
	case len(paths) == 0:
		return a.removeEVPNRoute(k)
	case k.typ == bgp.EVPNRouteTypeMACIP:
		return a.installEVPNMacIP(k.fdb(), paths)
	default:
		return a.installEVPNMcast(k.mcast(), paths)
	}
}

// removeEVPNRoute removes what the ledgers hold for k. A withdrawal may carry
// no attributes (MP_UNREACH has the NLRI only), so everything comes from the
// ledgers; an NLRI they do not hold is a no-op.
func (a *Applier) removeEVPNRoute(k evpnRouteKey) esOutcome {
	if k.typ == bgp.EVPNRouteTypeMACIP {
		if st, ok := a.evpn.fdb[k.fdb()]; ok && !a.withdrawEVPNMac(k.fdb(), st) {
			return esFailed
		}
	} else if st, ok := a.evpn.mcast[k.mcast()]; ok {
		a.withdrawEVPNMcast(k.mcast(), st.peer)
	}
	return esDone
}

// backed reports whether contribution fk is in the ledger and a path still asks
// for what it installed. One that could not be removed or replaced yet, or whose
// import was taken back, must not keep a MAC for other routes.
func (a *Applier) backed(fk evpnFdbKey) bool {
	st, held := a.evpn.fdb[fk]
	return held && a.asksFor(fk, st)
}

// departing reports whether st is over an attachment its PE withdrew and no
// group covers it: it is about to go, or could not be removed yet.
func (a *Applier) departing(st evpnFdbState) bool {
	_, gone := a.evpn.esWithdrawn[esMemberKey{esi: st.esi, pe: st.pe}]
	return gone && !a.esGroupCovers(esDestKey{bdID: st.bdID, esi: st.esi})
}

// syncEVPNPerES brings a segment in line after src's path for the per-ES
// Ethernet A-D NLRI k went from old to r (either may be nil). Unlike for RT2 and
// RT3 no path is preferred: a PE is attached to the segment while any
// path of any per-ES route names it, whatever RDs and next hops the others
// carry, and its withdrawal of the last one is the mass withdraw of RFC 7432
// §8.2.
//
// withdrawnPE is the next hop a synthetic withdrawal carries; it stands in for
// a path that is not recorded. The wire's withdrawals have none, and then there
// is no saying whose attachment it was. Caller holds evpnMu.
func (a *Applier) syncEVPNPerES(k evpnRouteKey, src bgp.PathSource, old, r *bgp.EVPNRoute, withdrawnPE string, llgrStale bool) {
	id := esADPath{rd: k.rd, source: src}
	was := esMemberKey{esi: k.esi, pe: withdrawnPE}
	if old != nil {
		was.pe = old.NextHop
		a.evpn.dropESAD(was, id)
	}
	leaves := was.pe != "" && k.esi != [bpf.ESILen]byte{} && len(a.evpn.esAD[was]) == 0 && (r == nil || r.NextHop != was.pe)
	temporary := false
	if leaves {
		// Marked before anything is reconciled, so a group that dissolves
		// meanwhile does not point its MACs back at the PE.
		delete(a.evpn.esAD, was)
		if _, marked := a.evpn.esWithdrawn[was]; !marked {
			temporary = old == nil
			a.evpn.markDeparted(was, temporary)
		}
	}
	if r != nil {
		a.attachES(esMemberKey{esi: k.esi, pe: r.NextHop}, id, r.SingleActive, llgrStale)
	}
	switch {
	case leaves:
		a.detachES(was)
		if temporary {
			// The route was never accepted here (a plugin claimed it, say), so
			// its PE is not waited for.
			a.evpn.clearDeparture(was)
		}
	case old != nil && r == nil:
		// The Single-Active or LLGR_STALE bit may have gone with the path.
		a.reconcileESDestsForESI(k.esi)
	}
}

// markDeparted records a new departure. Only real departures displace
// history. When all marks still protect RT2s, keep the new mark too.
// Caller holds evpnMu, as for protectDeparture and clearDeparture.
func (t *evpnTable) markDeparted(m esMemberKey, temporary bool) {
	if !temporary && len(t.esWithdrawn) >= maxTrackedESADs {
		if oldest := t.esHistory.Front(); oldest != nil {
			t.clearDeparture(oldest.Value.(esMemberKey))
		}
	}
	if len(t.rt2ByES[m]) != 0 {
		t.protectDeparture(m)
		return
	}
	t.esWithdrawn[m] = t.esHistory.PushBack(m)
}

func (t *evpnTable) protectDeparture(m esMemberKey) {
	if t.esBacked[m.esi] == nil {
		t.esBacked[m.esi] = make(map[string]struct{})
	}
	t.esBacked[m.esi][m.pe] = struct{}{}
	t.esWithdrawn[m] = nil
}

func (t *evpnTable) clearDeparture(m esMemberKey) bool {
	e, marked := t.esWithdrawn[m]
	if !marked {
		return false
	}
	delete(t.esWithdrawn, m)
	if e != nil {
		t.esHistory.Remove(e)
		return true
	}
	delete(t.esBacked[m.esi], m.pe)
	if len(t.esBacked[m.esi]) == 0 {
		delete(t.esBacked, m.esi)
	}
	return true
}

// attachES records path id's statement that m's PE is attached. The MACs its
// withdrawal had taken away come back with it: BGP does not send their
// unchanged RT2s again.
func (a *Applier) attachES(m esMemberKey, id esADPath, singleActive, llgrStale bool) {
	a.evpn.putESAD(m, id, esADEntry{singleActive: singleActive, llgrStale: llgrStale})
	returned := a.evpn.clearDeparture(m)
	a.reconcileESDestsForESI(m.esi)
	if returned {
		a.syncRT2sOver(m)
	}
}

// putESAD records path id's entry e for m in esAD and keeps esSingleActive.
// Caller holds evpnMu.
func (t *evpnTable) putESAD(m esMemberKey, id esADPath, e esADEntry) {
	t.dropESAD(m, id)
	if t.esAD[m] == nil {
		t.esAD[m] = make(map[esADPath]esADEntry)
	}
	t.esAD[m][id] = e
	if e.singleActive {
		t.esSingleActive[m.esi]++
	}
}

// dropESAD removes path id's entry for m from esAD, if it has one, and keeps
// esSingleActive. It leaves an empty map for m, which the caller removes.
// Caller holds evpnMu.
func (t *evpnTable) dropESAD(m esMemberKey, id esADPath) {
	e, ok := t.esAD[m][id]
	if !ok {
		return
	}
	delete(t.esAD[m], id)
	if !e.singleActive {
		return
	}
	if t.esSingleActive[m.esi]--; t.esSingleActive[m.esi] <= 0 {
		delete(t.esSingleActive, m.esi)
	}
}

// detachES is the mass withdraw of one {ESI, PE}. The segment's groups shrink
// first, so a MAC whose bridge domain still has a live aliasing group stays
// where it is: forwarding converges onto the surviving PEs at group level, and
// the departed PE's MACs go as their own withdrawals arrive, or when the group
// dissolves. The others are torn down here, or move to a path over another PE:
// one route instead of thousands. The mark (markDeparted) covers every RT2 path over the
// attachment, the installed one or not, so none of them takes a MAC over while
// the PE is away. Caller holds evpnMu.
func (a *Applier) detachES(m esMemberKey) {
	a.reconcileESDestsForESI(m.esi)
	before := len(a.evpn.fdb)
	a.syncRT2sOver(m)
	a.logger.Info("EVPN mass withdraw", zap.String("pe", m.pe), zap.Int("macs", before-len(a.evpn.fdb)))
}

// syncRT2sOver syncs every RT2 that has a path over m.
func (a *Applier) syncRT2sOver(m esMemberKey) {
	for _, k := range sortedRouteKeys(a.evpn.rt2ByES[m]) {
		a.syncEVPNRoute(k)
	}
}

// sortedRouteKeys lists the RT2 and RT3 keys of m in a fixed order, so the
// route that ends up with a MAC does not depend on the order of the map.
func sortedRouteKeys[V any](m map[evpnRouteKey]V) []evpnRouteKey {
	return slices.SortedFunc(maps.Keys(m), func(x, y evpnRouteKey) int {
		return cmp.Or(cmp.Compare(x.typ, y.typ), cmp.Compare(x.rd, y.rd), cmp.Compare(x.etag, y.etag),
			cmp.Compare(x.mac, y.mac), cmp.Compare(x.ip, y.ip))
	})
}

// esGroupCovers reports whether the aliasing group of dk forwards for the MACs
// of its segment. installed != nil: the group write is known good. A dest whose
// last reconcile failed may still list a withdrawn PE, so it does not count.
func (a *Applier) esGroupCovers(dk esDestKey) bool {
	d := a.evpn.esDests[dk]
	return d != nil && d.active && d.installed != nil
}
