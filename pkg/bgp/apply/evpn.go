package apply

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// EVPN RT4 membership is bounded so a peer flooding crafted Ethernet Segment
// routes cannot grow the in-memory tables without limit.
const (
	maxTrackedESIs   = 256                               // distinct ESIs whose membership we track
	maxMembersPerESI = 32                                // member PE sources per ESI (DF candidates)
	maxESPaths       = maxTrackedESIs * maxMembersPerESI // includes duplicate paths/RDs
)

// fdbBdOps is the subset of bpf.MapOperations the EVPN applier writes:
// the FDB (MAC -> peer), the per-PE bd_peer encap entry, and the Ethernet
// Segment (ESI) table that DF election drives.
type fdbBdOps interface {
	CreateEsiPeer(esi [bpf.ESILen]byte, source [bpf.IPv6AddrLen]byte) error
	DeleteEsiPeer(esi [bpf.ESILen]byte, source [bpf.IPv6AddrLen]byte) error
	ListFdbOwners() (map[bpf.FdbKey]bpf.OwnerTag, error)
	ListBdPeerOwners() (map[bpf.BdPeerKey]bpf.OwnerTag, error)
	GetFdbOwner(bdID uint16, mac net.HardwareAddr) (bpf.OwnerTag, bool, error)
	GetBdPeerOwner(bdID, index uint16) (bpf.OwnerTag, bool, error)
	CreateFdbOwned(bdID uint16, mac net.HardwareAddr, entry *bpf.FdbEntry, owner bpf.OwnerTag) error
	DeleteFdbOwned(bdID uint16, mac net.HardwareAddr, owner bpf.OwnerTag) error
	CreateBdPeerOwned(bdID, index uint16, entry *bpf.HeadendEntry, esi [bpf.ESILen]byte, remoteSrc [bpf.IPv6AddrLen]byte, writeReverse bool, owner bpf.OwnerTag) error
	// DeleteBdPeer reports whether the forward entry existed; false with a
	// nil error is an already-free slot, and an error is always paired with
	// the occupancy the caller's ledger must keep.
	DeleteBdPeerOwned(bdID, index uint16, owner bpf.OwnerTag) (bool, error)
	// CreateBdPeerAtFreeIndex probes for the lowest free index and installs
	// the peer under one critical section, so a concurrent writer (the
	// operator RPC path) cannot land on the same slot.
	CreateBdPeerAtFreeIndexOwned(bdID uint16, entry *bpf.HeadendEntry, esi [bpf.ESILen]byte, remoteSrc [bpf.IPv6AddrLen]byte, writeReverse bool, owner bpf.OwnerTag) (uint16, error)
	// UpdateBdPeersOwned rewrites existing bd_peer entries of one bridge
	// domain in place (the forward entry and its ESI side entry; not the
	// reverse map) and rebuilds the BD's BUM flood state once. It returns
	// one error per update, nil where the update was written.
	UpdateBdPeersOwned(bdID uint16, updates []bpf.BdPeerUpdate, owner bpf.OwnerTag) []error
	// FindFreeBdPeerIndex returns the lowest bd_peer index not in use in the
	// real map, so a BGP-allocated peer never collides with an operator-created
	// or restart-pinned entry.
	FindFreeBdPeerIndex(bdID uint16) uint16
	// ListBdPeers / ListFdb back the startup sweep of the ES peers -- and
	// the FDB entries pointing at them -- that a previous run left in the
	// pinned maps.
	ListBdPeers() (map[bpf.BdPeerKey]*bpf.HeadendEntry, error)
	ListFdb() (map[bpf.FdbKey]*bpf.FdbEntry, error)
	// GetEsi / SetEsiDfPe drive DF election: GetEsi reports whether this PE
	// locally attaches the segment (and its local source), SetEsiDfPe writes
	// the elected DF's source address. RT4 never creates an ES locally; the
	// operator declares attachment via `vbctl es create --local-attached`.
	GetEsi(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error)
	SetEsiDfPe(esi [bpf.ESILen]byte, dfAddr [bpf.IPv6AddrLen]byte) (*bpf.EsiEntry, error)
}

// evpnPeerKey identifies a remote PE within a bridge domain by its End.DT2U
// transport SID. Every MAC learned from that PE shares one bd_peer entry.
type evpnPeerKey struct {
	bdID uint16
	sid  string
}

// evpnFdbKey is the stable identity of an RT2 NLRI ({RD, EthernetTag, MAC,
// IP}), used as a reverse index so a withdrawal -- whose path attributes
// (route targets, Prefix-SID) may be absent -- can still find the bridge
// domain and peer the advertisement installed. ip is "" for a MAC-only route:
// a PE may advertise that one and one per host address, and each of them
// backs the MAC on its own.
type evpnFdbKey struct {
	rd   string
	etag uint32
	mac  string
	ip   string
}

type evpnPeerState struct {
	index uint16
	refs  int
	// src is the encapsulation source the bd_peer entry was last written
	// with, and esi the ESI its side entry was written with, so
	// reconcileEVPNSource can rewrite the entry in place when the source
	// locator moves. The reverse-map entry is keyed by the remote PE's
	// source and holds the index and ESI, none of which the local source
	// changes, so that rewrite leaves it alone.
	src [bpf.IPv6AddrLen]byte
	esi [bpf.ESILen]byte
}

type evpnFdbState struct {
	bdID uint16
	mac  net.HardwareAddr
	peer evpnPeerKey
	// esi and pe record which multi-homed segment and which PE taught us
	// this MAC, so a mass withdraw can find every MAC one PE contributed to
	// a segment. esi is all-zero for a single-homed MAC, which is not
	// indexed: there is no segment to converge off.
	esi [bpf.ESILen]byte
	pe  string
}

// dpKey is the FDB entry the contribution stands behind.
func (st evpnFdbState) dpKey() macDPKey {
	return macDPKey{bdID: st.bdID, mac: st.mac.String()}
}

// esMemberKey identifies one PE's contribution to one Ethernet Segment.
type esMemberKey struct {
	esi [bpf.ESILen]byte
	pe  string
}

// evpnMcastKey is the stable identity of an RT3 Inclusive Multicast NLRI
// ({RD, EthernetTag, originating router IP}); PEs that use one RD differ in
// origin only. A withdrawal -- whose route targets may be absent -- recovers
// the flood bd_peer from this reverse index.
type evpnMcastKey struct {
	rd     string
	etag   uint32
	origin string
}

// evpnMcastState records the BUM flood bd_peer an RT3 stands behind: the
// bridge domain and End.DT2M SID it resolved to, the key of evpnTable.floods.
type evpnMcastState struct {
	evpnPeerKey
	// pe is the advertising PE (the route's next hop), recorded so an
	// unusable re-advertisement tears the flood peer down only when it
	// comes from the same PE.
	pe string
}

// evpnTable holds the EVPN applier's in-memory bookkeeping. peers, fdb, mcast
// and floods are touched from the GoBGP RouteHandler goroutine (applyEVPN) and
// from the RPC-driven ReplayEVPN; both take Applier.evpnMu, and any new
// accessor must too. esMembers and DF election have their own lock: the operator path
// (es create -> ReelectDF) re-runs election from the RPC goroutine, so esMu
// serializes esMembers access and electDF (esMu nests inside evpnMu on the
// applyEVPN path and is taken alone by ReelectDF -- one direction only).
type evpnTable struct {
	peers map[evpnPeerKey]*evpnPeerState
	fdb   map[evpnFdbKey]evpnFdbState
	mcast map[evpnMcastKey]evpnMcastState
	// floods holds the BUM flood bd_peers. RT3s that name one End.DT2M SID in
	// one bridge domain share one: a PE that advertises its SID under a second
	// RD or originating router IP must not get every BUM frame twice.
	floods map[evpnPeerKey]*evpnPeerState
	// esMembers maps an ESI to the set of member PE source IPs learned from
	// RT4 (Ethernet Segment routes), the candidate set for DF election.
	// All four membership ledgers are guarded by esMu; esApplied records
	// only successful writes, retaining failures for a later retry.
	esMembers map[[bpf.ESILen]byte]map[string]struct{}
	esMu      sync.Mutex
	esPaths   map[esPathKey]esPeerKey
	esRefs    map[esPeerKey]int
	esApplied map[esPeerKey]struct{}
	// macsByES indexes the MACs each PE taught us on each Ethernet Segment.
	// It exists for mass withdraw (RFC 7432 §8.2): when a PE withdraws its
	// per-ES Ethernet A-D route it is saying the whole segment is gone, and
	// waiting for a withdrawal per MAC would keep blackholing traffic for as
	// long as that takes. Guarded by evpnMu, like fdb itself.
	macsByES map[esMemberKey]map[evpnFdbKey]struct{}

	// Aliasing state (see evpn_alias.go), guarded by evpnMu like fdb.
	// esAD records each PE's per-ES Ethernet A-D (value: the Single-Active
	// bit -- true forbids aliasing), eviAD each per-EVI A-D contribution,
	// esDests the programmed group per {bd, ESI}, and macContribs the RT2
	// ledger entries sharing one data-plane {bd, MAC} key.
	esAD map[esMemberKey]bool
	// esADByNLRI maps a per-ES NLRI ({RD, ESI}) to the PE it last named,
	// so a re-advertisement under a new next hop -- an implicit replace,
	// the NLRI identity carries no PE -- drops the old PE's contribution.
	esADByNLRI  map[esNLRIKey]string
	eviAD       map[evpnEviADKey]eviADState
	esDests     map[esDestKey]*esDest
	macContribs map[macDPKey]map[evpnFdbKey]struct{}
	// fdbFrom names the contribution each shared FDB entry was last written
	// from, so the withdrawal of another one leaves the entry alone.
	fdbFrom map[macDPKey]evpnFdbKey
	// esWithdrawn marks a {ESI, PE} whose per-ES A-D was withdrawn while an
	// aliasing group still covered its MACs, so a later dissolve knows to
	// finish the mass withdraw for them instead of pointing them back at
	// the departed PE. Cleared when the PE re-advertises the per-ES route
	// or its last indexed MAC drains.
	esWithdrawn map[esMemberKey]struct{}
	// esPending holds the segments the next ReconcileTracked looks at again:
	// a write or teardown for them failed, or they could not be formed for
	// lack of the source locator. esSrc is the source the aliasing groups
	// were last reconciled with; only when it changes does that pass visit
	// every programmed segment.
	esPending  map[esDestKey]struct{}
	esSrc      [bpf.IPv6AddrLen]byte
	esSrcValid bool
	// writeFailed records that a write of tracked EVPN state (a segment)
	// failed while evpnMu was held; see Applier.flushTrackedFailure.
	writeFailed bool
	// replayUnwritten is set while ReplayAndReconcile delivers a replay, and
	// counts the routes that delivery could not write (see evpnUnwritten).
	replayUnwritten *int
	// Segment group id allocation, in the partition above esGroupIDBase.
	nextGroupID  uint32
	freeGroupIDs []uint32
}

func newEVPNTable() *evpnTable {
	return &evpnTable{
		peers:       make(map[evpnPeerKey]*evpnPeerState),
		fdb:         make(map[evpnFdbKey]evpnFdbState),
		mcast:       make(map[evpnMcastKey]evpnMcastState),
		floods:      make(map[evpnPeerKey]*evpnPeerState),
		macsByES:    make(map[esMemberKey]map[evpnFdbKey]struct{}),
		esMembers:   make(map[[bpf.ESILen]byte]map[string]struct{}),
		esPaths:     make(map[esPathKey]esPeerKey),
		esRefs:      make(map[esPeerKey]int),
		esApplied:   make(map[esPeerKey]struct{}),
		esAD:        make(map[esMemberKey]bool),
		esADByNLRI:  make(map[esNLRIKey]string),
		eviAD:       make(map[evpnEviADKey]eviADState),
		esDests:     make(map[esDestKey]*esDest),
		macContribs: make(map[macDPKey]map[evpnFdbKey]struct{}),
		fdbFrom:     make(map[macDPKey]evpnFdbKey),
		esWithdrawn: make(map[esMemberKey]struct{}),
		esPending:   make(map[esDestKey]struct{}),
	}
}

// releaseIndex drops one reference to key's peer and reports whether the peer
// is now unreferenced (so the caller deletes the bd_peer).
func (t *evpnTable) releaseIndex(key evpnPeerKey) (uint16, bool) {
	st, ok := t.peers[key]
	if !ok {
		return 0, false
	}
	st.refs--
	if st.refs > 0 {
		return st.index, false
	}
	delete(t.peers, key)
	return st.index, true
}

// remoteSrcOrLocal renders the advertising PE's source (derived from the SID
// locator) as a 16-byte reverse-map key, falling back to the local encap
// source when it could not be derived, so the reverse entry stays
// self-consistent for delete.
func remoteSrcOrLocal(remoteSrc string, local [bpf.IPv6AddrLen]byte) [bpf.IPv6AddrLen]byte {
	if addr, err := netip.ParseAddr(remoteSrc); err == nil && addr.Is6() && !addr.Is4In6() {
		return addr.As16()
	}
	return local
}

// matchEVPNBD resolves a received EVPN route's route-targets to a bridge
// domain: MatchImportForFamily matches the binding and returns the bd_id of
// the matched VRF's bridge facet, skipping facet-less bindings under
// FamilyEVPN. The zero-bd guard stays as belt-and-suspenders so an EVPN
// install without a real bridge domain is impossible.
func (a *Applier) matchEVPNBD(rts []string) (uint16, bool) {
	_, bdID, ok := a.vrfBindings.MatchImportForFamily(rts, bgp.FamilyEVPN)
	if !ok || bdID == 0 {
		return 0, false
	}
	return bdID, true
}

// isUsableSRv6SID reports whether sid is a global-scope IPv6 SID a remote
// PE can be reached at. An unparseable, IPv4-mapped, unspecified (::),
// loopback (::1), link-local (fe80::/10), or multicast (ff00::/8) address
// would install a black-hole or wrong-target peer, so callers reject the
// route -- the same shape the next-hop validator in pkg/bgp enforces.
func isUsableSRv6SID(sid string) bool {
	addr, err := netip.ParseAddr(sid)
	return err == nil && addr.Is6() && !addr.Is4In6() && !addr.IsUnspecified() &&
		!addr.IsLoopback() && !addr.IsLinkLocalUnicast() && !addr.IsMulticast()
}

func (a *Applier) applyEVPN(ev bgp.RouteEvent) {
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	defer a.flushTrackedFailure(&a.evpn.writeFailed)
	a.applyEVPNLocked(ev)
}

// applyEVPNLocked dispatches one EVPN route. Caller holds evpnMu.
func (a *Applier) applyEVPNLocked(ev bgp.RouteEvent) {
	r, withdraw := ev.EVPN, ev.IsWithdraw
	switch r.Type {
	case bgp.EVPNRouteTypeMACIP:
		a.applyEVPNMacIP(r, withdraw)
	case bgp.EVPNRouteTypeInclusiveMulticast:
		a.applyEVPNInclusiveMulticast(r, withdraw)
	case bgp.EVPNRouteTypeEthernetSegment:
		a.applyEVPNEthernetSegment(ev)
	case bgp.EVPNRouteTypeEthernetAD:
		a.applyEVPNEthernetAD(r, withdraw)
	default:
		// RT5 IP Prefix is not decoded, so it never reaches here.
	}
}

// applyEVPNEthernetAD handles RT1 Ethernet A-D in both its forms (RFC 7432
// §8.2, §8.4). The per-ES route declares a PE's attachment to the segment
// and, on withdrawal, is the mass-withdraw signal; the per-EVI route carries
// the aliasing SID. Both feed the segment ECMP groups in evpn_alias.go.
// Caller holds evpnMu.
func (a *Applier) applyEVPNEthernetAD(r *bgp.EVPNRoute, withdraw bool) {
	if r.IsPerES() {
		a.applyEVPNPerESAD(r, withdraw)
		return
	}
	a.applyEVPNPerEVIAD(r, withdraw)
}

// ReplayEVPN re-applies the current EVPN loc-rib through the receive path.
// VrfBridgeAttach / commitBinding call it after the EVPN import surface
// widens (a bridge facet attached, an import RT added): a route that arrived
// while no binding+facet could match it was dropped fail-closed and the
// watch stream never re-delivers it, so the rib snapshot is the only way to
// rescue it. snapshot is a closure over bgp.RouteLister.ListRoutes; every
// install it triggers is idempotent, so replaying already-applied routes is
// a no-op.
//
// evpnMu is held across the snapshot AND the re-applies, which makes any
// interleaving with the live watch goroutine converge: a route withdrawn
// before the snapshot is not in it, and a withdraw racing the replay blocks
// on evpnMu and lands after, overwriting the re-install. Holding the mutex
// across ListRoutes cannot deadlock: gobgp's watch delivery runs on a
// dedicated goroutine fed by an unbounded queue, so the mgmt loop ListRoutes
// waits on never blocks on our callback.
//
// The snapshot carries every known path per NLRI (best first), so where two
// peers advertise the same NLRI with different attributes the last replayed
// path wins -- the same last-write-wins the live stream has. RT4 instead
// retains every NLRI/PathSource reference, so withdrawing one reflected path
// does not remove another path's RX membership or DF candidacy.
func (a *Applier) ReplayEVPN(snapshot func(bgp.RouteHandler) error) error {
	a.evpnMu.Lock()
	defer a.evpnMu.Unlock()
	defer a.flushTrackedFailure(&a.evpn.writeFailed)
	n := 0
	err := snapshot(func(ev bgp.RouteEvent) {
		// Rib-resident paths always carry IsWithdraw=false; the guard keeps a
		// misbehaving snapshot from turning the rescue into a teardown.
		if ev.Family != bgp.FamilyEVPN || ev.EVPN == nil || ev.IsWithdraw {
			return
		}
		a.applyEVPNLocked(ev)
		n++
	})
	// An empty replay still retries a failed final membership deletion.
	a.evpn.esMu.Lock()
	a.syncESPeers()
	a.evpn.esMu.Unlock()
	if err != nil {
		return fmt.Errorf("replay EVPN rib: %w", err)
	}
	a.logger.Debug("replayed EVPN loc-rib", zap.Int("routes", n))
	return nil
}

func (a *Applier) applyEVPNMacIP(r *bgp.EVPNRoute, withdraw bool) {
	if r.MAC == "" {
		a.logger.Warn("EVPN RT2 has no MAC; skipping", zap.String("rd", r.RD))
		return
	}
	fk := evpnFdbKey{rd: r.RD, etag: r.EthernetTag, mac: r.MAC, ip: r.IPAddr}

	if withdraw {
		// A withdrawal may carry no route targets, so the bridge domain and
		// peer are recovered from the reverse index rather than re-resolved
		// from RTs. An unknown withdraw is a no-op.
		if st, ok := a.evpn.fdb[fk]; ok {
			a.withdrawEVPNMac(fk, st)
		}
		return
	}

	mac, err := net.ParseMAC(r.MAC)
	if err != nil {
		a.logger.Error("parse EVPN MAC", zap.String("mac", r.MAC), zap.Error(err))
		return
	}
	// dropTracked fails closed for an unusable re-advertisement of a
	// tracked NLRI: a BGP UPDATE is an implicit replace, so a MAC learned
	// from an earlier advertisement must not keep forwarding over a path
	// the route no longer backs (same rule as the per-EVI A-D applier).
	// Teardown is confined to the PE that taught us the MAC (the EVPN
	// next hop survives route reflection unchanged): an unusable claim
	// from a different PE must not move or clear another PE's entry.
	dropTracked := func() {
		if st, ok := a.evpn.fdb[fk]; ok && st.pe == r.NextHop {
			a.withdrawEVPNMac(fk, st)
		}
	}
	bdID, ok := a.matchEVPNBD(r.RTs)
	if !ok {
		dropTracked()
		a.logger.Warn("EVPN RT2 matches no bridge-domain binding; dropping",
			zap.String("mac", r.MAC), zap.Strings("rts", r.RTs))
		return
	}
	if r.SRv6SID == "" {
		dropTracked()
		a.logger.Warn("EVPN RT2 has no SRv6 SID; removing any previous entry",
			zap.String("mac", r.MAC), zap.String("rd", r.RD))
		return
	}
	// The End.DT2U SID must be a routable IPv6 SID; see isUsableSRv6SID.
	if !isUsableSRv6SID(r.SRv6SID) {
		dropTracked()
		a.logger.Warn("EVPN RT2 SID is not a usable IPv6 SID; removing any previous entry",
			zap.String("mac", r.MAC), zap.String("sid", r.SRv6SID))
		return
	}
	pk := evpnPeerKey{bdID: bdID, sid: r.SRv6SID}

	// Re-advertise / MAC move: an unchanged NLRI returns early so a second
	// install would not bump refs and leak the bd_peer slot. Any changed
	// dimension tears the old mapping down first so its peer ref, FDB entry
	// and segment index release before the new install. ESI and PE are part
	// of the comparison: an RT2 re-advertised with a different ESI is how a
	// host joins or leaves a multi-homed segment (the ESI is not in the
	// route key), and skipping it would leave the MAC in the wrong segment
	// index -- missed by that segment's mass withdraw, kept in one it left.
	if prev, ok := a.evpn.fdb[fk]; ok {
		if prev.peer == pk && prev.bdID == bdID && prev.esi == r.ESI && prev.pe == r.NextHop {
			return
		}
		a.withdrawEVPNMac(fk, prev)
	}

	src, ok := a.resolveEVPNMacIPSource(pk, r)
	if !ok {
		return
	}
	entry, err := buildL2HeadendEntryFrom(src, r.SRv6SID, bdID, true)
	if err != nil {
		a.logger.Error("build EVPN headend entry",
			zap.String("mac", r.MAC), zap.Error(err))
		return
	}
	rsrc := remoteSrcOrLocal(r.RemoteSrc, entry.SrcAddr)
	idx, ok := a.acquireEVPNPeer(bdID, pk, r, entry, rsrc)
	if !ok {
		return
	}
	// A MAC behind an aliased segment points at the segment's ES peer, so
	// every all-active PE forwards for it; otherwise at the advertising PE's
	// own peer. The per-PE peer is allocated either way: the RX path needs
	// its reverse-map entry, and it is the fallback target when aliasing
	// dissolves.
	fdbIdx := idx
	if d := a.evpn.esDests[esDestKey{bdID: bdID, esi: r.ESI}]; d != nil && d.active {
		fdbIdx = d.peerIdx
	}
	st := evpnFdbState{bdID: bdID, mac: mac, peer: pk, esi: r.ESI, pe: r.NextHop}
	if err := a.writeEVPNFdb(fk, st, fdbIdx); err != nil {
		a.evpnUnwritten()
		a.logger.Error("install EVPN FDB", zap.String("mac", r.MAC), zap.Error(err))
		a.rollbackEVPNPeerOnFDBError(bdID, pk)
		return
	}
	a.evpn.fdb[fk] = st
	a.indexMACByES(fk, st)
	mk := st.dpKey()
	if a.evpn.macContribs[mk] == nil {
		a.evpn.macContribs[mk] = make(map[evpnFdbKey]struct{})
	}
	a.evpn.macContribs[mk][fk] = struct{}{}
	a.logger.Info("EVPN MAC installed",
		zap.String("mac", r.MAC), zap.Uint16("bd_id", bdID), zap.String("sid", r.SRv6SID))
}

func (a *Applier) resolveEVPNMacIPSource(pk evpnPeerKey, r *bgp.EVPNRoute) ([bpf.IPv6AddrLen]byte, bool) {
	src, err := a.encapSource()
	if err == nil {
		return src, true
	}
	// Without the source locator a MAC behind a PE whose peer is already
	// written is still installed, with the source the peer carries; a new peer
	// waits for the locator.
	st, tracked := a.evpn.peers[pk]
	if !tracked || st.src == ([bpf.IPv6AddrLen]byte{}) {
		a.logger.Error("build EVPN headend entry",
			zap.String("mac", r.MAC), zap.Error(err))
		return [bpf.IPv6AddrLen]byte{}, false
	}
	return st.src, true
}

func (a *Applier) acquireEVPNPeer(bdID uint16, pk evpnPeerKey, r *bgp.EVPNRoute, entry *bpf.HeadendEntry, rsrc [bpf.IPv6AddrLen]byte) (uint16, bool) {
	if st, tracked := a.evpn.peers[pk]; tracked {
		// The PE already has a peer in this BD: refresh it in place and bump
		// the reference count.
		if err := a.fdbBd.CreateBdPeerOwned(bdID, st.index, entry, r.ESI, rsrc, true, bpf.OwnerBGPEVPN(a.localASN)); err != nil {
			a.evpnUnwritten()
			a.logger.Error("install EVPN bd_peer",
				zap.Uint16("bd_id", bdID), zap.Error(err))
			return 0, false
		}
		st.refs++
		st.src, st.esi = entry.SrcAddr, r.ESI
		return st.index, true
	}
	// Probe-and-create runs inside one critical section: probing here and
	// creating later would race another writer (a plugin) onto the same free
	// slot. The entry is FloodExclude, so it takes an index of the unicast
	// range, not a flood slot.
	newIdx, err := a.fdbBd.CreateBdPeerAtFreeIndexOwned(bdID, entry, r.ESI, rsrc, true, bpf.OwnerBGPEVPN(a.localASN))
	if err != nil {
		a.evpnPeerNotWritten(bdID, r, err)
		return 0, false
	}
	a.evpn.peers[pk] = &evpnPeerState{index: newIdx, refs: 1, src: entry.SrcAddr, esi: r.ESI}
	return newIdx, true
}

func (a *Applier) rollbackEVPNPeerOnFDBError(bdID uint16, pk evpnPeerKey) {
	rIdx, gone := a.evpn.releaseIndex(pk)
	if !gone {
		return
	}
	if existed, derr := a.fdbBd.DeleteBdPeerOwned(bdID, rIdx, bpf.OwnerBGPEVPN(a.localASN)); derr != nil && existed {
		// Same recovery contract as withdrawEVPNMac: the peer entry survived
		// the failed rollback, so re-pin the index (refs 0) -- releasing it
		// would orphan the slot and a re-learn would allocate a duplicate.
		a.evpn.peers[pk] = &evpnPeerState{index: rIdx, refs: 0}
		a.logger.Error("roll back EVPN bd_peer",
			zap.Uint16("bd_id", bdID), zap.Uint16("index", rIdx), zap.Error(derr))
	} else if derr != nil {
		a.logger.Error("roll back EVPN bd_peer (slot already free)",
			zap.Uint16("bd_id", bdID), zap.Uint16("index", rIdx), zap.Error(derr))
	}
}

// indexMACByES records that one PE taught this MAC on a multi-homed segment,
// so a per-ES withdraw can find it. A single-homed MAC (all-zero ESI) or one
// with no identifiable PE is not indexed: neither can be converged off a
// segment failure.
func (a *Applier) indexMACByES(fk evpnFdbKey, st evpnFdbState) {
	var zeroESI [bpf.ESILen]byte
	if st.esi == zeroESI || st.pe == "" {
		return
	}
	k := esMemberKey{esi: st.esi, pe: st.pe}
	macs := a.evpn.macsByES[k]
	if macs == nil {
		if len(a.evpn.macsByES) >= maxTrackedESIs*maxMembersPerESI {
			a.logger.Warn("EVPN ES MAC index full; mass withdraw will not cover this segment",
				zap.String("pe", st.pe))
			return
		}
		macs = make(map[evpnFdbKey]struct{})
		a.evpn.macsByES[k] = macs
	}
	macs[fk] = struct{}{}
}

// unindexMACByES drops one MAC from the segment index.
func (a *Applier) unindexMACByES(fk evpnFdbKey, st evpnFdbState) {
	var zeroESI [bpf.ESILen]byte
	if st.esi == zeroESI || st.pe == "" {
		return
	}
	k := esMemberKey{esi: st.esi, pe: st.pe}
	macs := a.evpn.macsByES[k]
	if macs == nil {
		return
	}
	delete(macs, fk)
	if len(macs) == 0 {
		delete(a.evpn.macsByES, k)
		// Nothing left for a deferred mass withdraw to finish.
		delete(a.evpn.esWithdrawn, k)
	}
}

// writeEVPNFdb writes the FDB entry of contribution fk, pointing at bd_peer
// idx, and records that the entry is from it. Caller holds evpnMu.
func (a *Applier) writeEVPNFdb(fk evpnFdbKey, st evpnFdbState, idx uint16) error {
	fdb := &bpf.FdbEntry{IsRemote: 1, PeerIndex: idx, BdId: st.bdID, Esi: st.esi}
	if err := a.fdbBd.CreateFdbOwned(st.bdID, st.mac, fdb, bpf.OwnerBGPEVPN(a.localASN)); err != nil {
		return err
	}
	a.evpn.fdbFrom[st.dpKey()] = fk
	return nil
}

// withdrawEVPNMac removes one RT2's contribution to the FDB and releases its
// peer reference, deleting the bd_peer when the last MAC stops referencing
// it.
//
// The data-plane key {bd, MAC} is shared: with all-active multi-homing every
// attached PE advertises the MAC under its own RD, and one PE may advertise
// it alone and with each host address, so several fdb-ledger entries stand
// behind one FDB entry. The entry is deleted only with the last contribution.
// While others survive it stays as it is if it was written from one of them,
// and is re-installed from one of them otherwise, so a single withdrawal can
// not tear down a MAC the remaining routes still back. Caller holds evpnMu.
func (a *Applier) withdrawEVPNMac(fk evpnFdbKey, st evpnFdbState) {
	mk := st.dpKey()
	if a.fdbFromOther(mk, fk) {
		// Nothing to write.
	} else if sfk, sst, ok := a.survivingContrib(mk, fk, st); ok {
		if idx, resolvable := a.fdbTargetIndex(sst); resolvable {
			if err := a.writeEVPNFdb(sfk, sst, idx); err != nil {
				// The FDB entry still points at the withdrawn contribution's
				// target. Keep every ledger so a later retry can hand off.
				a.logger.Error("hand EVPN MAC to surviving PE",
					zap.String("mac", st.mac.String()), zap.Error(err))
				return
			}
		} else {
			// The ledgers disagree (no peer to point at); leave the entry as
			// is rather than black-hole it, and still drop this
			// contribution.
			a.logger.Error("EVPN MAC survivor has no resolvable peer",
				zap.String("mac", st.mac.String()), zap.String("rd", sfk.rd))
		}
	} else if err := a.fdbBd.DeleteFdbOwned(st.bdID, st.mac, bpf.OwnerBGPEVPN(a.localASN)); err != nil {
		// The FDB entry is still in the map. Keep the reverse index so a
		// later retry can find and remove it; dropping it here would orphan
		// the map entry and the peer reference it holds.
		a.logger.Error("withdraw EVPN MAC",
			zap.String("mac", st.mac.String()), zap.Error(err))
		return
	}
	delete(a.evpn.fdb, fk)
	if contribs := a.evpn.macContribs[mk]; contribs != nil {
		delete(contribs, fk)
		if len(contribs) == 0 {
			delete(a.evpn.macContribs, mk)
			delete(a.evpn.fdbFrom, mk)
		}
	}
	a.unindexMACByES(fk, st)
	if idx, gone := a.evpn.releaseIndex(st.peer); gone {
		if existed, err := a.fdbBd.DeleteBdPeerOwned(st.bdID, idx, bpf.OwnerBGPEVPN(a.localASN)); err != nil && existed {
			// The bd_peer is still in the map but releaseIndex already
			// dropped it from the ledger. Re-pin the index (refs 0) so a
			// re-learn of this PE reuses the surviving entry instead of
			// allocating a duplicate and leaking the slot -- note the
			// recovery is event-driven (nothing retries on its own; the
			// next route for this PE does). An already-free slot is the
			// opposite situation: re-pinning it would collide with the
			// next peer FindFreeBdPeerIndex hands the index to.
			a.evpn.peers[st.peer] = &evpnPeerState{index: idx, refs: 0}
			a.logger.Error("delete EVPN bd_peer",
				zap.Uint16("bd_id", st.bdID), zap.Uint16("index", idx), zap.Error(err))
		} else if err != nil {
			a.logger.Error("delete EVPN bd_peer (slot already free)",
				zap.Uint16("bd_id", st.bdID), zap.Uint16("index", idx), zap.Error(err))
		}
	}
}

// applyEVPNInclusiveMulticast installs (or withdraws) an RT3 Inclusive
// Multicast route as a BUM flood bd_peer toward the advertising PE's End.DT2M
// SID. The data-plane flood loop (tc_dispatch_bum_clones) replicates BUM
// frames to every bd_peer in the bridge domain, so adding the End.DT2M entry
// here is all the control plane has to do. RT3s with one SID share the flood
// bd_peer (evpnTable.floods).
func (a *Applier) applyEVPNInclusiveMulticast(r *bgp.EVPNRoute, withdraw bool) {
	mk := evpnMcastKey{rd: r.RD, etag: r.EthernetTag, origin: r.IPAddr}

	if withdraw {
		// A withdrawal may carry no route targets, so the bridge domain and
		// bd_peer index come from the reverse index. An unknown withdraw is a
		// no-op.
		if st, ok := a.evpn.mcast[mk]; ok {
			a.withdrawEVPNMcast(mk, st)
		}
		return
	}

	// Same implicit-replace rule as RT2, confined to the same advertising
	// PE: an unusable re-advertisement of a tracked NLRI tears the flood
	// peer down instead of leaving it stale.
	dropTracked := func() {
		if st, ok := a.evpn.mcast[mk]; ok && st.pe == r.NextHop {
			a.withdrawEVPNMcast(mk, st)
		}
	}
	bdID, ok := a.matchEVPNBD(r.RTs)
	if !ok {
		dropTracked()
		a.logger.Warn("EVPN RT3 matches no bridge-domain binding; dropping",
			zap.String("rd", r.RD), zap.Strings("rts", r.RTs))
		return
	}
	if r.SRv6SID == "" {
		dropTracked()
		a.logger.Warn("EVPN RT3 has no SRv6 SID; removing any previous flood peer", zap.String("rd", r.RD))
		return
	}
	// The End.DT2M SID must be a routable IPv6 SID, same guard as RT2.
	if !isUsableSRv6SID(r.SRv6SID) {
		dropTracked()
		a.logger.Warn("EVPN RT3 SID is not a usable IPv6 SID; removing any previous flood peer",
			zap.String("rd", r.RD), zap.String("sid", r.SRv6SID))
		return
	}

	// Re-advertise: if nothing changed, leave the installed bd_peer untouched.
	// If the BD or SID moved, tear the old flood peer down before rebuilding
	// -- and only rebuild if the teardown actually freed the slot, or the
	// old peer would keep replicating with nothing tracking it.
	pk := evpnPeerKey{bdID: bdID, sid: r.SRv6SID}
	if prev, ok := a.evpn.mcast[mk]; ok {
		if prev.evpnPeerKey == pk {
			// The forwarding state is unchanged, but the advertising PE may
			// have moved (a next-hop change with the same SID); refresh the
			// ledger so a later unusable UPDATE from the current PE still
			// matches dropTracked's same-PE confinement.
			if prev.pe != r.NextHop {
				prev.pe = r.NextHop
				a.evpn.mcast[mk] = prev
			}
			return
		}
		if !a.withdrawEVPNMcast(mk, prev) {
			a.evpnUnwritten()
			return
		}
	}

	if !a.acquireEVPNFloodPeer(pk, r) {
		return
	}
	a.evpn.mcast[mk] = evpnMcastState{evpnPeerKey: pk, pe: r.NextHop}
	a.logger.Info("EVPN inclusive multicast (BUM) peer installed",
		zap.String("rd", r.RD), zap.Uint16("bd_id", bdID), zap.String("sid", r.SRv6SID))
}

// acquireEVPNFloodPeer takes a reference to pk's flood bd_peer, installing it
// for the first RT3 that names it, and reports whether r stands behind it now.
func (a *Applier) acquireEVPNFloodPeer(pk evpnPeerKey, r *bgp.EVPNRoute) bool {
	if st, installed := a.evpn.floods[pk]; installed {
		st.refs++
		return true
	}
	entry, err := a.buildL2HeadendEntry(r.SRv6SID, pk.bdID, false)
	if err != nil {
		a.logger.Error("build EVPN RT3 headend entry",
			zap.String("rd", r.RD), zap.Error(err))
		return false
	}
	// The RT3 BUM peer does NOT write bd_peer_reverse_map (writeReverse=false):
	// that index-less map identifies the remote PE for the End.DT2 RX path
	// (remote-MAC learning, Local-Bias split-horizon) and must hold the unicast
	// RT2 (End.DT2U) peer toward the same PE, not this flood peer. remoteSrc is
	// therefore unused here. Probe-and-create is one critical section for the
	// same reason as RT2; the flood slots are shared with the operator's
	// peers.
	var noRemoteSrc [bpf.IPv6AddrLen]byte
	idx, err := a.fdbBd.CreateBdPeerAtFreeIndexOwned(pk.bdID, entry, r.ESI, noRemoteSrc, false, bpf.OwnerBGPEVPN(a.localASN))
	if err != nil {
		a.evpnPeerNotWritten(pk.bdID, r, err)
		return false
	}
	a.evpn.floods[pk] = &evpnPeerState{index: idx, refs: 1, src: entry.SrcAddr, esi: r.ESI}
	return true
}

// withdrawEVPNMcast drops mk's reference to its BUM flood bd_peer, removes
// the bd_peer with the last one, and reports whether the ledger entry is gone.
// On a delete failure with the entry still installed the ledger is kept
// (false) so a retry can still remove it -- the retry is event-driven (a replacing RT3 or withdraw for
// the same NLRI; nothing fires on its own, so a permanently departed PE
// can leave the flood peer until then), and a replacing caller MUST abort
// on false: overwriting the kept ledger would leave the old forward peer
// replicating BUM traffic with nothing tracking it. An already-free slot
// must NOT keep the ledger: that would wedge it forever (every retry
// keeps failing the same way) until the slot is reused, when the retry
// would delete an unrelated peer.
func (a *Applier) withdrawEVPNMcast(mk evpnMcastKey, st evpnMcastState) bool {
	flood := a.evpn.floods[st.evpnPeerKey]
	if flood.refs > 1 {
		flood.refs--
		delete(a.evpn.mcast, mk)
		return true
	}
	if existed, err := a.fdbBd.DeleteBdPeerOwned(st.bdID, flood.index, bpf.OwnerBGPEVPN(a.localASN)); err != nil && existed {
		a.logger.Error("delete EVPN BUM bd_peer",
			zap.Uint16("bd_id", st.bdID), zap.Uint16("index", flood.index), zap.Error(err))
		return false
	} else if err != nil {
		a.logger.Error("delete EVPN BUM bd_peer (slot already free)",
			zap.Uint16("bd_id", st.bdID), zap.Uint16("index", flood.index), zap.Error(err))
	}
	delete(a.evpn.floods, st.evpnPeerKey)
	delete(a.evpn.mcast, mk)
	return true
}

// ReelectDF re-runs DF election for an ESI from the membership already learned
// over RT4. The operator path calls it right after `es create` marks an ESI
// locally attached, so an RT4 that arrived before the local attach -- recorded
// in esMembers but skipped by election at the time, since electDF gates on local
// attachment -- is finally acted on. Safe to call for an unattached ESI (no-op).
func (a *Applier) ReelectDF(esi [bpf.ESILen]byte) {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	a.syncESPeers()
	a.electDF(esi)
}

// electDF runs the RFC 8584 default DF election for an ESI and writes the
// winner to esi_map. It is a no-op unless this PE locally attaches the ESI. The
// candidate set is the union of the RT4-advertised member PE sources and this
// PE's own local source; sorted numerically, the DF is index (ETag mod N).
// ELAN uses a single Ethernet Tag (0), so this picks the lowest PE in the
// ordered list -- deterministic and identical across PEs that see the same
// membership. The caller must hold a.evpn.esMu (it reads esMembers).
func (a *Applier) electDF(esi [bpf.ESILen]byte) {
	entry, err := a.fdbBd.GetEsi(esi)
	if err != nil || entry == nil || entry.LocalAttached == 0 {
		return // not locally attached: membership recorded only, no map write
	}
	local := netip.AddrFrom16(entry.LocalPeSrcAddr)
	// The server requires a local PE source when an ES is locally attached, but
	// guard here too: an unspecified or IPv4-mapped local source would sort
	// first (::) and win DF, installing a black-hole. Skip election (fail-open:
	// DF stays unset so all PEs forward) rather than write a bogus DF.
	if !local.Is6() || local.Is4In6() || local.IsUnspecified() {
		a.logger.Error("EVPN ES locally attached but local PE source is not a usable IPv6; skipping DF election",
			zap.String("local", local.String()))
		return
	}

	// Candidate set: local PE plus the RT4 member PEs, deduplicated. Reject
	// IPv4-mapped member addresses (the same guard RT2/RT3 apply to SIDs) so a
	// crafted next hop cannot skew the ordering or be elected as a bogus DF.
	seen := map[netip.Addr]struct{}{local: {}}
	cands := []netip.Addr{local}
	for peStr := range a.evpn.esMembers[esi] {
		addr, perr := netip.ParseAddr(peStr)
		if perr != nil || !addr.Is6() || addr.Is4In6() {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		cands = append(cands, addr)
	}
	slices.SortFunc(cands, func(x, y netip.Addr) int { return x.Compare(y) })

	const etag = 0 // ELAN: single Ethernet Tag
	df := cands[etag%len(cands)]
	if _, err := a.fdbBd.SetEsiDfPe(esi, df.As16()); err != nil {
		a.logger.Error("set EVPN DF",
			zap.String("df", df.String()), zap.Error(err))
		return
	}
	a.logger.Info("EVPN DF elected",
		zap.String("df", df.String()), zap.Int("candidates", len(cands)))
}

// buildL2HeadendEntry assembles an H.Encaps.L2 entry that encapsulates the
// matched L2 frame toward a remote PE's L2 service SID -- End.DT2U for an RT2
// unicast peer, End.DT2M for an RT3 BUM flood peer. SrcAddr is the local encap
// source (the outer IPv6 source on the wire); the destination is the SID, taken
// from Segments[0] by the data plane, so DstAddr is left unset to match the
// server's L2 peer construction.
func (a *Applier) buildL2HeadendEntry(sid string, bdID uint16, floodExclude bool) (*bpf.HeadendEntry, error) {
	src, err := a.encapSource()
	if err != nil {
		return nil, err
	}
	return buildL2HeadendEntryFrom(src, sid, bdID, floodExclude)
}

// buildL2HeadendEntryFrom is buildL2HeadendEntry with the encapsulation
// source already resolved (see buildHeadendEntryFrom).
func buildL2HeadendEntryFrom(src [bpf.IPv6AddrLen]byte, sid string, bdID uint16, floodExclude bool) (*bpf.HeadendEntry, error) {
	segments, numSegments, err := bpf.ParseSegments([]string{sid})
	if err != nil {
		return nil, fmt.Errorf("parse L2 service SID %q: %w", sid, err)
	}
	e := &bpf.HeadendEntry{
		Mode:        uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2),
		NumSegments: numSegments,
		SrcAddr:     src,
		Segments:    segments,
		BdId:        bdID,
	}
	if floodExclude {
		// An RT2 unicast peer (End.DT2U) is a known-unicast target, not a BUM
		// flood destination; exclude it from the TC flood loop.
		e.FloodExclude = 1
	}
	return e, nil
}

// evpnUnwritten records that a received EVPN route could not be written.
// Such a route is not tracked, so only another delivery of it can write it.
// Inside a replay (Applier.ReplayAndReconcile) it is counted for that replay
// to report; on the live path there is nothing to retry from. Only failures
// another delivery of the same route can fix are recorded: an install, or
// the teardown a replacing route has to do first. Caller holds evpnMu.
func (a *Applier) evpnUnwritten() {
	if a.evpn.replayUnwritten != nil {
		*a.evpn.replayUnwritten++
	}
}

// evpnPeerNotWritten reports a new bd_peer of route r that could not be
// allocated. A range of the bridge domain that is full is not a failure to
// retry: the map operations call the daemon back when an index of that range
// is freed, and the daemon replays the EVPN routes then (see
// bpf.MapOperations.SetBdPeerFreedHook), so it is not counted as unwritten.
// Any other failure is. Caller holds evpnMu.
func (a *Applier) evpnPeerNotWritten(bdID uint16, r *bgp.EVPNRoute, err error) {
	if errors.Is(err, bpf.ErrBdPeerRangeFull) {
		a.logger.Warn("EVPN route not installed: the bridge domain has no free peer index; it is installed when one is freed",
			zap.Uint16("bd_id", bdID), zap.String("rd", r.RD), zap.String("next_hop", r.NextHop), zap.Error(err))
		return
	}
	a.evpnUnwritten()
	a.logger.Error("install EVPN bd_peer",
		zap.Uint16("bd_id", bdID), zap.String("rd", r.RD), zap.String("sid", r.SRv6SID), zap.Error(err))
}

// reconcileEVPNSource rewrites the EVPN entries written with an
// encapsulation source other than the current one: the per-PE unicast
// peers (RT2), the BUM flood peers (RT3) and the aliasing groups. The
// receive path's "unchanged" checks compare routes, not the source, so a
// source locator registered again under another prefix reaches these
// entries only through here. Each peer is rewritten in place at its index,
// so FDB entries, reference counts and flood slots stay as they are, the
// reverse-map entry is not written (nothing in it depends on the local
// source), and an entry already carrying the source is not written. The
// segments are visited when the source changed, and those esPending holds
// otherwise, which also retries their failed writes and teardowns without
// the source locator. It returns how many entries are still failing; the
// next call retries them (a peer keeps the source it has meanwhile, and a
// segment whose rewrite failed is on per-PE forwarding). Caller holds
// evpnMu.
func (a *Applier) reconcileEVPNSource() int {
	failed := 0
	src, err := a.encapSource()
	if err == nil {
		failed += a.rewriteEVPNPeers(src)
	}
	keys := make(map[esDestKey]struct{}, len(a.evpn.esPending))
	if err == nil && (!a.evpn.esSrcValid || a.evpn.esSrc != src) {
		for dk := range a.evpn.esDests {
			keys[dk] = struct{}{}
		}
		a.evpn.esSrc, a.evpn.esSrcValid = src, true
	}
	for dk := range a.evpn.esPending {
		keys[dk] = struct{}{}
	}
	for dk := range keys {
		if !a.reconcileESKey(dk) {
			failed++
		}
	}
	return failed
}

// rewriteEVPNPeers rewrites, one bridge domain at a time, the unicast and
// flood peers whose entry carries a source other than src, and returns how
// many could not be rewritten. Caller holds evpnMu.
func (a *Applier) rewriteEVPNPeers(src [bpf.IPv6AddrLen]byte) int {
	byBD := map[uint16][]bpf.BdPeerUpdate{}
	peersByBD := map[uint16][]*evpnPeerState{}
	failed := 0
	collect := func(peers map[evpnPeerKey]*evpnPeerState, floodExclude bool) {
		for pk, st := range peers {
			// refs 0 is a slot kept after a failed delete, not a live peer.
			if st.refs == 0 || st.src == src {
				continue
			}
			entry, err := buildL2HeadendEntryFrom(src, pk.sid, pk.bdID, floodExclude)
			if err != nil {
				a.logger.Error("build EVPN bd_peer for the new encap source",
					zap.Uint16("bd_id", pk.bdID), zap.String("sid", pk.sid), zap.Error(err))
				continue
			}
			byBD[pk.bdID] = append(byBD[pk.bdID], bpf.BdPeerUpdate{Index: st.index, Entry: entry, ESI: st.esi})
			peersByBD[pk.bdID] = append(peersByBD[pk.bdID], st)
		}
	}
	collect(a.evpn.peers, true)
	collect(a.evpn.floods, false)
	owner := bpf.OwnerBGPEVPN(a.localASN)
	for bdID, updates := range byBD {
		// One call per bridge domain: the BD's BUM flood state is rebuilt
		// once for all of its peers.
		errs := a.fdbBd.UpdateBdPeersOwned(bdID, updates, owner)
		for i, err := range errs {
			if err != nil {
				a.logger.Error("rewrite EVPN bd_peer with the new encap source",
					zap.Uint16("bd_id", bdID), zap.Uint16("index", updates[i].Index), zap.Error(err))
				failed++
				continue
			}
			peersByBD[bdID][i].src = src
		}
	}
	return failed
}
