package apply

import (
	"bytes"
	"cmp"
	"container/list"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sync"

	"github.com/cilium/ebpf"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// EVPN RT4 membership is bounded so a peer flooding crafted Ethernet Segment
// routes cannot grow the in-memory tables without limit. maxTrackedESIs and
// maxESPaths bound the table as a whole; a segment this PE attaches is not
// held to them, only to maxMembersPerESI and maxPathsPerESMember, so RT4s of
// other segments cannot keep its peers out (see esAdmits). The segments this
// PE attaches are bounded by esi_map.
const (
	maxTrackedESIs      = 256                               // distinct ESIs whose membership we track
	maxMembersPerESI    = 32                                // member PE sources per ESI (DF candidates)
	maxESPaths          = maxTrackedESIs * maxMembersPerESI // includes duplicate paths/RDs
	maxPathsPerESMember = 8                                 // paths (RDs, sources) per member of an attached ESI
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
	DeleteBdPeerReverseIfOwned(bdID, index uint16, remoteSrc [bpf.IPv6AddrLen]byte, owner bpf.OwnerTag) error
	// CreateBdPeerAtFreeIndex probes for the lowest free index and installs
	// the peer under one critical section, so a concurrent writer (the
	// operator RPC path) cannot land on the same slot.
	CreateBdPeerAtFreeIndexOwned(bdID uint16, entry *bpf.HeadendEntry, esi [bpf.ESILen]byte, remoteSrc [bpf.IPv6AddrLen]byte, writeReverse bool, owner bpf.OwnerTag) (uint16, error)
	// UpdateBdPeersOwned rewrites existing bd_peer entries of one bridge
	// domain in place (the forward entry and its ESI side entry; not the
	// reverse map) and rebuilds the BD's BUM flood state once if one of
	// them is a flood slot. It returns one error per update, nil where the
	// update was written.
	UpdateBdPeersOwned(bdID uint16, updates []bpf.BdPeerUpdate, owner bpf.OwnerTag) []error
	// FindFreeBdPeerIndex returns the lowest bd_peer index not in use in the
	// real map, so a BGP-allocated peer never collides with an operator-created
	// or restart-pinned entry.
	FindFreeBdPeerIndex(bdID uint16) uint16
	// ListBdPeers / ListBdPeerL2Ext / ListFdb back startup and graceful-restart
	// inventory/sweep of peers, ESIs, and FDB entries in the pinned maps.
	ListBdPeers() (map[bpf.BdPeerKey]*bpf.HeadendEntry, error)
	ListBdPeerL2Ext() (map[bpf.BdPeerKey]bpf.BdPeerL2ExtVal, error)
	ListFdb() (map[bpf.FdbKey]*bpf.FdbEntry, error)
	// GetEsi / SetEsiDfPe drive DF election: GetEsi reports whether this PE
	// locally attaches the segment (and its local source), SetEsiDfPe writes
	// the elected DF's source address. RT4 never creates an ES locally; the
	// operator declares attachment via `vbctl es create --local-attached`.
	GetEsi(esi [bpf.ESILen]byte) (*bpf.EsiEntry, error)
	WriteDFRank(esi [bpf.ESILen]byte, entry *bpf.EsiEntry) error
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
	// refs counts the ledger entries behind the peer. 0 is a peer whose
	// removal failed: it keeps its index until the tracked pass has removed
	// it, and a route that names it again writes it anew, since the failed
	// removal may have taken parts of it.
	refs int
	// src is the encapsulation source the bd_peer entry was last written
	// with, and esi the ESI its side entry was written with, so
	// reconcileEVPNSource can rewrite the entry in place when the source
	// locator moves. The reverse-map entry is keyed by the remote PE's
	// source and holds the index and ESI, none of which the local source
	// changes, so that rewrite leaves it alone.
	src     [bpf.IPv6AddrLen]byte
	esi     [bpf.ESILen]byte
	reduced bool
	// esis counts, for a unicast peer, the RT2s behind it by the ESI each
	// carries, and rsrc is the remote PE source its reverse-map entry is
	// keyed on (see evpnReverseKey; set it with setEVPNPeerRemoteSrc, which
	// keeps evpnTable.reversePeers in step). Flood peers leave both unset.
	esis map[[bpf.ESILen]byte]int
	rsrc [bpf.IPv6AddrLen]byte
	// An unchanged RT2 without a remote source keeps the key chosen
	// at installation even when the local source locator moves.
	hasRemoteSrc bool
	// unsure marks a unicast peer a write of failed since it was last
	// written in full: the rollback may have failed too, so what its
	// entries hold is not known, and the next RT2 behind it (writeEVPNPeer)
	// or the tracked pass (repairUnsureEVPNPeers) writes it again whatever
	// the fields above say. Set it with doubtEVPNPeer. Flood peers leave it
	// unset.
	unsure bool
}

// holds reports whether the unicast peer st was last written, in full, with
// the encapsulation source src and mode reduced, the ESI esi in its side
// entry and its reverse entry keyed on rsrc, so that writing it with them
// again would change nothing. A peer to be removed (refs 0) holds nothing:
// its removal may have taken parts of it.
func (st *evpnPeerState) holds(src [bpf.IPv6AddrLen]byte, reduced bool, esi [bpf.ESILen]byte, rsrc [bpf.IPv6AddrLen]byte) bool {
	return st.refs > 0 && !st.unsure && st.src == src && st.reduced == reduced && st.esi == esi && st.rsrc == rsrc
}

// evpnReverseKey is a bd_peer_reverse_map entry: there is one per remote PE
// source in a bridge domain, and the unicast peers of a PE that uses several
// End.DT2U SIDs there share it. The End.DT2M receive path decides split
// horizon on its ESI when RT4 membership does not, so the ESI follows from
// the RT2s behind all of those peers (see reverseESI), not from the RT2
// written last: a PE that left a segment must not keep it because a
// single-homed MAC of the same PE still holds a peer.
type evpnReverseKey struct {
	bdID uint16
	rsrc [bpf.IPv6AddrLen]byte
}

// evpnReverseState is what a reverse entry was last written with: the peer
// whose index it holds and the ESI. stale marks an entry not known after a
// failed write through holder (failEVPNReverseWrite, doubtEVPNPeer): its ESI
// may be another, or the entry may be gone with a slot the write emptied.
type evpnReverseState struct {
	holder evpnPeerKey
	esi    [bpf.ESILen]byte
	stale  bool
	// A failed handover may have moved the entry to another index.
	// Keep the previous holder for cleanup, but select a holder anew.
	uncertain bool
}

// addESI and dropESI count one RT2 with ESI esi in or out of the peer.
func (st *evpnPeerState) addESI(esi [bpf.ESILen]byte) {
	if st.esis == nil {
		st.esis = make(map[[bpf.ESILen]byte]int)
	}
	st.esis[esi]++
}

func (st *evpnPeerState) dropESI(esi [bpf.ESILen]byte) {
	if st.esis[esi]--; st.esis[esi] <= 0 {
		delete(st.esis, esi)
	}
}

// wantESI is the ESI a reverse entry should carry for RT2s counted by ESI in
// esis: a segment one of them names, the lowest when they name several, and
// all zero (single-homed) when none does. The reverse entry holds one ESI per
// PE, so a PE that sends MACs of a segment as well as single-homed ones is
// taken to be attached to the segment.
func wantESI(esis map[[bpf.ESILen]byte]int) [bpf.ESILen]byte {
	var zero, want [bpf.ESILen]byte
	for esi, n := range esis {
		if n <= 0 {
			continue
		}
		if esi != zero && (want == zero || bytes.Compare(esi[:], want[:]) < 0) {
			want = esi
		}
	}
	return want
}

type evpnFdbState struct {
	bdID uint16
	mac  net.HardwareAddr
	peer evpnPeerKey
	// esi and pe record which multi-homed segment and which PE taught us
	// this MAC, so a mass withdraw can find every MAC one PE contributed to
	// a segment. esi is all-zero for a single-homed MAC, which is not
	// indexed: there is no segment to converge off.
	esi       [bpf.ESILen]byte
	pe        string
	reduced   bool
	llgrStale bool
	// seq and sticky are the route's MAC Mobility extended community
	// (RFC 7432 Sec. 15): the higher sequence number takes the MAC, and
	// a sticky MAC is not taken over by a local port.
	seq    uint32
	sticky bool
}

type evpnMcastState struct {
	peer    evpnPeerKey
	reduced bool
}

// macPlace is the place, among all advertisements, of the last one that changed
// where an RT2 sends its MAC, and the bridge domain that was in. Where several
// RT2s back one MAC the latest is the last word on where the host is. It stays
// while the RT2 has a path, so a route that is installed late, or comes back,
// takes the MAC from older ones only.
type macPlace struct {
	seq  uint64
	bdID uint16
	// route is the advertisement the place was given to. When the import of
	// its target moves to another bridge domain the place goes with it.
	route *bgp.EVPNRoute
}

// dpKey is the FDB entry the contribution stands behind.
func (st evpnFdbState) dpKey() macDPKey {
	return macDPKey{bdID: st.bdID, mac: st.mac.String()}
}

// same reports whether x installs what st does. The ESI and the PE are part of
// it: an RT2 re-advertised with a different ESI is how a host joins or leaves a
// multi-homed segment (the ESI is not in the route key), and skipping it would
// leave the MAC in the wrong segment index.
func (st evpnFdbState) same(x evpnFdbState) bool {
	return st.peer == x.peer && st.esi == x.esi && st.pe == x.pe && st.reduced == x.reduced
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

// evpnTable holds the EVPN applier's in-memory bookkeeping. paths, peers, fdb,
// mcast and floods are touched from the GoBGP RouteHandler goroutine
// (applyEVPN) and from the RPC-driven ReplayEVPN; both take Applier.evpnMu,
// and any new accessor must too. esMembers and DF election have their own
// lock: the operator path (es create -> WriteOperatorES) re-runs election
// from the RPC goroutine, so esMu serializes esMembers access and electDF
// (esMu nests inside evpnMu on the applyEVPN path and is taken alone by
// ReelectDF and operatorWrite, never across the operator's write -- one
// direction only).
type evpnTable struct {
	large struct{ paths, places, fdb, fdbFrom, macContribs bool }

	// paths holds the usable path of each source for every RT1, RT2 and RT3
	// NLRI, in order of preference (see applyEVPNPath). The ledgers below hold
	// what the preferred one installed. A path is not copied: the route it
	// points to is the one the demux keeps too, and nobody writes to it.
	paths map[evpnRouteKey][]evpnPath
	peers map[evpnPeerKey]*evpnPeerState
	// reverse records the reverse entries the unicast peers wrote (see
	// evpnReverseKey and settleEVPNReverse).
	reverse map[evpnReverseKey]evpnReverseState
	fdb     map[evpnFdbKey]evpnFdbState
	// mcast maps an RT3 to the flood bd_peer and encap flavor it stands behind,
	// by the bridge domain and End.DT2M SID it resolved to (the key of floods).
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
	// esBook is where electDF writes the DF (see esDFBook); nil writes
	// esi_map directly. Guarded by esMu.
	esBook esDFBook
	// esElected holds the attached ESIs whose DF was elected from another
	// PE's RT4 since the operator last wrote the segment (ReelectDF). Until
	// then the DF the operator gave stays (see electDF). Guarded by esMu.
	esElected map[[bpf.ESILen]byte]struct{}
	// replacedDF is reporting state only. A zero entry is a manual choice
	// made this run. Its first replacement leaves the old address here
	// until another operator write. Restored choices never arm the log.
	replacedDF map[[bpf.ESILen]byte][16]byte
	// linkRetries holds failed link elections under esMu. Close sets it to nil.
	linkRetries map[[bpf.ESILen]byte]*legacyRetry
	// esOpMu makes the operator's writes (operatorWrite) one at a time,
	// each with the election it runs again after it, so that esWriting is
	// the one write in flight. Election never takes it.
	esOpMu sync.Mutex
	// esWriting is the operator's write in flight, nil when there is none.
	// Guarded by esMu.
	esWriting *esWrite
	esOrigins originTable
	dfTimers  dfTimers
	esPaths   map[esPathKey]esPeerKey
	esRefs    map[esPeerKey]int
	esApplied map[esPeerKey]struct{}
	// esOwed holds the peers whose entry in esi_peer_map is not as wanted:
	// a write failed, the map had no room, or the peer is no member of its
	// segment any more and still written (see noteESPeerLocked). The tracked
	// pass retries them. Guarded by esMu.
	esOwed map[esPeerKey]struct{}
	// esLocal holds the ESIs esi_map last said this PE attaches, as read on
	// each RT4 and by ReelectDF. Only their members are written to
	// esi_peer_map: the data plane consults no other.
	esLocal map[[bpf.ESILen]byte]struct{}
	// esHeld holds the attached ESIs whose DF and members are kept as an
	// earlier run left them until the first End-of-RIB for EVPN or the
	// restart sweep, each with the candidates that run left: its DF and
	// its members (KeepEarlierDF). Guarded by esMu.
	esHeld map[[bpf.ESILen]byte]*heldES
	// esPeersUnlisted records that KeepEarlierDF could not list the
	// members the earlier run left in esi_peer_map; the end of the hold
	// lists them again. Guarded by esMu.
	esPeersUnlisted bool
	// esRefusedForeign records that an RT4 of a segment this PE does not
	// attach was refused at a limit, and esRefusedLocal the attached
	// segments that refused one at their own. Neither RT4 is kept: an EVPN
	// replay takes it in once a read sees the segment attached
	// (attachedLocked) or, for an attached one, once the removal of a path
	// frees room on it (esRoomFreedLocked). esReplayOwed is that replay until
	// the capacity retry is installed (handESReplayOwedLocked). All guarded
	// by esMu.
	esRefusedForeign bool
	esRefusedLocal   map[[bpf.ESILen]byte]struct{}
	esReplayOwed     bool
	// macsByES indexes the installed MACs the PEs taught us on each
	// Ethernet Segment, by bridge domain and ESI, so a segment that
	// dissolves finds every entry that may point at its ES peer
	// (segmentMacs) without a walk of the other segments. Mass withdraw (RFC
	// 7432 §8.2) goes by rt2ByES. Kept by indexMACByES. Guarded by evpnMu,
	// like fdb itself.
	macsByES map[esDestKey]map[evpnFdbKey]struct{}

	// Aliasing state (see evpn_alias.go), guarded by evpnMu like fdb.
	// esAD records the per-ES Ethernet A-D paths that attach each PE to a
	// segment (singleActive forbids aliasing; llgrStale marks RFC 9494 stale),
	// eviAD each per-EVI A-D contribution, esDests the programmed group per
	// {bd, ESI}, and macContribs the RT2 ledger entries sharing one data-plane
	// {bd, MAC} key.
	esAD map[esMemberKey]map[esADPath]esADEntry
	// esSingleActive counts, per ESI, the paths in esAD that set the
	// Single-Active bit, whichever PE they attach: one is enough to keep the
	// whole segment from being aliased (see collectESMembers). Kept by
	// putESAD and dropESAD.
	esSingleActive map[[bpf.ESILen]byte]int
	// perESRoutes and perEVIRoutes count the Ethernet A-D NLRIs in paths.
	perESRoutes  int
	perEVIRoutes int
	eviAD        map[evpnEviADKey]eviADState
	// eviADByES indexes eviAD by ESI and bridge domain, so the reconcile of
	// one segment finds its per-EVI A-D routes without a walk of those of
	// every segment. Kept by setEviAD.
	eviADByES map[[bpf.ESILen]byte]map[uint16]map[evpnEviADKey]struct{}
	esDests   map[esDestKey]*esDest
	// esDestsByES indexes esDests by ESI, so the reconcile of one segment
	// finds its dests that outlived their per-EVI A-D routes without a walk
	// of those of every segment. Kept by setESDest.
	esDestsByES map[[bpf.ESILen]byte]map[uint16]struct{}
	macContribs map[macDPKey]map[evpnFdbKey]struct{}
	// fdbFrom names the contribution each FDB entry is from: of those a path
	// still asks for, the one with the latest place. A MAC that is not in it has
	// no entry, unless fdbUnknown has it: the delete of its entry failed, and
	// may have got as far as the entry itself.
	fdbFrom    map[macDPKey]evpnFdbKey
	fdbUnknown map[macDPKey]struct{}
	// places holds the place of each RT2 with a path, and lastPlace the last
	// one given.
	places    map[evpnRouteKey]macPlace
	lastPlace uint64
	// rt2ByES counts paths of each RT2 over each {ESI, PE}, including
	// alternatives that are not installed (macsByES has the installed ones).
	rt2ByES map[esMemberKey]map[evpnRouteKey]int
	// esWithdrawn marks a {ESI, PE} whose last per-ES A-D was withdrawn. No MAC
	// is installed from an RT2 over it, except behind an aliasing group that
	// covers it (see installableEVPNPaths). Each mark is in one of two
	// indexes under evpnMu. A nil value means at least one RT2 path still
	// uses the attachment, so esBacked indexes it for group formation.
	// Otherwise the value points into esHistory, oldest unbacked mark first.
	esWithdrawn map[esMemberKey]*list.Element
	esBacked    map[[bpf.ESILen]byte]map[string]struct{}
	esHistory   list.List
	// esPending holds the segments the next ReconcileTracked looks at again:
	// a write or teardown for them failed, or they could not be formed for
	// lack of the source locator. esSrc is the source the aliasing groups
	// were last reconciled with; only when it changes does that pass visit
	// every programmed segment.
	esPending  map[esDestKey]struct{}
	esSrc      [bpf.IPv6AddrLen]byte
	esSrcValid bool
	// esStarved holds the segments that found no ES peer index or segment
	// table slot, for the release of one to reconcile again.
	esStarved esStarvation
	// routePending holds the RT2s and RT3s a write failed for, for the next
	// ReconcileTracked to sync again.
	routePending map[evpnRouteKey]struct{}
	// SVI permanent remote neighbor state for Asymmetric IRB & ARP/ND
	// suppression, guarded by evpnMu.
	irbNeighContribs map[irbNeighDPKey]map[evpnFdbKey]struct{}
	irbNeigh         map[irbNeighDPKey]irbNeighInstalled
	irbNeighPending  map[irbNeighDPKey]struct{}
	// writeFailed records that a write of tracked EVPN state (a segment, a
	// route in routePending or the removal of a bd_peer) failed while evpnMu was held; see Applier.flushTrackedFailure.
	writeFailed bool
	// quiet and quietDenied count the RT1s, RT2s and RT3s no bridge domain
	// imports instead of logging each one while QuietVPNDenials runs.
	quiet       bool
	quietDenied int
	// learnedBehind are the indexes of bd_peers the applier removed whose
	// learned MACs are still to be removed, and learnedDangling records
	// that the start could not remove the learned MACs that point at no
	// peer (removeLearnedBehind).
	learnedBehind   map[bpf.BdPeerKey]struct{}
	learnedDangling bool
	// learnedLater is set while applyEVPN applies one route event, and
	// while the tracked pass retries the EVPN routes and removals: the
	// peers they remove share one walk of the FDB, made before evpnMu is
	// let go (drainLearnedBehind, or removeLearnedBehind in the tracked
	// pass). The allocator holds the unicast indexes until the walk
	// removes their learned MACs.
	learnedLater bool
	// learnedNoted records that a removal was put off while learnedLater
	// was set: only then does drainLearnedBehind walk. One owed from before
	// waits for the tracked pass or the next free index.
	learnedNoted bool
	// replayOwed is set when the restart sweep removed a bd_peer of the
	// earlier run and the replay that follows has not been asked for yet
	// (handEVPNReplayOwedLocked).
	replayOwed bool
	// Segment group id allocation, in the partition above esGroupIDBase.
	nextGroupID  uint32
	freeGroupIDs []uint32
	// retained is the earlier run's EVPN forwarding state kept across graceful
	// restart until SweepRetained (guarded by evpnMu); nil without GR.
	retained *retainedEVPNState

	// reversePeers indexes the unicast peers in peers, those to be removed
	// (refs 0) too, by the reverse entry they are keyed on (their rsrc), so
	// that settling one entry visits the peers of one PE source in one
	// bridge domain and not all of them. Only addEVPNUnicastPeer,
	// setEVPNPeerRemoteSrc and forgetEVPNPeer change it.
	reversePeers map[evpnReverseKey]map[evpnPeerKey]struct{}
	// mobility is the MAC Mobility state of the MACs that moved between a
	// local port and another PE (see evpn_mobility.go).
	mobility *mobilityTable
	// reverseOwed holds the reverse entries a settlement is owed to: its
	// last one failed or could not hand the entry over, a write through one
	// of its peers failed (failEVPNReverseWrite), a write of the peer it
	// points at failed (doubtEVPNPeer), or a peer keyed on it was
	// removed or moved to another remote source without a settlement since.
	// Any other entry is settled: settling it again writes nothing. The
	// tracked pass settles these, and those of the peers to be removed,
	// and no others.
	reverseOwed map[evpnReverseKey]struct{}
}

func newEVPNTable() *evpnTable {
	return &evpnTable{
		paths:       make(map[evpnRouteKey][]evpnPath),
		peers:       make(map[evpnPeerKey]*evpnPeerState),
		reverse:     make(map[evpnReverseKey]evpnReverseState),
		fdb:         make(map[evpnFdbKey]evpnFdbState),
		mcast:       make(map[evpnMcastKey]evpnMcastState),
		floods:      make(map[evpnPeerKey]*evpnPeerState),
		macsByES:    make(map[esDestKey]map[evpnFdbKey]struct{}),
		esMembers:   make(map[[bpf.ESILen]byte]map[string]struct{}),
		linkRetries: make(map[[bpf.ESILen]byte]*legacyRetry),
		replacedDF:  make(map[[bpf.ESILen]byte][16]byte),
		esPaths:     make(map[esPathKey]esPeerKey),
		esRefs:      make(map[esPeerKey]int),
		esApplied:   make(map[esPeerKey]struct{}),
		esOwed:      make(map[esPeerKey]struct{}),
		esAD:        make(map[esMemberKey]map[esADPath]esADEntry),
		rt2ByES:     make(map[esMemberKey]map[evpnRouteKey]int),
		eviAD:       make(map[evpnEviADKey]eviADState),
		eviADByES:   make(map[[bpf.ESILen]byte]map[uint16]map[evpnEviADKey]struct{}),
		esDests:     make(map[esDestKey]*esDest),
		esDestsByES: make(map[[bpf.ESILen]byte]map[uint16]struct{}),
		macContribs: make(map[macDPKey]map[evpnFdbKey]struct{}),
		fdbFrom:     make(map[macDPKey]evpnFdbKey),
		fdbUnknown:  make(map[macDPKey]struct{}),
		places:      make(map[evpnRouteKey]macPlace),
		esWithdrawn: make(map[esMemberKey]*list.Element),
		esBacked:    make(map[[bpf.ESILen]byte]map[string]struct{}),
		esPending:   make(map[esDestKey]struct{}),

		routePending:     make(map[evpnRouteKey]struct{}),
		reversePeers:     make(map[evpnReverseKey]map[evpnPeerKey]struct{}),
		reverseOwed:      make(map[evpnReverseKey]struct{}),
		irbNeighContribs: make(map[irbNeighDPKey]map[evpnFdbKey]struct{}),
		irbNeigh:         make(map[irbNeighDPKey]irbNeighInstalled),
		irbNeighPending:  make(map[irbNeighDPKey]struct{}),
		mobility:         newMobilityTable(),
		esLocal:          make(map[[bpf.ESILen]byte]struct{}),
		esRefusedLocal:   make(map[[bpf.ESILen]byte]struct{}),
		esSingleActive:   make(map[[bpf.ESILen]byte]int),
	}
}

// remoteEVPNSource returns the key derived from the advertising PE's SID
// locator. Without one, the initial write falls back to the local source.
func remoteEVPNSource(remoteSrc string) netip.Addr {
	if addr, err := netip.ParseAddr(remoteSrc); err == nil && addr.Is6() && !addr.Is4In6() {
		return addr
	}
	return netip.Addr{}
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

func isNextCSIDL2Route(r *bgp.EVPNRoute) bool {
	return r != nil && r.SIDStructure.Classification(r.EndpointBehavior) == bgp.SIDClassNextCSID
}

func evpnPeerModeMismatch(st *evpnPeerState, reduced bool) bool {
	return st == nil || st.refs == 0 || st.reduced != reduced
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
	a.evpnSerialMu.Lock()
	defer a.evpnSerialMu.Unlock()
	if ev.EVPN.Type == bgp.EVPNRouteTypeIPPrefix {
		a.applyEVPNIPPrefix(ev.EVPN, ev.Source, ev.IsWithdraw, ev.ExcludedVRFs, ev.LLGRStale)
		return
	}
	a.evpnMu.Lock()
	a.evpn.learnedLater = true
	a.applyEVPNL2Locked(ev)
	a.drainLearnedBehind()
	a.flushTrackedFailure(&a.evpn.writeFailed)
	a.evpnMu.Unlock()
	if ev.EVPN.Type == bgp.EVPNRouteTypeMACIP {
		a.applyEVPNMACIPL3(ev.EVPN, ev.Source, ev.IsWithdraw, ev.ExcludedVRFs, ev.LLGRStale)
	}
}

// applyEVPNL2Locked dispatches one L2 EVPN route (RT1-RT4). Caller holds evpnMu.
func (a *Applier) applyEVPNL2Locked(ev bgp.RouteEvent) {
	switch ev.EVPN.Type {
	case bgp.EVPNRouteTypeEthernetAD, bgp.EVPNRouteTypeMACIP, bgp.EVPNRouteTypeInclusiveMulticast:
		a.applyEVPNPath(ev)
	case bgp.EVPNRouteTypeEthernetSegment:
		a.applyEVPNEthernetSegment(ev)
	}
}

// ReplayEVPN re-applies the current EVPN loc-rib through the receive path,
// as the server's loc-rib replayer does after the EVPN import surface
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
// The snapshot carries every known path per NLRI. Each is recorded by its
// source, as on the live stream, so the order they come in does not matter.
func (a *Applier) ReplayEVPN(snapshot func(bgp.RouteHandler) error) error {
	a.evpnSerialMu.Lock()
	defer a.evpnSerialMu.Unlock()
	// A replay follows a change of the import filter: an EVPN L3 route no
	// VRF that routes takes is reported again (firstUnimported). The
	// warning of the global-VRF default is not: it re-arms only when the
	// default ends (noteEVPNL3Default).
	a.vpnMu.Lock()
	a.irbUnimported = nil
	a.vpnMu.Unlock()
	var rt5Events []bgp.RouteEvent
	var rt2GWEvents []bgp.RouteEvent
	a.evpnMu.Lock()
	n := 0
	err := snapshot(func(ev bgp.RouteEvent) {
		// Rib-resident paths always carry IsWithdraw=false; the guard keeps a
		// misbehaving snapshot from turning the rescue into a teardown.
		if ev.Family != bgp.FamilyEVPN || ev.EVPN == nil || ev.IsWithdraw {
			return
		}
		ev = a.ignoreArgumentSIDOfUnknownBehavior(ev)
		n++
		if ev.EVPN.Type == bgp.EVPNRouteTypeIPPrefix {
			rt5Events = append(rt5Events, ev)
			return
		}
		a.applyEVPNL2Locked(ev)
		if ev.EVPN.Type == bgp.EVPNRouteTypeMACIP && ev.EVPN.IPAddr != "" {
			rt2GWEvents = append(rt2GWEvents, ev)
		}
	})
	// An empty replay still retries a failed final membership deletion.
	a.evpn.esMu.Lock()
	a.retryOwedESPeersLocked()
	a.evpn.esMu.Unlock()
	a.flushTrackedFailure(&a.evpn.writeFailed)
	a.evpnMu.Unlock()

	if err != nil {
		return fmt.Errorf("replay EVPN rib: %w", err)
	}
	for _, ev := range rt2GWEvents {
		a.applyEVPNMACIPL3(ev.EVPN, ev.Source, false, ev.ExcludedVRFs, ev.LLGRStale)
	}
	for _, ev := range rt5Events {
		a.applyEVPNIPPrefix(ev.EVPN, ev.Source, false, ev.ExcludedVRFs, ev.LLGRStale)
	}
	a.logger.Debug("replayed EVPN loc-rib", zap.Int("routes", n))
	return nil
}

// installEVPNMacIP installs, for RT2 fk, the first of its paths that can be had.
// Its MAC moves there if no other RT2 with a later place has it.
//
// What fk had installed is replaced, not removed first: the new bd_peer is
// taken, the FDB entry rewritten, and only then the old peer released, so the
// MAC does not leave the map in between. The old state goes first only when none
// of the paths can be had, which then do not include it: the index it frees may
// be what one of them waits for. It stays, for the tracked pass to try again,
// when a write failed for a path over its own bd_peer: removing that peer would
// make the retry create it anew, which needs the source locator, and the MAC
// would be gone while there is none.
func (a *Applier) installEVPNMacIP(fk evpnFdbKey, paths []evpnTarget) esOutcome {
	mac, err := net.ParseMAC(fk.mac)
	if err != nil {
		a.logger.Error("parse EVPN MAC", zap.String("mac", fk.mac), zap.Error(err))
		return esWaiting
	}
	prev, replaces := a.evpn.fdb[fk]
	st, acquired, out := a.acquireFirstMacIP(mac, paths, prev, replaces)
	if st.mac == nil && replaces && (out == esWaiting || !namesPeer(paths, prev.peer)) {
		// The RT2 is still there, over another path, and is installed
		// again now or by a retry: its MAC keeps its mobility state (a
		// duplicate stays one).
		if !a.withdrawEVPNMacAs(fk, prev, false) {
			return esFailed
		}
		replaces = false
		if out == esWaiting {
			st, acquired, out = a.acquireFirstMacIP(mac, paths, prev, false)
		}
	}
	if st.mac == nil {
		return out
	}
	st.seq, st.sticky = a.routeMobility(fk.route())
	if acquired {
		if !a.replaceEVPNMac(fk, st, prev, replaces) {
			return esFailed
		}
	} else if replaces && (prev.llgrStale != st.llgrStale || prev.seq != st.seq || prev.sticky != st.sticky) {
		a.evpn.fdb[fk] = st
	}
	if a.claimMac(fk, st, replaces && st.seq < prev.seq) == esFailed {
		return esFailed
	}
	a.reconcileIRBNeighForEntryLocked(fk, st)
	return out
}

// acquireFirstMacIP takes the bd_peer of the first of paths it can be had for,
// and returns the state to install, whether a new peer reference was acquired,
// and the outcome; its mac is nil without one. The state prev, if installed
// with a matching encap mode and remote source, needs no second reference. The outcome is
// esFailed if a path before the one that was taken failed, so the caller tries
// again.
func (a *Applier) acquireFirstMacIP(mac net.HardwareAddr, paths []evpnTarget, prev evpnFdbState, installed bool) (evpnFdbState, bool, esOutcome) {
	out := esWaiting
	for _, p := range paths {
		pk := evpnPeerKey{bdID: p.bdID, sid: p.route.SRv6SID}
		reduced := isNextCSIDL2Route(p.route)
		st := evpnFdbState{bdID: p.bdID, mac: mac, peer: pk, esi: p.route.ESI, pe: p.route.NextHop, reduced: reduced, llgrStale: p.llgrStale,
			seq: p.route.MobilitySeq, sticky: p.route.Sticky}
		// A SID Structure can change the reverse key without changing
		// the NLRI, SID or encapsulation mode.
		peer := a.evpn.peers[pk]
		remote := remoteEVPNSource(p.route.RemoteSrc)
		needAcquire := !installed || !st.same(prev) || evpnPeerModeMismatch(peer, reduced) ||
			remote.IsValid() != peer.hasRemoteSrc || (remote.IsValid() && peer.rsrc != remote.As16())
		got := esDone
		if needAcquire {
			got = a.acquireEVPNPeer(pk, p.route, remote)
		}
		switch {
		case got == esDone && out == esFailed:
			return st, needAcquire, esFailed
		case got == esDone:
			return st, needAcquire, esDone
		case got == esFailed:
			out = esFailed
		}
	}
	return evpnFdbState{}, false, out
}

// namesPeer reports whether one of paths is over the bd_peer pk.
func namesPeer(paths []evpnTarget, pk evpnPeerKey) bool {
	return slices.ContainsFunc(paths, func(p evpnTarget) bool {
		return p.bdID == pk.bdID && p.route.SRv6SID == pk.sid
	})
}

// replaceEVPNMac puts st, whose bd_peer is taken, in the place of prev (if
// replaces) as the contribution of fk. On failure prev stays.
func (a *Applier) replaceEVPNMac(fk evpnFdbKey, st, prev evpnFdbState, replaces bool) bool {
	mk := st.dpKey()
	if replaces && prev.dpKey() != mk {
		// Another bridge domain, so another MAC entry.
		if !a.withdrawEVPNMac(fk, prev) {
			a.releaseEVPNMacPeer(st)
			return false
		}
		replaces = false
	}
	if holder, held := a.evpn.fdbFrom[mk]; (held && holder == fk || a.takesMac(fk, st, mk)) && !a.installEVPNFdb(fk, st) {
		a.releaseEVPNMacPeer(st)
		return false
	}
	if replaces {
		a.dropEVPNMac(fk, prev, false)
	}
	a.evpn.fdb[fk] = st
	a.indexMACByES(fk, st, true)
	if a.evpn.macContribs[mk] == nil {
		a.evpn.macContribs[mk] = make(map[evpnFdbKey]struct{})
	}
	a.evpn.macContribs[mk][fk] = struct{}{}
	a.addIRBNeighContribLocked(fk, st)
	a.logger.Info("EVPN MAC installed",
		zap.String("mac", fk.mac), zap.Uint16("bd_id", st.bdID), zap.String("sid", st.peer.sid))
	return true
}

// claimMac settles who has the FDB entry of the installed contribution fk: fk
// takes it if it should have it, and gives it up if it was last announced for
// another bridge domain and only fell back to this one, went LLGR_STALE, came
// again with a lower MAC Mobility sequence number (demoted), or has a lower
// one than another installed RT2 (a handoff to it failed before). When fk
// does not take it from a holder that lost its claim (see lapsed), the latest
// of the others does: nothing else would move it. With no holder recorded
// (the entry's write or delete failed) and fk not taking it, the latest of
// the others writes it.
func (a *Applier) claimMac(fk evpnFdbKey, st evpnFdbState, demoted bool) esOutcome {
	// A retry may be of a drop whose handoff failed: the ledger has the new
	// number already, so it is handled as one.
	_, retry := a.evpn.routePending[fk.route()]
	demoted = demoted || retry
	mk := st.dpKey()
	to, toSt, ok := fk, st, a.takesMac(fk, st, mk)
	holder, held := a.evpn.fdbFrom[mk]
	switch {
	case held && holder == fk && (a.evpn.places[fk.route()].bdID != mk.bdID || st.llgrStale || demoted || a.outranked(mk, fk, st)):
		to, toSt, ok = a.otherContrib(mk, fk, evpnFdbKey{})
		ok = ok && a.evpn.later(to, fk, mk.bdID)
	case held && holder != fk && !ok && a.lapsed(holder, fk, mk):
		to, toSt, ok = a.otherContrib(mk, fk, evpnFdbKey{})
		ok = ok && to != holder
	case !held && !ok:
		to, toSt, ok = a.otherContrib(mk, fk, evpnFdbKey{})
	}
	if ok && !a.installEVPNFdb(to, toSt) {
		return esFailed
	}
	return esDone
}

// A replacement can lose priority without a sequence change, for
// instance when the incumbent's next hop changes.
func (a *Applier) outranked(mk macDPKey, fk evpnFdbKey, st evpnFdbState) bool {
	best, other, ok := a.otherContrib(mk, fk, evpnFdbKey{})
	return ok && a.evpn.laterState(best, other, fk, st, mk.bdID)
}

// lapsed reports whether the FDB entry of mk, from holder, may not be from the
// latest contribution, so fk has to be compared with all of them. That is so
// when no path asks for what holder installed, when another installed RT2 has
// a higher MAC Mobility sequence number (a handoff to it failed), and when
// holder's place is not in mk's bridge domain and either its move away waits
// for a retry or fk's place is there (fk is later than holder, but maybe not
// the latest). A holder
// that only fell back to this bridge domain, compared with another that did,
// still stands for them all: the entry is from the latest of those.
func (a *Applier) lapsed(holder, fk evpnFdbKey, mk macDPKey) bool {
	if !a.backed(holder) || a.outranked(mk, holder, a.evpn.fdb[holder]) {
		return true
	}
	if a.evpn.places[holder.route()].bdID == mk.bdID {
		return false
	}
	_, moving := a.evpn.routePending[holder.route()]
	return moving || a.evpn.places[fk.route()].bdID == mk.bdID
}

// takesMac reports whether the FDB entry of mk is not from fk and should be,
// because no other installed RT2 that a path still asks for has a later place.
// fk is compared with the one the entry is from, unless that one has lapsed:
// then with the latest of the others.
func (a *Applier) takesMac(fk evpnFdbKey, fkSt evpnFdbState, mk macDPKey) bool {
	holder, held := a.evpn.fdbFrom[mk]
	if held && holder == fk {
		return false
	}
	if !held || a.lapsed(holder, fk, mk) {
		holder, _, held = a.otherContrib(mk, fk, evpnFdbKey{})
	}
	return !held || a.evpn.laterState(fk, fkSt, holder, a.evpn.fdb[holder], mk.bdID)
}

// later reports whether x has a later place than y for a MAC of bridge domain
// bdID. Non-stale contributions always beat LLGR_STALE contributions (RFC 9494
// §4.4), and then the higher MAC Mobility sequence number wins (RFC 7432
// §15.1). A route whose place is from another bridge domain (its path changed)
// comes before all others, and the key decides between two of those.
func (t *evpnTable) later(x, y evpnFdbKey, bdID uint16) bool {
	return t.laterState(x, t.fdb[x], y, t.fdb[y], bdID)
}

// Use one tie breaker across all contributions for a MAC. Choosing
// by recency within one ESI and by address across ESIs in the same
// election would let three contributions form a cycle.
func (t *evpnTable) mixedSegments(mk macDPKey, gone evpnFdbKey) bool {
	var first [bpf.ESILen]byte
	found := false
	for fk := range t.macContribs[mk] {
		if fk == gone {
			continue
		}
		esi := t.fdb[fk].esi
		if found && first != esi {
			return true
		}
		first, found = esi, true
	}
	return false
}

func (t *evpnTable) laterState(x evpnFdbKey, xs evpnFdbState, y evpnFdbKey, ys evpnFdbState, bdID uint16) bool {
	mixed := xs.esi != ys.esi || t.mixedSegments(macDPKey{bdID, x.mac}, evpnFdbKey{})
	return t.preferMAC(x, xs, y, ys, bdID, mixed)
}

func (t *evpnTable) preferMAC(x evpnFdbKey, xs evpnFdbState, y evpnFdbKey, ys evpnFdbState, bdID uint16, mixed bool) bool {
	if xs.llgrStale != ys.llgrStale {
		return !xs.llgrStale
	}
	if xs.seq != ys.seq {
		return xs.seq > ys.seq
	}
	// RFC 7432 §15. A reflector's address does not identify the PE.
	if mixed && xs.pe != ys.pe {
		xp, xe := netip.ParseAddr(xs.pe)
		yp, ye := netip.ParseAddr(ys.pe)
		if xe == nil && ye == nil && xp != yp {
			return xp.Less(yp)
		}
	}
	seq := func(k evpnFdbKey) uint64 {
		if p := t.places[k.route()]; p.bdID == bdID {
			return p.seq
		}
		return 0
	}
	return cmp.Or(cmp.Compare(seq(x), seq(y)), cmp.Compare(y.rd, x.rd), cmp.Compare(y.etag, x.etag), cmp.Compare(y.ip, x.ip)) > 0
}

// asksFor reports whether a path of fk still asks for st, the preferred one or
// not. The departure is checked first: it is the same for every path, and a
// mass withdraw asks this of every other route of each MAC it removes.
func (a *Applier) asksFor(fk evpnFdbKey, st evpnFdbState) bool {
	if a.departing(st) {
		return false
	}
	k := fk.route()
	return slices.ContainsFunc(a.evpn.paths[k], func(p evpnPath) bool {
		if p.route.SRv6SID != st.peer.sid || p.route.ESI != st.esi || p.route.NextHop != st.pe {
			return false
		}
		bdID, err := a.resolveEVPNRoute(k, p.route)
		return err == nil && bdID == st.bdID
	})
}

// installEVPNFdb writes the FDB entry of contribution fk. A MAC behind an
// aliased segment points at the segment's ES peer, so every all-active PE
// forwards for it; otherwise at the advertising PE's own peer. The per-PE peer
// is there either way: the RX path needs its reverse-map entry, and it is the
// fallback target when aliasing dissolves.
func (a *Applier) installEVPNFdb(fk evpnFdbKey, st evpnFdbState) bool {
	idx, ok := a.fdbTargetIndex(st)
	if !ok {
		a.logger.Error("EVPN MAC has no peer to point at", zap.String("mac", st.mac.String()))
		return false
	}
	if err := a.writeEVPNFdb(fk, st, idx); err != nil {
		a.logger.Error("install EVPN FDB", zap.String("mac", st.mac.String()), zap.Error(err))
		return false
	}
	return true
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

// acquireEVPNPeer takes a reference to pk's bd_peer for RT2 r, writing it,
// and brings the other peers of its PE source to the ESI it wrote.
func (a *Applier) acquireEVPNPeer(pk evpnPeerKey, r *bgp.EVPNRoute, remote netip.Addr) esOutcome {
	out := a.writeEVPNPeer(pk, r, remote)
	if st := a.evpn.peers[pk]; out == esDone && st != nil {
		st.hasRemoteSrc = remote.IsValid()
		a.settleEVPNReverse(evpnReverseKey{bdID: pk.bdID, rsrc: st.rsrc})
	}
	return out
}

// writeEVPNPeer writes pk's bd_peer for RT2 r and takes a reference to it.
func (a *Applier) writeEVPNPeer(pk evpnPeerKey, r *bgp.EVPNRoute, remote netip.Addr) esOutcome {
	src, ok := a.resolveEVPNMacIPSource(pk, r)
	if !ok {
		return esWaiting
	}
	bdID := pk.bdID
	reduced := isNextCSIDL2Route(r)
	entry, err := buildL2HeadendEntryFrom(src, r.SRv6SID, bdID, true, reduced)
	if err != nil {
		a.logger.Error("build EVPN headend entry",
			zap.String("mac", r.MAC), zap.Error(err))
		return esWaiting
	}
	rsrc := entry.SrcAddr
	if remote.IsValid() {
		rsrc = remote.As16()
	}
	// The peer's entry points the reverse entry of rsrc at it, with the ESI of
	// every RT2 behind that entry and r.
	rk := evpnReverseKey{bdID: bdID, rsrc: rsrc}
	esi := a.reverseESI(rk, r.ESI)
	if st, tracked := a.evpn.peers[pk]; tracked {
		// The PE already has a peer in this BD: refresh it in place if
		// what it carries changes, and bump the reference count. Most RT2s
		// behind a PE change nothing, and each write takes a dozen map
		// operations under the lock every bd_peer writer shares. The
		// reverse entry is left to the settlement that follows
		// (acquireEVPNPeer).
		if !st.holds(entry.SrcAddr, reduced, esi, rsrc) {
			if err := a.fdbBd.CreateBdPeerOwned(bdID, st.index, entry, esi, rsrc, true, bpf.OwnerBGPEVPN(a.localASN)); err != nil {
				a.failEVPNReverseWrite(rk, pk)
				a.logger.Error("install EVPN bd_peer",
					zap.Uint16("bd_id", bdID), zap.Error(err))
				return esFailed
			}
			st.src, st.esi, st.reduced, st.unsure = entry.SrcAddr, esi, reduced, false
			a.setEVPNPeerRemoteSrc(pk, st, rsrc)
			a.evpn.reverse[rk] = evpnReverseState{holder: pk, esi: esi}
		}
		if st.refs == 0 {
			st.esis = nil // a peer whose removal failed has no RT2 behind it
		}
		st.addESI(r.ESI)
		st.refs++
		return esDone
	}
	if idx, adopted := a.takeRetainedUnicastPeerLocked(pk); adopted {
		if err := a.fdbBd.CreateBdPeerOwned(bdID, idx, entry, esi, rsrc, true, bpf.OwnerBGPEVPN(a.localASN)); err != nil {
			a.failEVPNReverseWrite(rk, pk)
			a.restoreRetainedUnicastPeerLocked(pk, idx)
			a.logger.Error("install retained EVPN bd_peer",
				zap.Uint16("bd_id", bdID), zap.Uint16("index", idx), zap.Error(err))
			return esFailed
		}
		a.addEVPNUnicastPeer(pk, idx, entry.SrcAddr, r.ESI, esi, rsrc, reduced)
		return esDone
	}
	if !a.removeLearnedBehind() {
		// The free index may be one that learned MACs of a removed peer
		// still point at; the tracked pass removes them and writes this.
		a.logger.Warn("EVPN route not installed yet: learned MACs of a removed peer are still to be removed",
			zap.Uint16("bd_id", bdID), zap.String("rd", r.RD), zap.String("sid", r.SRv6SID))
		return esFailed
	}
	// Probe-and-create runs inside one critical section: probing here and
	// creating later would race another writer (a plugin) onto the same free
	// slot. The entry has bpf.HeadendFlagFloodExclude, so it takes an index of the unicast
	// range, not a flood slot.
	newIdx, err := a.fdbBd.CreateBdPeerAtFreeIndexOwned(bdID, entry, esi, rsrc, true, bpf.OwnerBGPEVPN(a.localASN))
	if err != nil {
		if !errors.Is(err, bpf.ErrBdPeerRangeFull) {
			// A full range writes nothing; any other error may have
			// written the reverse entry.
			a.failEVPNReverseWrite(rk, pk)
		}
		return a.evpnPeerNotWritten(bdID, r, err)
	}
	a.addEVPNUnicastPeer(pk, newIdx, entry.SrcAddr, r.ESI, esi, rsrc, reduced)
	return esDone
}

// addEVPNUnicastPeer records the unicast peer pk just written at index for one
// RT2 with ESI routeESI, and its reverse entry of rsrc with ESI written.
func (a *Applier) addEVPNUnicastPeer(pk evpnPeerKey, index uint16, src [bpf.IPv6AddrLen]byte, routeESI, written [bpf.ESILen]byte, rsrc [bpf.IPv6AddrLen]byte, reduced bool) {
	a.evpn.peers[pk] = &evpnPeerState{index: index, refs: 1, src: src, esi: written, reduced: reduced,
		esis: map[[bpf.ESILen]byte]int{routeESI: 1}, rsrc: rsrc}
	a.evpn.indexReversePeer(evpnReverseKey{bdID: pk.bdID, rsrc: rsrc}, pk)
	a.evpn.reverse[evpnReverseKey{bdID: pk.bdID, rsrc: rsrc}] = evpnReverseState{holder: pk, esi: written}
}

// indexReversePeer and unindexReversePeer add the unicast peer pk to, and
// take it out of, the peers keyed on the reverse entry rk (reversePeers).
func (t *evpnTable) indexReversePeer(rk evpnReverseKey, pk evpnPeerKey) {
	set := t.reversePeers[rk]
	if set == nil {
		set = make(map[evpnPeerKey]struct{})
		t.reversePeers[rk] = set
	}
	set[pk] = struct{}{}
}

func (t *evpnTable) unindexReversePeer(rk evpnReverseKey, pk evpnPeerKey) {
	set := t.reversePeers[rk]
	delete(set, pk)
	if len(set) == 0 {
		delete(t.reversePeers, rk)
	}
}

// setEVPNPeerRemoteSrc keys the unicast peer pk (st) on the remote PE source
// rsrc, moving it in reversePeers when that changes. The entry it leaves may
// point at it. Hand it to a remaining peer or remove it now.
func (a *Applier) setEVPNPeerRemoteSrc(pk evpnPeerKey, st *evpnPeerState, rsrc [bpf.IPv6AddrLen]byte) {
	if st.rsrc == rsrc {
		return
	}
	old := evpnReverseKey{bdID: pk.bdID, rsrc: st.rsrc}
	a.evpn.unindexReversePeer(old, pk)
	st.rsrc = rsrc
	a.evpn.indexReversePeer(evpnReverseKey{bdID: pk.bdID, rsrc: rsrc}, pk)
	a.settleEVPNReverse(old)
}

// reverseESI is the ESI the reverse entry rk should carry for the RT2s behind
// the unicast peers keyed on it, counting in one more with ESI extra (all zero
// adds nothing). Caller holds evpnMu.
func (a *Applier) reverseESI(rk evpnReverseKey, extra [bpf.ESILen]byte) [bpf.ESILen]byte {
	want := extra
	for pk := range a.evpn.reversePeers[rk] {
		if st := a.evpn.peers[pk]; st.refs > 0 {
			want = lowerESI(want, wantESI(st.esis))
		}
	}
	return want
}

// lowerESI is wantESI of two ESIs: the lower of them, all zero standing for
// none.
func lowerESI(x, y [bpf.ESILen]byte) [bpf.ESILen]byte {
	var zero [bpf.ESILen]byte
	if x == zero || (y != zero && bytes.Compare(y[:], x[:]) < 0) {
		return y
	}
	return x
}

// releaseEVPNMacPeer drops the reference the RT2 contribution st holds to its
// unicast bd_peer, and settles the reverse entry the peer is keyed on for the
// RT2s left behind it. Caller holds evpnMu.
func (a *Applier) releaseEVPNMacPeer(st evpnFdbState) {
	ps, ok := a.evpn.peers[st.peer]
	if !ok {
		return
	}
	rk := evpnReverseKey{bdID: st.peer.bdID, rsrc: ps.rsrc}
	if ps.refs > 0 {
		ps.dropESI(st.esi)
	}
	if ps.refs == 1 && a.settleEVPNReverseExcept(rk, st.peer).held {
		// The peer would go with this reference, and the reverse entries
		// pointing at its index with it, so the entry is handed to another
		// peer of rk first. That failed: the peer stays, holding the entry,
		// until the tracked pass has handed it over and removed the peer.
		ps.refs = 0
		return
	}
	a.releaseEVPNPeer(a.evpn.peers, st.peer)
	a.settleEVPNReverse(rk)
}

// settleEVPNReverse writes the reverse entry rk again when it does not carry
// the ESI of the RT2s behind the unicast peers keyed on it (reverseESI), or
// when the peer it pointed at is gone and another peer is keyed on it: the
// removal of a peer takes the reverse entries pointing at its index with it.
// It is written through the peer it points at, or that of the lowest index,
// in place, and the other peers keyed on it get its ESI in their ESI side
// entries (refreshEVPNPeerESIs). A failed write is retried by the tracked
// pass (retryEVPNRoutes). Caller holds evpnMu.
func (a *Applier) settleEVPNReverse(rk evpnReverseKey) evpnReverseSettlement {
	return a.settleEVPNReverseExcept(rk, evpnPeerKey{})
}

// evpnReverseSettlement is what a settlement of a reverse entry left undone.
type evpnReverseSettlement struct {
	// held: handing the entry to a live peer failed, so it may still point
	// at the peer leaving or at a peer to be removed (refs 0), whose removal
	// would take it from the peers that need it.
	held bool
	// failed: a write of the entry or of a side entry failed.
	failed bool
}

// settleEVPNReverseExcept is settleEVPNReverse with the peer leaving about to
// be removed: the entry is moved off it to another peer of rk, if there is one.
// What it leaves undone is owed to rk (reverseOwed).
func (a *Applier) settleEVPNReverseExcept(rk evpnReverseKey, leaving evpnPeerKey) evpnReverseSettlement {
	r := a.settleEVPNReverseOnce(rk, leaving)
	if r.held || r.failed {
		a.evpn.reverseOwed[rk] = struct{}{}
	} else {
		delete(a.evpn.reverseOwed, rk)
	}
	return r
}

func (a *Applier) settleEVPNReverseOnce(rk evpnReverseKey, leaving evpnPeerKey) evpnReverseSettlement {
	rec, recorded := a.evpn.reverse[rk]
	holder, live := a.evpn.peers[rec.holder]
	handover := !recorded || rec.uncertain || !live || holder.refs == 0 || holder.rsrc != rk.rsrc || rec.holder == leaving
	if handover {
		pk, st, found := a.lowestReversePeer(rk, leaving)
		if !found {
			if leaving != (evpnPeerKey{}) {
				return evpnReverseSettlement{}
			}
			// A peer removed from the map takes its reverse entries
			// with it. A peer that changed source kept the same slot.
			if recorded && live && holder.rsrc != rk.rsrc {
				if err := a.fdbBd.DeleteBdPeerReverseIfOwned(rk.bdID, holder.index, rk.rsrc, bpf.OwnerBGPEVPN(a.localASN)); err != nil {
					a.logger.Error("remove the old EVPN reverse entry", zap.Error(err))
					a.evpn.writeFailed = true
					return evpnReverseSettlement{failed: true}
				}
			}
			delete(a.evpn.reverse, rk)
			return evpnReverseSettlement{}
		}
		rec, holder, recorded = evpnReverseState{holder: pk}, st, false
	}
	esi := a.reverseESI(rk, [bpf.ESILen]byte{})
	if (!recorded || rec.stale || rec.esi != esi) && !a.writeEVPNReverse(rk, rec.holder, holder, esi) {
		// A failed rewrite in place leaves the entry on the live peer it
		// points at; only a failed handover can leave it where it should
		// not stay.
		return evpnReverseSettlement{held: handover, failed: true}
	}
	return evpnReverseSettlement{failed: !a.refreshEVPNPeerESIs(rk, esi, leaving)}
}

// writeEVPNReverse writes the reverse entry rk with ESI esi through the peer
// pk (st), in place, with the current encapsulation source, and records it.
// Caller holds evpnMu.
func (a *Applier) writeEVPNReverse(rk evpnReverseKey, pk evpnPeerKey, st *evpnPeerState, esi [bpf.ESILen]byte) bool {
	src := a.currentEVPNSource(st)
	entry, err := buildL2HeadendEntryFrom(src, pk.sid, rk.bdID, true, st.reduced)
	if err == nil {
		err = a.fdbBd.CreateBdPeerOwned(rk.bdID, st.index, entry, esi, rk.rsrc, true, bpf.OwnerBGPEVPN(a.localASN))
	}
	if err != nil {
		a.logger.Error("rewrite the EVPN reverse entry with the ESI of the remaining MACs",
			zap.Uint16("bd_id", rk.bdID), zap.Uint16("index", st.index), zap.Error(err))
		a.failEVPNReverseWrite(rk, pk)
		a.evpn.writeFailed = true
		return false
	}
	st.src, st.esi, st.unsure = src, esi, false
	a.evpn.reverse[rk] = evpnReverseState{holder: pk, esi: esi}
	return true
}

// failEVPNReverseWrite records that a write of the reverse entry rk through
// the peer pk failed. Its rollback may have failed too, so what the entry
// holds is not known. Keep the last successful holder so a source
// change can still retire the key if the handover never took effect.
// The next RT2 or tracked pass rewrites pk if tracked (unsure).
// Caller holds evpnMu.
func (a *Applier) failEVPNReverseWrite(rk evpnReverseKey, pk evpnPeerKey) {
	a.evpn.reverseOwed[rk] = struct{}{}
	if st := a.evpn.peers[pk]; st != nil {
		a.doubtEVPNPeer(pk, st)
	}
	if rec, ok := a.evpn.reverse[rk]; ok {
		rec.stale = true
		rec.uncertain = rec.uncertain || rec.holder != pk
		a.evpn.reverse[rk] = rec
	}
}

// doubtEVPNPeer marks the unicast peer pk (st) unsure after a write of it
// failed. The failed write may have emptied its slot, and the removal of a
// slot takes the reverse entries pointing at it: when the reverse entry of
// pk's PE source points at pk, it is in doubt too, and the settlement owed
// to it writes it again through pk. Caller holds evpnMu.
func (a *Applier) doubtEVPNPeer(pk evpnPeerKey, st *evpnPeerState) {
	st.unsure = true
	rk := evpnReverseKey{bdID: pk.bdID, rsrc: st.rsrc}
	if rec, ok := a.evpn.reverse[rk]; ok && rec.holder == pk {
		rec.stale = true
		a.evpn.reverse[rk] = rec
		a.evpn.reverseOwed[rk] = struct{}{}
	}
}

// refreshEVPNPeerESIs writes ESI esi of the reverse entry rk into the ESI side
// entry of every other live unicast peer keyed on it, except leaving, so that
// all the peers of one PE source carry the ESI its reverse entry carries,
// with the current encapsulation source. The reverse entry is not touched.
// It reports whether all of them carry it; a
// failed one is written again by the next settlement. Caller holds evpnMu.
func (a *Applier) refreshEVPNPeerESIs(rk evpnReverseKey, esi [bpf.ESILen]byte, leaving evpnPeerKey) bool {
	var (
		updates []bpf.BdPeerUpdate
		keys    []evpnPeerKey
	)
	for pk := range a.evpn.reversePeers[rk] {
		st := a.evpn.peers[pk]
		if st.refs == 0 || pk == leaving || st.esi == esi {
			continue
		}
		entry, err := buildL2HeadendEntryFrom(a.currentEVPNSource(st), pk.sid, pk.bdID, true, st.reduced)
		if err != nil {
			a.logger.Error("build EVPN bd_peer for the ESI of its PE",
				zap.Uint16("bd_id", pk.bdID), zap.String("sid", pk.sid), zap.Error(err))
			continue
		}
		updates = append(updates, bpf.BdPeerUpdate{Index: st.index, Entry: entry, ESI: esi})
		keys = append(keys, pk)
	}
	if len(updates) == 0 {
		return true
	}
	ok := true
	for i, err := range a.fdbBd.UpdateBdPeersOwned(rk.bdID, updates, bpf.OwnerBGPEVPN(a.localASN)) {
		if err != nil {
			a.logger.Error("rewrite EVPN bd_peer with the ESI of its PE",
				zap.Uint16("bd_id", rk.bdID), zap.Uint16("index", updates[i].Index), zap.Error(err))
			a.evpn.writeFailed = true
			a.doubtEVPNPeer(keys[i], a.evpn.peers[keys[i]])
			ok = false
			continue
		}
		st := a.evpn.peers[keys[i]]
		st.src, st.esi, st.unsure = updates[i].Entry.SrcAddr, esi, false
	}
	return ok
}

// lowestReversePeer finds the live unicast peer keyed on rk with the lowest
// index, other than except.
func (a *Applier) lowestReversePeer(rk evpnReverseKey, except evpnPeerKey) (evpnPeerKey, *evpnPeerState, bool) {
	var (
		bestKey evpnPeerKey
		best    *evpnPeerState
	)
	for pk := range a.evpn.reversePeers[rk] {
		st := a.evpn.peers[pk]
		if st.refs == 0 || pk == except {
			continue
		}
		if best == nil || st.index < best.index {
			bestKey, best = pk, st
		}
	}
	return bestKey, best, best != nil
}

// releaseEVPNPeer drops one reference to pk's bd_peer in peers (evpnTable.peers
// or floods) and removes the bd_peer with the last one.
func (a *Applier) releaseEVPNPeer(peers map[evpnPeerKey]*evpnPeerState, pk evpnPeerKey) {
	st, ok := peers[pk]
	if !ok {
		return
	}
	if st.refs--; st.refs > 0 {
		return
	}
	if !a.removeEVPNPeer(peers, pk, st) {
		st.refs = 0
		a.evpn.writeFailed = true
	}
}

// The shared allocator keeps even a plugin from reusing an index before
// its learned MACs are gone. The FDB walk itself runs outside the lock.
type bdPeerHolder interface {
	DeleteBdPeerAndHold(uint16, uint16, bpf.OwnerTag) (bool, error)
	BeginBdPeerCleanup(map[bpf.BdPeerKey]struct{}) func(map[bpf.BdPeerKey]struct{})
}

func (a *Applier) deleteEVPNPeer(bd, index uint16, owner bpf.OwnerTag) (bool, error) {
	if h, ok := a.fdbBd.(bdPeerHolder); ok {
		return h.DeleteBdPeerAndHold(bd, index, owner)
	}
	return a.fdbBd.DeleteBdPeerOwned(bd, index, owner)
}

func (a *Applier) beginPeerCleanup(slots map[bpf.BdPeerKey]struct{}) func(map[bpf.BdPeerKey]struct{}) {
	if h, ok := a.fdbBd.(bdPeerHolder); ok {
		return h.BeginBdPeerCleanup(slots)
	}
	return func(map[bpf.BdPeerKey]struct{}) {}
}

// removeEVPNPeer removes pk's bd_peer and its record, and reports whether it is
// gone. While it is still in the map the record stays (see evpnPeerState.refs):
// without it the slot would leak and nothing would stop a flood peer from
// replicating. An already-free slot is the opposite: the record must go, or it
// would collide with the next peer the index is handed to.
func (a *Applier) removeEVPNPeer(peers map[evpnPeerKey]*evpnPeerState, pk evpnPeerKey, st *evpnPeerState) bool {
	if a.returnUnicastPeerToRetainedLocked(pk, st.index) {
		// FDB entries of the earlier run still forward over it.
		a.forgetEVPNPeer(peers, pk, st)
		return true
	}
	existed, err := a.deleteEVPNPeer(pk.bdID, st.index, bpf.OwnerBGPEVPN(a.localASN))
	if err != nil {
		a.logger.Error("delete EVPN bd_peer",
			zap.Uint16("bd_id", pk.bdID), zap.Uint16("index", st.index), zap.Bool("still_installed", existed), zap.Error(err))
		if existed {
			return false
		}
	}
	if a.evpn.peers[pk] == st {
		// Only a unicast peer has a reverse entry, so only behind one
		// did the data plane learn MACs.
		a.noteLearnedBehind(pk.bdID, st.index)
		if a.evpn.learnedLater {
			a.evpn.learnedNoted = true
		} else {
			a.removeLearnedBehind()
		}
	}
	a.forgetEVPNPeer(peers, pk, st)
	return true
}

// forgetEVPNPeer deletes the record of pk (st) from peers, and from
// reversePeers when it is a unicast peer. The reverse entry of a unicast peer
// may have pointed at it: a settlement is owed to that one.
func (a *Applier) forgetEVPNPeer(peers map[evpnPeerKey]*evpnPeerState, pk evpnPeerKey, st *evpnPeerState) {
	if a.evpn.peers[pk] == st {
		rk := evpnReverseKey{bdID: pk.bdID, rsrc: st.rsrc}
		a.evpn.unindexReversePeer(rk, pk)
		a.evpn.reverseOwed[rk] = struct{}{}
	}
	delete(peers, pk)
}

// noteLearnedBehind records that the applier removed the unicast bd_peer at
// index of bdID. The MACs the data plane learned behind it must go before
// the index is handed out again: one left there is sent to whichever peer
// holds the index next. Each removal of a peer is followed by
// removeLearnedBehind, at once or, while learnedLater is set, once for all
// the removals of the route event or the tracked pass, and acquireEVPNPeer
// takes no free index while a removal is still owed. (Only a peer with a
// reverse entry has MACs learned behind it, and the applier writes those in
// acquireEVPNPeer alone: a flood peer or a segment's peer has none.) Caller
// holds evpnMu.
func (a *Applier) noteLearnedBehind(bdID, index uint16) {
	if a.evpn.learnedBehind == nil {
		a.evpn.learnedBehind = make(map[bpf.BdPeerKey]struct{})
	}
	a.evpn.learnedBehind[bpf.BdPeerKey{BdId: bdID, Index: index}] = struct{}{}
}

// drainLearnedBehind ends the deferral learnedLater asked for: the learned
// MACs of the peers removed meanwhile go, with one walk of the FDB. Caller
// holds evpnMu.
func (a *Applier) drainLearnedBehind() {
	noted := a.evpn.learnedNoted
	a.evpn.learnedLater, a.evpn.learnedNoted = false, false
	if noted {
		a.removeLearnedBehind()
	}
}

// removeLearnedBehind removes the learned FDB entries (remote, no owner,
// not static) that point at an index noteLearnedBehind recorded, whether
// or not a peer holds that index by now: one learned behind a new holder
// is learned again. It also repeats the removal of the entries that point
// at no peer when the start could not finish it. What it cannot remove
// stays recorded, and the tracked pass tries again. It reports whether
// nothing is left to remove. Caller holds evpnMu.
func (a *Applier) removeLearnedBehind() bool {
	ok, removed := true, 0
	if a.evpn.learnedDangling {
		n, done := a.sweepDanglingLearnedFDB()
		removed += n
		if done {
			a.evpn.learnedDangling = false
		} else {
			ok = false
		}
	}
	if len(a.evpn.learnedBehind) > 0 {
		finish := a.beginPeerCleanup(a.evpn.learnedBehind)
		left, n, listed := a.deleteLearnedAt(a.evpn.learnedBehind)
		removed += n
		if listed {
			finish(left)
			a.evpn.learnedBehind = left
		}
		ok = ok && listed && len(left) == 0
	}
	if !ok {
		a.evpn.writeFailed = true
	}
	if f := a.onEarlierFDBRemoved.Load(); f != nil && removed > 0 {
		// A remote entry refuses the same MAC seen on a local bridge port.
		(*f)()
	}
	return ok
}

// learnedRemoteDeleter removes a learned remote entry only if it is still the
// one listed. The map operations have it.
type learnedRemoteDeleter interface {
	DeleteLearnedRemoteFdb(bdID uint16, mac net.HardwareAddr, peerIndex uint16) (bool, error)
}

// deleteLearnedRemote removes the unowned remote entry k that a listing showed
// behind bd_peer peerIndex, and reports whether it did. With the map
// operations an entry that changed since (a local observation replaced it
// when the host moved here) stays; a writer without learnedRemoteDeleter
// deletes k as listed.
func (a *Applier) deleteLearnedRemote(k bpf.FdbKey, peerIndex uint16) (bool, error) {
	mac := net.HardwareAddr(k.Mac[:])
	if d, ok := a.fdbBd.(learnedRemoteDeleter); ok {
		return d.DeleteLearnedRemoteFdb(k.BdId, mac, peerIndex)
	}
	return true, a.fdbBd.DeleteFdbOwned(k.BdId, mac, bpf.OwnerBGPEVPN(a.localASN))
}

// deleteLearnedAt deletes the learned FDB entries that point at one of
// indexes, and returns the indexes an entry could not be deleted at and how
// many entries it deleted. It reports false when it could not read the FDB.
func (a *Applier) deleteLearnedAt(indexes map[bpf.BdPeerKey]struct{}) (map[bpf.BdPeerKey]struct{}, int, bool) {
	fdbs, err := a.fdbBd.ListFdb()
	if err != nil {
		a.logger.Error("list fdb; learned MACs of removed peers may be left behind", zap.Error(err))
		return nil, 0, false
	}
	// MapOperations checks ownership under its lock for each candidate.
	// Only a writer without that check needs a snapshot of all owners.
	var owners map[bpf.FdbKey]bpf.OwnerTag
	if _, conditional := a.fdbBd.(learnedRemoteDeleter); !conditional {
		owners, err = a.fdbBd.ListFdbOwners()
		if err != nil {
			a.logger.Error("list fdb owners; learned MACs of removed peers may be left behind", zap.Error(err))
			return nil, 0, false
		}
	}
	var left map[bpf.BdPeerKey]struct{}
	removed := 0
	for k, e := range fdbs {
		pk := bpf.BdPeerKey{BdId: k.BdId, Index: e.PeerIndex}
		if _, behind := indexes[pk]; !behind || e.IsRemote == 0 || e.IsStatic != 0 {
			continue
		}
		if _, owned := owners[k]; owned {
			continue
		}
		gone, err := a.deleteLearnedRemote(k, e.PeerIndex)
		if err == nil {
			if gone {
				removed++
			}
			continue
		}
		if errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			// An entry an owner took meanwhile is that owner's.
			continue
		}
		a.logger.Error("remove a learned MAC of a removed EVPN peer",
			zap.Uint16("bd_id", k.BdId), zap.Uint16("index", e.PeerIndex), zap.Error(err))
		if left == nil {
			left = make(map[bpf.BdPeerKey]struct{})
		}
		left[pk] = struct{}{}
	}
	return left, removed, true
}

// indexMACByES records, when in is true, that one PE taught this MAC on a
// multi-homed segment in its bridge domain, and drops the record otherwise.
// A single-homed MAC (all-zero ESI) or one with no identifiable PE is not
// indexed: neither can be converged off a segment failure. Every multi-homed
// MAC of the fdb ledger is indexed, with no cap of its own: the index is how a
// dissolving segment finds the entries that point at its ES peer
// (segmentMacs), and each {bridge domain, ESI} key holds at least one ledger
// MAC, so the ledger already bounds it.
func (a *Applier) indexMACByES(fk evpnFdbKey, st evpnFdbState, in bool) {
	var zeroESI [bpf.ESILen]byte
	if st.esi == zeroESI || st.pe == "" {
		return
	}
	k := esDestKey{bdID: st.bdID, esi: st.esi}
	macs := a.evpn.macsByES[k]
	if in {
		if macs == nil {
			macs = make(map[evpnFdbKey]struct{})
			a.evpn.macsByES[k] = macs
		}
		macs[fk] = struct{}{}
		return
	}
	delete(macs, fk)
	if len(macs) == 0 {
		delete(a.evpn.macsByES, k)
	}
}

// writeEVPNFdb writes the FDB entry of contribution fk, pointing at bd_peer
// idx, and records that the entry is from it. Caller holds evpnMu.
func (a *Applier) writeEVPNFdb(fk evpnFdbKey, st evpnFdbState, idx uint16) error {
	aside, overLocal := a.standsAside(st)
	if aside {
		return nil
	}
	fdb := &bpf.FdbEntry{IsRemote: 1, PeerIndex: idx, BdId: st.bdID, Esi: st.esi}
	if err := a.fdbBd.CreateFdbOwned(st.bdID, st.mac, fdb, bpf.OwnerBGPEVPN(a.localASN)); err != nil {
		return err
	}
	if overLocal {
		a.tookLocalMAC(st)
	}
	a.adoptRetainedFDBLocked(st.bdID, st.mac)
	a.evpn.fdbFrom[st.dpKey()] = fk
	delete(a.evpn.fdbUnknown, st.dpKey())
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
// While others survive it stays as it is if it is from one of them, and goes to
// the one with the latest place otherwise, so a single withdrawal can not tear
// down a MAC the remaining routes still back. It reports whether the
// contribution is gone. Caller holds evpnMu.
func (a *Applier) withdrawEVPNMac(fk evpnFdbKey, st evpnFdbState) bool {
	return a.withdrawEVPNMacAs(fk, st, true)
}

// A withdrawal can restore recency as the tie breaker even if the
// departing route did not hold the FDB entry.
func (t *evpnTable) endsSegmentTie(mk macDPKey, gone evpnFdbKey) bool {
	return len(t.macContribs[mk]) >= 3 && t.mixedSegments(mk, evpnFdbKey{}) && !t.mixedSegments(mk, gone)
}

// withdrawEVPNMacAs is withdrawEVPNMac; with gone false, fk is withdrawn
// only to be installed again over another path, and the MAC keeps its
// mobility state (see dropEVPNMac).
func (a *Applier) withdrawEVPNMacAs(fk evpnFdbKey, st evpnFdbState, gone bool) bool {
	mk := st.dpKey()
	from, written := a.evpn.fdbFrom[mk]
	_, unknown := a.evpn.fdbUnknown[mk]
	switch {
	case written && (from == fk || !a.backed(from) || a.evpn.endsSegmentTie(mk, fk)) || unknown:
		if !a.handOffMac(fk, mk, st.mac) {
			// The FDB entry is still there. Keep the ledgers so the tracked
			// pass can find it; dropping them here would orphan the map entry
			// and the peer reference it holds. Reconcile the SVI neighbor now
			// since fk is no longer backed by a live path.
			a.reconcileIRBNeighForEntryLocked(fk, st)
			return false
		}
	case !written:
		// There is no entry: it was fk's to write, and the write waits for a
		// retry that fk's withdrawal ends. The latest of the others writes it.
		if heir, heirSt, ok := a.survivingContrib(mk, fk); ok && !a.installEVPNFdb(heir, heirSt) {
			a.reconcileIRBNeighForEntryLocked(fk, st)
			return false
		}
	}
	a.dropEVPNMac(fk, st, gone)
	a.reconcileIRBNeighForEntryLocked(fk, st)
	return true
}

// dropFDBSource forgets the writer of an FDB entry. A local claim or a
// failed delete can do this while the RT2 is still tracked. Caller holds evpnMu.
func (t *evpnTable) dropFDBSource(mk macDPKey) {
	delete(t.fdbFrom, mk)
	trimDrainedIndex(&t.fdbFrom, &t.large.fdbFrom)
}

// handOffMac gives the FDB entry of mk to the latest contribution other than
// gone, or removes it without one.
func (a *Applier) handOffMac(gone evpnFdbKey, mk macDPKey, mac net.HardwareAddr) bool {
	if fk, st, ok := a.survivingContrib(mk, gone); ok {
		return a.installEVPNFdb(fk, st)
	}
	err := a.fdbBd.DeleteFdbOwned(mk.bdID, mac, bpf.OwnerBGPEVPN(a.localASN))
	a.evpn.dropFDBSource(mk)
	if err != nil {
		a.evpn.fdbUnknown[mk] = struct{}{}
		a.logger.Error("withdraw EVPN MAC", zap.String("mac", mac.String()), zap.Error(err))
		return false
	}
	delete(a.evpn.fdbUnknown, mk)
	a.adoptRetainedFDBLocked(mk.bdID, mac)
	return true
}

// dropEVPNMac drops a contribution from the ledgers and releases its peer.
// With gone false, fk is being replaced by a new state of its own, so the
// MAC has not lost its last RT2 and keeps its mobility state.
func (a *Applier) dropEVPNMac(fk evpnFdbKey, st evpnFdbState, gone bool) {
	mk := st.dpKey()
	delete(a.evpn.fdb, fk)
	if contribs := a.evpn.macContribs[mk]; contribs != nil {
		delete(contribs, fk)
		if len(contribs) == 0 {
			delete(a.evpn.macContribs, mk)
			if gone {
				a.forgetMobility(mk)
			}
		}
	}
	t := a.evpn
	trimDrainedIndex(&t.fdb, &t.large.fdb)
	trimDrainedIndex(&t.macContribs, &t.large.macContribs)
	a.indexMACByES(fk, st, false)
	a.removeIRBNeighContribLocked(fk, st)
	a.releaseEVPNMacPeer(st)
}

// installEVPNMcast installs, for RT3 mk, the first of its paths that can be had,
// as a BUM flood bd_peer toward the advertising PE's End.DT2M SID. The
// data-plane flood loop (tc_dispatch_bum_clones) replicates BUM frames to every
// bd_peer in the bridge domain, so adding the End.DT2M entry here is all the
// control plane has to do. RT3s with one SID share the flood bd_peer
// (evpnTable.floods). As for an RT2, the new peer is taken before the old one
// goes, unless none of the paths can be had.
func (a *Applier) installEVPNMcast(mk evpnMcastKey, paths []evpnTarget) esOutcome {
	prev, replaces := a.evpn.mcast[mk]
	cur, acquired, out := a.acquireFirstFlood(paths, prev, replaces)
	if cur.peer.sid == "" && replaces && (out == esWaiting || !namesPeer(paths, prev.peer)) {
		a.withdrawEVPNMcast(mk, prev.peer)
		replaces = false
		if out == esWaiting {
			cur, acquired, out = a.acquireFirstFlood(paths, prev, false)
		}
	}
	if cur.peer.sid == "" || !acquired {
		return out
	}
	if replaces {
		a.withdrawEVPNMcast(mk, prev.peer)
	}
	a.evpn.mcast[mk] = cur
	a.logger.Info("EVPN inclusive multicast (BUM) peer installed",
		zap.String("rd", mk.rd), zap.Uint16("bd_id", cur.peer.bdID), zap.String("sid", cur.peer.sid))
	return out
}

// acquireFirstFlood is acquireFirstMacIP for an RT3: it returns the flood peer
// state taken, whether a new reference was acquired, and the outcome, with an
// empty SID without one.
func (a *Applier) acquireFirstFlood(paths []evpnTarget, prev evpnMcastState, installed bool) (evpnMcastState, bool, esOutcome) {
	out := esWaiting
	for _, p := range paths {
		pk := evpnPeerKey{bdID: p.bdID, sid: p.route.SRv6SID}
		reduced := isNextCSIDL2Route(p.route)
		cur := evpnMcastState{peer: pk, reduced: reduced}
		needAcquire := !installed || cur != prev || evpnPeerModeMismatch(a.evpn.floods[pk], reduced)
		got := esDone
		if needAcquire {
			got = a.acquireEVPNFloodPeer(pk, p.route)
		}
		switch {
		case got == esDone && out == esFailed:
			return cur, needAcquire, esFailed
		case got == esDone:
			return cur, needAcquire, esDone
		case got == esFailed:
			out = esFailed
		}
	}
	return evpnMcastState{}, false, out
}

// acquireEVPNFloodPeer takes a reference to pk's flood bd_peer, installing it
// for the first RT3 that names it, or refreshing its encap mode in place when
// an active peer switches between Classic and NEXT-C-SID.
func (a *Applier) acquireEVPNFloodPeer(pk evpnPeerKey, r *bgp.EVPNRoute) esOutcome {
	reduced := isNextCSIDL2Route(r)
	st, tracked := a.evpn.floods[pk]
	if tracked && st.refs > 0 && st.reduced == reduced {
		st.refs++
		return esDone
	}
	src, err := a.encapSource()
	if err != nil && tracked {
		src, err = st.src, nil // still in the map with the source it carries
	}
	var entry *bpf.HeadendEntry
	if err == nil {
		entry, err = buildL2HeadendEntryFrom(src, r.SRv6SID, pk.bdID, false, reduced)
	}
	if err != nil {
		a.logger.Error("build EVPN RT3 headend entry",
			zap.String("rd", r.RD), zap.Error(err))
		return esWaiting
	}
	// The RT3 BUM peer does NOT write bd_peer_reverse_map (writeReverse=false):
	// that index-less map identifies the remote PE for the End.DT2 RX path
	// (remote-MAC learning, Local-Bias split-horizon) and must hold the unicast
	// RT2 (End.DT2U) peer toward the same PE, not this flood peer. remoteSrc is
	// therefore unused here. Probe-and-create is one critical section for the
	// same reason as RT2; the flood slots are shared with the operator's
	// peers.
	var noRemoteSrc [bpf.IPv6AddrLen]byte
	owner := bpf.OwnerBGPEVPN(a.localASN)
	if tracked {
		// Either its removal failed (refs == 0), or its encap mode changed
		// (refs > 0): write it anew in place at the index it holds.
		if err := a.fdbBd.CreateBdPeerOwned(pk.bdID, st.index, entry, r.ESI, noRemoteSrc, false, owner); err != nil {
			a.logger.Error("install EVPN BUM bd_peer",
				zap.Uint16("bd_id", pk.bdID), zap.Uint16("index", st.index), zap.Error(err))
			return esFailed
		}
		st.refs++
		st.src, st.esi, st.reduced = entry.SrcAddr, r.ESI, reduced
		return esDone
	}
	if idx, adopted := a.takeRetainedFloodPeerLocked(pk); adopted {
		if err := a.fdbBd.CreateBdPeerOwned(pk.bdID, idx, entry, r.ESI, noRemoteSrc, false, owner); err != nil {
			a.restoreRetainedFloodPeerLocked(pk, idx)
			a.logger.Error("install retained EVPN BUM bd_peer",
				zap.Uint16("bd_id", pk.bdID), zap.Uint16("index", idx), zap.Error(err))
			return esFailed
		}
		a.evpn.floods[pk] = &evpnPeerState{index: idx, refs: 1, src: entry.SrcAddr, esi: r.ESI, reduced: reduced}
		return esDone
	}
	idx, err := a.fdbBd.CreateBdPeerAtFreeIndexOwned(pk.bdID, entry, r.ESI, noRemoteSrc, false, owner)
	if err != nil {
		return a.evpnPeerNotWritten(pk.bdID, r, err)
	}
	a.evpn.floods[pk] = &evpnPeerState{index: idx, refs: 1, src: entry.SrcAddr, esi: r.ESI, reduced: reduced}
	return esDone
}

// withdrawEVPNMcast drops mk's reference to its BUM flood bd_peer.
func (a *Applier) withdrawEVPNMcast(mk evpnMcastKey, pk evpnPeerKey) {
	delete(a.evpn.mcast, mk)
	a.releaseEVPNPeer(a.evpn.floods, pk)
}

// ReelectDF re-runs DF election for an ESI from the membership already learned
// over RT4. The operator path calls it right after `es create` marks an ESI
// locally attached, so an RT4 that arrived before the local attach -- recorded
// in esMembers but skipped by election at the time, since electDF gates on local
// attachment -- is finally acted on. For an unattached ESI it elects nothing.
//
// WriteOperatorES does the same after every write of an ESI that
// succeeded, deletes included, so esLocal follows esi_map: a segment no
// longer attached has its members taken out of esi_peer_map. When an RT4 was refused at a limit while the
// ESI was not attached, the first read that sees it attached asks for an EVPN
// replay, which takes it in.
//
// The operator wrote the segment, so it is no longer held as an earlier run
// left it (KeepEarlierDF).
func (a *Applier) ReelectDF(esi [bpf.ESILen]byte) {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	a.cancelLegacyRetryLocked(esi)
	a.reelectDFLocked(esi)
}

// reelectDFLocked is ReelectDF. Caller holds esMu.
func (a *Applier) reelectDFLocked(esi [bpf.ESILen]byte) {
	// The operator wrote the segment: its DF holds again until another
	// PE's RT4 is there to elect from.
	delete(a.evpn.esElected, esi)
	a.endHoldLocked(esi)
	if w := a.evpn.dfTimers[esi]; w != nil && w.reset {
		// The write may have reused the rank we still need to clear.
		w.resume = false
	} else {
		a.evpn.dfTimers.cancel(esi)
	}
	entry := a.syncESAttachmentLocked(esi)
	a.electDF(esi, entry)
}

// ElectRestoredDF does what ReelectDF does for a segment restored from the
// state file at start, and keeps the hold of KeepEarlierDF.
func (a *Applier) ElectRestoredDF(esi [bpf.ESILen]byte) {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	// The start wrote the segment from the state file: its DF holds again
	// until another PE's RT4 is there to elect from, as after es create.
	delete(a.evpn.esElected, esi)
	entry := a.syncESAttachmentLocked(esi)
	a.electDF(esi, entry)
}

// esWrite is the operator's write of one ESI in flight and whether DF
// election of the ESI ran since it began.
type esWrite struct {
	esi     [bpf.ESILen]byte
	elected bool
	// Link events during a save apply to the committed entry. A loss
	// followed by a return must clear the old rank before waiting again.
	rt4Lost, rt4Sent bool
	rt4Origin        netip.Addr
	legacyOrigin     netip.Addr
	// wasElected is whether esElected held esi when the write began.
	wasElected bool
	// members are the RT4 member PEs the elections meanwhile saw.
	members map[netip.Addr]struct{}
}

// operatorWrite runs write, an operator's change of esi in esi_map that
// waits for the state file, without esMu: every EVPN route apply takes esMu
// to elect, and would wait for the disk. The operator's writes run one at a
// time (esOpMu), so an election of esi while write runs is noted for this
// write only. When write fails, esi's attachment is read again, as esi_map
// holds what write put back, and an election that ran meanwhile is run
// again, as the put-back undid what it wrote, against the record of an
// election from another PE's RT4 that the entry put back gives
// (restoreESElectedLocked); with none, a failed write changes no DF.
// Otherwise done runs, with whether an election ran. Both run under esMu.
func (a *Applier) operatorWrite(esi [bpf.ESILen]byte, write func() error, done func(elected bool)) error {
	a.evpn.esOpMu.Lock()
	defer a.evpn.esOpMu.Unlock()
	w := &esWrite{esi: esi}
	a.evpn.esMu.Lock()
	_, w.wasElected = a.evpn.esElected[esi]
	replaced, armed := a.evpn.replacedDF[esi]
	wasActive := armed && replaced == ([16]byte{})
	var finish func() [16]byte
	if book, ok := a.evpn.esBook.(interface {
		BeginOperatorWrite([bpf.ESILen]byte, [16]byte) func() [16]byte
	}); ok {
		finish = book.BeginOperatorWrite(esi, replaced)
	}
	a.evpn.esWriting = w
	a.evpn.esMu.Unlock()

	err := write()

	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	a.evpn.esWriting = nil
	if finish != nil {
		defer func() {
			live := finish()
			if err != nil && live == ([16]byte{}) && replaced != ([16]byte{}) {
				// No election survived rollback. It may have undone a
				// manual restoration that cleared the old mark.
				a.evpn.replacedDF[esi] = replaced
			} else if w.elected && live != ([16]byte{}) {
				a.reportDFReplacementLocked(esi, live, netip.AddrFrom16(live), err != nil && wasActive)
			}
		}()
	}
	if err == nil {
		a.cancelLegacyRetryLocked(esi)
	}
	if w.legacyOrigin.IsValid() {
		// A link change during the save belongs to the final entry. The
		// election below cancels this retry unless its read or write fails.
		a.scheduleLegacyRetryLocked(esi, w.legacyOrigin)
	}
	if w.rt4Lost {
		_, _ = a.rt4FailedLocked(esi)
	}
	if err != nil {
		// On success the server configures the new attachment. On rollback
		// there is no such callback to restart the wait.
		if w.rt4Sent {
			a.rt4SentLocked(esi, w.rt4Origin, false)
		}
		entry := a.syncESAttachmentLocked(esi)
		if w.elected {
			a.restoreESElectedLocked(w, entry)
			// The restored DF may itself be the result of an election
			// that ran before the book captured its rollback value.
			a.electDFOnEntry(esi, entry, wasActive)
		} else if matchesLegacyLink(entry, w.legacyOrigin) {
			a.electDF(esi, entry)
		}
		return err
	}
	// A replacement during the write goes in the command response.
	// Only subsequent elections can log a new replacement.
	delete(a.evpn.replacedDF, esi)
	done(w.elected)
	if a.evpn.esBook != nil && a.evpn.esBook.RecordedDF(esi) != ([16]byte{}) && a.evpn.replacedDF[esi] == ([16]byte{}) {
		a.evpn.replacedDF[esi] = [16]byte{}
	}
	return nil
}

// noteESElectionLocked records that election of esi runs while an
// operator's write of esi is in flight, and the RT4 member PEs it sees.
// Caller holds esMu.
func (a *Applier) noteESElectionLocked(esi [bpf.ESILen]byte) {
	w := a.evpn.esWriting
	if w == nil || w.esi != esi {
		return
	}
	w.elected = true
	for _, p := range a.otherESMembers(esi, netip.Addr{}) {
		if w.members == nil {
			w.members = map[netip.Addr]struct{}{}
		}
		w.members[p] = struct{}{}
	}
}

// restoreESElectedLocked sets esi's record of an election from another
// PE's RT4 to what it would be had w, a write that failed and was put back,
// not been written: an election meanwhile counted the other PEs against
// the entry w wrote, and with another local_pe_src_addr this PE's own
// address was one of them, or read no entry. A mark from before w stays,
// and a member PE an election saw meanwhile that is another PE for entry,
// the entry put back, marks esi too, even when its RT4 is gone again.
// Caller holds esMu.
func (a *Applier) restoreESElectedLocked(w *esWrite, entry *bpf.EsiEntry) {
	delete(a.evpn.esElected, w.esi)
	if w.wasElected {
		a.markESElected(w.esi)
		return
	}
	if entry == nil || entry.LocalAttached == 0 {
		return
	}
	local := netip.AddrFrom16(entry.LocalPeSrcAddr)
	for p := range w.members {
		if p != local {
			a.markESElected(w.esi)
			return
		}
	}
}

// WriteOperatorES runs write, the operator's es create or es delete of esi
// (esi_map and the state file), outside the election lock (see
// operatorWrite), and does what ReelectDF does after a write that
// succeeded, before the operator's next write: an es df-set that came in
// between would be elected over.
func (a *Applier) WriteOperatorES(esi [bpf.ESILen]byte, write func() error) error {
	return a.operatorWrite(esi, write, func(bool) { a.reelectDFLocked(esi) })
}

// WriteOperatorDF runs write, the operator's change of esi's DF (es df-set,
// es df-clear), outside the election lock (see operatorWrite). Once the
// change is written the DF it gives holds again until another PE's RT4 is
// there to elect from, as after es create. An election that ran while it
// was written read the DF from the book or the entry in between, so it is
// run again. When write fails, election goes on as before.
func (a *Applier) WriteOperatorDF(esi [bpf.ESILen]byte, write func() error) error {
	return a.operatorWrite(esi, write, func(elected bool) {
		// The operator's DF is not to be overridden by the earlier run's.
		if a.endHoldLocked(esi) {
			a.syncESPeersOf(esi)
		}
		e, err := a.fdbBd.GetEsi(esi)
		if err != nil {
			e = nil
		}
		// With RT4s of other PEs election still decides: at the next RT4,
		// or when they are withdrawn, as after es create.
		if e != nil && e.LocalAttached != 0 &&
			len(a.otherESMembers(esi, netip.AddrFrom16(e.LocalPeSrcAddr))) > 0 {
			a.markESElected(esi)
		} else {
			delete(a.evpn.esElected, esi)
		}
		a.checkLegacyRetryLocked(esi, e, err)
		if elected || a.evpn.linkRetries[esi] != nil {
			a.electDF(esi, e)
		}
	})
}

// otherESMembers returns the RT4 member PEs of esi other than local, each
// once. IPv4-mapped member addresses are left out (the same guard RT2/RT3
// apply to SIDs) so a crafted next hop cannot skew the ordering or be
// elected as a bogus DF. Caller holds esMu.
func (a *Applier) otherESMembers(esi [bpf.ESILen]byte, local netip.Addr) []netip.Addr {
	seen := map[netip.Addr]struct{}{local: {}}
	var out []netip.Addr
	for peStr := range a.evpn.esMembers[esi] {
		addr, perr := netip.ParseAddr(peStr)
		if perr != nil || !addr.Is6() || addr.Is4In6() {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	return out
}

// markESElected records that esi's DF was elected from another PE's RT4.
// Caller holds esMu.
func (a *Applier) markESElected(esi [bpf.ESILen]byte) {
	if a.evpn.esElected == nil {
		a.evpn.esElected = map[[bpf.ESILen]byte]struct{}{}
	}
	a.evpn.esElected[esi] = struct{}{}
}

// syncESAttachmentLocked reads esi's entry, writes esi_peer_map to match, and
// asks for the replay a newly attached segment is owed (see attachedLocked).
// It returns the entry for electDF. Caller holds esMu.
func (a *Applier) syncESAttachmentLocked(esi [bpf.ESILen]byte) *bpf.EsiEntry {
	entry, _ := a.refreshESLocal(esi)
	a.syncESPeersOf(esi)
	a.handESReplayOwedLocked()
	return entry
}

// electDF publishes a rank among RT4 origins in RFC mode. Legacy
// elects the lowest next hop for the whole segment. It returns true only on a
// transient legacy write failure. Caller holds esMu.
func (a *Applier) electDF(esi [bpf.ESILen]byte, entry *bpf.EsiEntry) bool {
	return a.electDFOnEntry(esi, entry, false)
}

// On rollback the manual choice may already have been replaced before
// the book saved the entry. Use its pre-write status for the log.
func (a *Applier) electDFOnEntry(esi [bpf.ESILen]byte, entry *bpf.EsiEntry, wasActive bool) bool {
	// Noted also when the entry read is not attached: an operator's write
	// in flight may have removed the entry it puts back when it fails.
	a.noteESElectionLocked(esi)
	if entry == nil || entry.LocalAttached == 0 {
		return false // not locally attached (or unread): membership recorded only, no map write
	}
	local := netip.AddrFrom16(entry.LocalPeSrcAddr)
	// The server requires a local PE source when an ES is locally attached, but
	// guard here too: an unspecified or IPv4-mapped local source would sort
	// first (::) and win DF, installing a black-hole. Skip election (fail-open:
	// DF stays unset so all PEs forward) rather than write a bogus DF.
	if !local.Is6() || local.Is4In6() || local.IsUnspecified() {
		a.logger.Error("EVPN ES locally attached but local PE source is not a usable IPv6; skipping DF election",
			zap.String("local", local.String()))
		return false
	}

	a.warnDFModeLocked(esi, entry.DfMode == bpf.DFRFC7432)
	if entry.DfMode == bpf.DFRFC7432 {
		a.electRFCLocked(esi, entry, local)
		return false
	}
	cands := append([]netip.Addr{local}, a.otherESMembers(esi, local)...)
	slices.SortFunc(cands, func(x, y netip.Addr) int { return x.Compare(y) })

	df := cands[0]
	msg, warn := "EVPN DF elected", false
	op, opKept := a.keptOperatorDF(esi, len(cands))
	// Until the hold ends, what the earlier run left counts with the RT4s
	// received (KeepEarlierDF); the operator's DF stands where the earlier
	// run had it in force.
	keepingManual := opKept && a.keepsOperatorDFLocked(esi, op)
	if keepingManual {
		df, msg = netip.AddrFrom16(op), "EVPN DF kept as the operator set it: no RT4 of another PE"
		// That PE may be down: then no PE of the segment forwards BUM to it.
		warn = df != local
	} else if held, ok := a.heldDFLocked(esi, cands); ok {
		df, msg = held, "EVPN DF elected with the earlier run's candidates until the first End-of-RIB for EVPN"
	}
	previous := entry.DfPeSrcAddr
	if err := a.writeDF(esi, df.As16()); err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			// es delete removed the segment after it was read.
			a.checkLegacyRetryLocked(esi, nil, err)
			a.logger.Debug("EVPN DF not written: the Ethernet Segment is gone", zap.String("df", df.String()))
			return false
		}
		a.logger.Error("set EVPN DF",
			zap.String("df", df.String()), zap.Error(err))
		return true
	}
	if w := a.evpn.esWriting; w == nil || w.esi != esi {
		a.cancelLegacyRetryLocked(esi)
	}
	// Ending a hold can restore the manual rule even during a save.
	// Merely electing the same address again does not restore that rule.
	if keepingManual && a.evpn.replacedDF[esi] != ([16]byte{}) {
		delete(a.evpn.replacedDF, esi)
	}
	if warn {
		a.logger.Warn("EVPN DF kept as the operator set it, another PE, while no RT4 of another PE is there: this PE forwards no BUM to the segment; if that PE is down, give the DF with es df-set or es df-clear",
			zap.String("esi", bpf.FormatESI(esi)), zap.String("df", df.String()))
		return false
	}
	if !a.reportDFReplacementLocked(esi, previous, df, wasActive) {
		a.logger.Info(msg, zap.String("df", df.String()), zap.Int("candidates", len(cands)))
	}
	return false
}

// ReplacedDF returns the displaced manual choice even if a later
// election picks the same PE again.
func (a *Applier) ReplacedDF(esi [bpf.ESILen]byte) [16]byte {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	return a.evpn.replacedDF[esi]
}

// WithDFReplacements lets the segment table snapshot the marks with
// esi_map. As for election, esMu comes before the segment table mutex.
// The lookup is valid only during read. Do not call back into the applier.
func (a *Applier) WithDFReplacements(read func(lookup func([bpf.ESILen]byte) [16]byte)) {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	read(func(esi [bpf.ESILen]byte) [16]byte { return a.evpn.replacedDF[esi] })
}

func (a *Applier) reportDFReplacementLocked(esi [bpf.ESILen]byte, previous [16]byte, elected netip.Addr, wasActive bool) bool {
	if w := a.evpn.esWriting; w != nil && w.esi == esi {
		return false
	}
	replaced, fresh := a.evpn.replacedDF[esi]
	if a.evpn.esBook == nil || replaced != ([16]byte{}) {
		return false
	}
	recorded := a.evpn.esBook.RecordedDF(esi)
	if recorded == ([16]byte{}) || recorded == elected.As16() {
		return false
	}
	a.evpn.replacedDF[esi] = recorded
	if !fresh || !wasActive && previous != recorded {
		return false
	}
	a.logger.Info("EVPN election replaced manual DF", zap.String("esi", bpf.FormatESI(esi)),
		zap.String("operator_df", netip.AddrFrom16(recorded).String()), zap.String("elected_df", elected.String()))
	return true
}

// keptOperatorDF returns the DF the operator gave esi when election is to
// keep it instead of electing from cands candidates: none of them is
// another PE (no RT4 of the segment), and none was since the operator last
// wrote the segment. Otherwise a PE that has no RT4 to elect from, such as
// one whose BGP carries no EVPN, would elect itself over the DF the
// operator gave, and so would every PE of the segment. Once the RT4s that
// election used are withdrawn, it elects this PE again as it always did:
// the operator's DF may be the PE that went away. Caller holds esMu.
func (a *Applier) keptOperatorDF(esi [bpf.ESILen]byte, cands int) ([bpf.IPv6AddrLen]byte, bool) {
	if cands > 1 {
		a.markESElected(esi)
		return [bpf.IPv6AddrLen]byte{}, false
	}
	if _, elected := a.evpn.esElected[esi]; elected || a.evpn.esBook == nil {
		return [bpf.IPv6AddrLen]byte{}, false
	}
	return a.evpn.esBook.OperatorDF(esi)
}

// esDFBook is the book of the Ethernet Segments the operator made
// (*vinbero.EthernetSegments). DF election writes the DF it elects through
// it, under the lock the book's creates and deletes take: written straight
// to esi_map, the read and write of the entry could put back an entry a
// create replaced in between (an old local_pe_src_addr) or one a delete
// removed. OperatorDF is the DF the operator gave the segment, which
// election keeps until it has another PE's RT4 to elect from.
type esDFBook interface {
	RecordedDF(esi [bpf.ESILen]byte) [bpf.IPv6AddrLen]byte
	WriteDFRank(esi [bpf.ESILen]byte, entry *bpf.EsiEntry) error
	WriteDF(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) error
	OperatorDF(esi [bpf.ESILen]byte) ([bpf.IPv6AddrLen]byte, bool)
}

// SetESBook installs the Ethernet Segment book DF election writes through.
// Call before the BGP session starts and before serving. Without one,
// election writes esi_map directly.
func (a *Applier) SetESBook(b esDFBook) {
	a.evpn.esMu.Lock()
	defer a.evpn.esMu.Unlock()
	a.evpn.esBook = b
}

// writeDF writes the elected DF of esi. Caller holds esMu.
func (a *Applier) writeDF(esi [bpf.ESILen]byte, df [bpf.IPv6AddrLen]byte) error {
	if a.evpn.esBook != nil {
		return a.evpn.esBook.WriteDF(esi, df)
	}
	_, err := a.fdbBd.SetEsiDfPe(esi, df)
	return err
}

// buildL2HeadendEntryFrom assembles an H.Encaps.L2 entry that encapsulates the
// matched L2 frame toward a remote PE's L2 service SID -- End.DT2U for an RT2
// unicast peer, End.DT2M for an RT3 BUM flood peer. src is the local encap
// source (the outer IPv6 source on the wire); the destination is the SID, taken
// from Segments[0] by the data plane, so DstAddr is left unset to match the
// server's L2 peer construction.
func buildL2HeadendEntryFrom(src [bpf.IPv6AddrLen]byte, sid string, bdID uint16, floodExclude, reduced bool) (*bpf.HeadendEntry, error) {
	segments, numSegments, err := bpf.ParseSegments([]string{sid})
	if err != nil {
		return nil, fmt.Errorf("parse L2 service SID %q: %w", sid, err)
	}
	mode := uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2)
	if reduced {
		mode = uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2_RED)
	}
	e := &bpf.HeadendEntry{
		Mode:        mode,
		NumSegments: numSegments,
		SrcAddr:     src,
		Segments:    segments,
		BdId:        bdID,
	}
	if floodExclude {
		// An RT2 unicast peer (End.DT2U) is a known-unicast target, not a BUM
		// flood destination; exclude it from the TC flood loop.
		e.Flags |= bpf.HeadendFlagFloodExclude
	}
	return e, nil
}

// evpnPeerNotWritten reports a new bd_peer of route r that could not be
// allocated. A range of the bridge domain that is full is not a failure to
// retry: the map operations call the daemon back when an index of that range
// is freed, and the daemon replays the EVPN routes then (see
// bpf.MapOperations.SetBdPeerFreedHook). Any other failure is.
func (a *Applier) evpnPeerNotWritten(bdID uint16, r *bgp.EVPNRoute, err error) esOutcome {
	if errors.Is(err, bpf.ErrBdPeerRangeFull) {
		a.logger.Warn("EVPN route not installed: the bridge domain has no free peer index; it is installed when one is freed",
			zap.Uint16("bd_id", bdID), zap.String("rd", r.RD), zap.String("next_hop", r.NextHop), zap.Error(err))
		return esWaiting
	}
	a.logger.Error("install EVPN bd_peer",
		zap.Uint16("bd_id", bdID), zap.String("rd", r.RD), zap.String("sid", r.SRv6SID), zap.Error(err))
	return esFailed
}

// retryEVPNRoutes syncs the routes in routePending again and retries the
// removals of bd_peers that failed and the rewrites of reverse entries for the
// MACs that remain (settleEVPNReverse). It returns how many are still failing. It
// runs after reconcileEVPNSource, whose segments can leave more of both. It
// settles the reverse entries a settlement is owed to (reverseOwed) and those
// of the peers to be removed, each over its own peers only (reversePeers).
// Caller holds evpnMu.
func (a *Applier) retryEVPNRoutes() int {
	failed := 0
	for _, k := range sortedRouteKeys(a.evpn.routePending) {
		if a.syncEVPNRoute(k) == esFailed {
			failed++
		}
	}
	reverse := maps.Clone(a.evpn.reverseOwed)
	var doomed, unsure []evpnPeerKey
	for pk, st := range a.evpn.peers {
		switch {
		case st.refs == 0:
			doomed = append(doomed, pk)
			reverse[evpnReverseKey{bdID: pk.bdID, rsrc: st.rsrc}] = struct{}{}
		case st.unsure:
			unsure = append(unsure, pk)
		}
	}
	// A peer to be removed may hold a reverse entry other peers still need:
	// it is handed over before the removal takes it, and settled again after.
	held, _ := a.settleEVPNReverses(reverse)
	for _, pk := range doomed {
		st := a.evpn.peers[pk]
		if _, owed := held[evpnReverseKey{bdID: pk.bdID, rsrc: st.rsrc}]; owed {
			// The entry it may hold was not handed over: the removal would
			// take it from the peers that still need it.
			failed++
			continue
		}
		if !a.removeEVPNPeer(a.evpn.peers, pk, st) {
			failed++
		}
	}
	for pk, st := range a.evpn.floods {
		if st.refs == 0 && !a.removeEVPNPeer(a.evpn.floods, pk, st) {
			failed++
		}
	}
	// The unsure peers are written before the last settlement, which
	// refreshes their side entries and writes the reverse entries of those
	// that hold one.
	failed += a.repairUnsureEVPNPeers(unsure)
	_, unsettled := a.settleEVPNReverses(maps.Clone(a.evpn.reverseOwed))
	failed += unsettled
	failed += a.retryIRBNeighborsLocked()
	return failed
}

// repairUnsureEVPNPeers writes the unsure unicast peers keys that are still
// unsure again: the forward entry, with the current encapsulation source when
// there is one, and the side entry, with the ESI of their PE source's RT2s. A
// failed write may have emptied the slot, which neither an in-place rewrite
// nor the refresh of a side entry can fill, and the RT2 that would write it
// may never come. The reverse entry is the settlement's (doubtEVPNPeer owes
// it for a peer it points at), so this does not wait for one. It returns how
// many could not be written. Caller holds evpnMu.
func (a *Applier) repairUnsureEVPNPeers(keys []evpnPeerKey) int {
	failed := 0
	for _, pk := range keys {
		st := a.evpn.peers[pk]
		if st == nil || st.refs == 0 || !st.unsure {
			continue
		}
		src := a.currentEVPNSource(st)
		esi := a.reverseESI(evpnReverseKey{bdID: pk.bdID, rsrc: st.rsrc}, [bpf.ESILen]byte{})
		entry, err := buildL2HeadendEntryFrom(src, pk.sid, pk.bdID, true, st.reduced)
		if err == nil {
			err = a.fdbBd.CreateBdPeerOwned(pk.bdID, st.index, entry, esi, st.rsrc, false, bpf.OwnerBGPEVPN(a.localASN))
		}
		if err != nil {
			a.logger.Error("write EVPN bd_peer again after a failed write",
				zap.Uint16("bd_id", pk.bdID), zap.Uint16("index", st.index), zap.Error(err))
			a.doubtEVPNPeer(pk, st)
			a.evpn.writeFailed = true
			failed++
			continue
		}
		st.src, st.esi, st.unsure = src, esi, false
	}
	return failed
}

// currentEVPNSource is the encapsulation source to write the peer st with:
// the current one, or without the source locator the one st was last
// written with. Caller holds evpnMu.
func (a *Applier) currentEVPNSource(st *evpnPeerState) [bpf.IPv6AddrLen]byte {
	if src, err := a.encapSource(); err == nil {
		return src
	}
	return st.src
}

// settleEVPNReverses settles each of the reverse entries keys. It returns the
// keys whose entry it could not hand over to a live peer (held), and how many
// it left with a failed write. Caller holds evpnMu.
func (a *Applier) settleEVPNReverses(keys map[evpnReverseKey]struct{}) (map[evpnReverseKey]struct{}, int) {
	var held map[evpnReverseKey]struct{}
	failed := 0
	for rk := range keys {
		r := a.settleEVPNReverse(rk)
		if r.failed {
			failed++
		}
		if !r.held {
			continue
		}
		if held == nil {
			held = make(map[evpnReverseKey]struct{})
		}
		held[rk] = struct{}{}
	}
	return held, failed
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
	type rewritten struct {
		pk evpnPeerKey
		st *evpnPeerState
	}
	peersByBD := map[uint16][]rewritten{}
	failed := 0
	collect := func(peers map[evpnPeerKey]*evpnPeerState, floodExclude bool) {
		for pk, st := range peers {
			// refs 0 is a peer to be removed, not a live one. An
			// unsure peer is written in full by the tracked pass
			// (repairUnsureEVPNPeers), with the current source: its
			// slot may be empty, which an update cannot fill.
			if st.refs == 0 || st.unsure || st.src == src {
				continue
			}
			entry, err := buildL2HeadendEntryFrom(src, pk.sid, pk.bdID, floodExclude, st.reduced)
			if err != nil {
				a.logger.Error("build EVPN bd_peer for the new encap source",
					zap.Uint16("bd_id", pk.bdID), zap.String("sid", pk.sid), zap.Error(err))
				continue
			}
			byBD[pk.bdID] = append(byBD[pk.bdID], bpf.BdPeerUpdate{Index: st.index, Entry: entry, ESI: st.esi})
			peersByBD[pk.bdID] = append(peersByBD[pk.bdID], rewritten{pk, st})
		}
	}
	collect(a.evpn.peers, true)
	collect(a.evpn.floods, false)
	owner := bpf.OwnerBGPEVPN(a.localASN)
	for bdID, updates := range byBD {
		// One call per bridge domain: the BD's BUM flood state is rebuilt
		// once for all of its flood peers.
		errs := a.fdbBd.UpdateBdPeersOwned(bdID, updates, owner)
		for i, err := range errs {
			p := peersByBD[bdID][i]
			if err != nil {
				a.logger.Error("rewrite EVPN bd_peer with the new encap source",
					zap.Uint16("bd_id", bdID), zap.Uint16("index", updates[i].Index), zap.Error(err))
				if updates[i].Entry.Flags&bpf.HeadendFlagFloodExclude != 0 {
					// A unicast peer may be asked for its old source
					// again (the locator goes, or comes back): the
					// failed write must not pass for one that holds it.
					a.doubtEVPNPeer(p.pk, p.st)
				}
				failed++
				continue
			}
			p.st.src = src
		}
	}
	return failed
}
