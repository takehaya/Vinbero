package apply

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/sdk/go/cplane/gobgppath"
	"github.com/takehaya/vinbero/sdk/go/cplane/mup"
)

// mupDefaultArgsOffset is the byte offset within the interwork SID where the
// downlink argument area begins when the SID arrives without a SID Structure
// (RFC 9433: the gNB IPv4 and Args.Mob.Session for GTP4, Args.Mob.Session
// alone for GTP6). 7 matches a /48 locator + 1-byte function. With no
// structure to read, it MUST equal the args_offset configured on the remote
// End.M.GTP4.E / End.M.GTP6.E. A SID that carries a structure gets its offset
// from that structure instead (mupDownlinkArgsLayout).
const mupDefaultArgsOffset = 7

// SRv6 Endpoint Behavior codepoints the downlink layout check compares the
// advertised behavior with (RFC 9433 §10.2, RFC 8986 §10.2).
const (
	behaviorEndMGTP6E uint16 = 0x0047
	behaviorEndMGTP4E uint16 = 0x0048
	behaviorOpaque    uint16 = 0xFFFF
)

// mupArgsLayout is where the downlink arguments go in one advertised
// interwork SID: the byte offset and what it was taken from, or err, the
// reason no headend may be composed onto that SID.
type mupArgsLayout struct {
	offset uint8
	source string
	err    error
}

// mupDownlinkArgsLayout derives the downlink argument layout of an
// interwork SID from the SID Structure and endpoint behavior advertised with
// it. gtp4 selects the profile by the gNB endpoint's family: IPv4 is GTP4
// (End.M.GTP4.E, 9 argument bytes), IPv6 is GTP6 (End.M.GTP6.E, 5 bytes).
// A behavior other than 0 (none signalled) and Opaque must be the profile's.
// No structure means mupDefaultArgsOffset; any other structure goes through
// mup.ArgsOffset, and a structure it rejects rejects the SID.
func mupDownlinkArgsLayout(gtp4 bool, st bgp.SIDStructure, behavior uint16) mupArgsLayout {
	argsLen, maxOffset, want, name := uint8(mup.GTP6ArgsLen), uint8(mup.GTP6MaxArgsOffset), behaviorEndMGTP6E, "End.M.GTP6.E"
	if gtp4 {
		argsLen, maxOffset, want, name = mup.GTP4ArgsLen, mup.GTP4MaxArgsOffset, behaviorEndMGTP4E, "End.M.GTP4.E"
	}
	if behavior != 0 && behavior != behaviorOpaque && behavior != want {
		return mupArgsLayout{err: fmt.Errorf("endpoint behavior 0x%04x is not %s (0x%04x)", behavior, name, want)}
	}
	off, err := mup.ArgsOffset(gobgppath.SIDStructure{
		LocatorBlock: st.LocatorBlockLen, LocatorNode: st.LocatorNodeLen,
		Function: st.FunctionLen, Argument: st.ArgumentLen,
		TranspositionLength: st.TranspositionLen, TranspositionOffset: st.TranspositionOffset,
	}, argsLen, maxOffset)
	if errors.Is(err, mup.ErrNoSIDStructure) {
		return mupArgsLayout{offset: mupDefaultArgsOffset, source: fmt.Sprintf("no SID structure, default %d", mupDefaultArgsOffset)}
	}
	if err != nil {
		return mupArgsLayout{err: err}
	}
	return mupArgsLayout{offset: off, source: "SID structure " + formatMUPSIDStructure(st)}
}

// formatMUPSIDStructure renders a structure as LBL/LNL/FL/AL for the log.
func formatMUPSIDStructure(st bgp.SIDStructure) string {
	return fmt.Sprintf("%d/%d/%d/%d", st.LocatorBlockLen, st.LocatorNodeLen, st.FunctionLen, st.ArgumentLen)
}

// mupT1STKey identifies an installed downlink (T1ST) headend for withdrawal:
// the {RD, UE prefix} the H.Encaps entry is keyed on.
type mupT1STKey struct {
	rd     string
	prefix string
}

// mupT2STKey identifies an installed uplink (T2ST) F-TEID entry for withdrawal:
// the {RD, endpoint, TEID, TEID-prefix-length} tuple the mup_uplink_v4_map entry
// is keyed on.
type mupT2STKey struct {
	rd       string
	endpoint string
	teid     uint32
	teidLen  uint8
}

// mupISDKey / mupDSDKey identify a received segment-discovery route in the
// resolution tables (and for withdrawal).
type (
	mupISDKey struct{ rd, prefix string }
	mupDSDKey struct{ rd, address string }
)

// mupISDPath is one path of an Interwork Segment Discovery route: the prefix
// it covers, the interwork SID (locator:function) a T1ST whose gNB endpoint
// falls inside that prefix resolves to, the route-targets that scope which
// sessions it may resolve -- same-VPN membership, see rtsIntersect -- and
// where the downlink arguments go in that SID. The layout is derived once per
// advertisement: a prefix only covers endpoints of its own family, so the
// prefix's family is the family of every gNB endpoint the ISD resolves.
type mupISDPath struct {
	mupPathOrigin
	prefix netip.Prefix
	sid    string
	rts    []string
	layout mupArgsLayout
}

// mupISDEntry is an ISD as the resolution uses it: the path that comes first
// (see mupPathOrigin), and the other paths of its NLRI.
type mupISDEntry struct {
	mupISDPath
	others []mupISDPath
}

// mupDSDPath is one path of a Direct Segment Discovery route: the MUP segment
// id it carries, the direct SID (locator:function) a T2ST tagged with that
// segment id resolves to, and the route-targets that scope resolution to the
// same VPN (rtsIntersect).
type mupDSDPath struct {
	mupPathOrigin
	segID uint64
	sid   string
	rts   []string
}

// mupDSDEntry is mupISDEntry for a DSD.
type mupDSDEntry struct {
	mupDSDPath
	others []mupDSDPath
}

// mupSessionPath is one path of a session route (T1ST or T2ST): the route as
// the applier uses it and, for a T1ST, the downlink argument layout of its
// own SID, derived (and a rejection logged) once per advertisement, which
// applies when no ISD resolves the session.
type mupSessionPath struct {
	mupPathOrigin
	route     bgp.MUPRoute
	endpoint  netip.Addr
	ownLayout mupArgsLayout
}

// Only these inputs affect Args.Mob.Session. Resolution, source selection
// and retries still run when the session can reuse the composed SID.
type mupComposition struct {
	base             string
	endpoint         netip.Addr
	teid             uint32
	offset, qfi, rqi uint8
}

// mupSessionState holds a session route (T1ST or T2ST) plus the SID currently
// programmed for it. installedSID is "" when nothing is in the data plane (the
// session is deferred, waiting for a discovery route to resolve its SID); for
// T2ST a non-empty installedSID also means the endpoint gate reference is held.
// deferLogged squelches the per-reconcile "deferred" log so a still-deferred
// session is not re-logged on every unrelated discovery-route event (the
// resolution model re-reconciles every session of a type on each ISD/DSD change).
type mupSessionState struct {
	// mupSessionPath is the path of the session's NLRI that comes first:
	// the session is that path's route. others are the other paths.
	mupSessionPath
	others []mupSessionPath
	// withdrawn records that every path is gone and the session is kept
	// only until its entry and gate reference are removed. T2ST only.
	withdrawn bool
	// A gate can remain held after an uplink create or delete fails. Track it
	// independently of installedSID so retries do not acquire a second reference.
	gateHeld     bool
	installedSID string
	// installedSrc is the outer IPv6 source the installed entry carries. It can
	// change while installedSID stays the same (the source locator registered
	// again under another prefix, or for T1ST the GTP4 source embed following
	// its anchor, see mupGTP4DownlinkSrc), so both reconciles'
	// short-circuits compare both.
	installedSrc [16]byte
	// fam is the route's MUP family (mup_ipv4 / mup_ipv6), kept so the
	// binding-mutation reconcile can re-resolve the VRF without the original
	// apply context.
	fam bgp.Family
	// instance is the vrf_id the session's F-TEID entry is keyed under
	// (0 = the global VRF): the id of the VRF named by the binding whose
	// import RTs matched the route at apply time. Uninstall must use the same
	// value the install used, so it lives on the session, not recomputed ad
	// hoc. T2ST only.
	instance uint32
	// gateVRF is the VRF of the gate the session holds a reference to while
	// gateHeld. T2ST only.
	gateVRF uint32
	// headendVRF is the VRF the installed downlink entry is keyed under while
	// installedSID is set. T1ST only.
	headendVRF  uint32
	deferLogged bool
	// failure is how the session's last write or removal failed, so that one
	// failing the same way at every pass is logged once.
	failure failureNote
	// locatorSrc is the source-locator address the session was last written
	// with, or for a downlink written with the GTP4 embed the one last seen
	// (zero if never). While the locator is missing a changed SID is written
	// with it, or with installedSrc when it is zero. It differs from
	// installedSrc when the GTP4 embed supplied the source.
	locatorSrc [16]byte
	// awaitingSource records that the session could not be written for lack
	// of the source locator and that this was logged, so the reconciles that
	// every discovery-route event runs do not log it again.
	awaitingSource bool
	// heldBy is the owner of the entry that held the session's data-plane
	// key when the session was last left unwritten for it (see
	// mupSlotTable), so that this is logged once.
	heldBy bpf.OwnerTag
	// owner and uePrefix cache the entry owner (from the RD) and, for a
	// downlink, the canonical UE prefix: both part of the session key, so
	// fixed for its life, and needed on every evaluation (mupSessionOwner,
	// mupSessionUEPrefix).
	owner    bpf.OwnerTag
	uePrefix string
	// t1stPeers / t2stPeers are the session's group (mupSlotTable): the
	// sessions that share its data-plane key, itself included.
	t1stPeers   map[mupT1STKey]struct{}
	t2stPeers   map[mupT2STKey]struct{}
	composition mupComposition
	composedSID string
	// anchor records that a T2ST is among its RD's anchors
	// (mupRDIndex). seeking and seekTEID record how a T1ST is filed among
	// its RD's downlinks that seek an anchor.
	anchor   *mupAnchor
	seeking  bool
	seekTEID uint32
}

// putMUPSessionPath records p as its source's path of an existing session.
// It reports false when the path bound refuses p (logged).
func (a *Applier) putMUPSessionPath(st *mupSessionState, p mupSessionPath, typ string) bool {
	dropped, ok := putMUPPath(&st.mupSessionPath, &st.others, p)
	a.logMUPPathBound(typ, p.route.RD, p.source, droppedMUPPath(dropped), ok)
	return ok
}

// droppedMUPPath is the origin of the path putMUPPath pushed out, or nil.
func droppedMUPPath[P mupPathed](p *P) *mupPathOrigin {
	if p == nil {
		return nil
	}
	o := (*p).pathOrigin()
	return &o
}

// logMUPPathBound logs what maxMUPPathsPerKey did to a path from src of a
// route of rd: refused it (ok false), or pushed out the one dropped names.
func (a *Applier) logMUPPathBound(typ, rd string, src bgp.PathSource, dropped *mupPathOrigin, ok bool) {
	switch {
	case !ok:
		a.logger.Warn("MUP route has too many paths; dropping path",
			zap.String("type", typ), zap.String("rd", rd), zap.Stringer("source", src),
			zap.Int("limit", maxMUPPathsPerKey))
	case dropped != nil:
		a.logger.Warn("MUP route has too many paths; dropping the path that comes last",
			zap.String("type", typ), zap.String("rd", rd), zap.Stringer("source", dropped.source),
			zap.Int("limit", maxMUPPathsPerKey))
	}
}

// Bounds on the remote-controlled MUP tables, mirroring the EVPN applier's
// bounded-table guard (maxTrackedESIs/maxMembersPerESI) so a peer flooding
// routes cannot grow memory — or amplify the reconcile-all cost — without bound.
const (
	maxMUPDiscoveryRoutes = 1024 // ISD or DSD entries per table
	maxMUPSessions        = 4096 // T1ST or T2ST entries (matches mup_uplink map capacity)
)

// mupSegIDNone is the sentinel value mupSegID returns when the BGP MUP Extended
// Community is absent. A genuinely-zero segment id of the 2-octet AS form is
// indistinguishable from absent and therefore cannot drive DSD resolution (it
// falls back to the route's own SID), which is acceptable: 0 is not a valid
// advertised segment id here.
const mupSegIDNone uint64 = 0

// mupSegID packs a route's Direct Segment Identifier, its sub-type and its
// six octets, into one comparable key (see mupSegIDNone for the absent case).
// The sub-type gives the value's format (draft-ietf-bess-mup-safi-01 §3.2),
// so the same six octets in two forms are two segments.
func mupSegID(r *bgp.MUPRoute) uint64 {
	return uint64(r.SegmentIDType)<<48 | uint64(r.SegmentID2)<<32 | uint64(r.SegmentID4)
}

// rtsIntersect reports whether two route-target lists share at least one
// RT. MUP segment-discovery and session routes resolve against each other
// only when they belong to the same VPN, and route-target membership --
// not RD, which is per-advertiser -- defines a VPN (RFC 4364 §4.3). Two
// empty lists do not intersect, so a route carrying no RT resolves
// nothing. The lists are short, so a nested scan is fine.
func rtsIntersect(a, b []string) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

// applyMUP turns a received BGP MUP route (SAFI 85, draft-mpmz-bess-mup-safi)
// into Vinbero data-plane state.
//
// Segment discovery and session transformed routes resolve against each
// other (RFC 9433 §3): a T1ST's interwork SID comes from the ISD whose
// prefix covers its gNB endpoint, and a T2ST's direct SID from the DSD
// carrying its segment id. When no discovery route resolves, the session
// falls back to the SID on its own Prefix-SID attribute. Arrival order
// does not matter: a discovery route that arrives later re-resolves any
// deferred sessions, and a withdrawal tears down (or re-resolves) the
// ones that depended on it.
//
// fam scopes the optional import-RT filter: once any VRF binding declares
// the matching MUP family, a received SESSION route (T1ST/T2ST) must carry
// an RT some VRF imports. ISD/DSD discovery routes bypass the filter
// because they carry the controller/gateway's own RTs and feed cross-VRF
// resolution. Withdraws also bypass it so a route accepted earlier is
// always torn down. A Manager with no MUP-family binding keeps the
// historical default-allow.
func (a *Applier) applyMUP(fam bgp.Family, r *bgp.MUPRoute, o mupPathOrigin, withdraw bool) {
	a.mupMu.Lock()
	defer a.mupMu.Unlock()
	defer a.flushTrackedFailure(&a.mupWriteFailed)
	defer a.settleMUPSlotsLocked()
	// The owned cleanup is not retried here: what it could not do asked for
	// the tracked pass, which retries it, and a route whose entry it still
	// holds fails and asks for that pass too.
	if !withdraw && r.Type == bgp.MUPRouteTypeT1ST && r.TEID == 0 {
		// The MUP draft makes a T1ST with TEID 0 malformed and asks to treat
		// it as a withdraw (RFC 7606).
		a.logger.Warn("MUP T1ST with TEID 0 is malformed; removing the path's previous route",
			zap.String("rd", r.RD), zap.String("ue_prefix", r.Prefix), zap.Stringer("source", o.source))
		a.dropMUPT1STPath(mupT1STKey{rd: r.RD, prefix: r.Prefix}, o.source)
		return
	}
	sessionRoute := r.Type == bgp.MUPRouteTypeT1ST || r.Type == bgp.MUPRouteTypeT2ST
	if !withdraw && sessionRoute && !a.mupDefaultAllow && !a.vrfBindings.EmptyForFamily(fam) {
		if _, _, ok := a.vrfBindings.MatchImportForFamily(r.RTs, fam); !ok {
			// A BGP UPDATE is an implicit replace: a session route imported
			// earlier must not survive a re-advertisement whose RTs no
			// longer match any import filter. Dispatching it as a withdraw
			// removes exactly this NLRI's tracked state (a no-op when
			// nothing was installed).
			// A loc-rib replay revisits every route no VRF imports;
			// warning for each would repeat the whole rib.
			log := a.logger.Warn
			if a.replaying.Load() {
				log = a.logger.Debug
			}
			log("MUP route matches no VRF import RT; removing the path's previous route",
				zap.String("type", r.Type.String()),
				zap.String("rd", r.RD), zap.Strings("rts", r.RTs), zap.Stringer("source", o.source))
			withdraw = true
		}
	}
	switch r.Type {
	case bgp.MUPRouteTypeISD:
		a.applyMUPISD(fam, r, o, withdraw)
	case bgp.MUPRouteTypeDSD:
		a.applyMUPDSD(fam, r, o, withdraw)
	case bgp.MUPRouteTypeT1ST:
		a.applyMUPT1ST(fam, r, o, withdraw)
	case bgp.MUPRouteTypeT2ST:
		a.applyMUPT2ST(fam, r, o, withdraw)
	default:
		a.logger.Warn("unknown MUP route type", zap.String("type", r.Type.String()))
	}
}

// After a MUP table has overflowed, a family replay can deliver every
// discovery route at once. Let the final tracked pass evaluate all sessions
// once, even on a snapshot error. Keep live delivery and the timing before
// the first refusal unchanged.
func (a *Applier) deferMUPDiscoverySweepLocked() bool {
	return a.capacity.mupOverflow && a.replaying.Load()
}

// applyMUPISD records (or removes) one path of an Interwork Segment Discovery
// route in the resolution table, then, when the path the resolution uses
// changed, re-reconciles every downlink session: an arriving ISD may satisfy
// a deferred T1ST, a withdrawn one may strand an installed T1ST.
func (a *Applier) applyMUPISD(fam bgp.Family, r *bgp.MUPRoute, o mupPathOrigin, withdraw bool) {
	prefix, err := netip.ParsePrefix(r.Prefix)
	if err != nil {
		a.logger.Error("parse MUP ISD prefix", zap.String("prefix", r.Prefix), zap.Error(err))
		return
	}
	key := mupISDKey{rd: r.RD, prefix: r.Prefix}
	var changed bool
	if withdraw {
		_, changed = a.dropMUPISDPath(key, o.source)
	} else if !isUsableSRv6SID(r.SRv6SID) {
		// A BGP UPDATE is an implicit replace: a re-advertisement whose SID
		// became unusable (empty, all-zero, or otherwise not a routable
		// IPv6 SID -- including one invalidated on decode per RFC 9252 §7)
		// must stop this key resolving, exactly like a withdraw -- an
		// earlier discovery left in place would keep steering sessions
		// over a path the route no longer backs. An untracked key returns
		// before the sweep so a flood of unusable advertisements cannot
		// drive the reconcile-all loop.
		a.logger.Warn("MUP ISD has no usable SRv6 SID; removing the path's previous discovery",
			zap.String("prefix", r.Prefix), zap.String("sid", r.SRv6SID), zap.String("rd", r.RD),
			zap.Stringer("source", o.source))
		var tracked bool
		if tracked, changed = a.dropMUPISDPath(key, o.source); !tracked {
			return
		}
	} else {
		layout := mupDownlinkArgsLayout(prefix.Addr().Is4(), r.SIDStructure, r.EndpointBehavior)
		p := mupISDPath{mupPathOrigin: o, prefix: prefix, sid: r.SRv6SID, rts: slices.Clone(r.RTs), layout: layout}
		var ok bool
		if changed, ok = a.putMUPISDPath(fam, key, p); !ok {
			return
		}
		a.logMUPISDArgsLayout(r, layout)
	}
	a.logger.Info("MUP ISD segment discovery",
		zap.Bool("withdraw", withdraw), zap.String("rd", r.RD),
		zap.String("prefix", r.Prefix), zap.String("sid", r.SRv6SID), zap.Stringer("source", o.source))
	if changed && !a.deferMUPDiscoverySweepLocked() {
		a.reconcileAllMUPT1STLocked()
	}
}

// putMUPISDPath records p as its source's path of the ISD under key. ok is
// false when a bound refused it (logged); changed reports whether the path
// the resolution uses changed.
func (a *Applier) putMUPISDPath(fam bgp.Family, key mupISDKey, p mupISDPath) (changed, ok bool) {
	e, exists := a.mupISD[key]
	if !exists {
		if len(a.mupISD) >= maxMUPDiscoveryRoutes {
			a.capacity.refuseMUP(&a.capacity.isd, fam)
			a.logger.Warn("MUP ISD table full; dropping route",
				zap.Int("max", maxMUPDiscoveryRoutes),
				zap.String("rd", key.rd), zap.String("prefix", key.prefix))
			return false, false
		}
		a.mupISD[key] = &mupISDEntry{mupISDPath: p}
		return true, true
	}
	before := e.source
	dropped, ok := putMUPPath(&e.mupISDPath, &e.others, p)
	a.logMUPPathBound("ISD", key.rd, p.source, droppedMUPPath(dropped), ok)
	return ok && (e.source == p.source || e.source != before), ok
}

// dropMUPISDPath forgets src's path of the ISD under key, and the ISD with
// its last path. It reports whether src had a path, and whether the path
// the resolution uses changed.
func (a *Applier) dropMUPISDPath(key mupISDKey, src bgp.PathSource) (found, changed bool) {
	e, ok := a.mupISD[key]
	if !ok {
		return false, false
	}
	first := e.source == src
	found, empty := dropMUPPath(&e.mupISDPath, &e.others, src)
	if empty {
		delete(a.mupISD, key)
		a.retryAfterReleaseLocked(&a.capacity.isd)
	}
	return found, found && first
}

// logMUPISDArgsLayout reports, once per ISD advertisement, where the
// downlink arguments go in the ISD's SID and what that was derived from, or
// why the sessions the ISD resolves get no downlink.
func (a *Applier) logMUPISDArgsLayout(r *bgp.MUPRoute, layout mupArgsLayout) {
	if layout.err != nil {
		a.logger.Warn("MUP ISD SID cannot carry the downlink arguments; sessions it resolves are not installed",
			zap.String("rd", r.RD), zap.String("prefix", r.Prefix), zap.String("sid", r.SRv6SID),
			zap.String("structure", formatMUPSIDStructure(r.SIDStructure)),
			zap.Uint16("endpoint_behavior", r.EndpointBehavior), zap.Error(layout.err))
		return
	}
	a.logger.Info("MUP ISD downlink args offset",
		zap.String("rd", r.RD), zap.String("prefix", r.Prefix), zap.String("sid", r.SRv6SID),
		zap.Uint8("args_offset", layout.offset), zap.String("source", layout.source),
		zap.Uint16("endpoint_behavior", r.EndpointBehavior))
}

// applyMUPDSD records (or removes) one path of a Direct Segment Discovery
// route in the resolution table, keyed by its MUP segment id, then, when the
// path the resolution uses changed, re-reconciles every uplink session.
func (a *Applier) applyMUPDSD(fam bgp.Family, r *bgp.MUPRoute, o mupPathOrigin, withdraw bool) {
	key := mupDSDKey{rd: r.RD, address: r.Address}
	var changed bool
	if withdraw {
		_, changed = a.dropMUPDSDPath(key, o.source)
	} else if !isUsableSRv6SID(r.SRv6SID) {
		// Same implicit-replace rule as ISD: an unusable SID on a
		// re-advertisement removes the path's previous discovery, and an
		// untracked path returns before the reconcile sweep.
		a.logger.Warn("MUP DSD has no usable SRv6 SID; removing the path's previous discovery",
			zap.String("address", r.Address), zap.String("sid", r.SRv6SID), zap.String("rd", r.RD),
			zap.Stringer("source", o.source))
		var tracked bool
		if tracked, changed = a.dropMUPDSDPath(key, o.source); !tracked {
			return
		}
	} else {
		seg := mupSegID(r)
		// A same-VPN segment-id collision (two DSDs, same id, different SID)
		// still resolves deterministically in resolveDirectSID (lowest SID),
		// but the operator should know about the ambiguity.
		if seg != mupSegIDNone {
			for ek, ev := range a.mupDSD {
				if ek.address != r.Address && rtsIntersect(ev.rts, r.RTs) && ev.segID == seg && ev.sid != r.SRv6SID {
					a.logger.Warn("MUP DSD segment-id collision; resolution is deterministic but ambiguous",
						zap.String("rd", r.RD), zap.Uint8("segment_id_type", r.SegmentIDType),
						zap.Uint64("segment_id", seg&(1<<48-1)),
						zap.String("address", r.Address), zap.String("other_address", ek.address))
					break
				}
			}
		}
		var ok bool
		p := mupDSDPath{mupPathOrigin: o, segID: seg, sid: r.SRv6SID, rts: slices.Clone(r.RTs)}
		if changed, ok = a.putMUPDSDPath(fam, key, p); !ok {
			return
		}
	}
	a.logger.Info("MUP DSD segment discovery",
		zap.Bool("withdraw", withdraw), zap.String("rd", r.RD),
		zap.String("address", r.Address), zap.String("sid", r.SRv6SID), zap.Stringer("source", o.source))
	if changed && !a.deferMUPDiscoverySweepLocked() {
		a.reconcileAllMUPT2STLocked()
	}
}

// putMUPDSDPath is putMUPISDPath for a DSD.
func (a *Applier) putMUPDSDPath(fam bgp.Family, key mupDSDKey, p mupDSDPath) (changed, ok bool) {
	e, exists := a.mupDSD[key]
	if !exists {
		if len(a.mupDSD) >= maxMUPDiscoveryRoutes {
			a.capacity.refuseMUP(&a.capacity.dsd, fam)
			a.logger.Warn("MUP DSD table full; dropping route",
				zap.Int("max", maxMUPDiscoveryRoutes),
				zap.String("rd", key.rd), zap.String("address", key.address))
			return false, false
		}
		a.mupDSD[key] = &mupDSDEntry{mupDSDPath: p}
		return true, true
	}
	before := e.source
	dropped, ok := putMUPPath(&e.mupDSDPath, &e.others, p)
	a.logMUPPathBound("DSD", key.rd, p.source, droppedMUPPath(dropped), ok)
	return ok && (e.source == p.source || e.source != before), ok
}

// dropMUPDSDPath is dropMUPISDPath for a DSD.
func (a *Applier) dropMUPDSDPath(key mupDSDKey, src bgp.PathSource) (found, changed bool) {
	e, ok := a.mupDSD[key]
	if !ok {
		return false, false
	}
	first := e.source == src
	found, empty := dropMUPPath(&e.mupDSDPath, &e.others, src)
	if empty {
		delete(a.mupDSD, key)
		a.retryAfterReleaseLocked(&a.capacity.dsd)
	}
	return found, found && first
}

// resolveInterworkSID returns the interwork SID for a T1ST and the downlink
// argument layout that goes with it: the longest-match ISD, within the
// session's VPN (RT-scoped via rtsIntersect), whose prefix contains the gNB
// endpoint. Falls back to the route's own Prefix-SID; "" means unresolvable
// (defer the session). The selected ISD is used even when its layout is
// rejected: a shorter ISD or the own SID is not tried instead. On a
// longest-prefix tie an ISD that is not LLGR_STALE wins over a stale one
// (RFC 9494 §4.4: stale routes are least preferred), then the
// lexicographically lowest SID, then the lowest RD, so resolution stays
// deterministic regardless of map iteration order. A stale ISD of a longer
// prefix still wins over a fresh one of a shorter prefix: they are
// different routes, and the longest match picks among routes.
func (a *Applier) resolveInterworkSID(st *mupSessionState, ep netip.Addr) (string, mupArgsLayout) {
	r := &st.route
	var best *mupISDEntry
	var bestKey mupISDKey
	bestBits := -1
	for k, e := range a.mupISD {
		if !rtsIntersect(e.rts, r.RTs) || !e.prefix.Contains(ep) {
			continue
		}
		bits := e.prefix.Bits()
		if bits > bestBits || (bits == bestBits && mupISDBefore(e, k, best, bestKey)) {
			best, bestKey, bestBits = e, k, bits
		}
	}
	if bestBits >= 0 {
		return best.sid, best.layout
	}
	return r.SRv6SID, st.ownLayout
}

// mupISDBefore orders ISDs of the same prefix length: fresh before
// LLGR_STALE, then by SID, then RD, then the prefix as the route spelled it,
// so the same one wins however the map iterates (two spellings of one
// prefix can carry different SID layouts).
func mupISDBefore(e *mupISDEntry, k mupISDKey, best *mupISDEntry, bestKey mupISDKey) bool {
	if e.llgrStale != best.llgrStale {
		return !e.llgrStale
	}
	if e.sid != best.sid {
		return e.sid < best.sid
	}
	if k.rd != bestKey.rd {
		return k.rd < bestKey.rd
	}
	return k.prefix < bestKey.prefix
}

// resolveDirectSID returns the direct SID for a T2ST: the DSD within the
// session's VPN (RT-scoped) carrying the same MUP segment id. Falls back
// to the route's own Prefix-SID; "" means unresolvable. A same-VPN
// segment-id collision is logged at insert (applyMUPDSD); here we still
// pick deterministically -- a DSD that is not LLGR_STALE before a stale one
// (RFC 9494 §4.4), then the lexicographically lowest SID -- so a benign
// duplicate cannot make the F-TEID flap across reconciles.
func (a *Applier) resolveDirectSID(r *bgp.MUPRoute) string {
	seg := mupSegID(r)
	if seg == mupSegIDNone {
		return r.SRv6SID
	}
	var best *mupDSDEntry
	for _, e := range a.mupDSD {
		if !rtsIntersect(e.rts, r.RTs) || e.segID != seg {
			continue
		}
		if best == nil || (e.llgrStale != best.llgrStale && !e.llgrStale) ||
			(e.llgrStale == best.llgrStale && e.sid < best.sid) {
			best = e
		}
	}
	if best != nil {
		return best.sid
	}
	return r.SRv6SID
}

// applyMUPT1ST records (or withdraws) a per-UE downlink session, then
// reconciles its data-plane install against the current ISD table.
//
// The key is {RD, UE prefix} -- NOT keyed on TEID, unlike T2ST -- because
// the headend map is keyed on the UE prefix, so Vinbero holds exactly one
// downlink transform per UE prefix and RD (last advertise wins). The
// route's TEID rides in the composed SID, so a re-advertise with a
// different TEID replaces the install. Sessions of the same UE prefix under
// other RDs share the map entry: the one that holds it keeps it, and the
// others are written when it lets it go (mupSlotTable).
//
// Each path of the NLRI is kept (mupSessionPath), and the session is the
// route of the one that comes first.
func (a *Applier) applyMUPT1ST(fam bgp.Family, r *bgp.MUPRoute, o mupPathOrigin, withdraw bool) {
	key := mupT1STKey{rd: r.RD, prefix: r.Prefix}
	if withdraw {
		// The NLRI's key is {RD, prefix} without the TEID (draft-ietf-bess-
		// mup-safi-01 §3.1.3), so a withdraw drops its path whatever TEID it
		// carries: GoBGP has dropped that path. One that GoBGP makes of a
		// re-advertisement its import policy refuses carries the new TEID.
		a.dropMUPT1STPath(key, o.source)
		return
	}
	// Validate the parseable fields once here so a re-reconcile triggered by an
	// unrelated ISD does not re-log the same parse error.
	if _, err := netip.ParsePrefix(r.Prefix); err != nil {
		a.logger.Error("parse MUP T1ST UE prefix", zap.String("ue_prefix", r.Prefix), zap.Error(err))
		return
	}
	endpoint, err := netip.ParseAddr(r.Endpoint)
	if err != nil || endpoint.IsUnspecified() {
		// The unspecified address names no gNB to send GTP-U to. The route
		// still replaces the path's earlier T1ST of the same key, whose
		// downlink would otherwise stay without a route behind it.
		a.logger.Error("unusable MUP T1ST endpoint", zap.String("endpoint", r.Endpoint), zap.Error(err))
		a.dropMUPT1STPath(key, o.source)
		return
	}
	if r.SRv6SID != "" && !isUsableSRv6SID(r.SRv6SID) {
		// An unusable own Prefix-SID (e.g. an all-zero "::") is normalized
		// to the empty fallback: resolution then goes through discovery
		// alone, and a session no discovery covers is torn down by the
		// reconcile instead of being (re-)installed toward the bad SID.
		a.logger.Warn("MUP session route has an unusable own SRv6 SID; treating as absent",
			zap.String("rd", r.RD), zap.String("sid", r.SRv6SID))
		rr := *r
		rr.SRv6SID = ""
		r = &rr
	}
	p := mupSessionPath{mupPathOrigin: o, endpoint: endpoint, route: *r, ownLayout: a.mupT1STOwnLayout(r, endpoint)}
	// The session is updated in place on a re-advertise so installedSID is
	// preserved; reconcile then no-ops when the resolved SID is unchanged
	// (the data plane must not churn on a BGP refresh or current=true replay).
	st, ok := a.mupT1ST[key]
	switch {
	case !ok && len(a.mupT1ST) >= maxMUPSessions:
		a.capacity.refuseMUP(&a.capacity.t1st, fam)
		a.logger.Warn("MUP T1ST table full; dropping route",
			zap.Int("max", maxMUPSessions), zap.String("rd", r.RD), zap.String("ue_prefix", r.Prefix))
		return
	case !ok:
		st = &mupSessionState{mupSessionPath: p}
		a.mupT1ST[key] = st
		a.trackMUPT1ST(key)
	case !a.putMUPSessionPath(st, p, "T1ST"):
		return
	}
	st.fam = fam
	a.reconcileMUPT1STGroup(mupT1STGroupOf(key))
}

// dropMUPT1STPath forgets src's path of the T1ST under key: a withdraw, or
// an advertisement the applier does not install, which replaces what src
// sent before whatever TEID that had. The session goes with its last path;
// otherwise it is evaluated again, as the route of the path that comes
// first now. The caller holds mupMu.
func (a *Applier) dropMUPT1STPath(key mupT1STKey, src bgp.PathSource) {
	st, ok := a.mupT1ST[key]
	if !ok {
		return
	}
	found, empty := dropMUPPath(&st.mupSessionPath, &st.others, src)
	switch {
	case !found:
	case empty:
		a.removeMUPT1ST(key)
	default:
		a.reconcileMUPT1STGroup(mupT1STGroupOf(key))
	}
}

// removeMUPT1ST uninstalls and forgets the session under key, if any. The
// caller holds mupMu.
func (a *Applier) removeMUPT1ST(key mupT1STKey) {
	st, ok := a.mupT1ST[key]
	if !ok {
		return
	}
	if st.installedSID != "" {
		a.uninstallMUPT1ST(st)
	}
	a.forgetMUPT1ST(key)
}

// mupT1STOwnLayout derives the downlink argument layout of a T1ST's own SID
// for the fallback, and logs a rejection once per advertisement.
func (a *Applier) mupT1STOwnLayout(r *bgp.MUPRoute, endpoint netip.Addr) mupArgsLayout {
	if r.SRv6SID == "" {
		return mupArgsLayout{}
	}
	layout := mupDownlinkArgsLayout(!endpoint.Is6(), r.SIDStructure, r.EndpointBehavior)
	if layout.err != nil {
		a.logger.Warn("MUP T1ST own SRv6 SID cannot carry the downlink arguments; the session installs only through an ISD",
			zap.String("rd", r.RD), zap.String("ue_prefix", r.Prefix), zap.String("sid", r.SRv6SID),
			zap.String("structure", formatMUPSIDStructure(r.SIDStructure)),
			zap.Uint16("endpoint_behavior", r.EndpointBehavior), zap.Error(layout.err))
	}
	return layout
}

// reconcileMUPT1ST (re)programs one downlink session: it resolves the interwork
// SID, composes Args.Mob.Session onto it, and installs the H.Encaps entry on the
// UE prefix. An unresolvable SID tears down any prior install and waits; an
// unchanged SID is a no-op so re-resolution does not churn the data plane.
// It reports false when a data-plane write failed, which a later reconcile
// can fix.
func (a *Applier) reconcileMUPT1ST(key mupT1STKey, fresh mupFreshOwners) (success bool) {
	st, ok := a.mupT1ST[key]
	if !ok {
		return true
	}
	defer func() {
		if !success {
			a.mupSlots.recordFailure(st)
		}
	}()
	a.reseekMUPT1ST(key, st)
	r := &st.route
	endpoint := st.endpoint

	composed, offset, ok := a.composeMUPT1ST(st, endpoint)
	if !ok {
		// Not installable: a wait for another session's entry after this
		// is a new one (logMUPStandby).
		st.heldBy = ""
		return true
	}

	instance, _ := a.mupVRFForRoute(st.fam, r)
	vrfID := a.mupHeadendVRF(instance)
	owner := a.mupSessionOwner(st)
	slot := mupT1STSlot{vrf: vrfID, prefix: mupSessionUEPrefix(st)}
	if st.installedSID == mupEarlierRunSID && st.headendVRF != vrfID {
		// The earlier run's entry the session took over stays in the VRF
		// its route left only until the session moves: it has no source
		// of its own to write the new one with before removing it.
		a.uninstallMUPT1ST(st)
	}
	// A session installed in this VRF holds the entry itself: nobody else
	// writes an entry that is held.
	var holder bpf.OwnerTag
	blocked := false
	if st.installedSID == "" || st.headendVRF != vrfID {
		holder, blocked = a.mupSlots.t1stBlocked(slot, owner, key)
	}
	if !blocked && st.llgrStale {
		holder, blocked = fresh[vrfID]
	}
	if blocked {
		// Another session holds the UE prefix in this VRF, or a fresh one
		// takes it from this LLGR_STALE one. An entry this session has
		// there, or in the VRF its route left, goes; a failed removal is
		// retried apart from the session (mupT1STStale).
		if st.installedSID != "" {
			a.uninstallMUPT1ST(st)
		}
		a.logMUPStandby(st, "T1ST downlink", holder,
			zap.Uint32("vrf_id", vrfID), zap.String("ue_prefix", r.Prefix))
		return true
	}
	st.heldBy = ""
	// The GTP4 embed derives the source from the binding, so only the plain
	// downlink needs the source locator.
	src, embedded := a.mupGTP4DownlinkSrc(r, endpoint)
	if !embedded {
		var ok bool
		if src, ok = a.mupEncapSource(st, "ue_prefix", r.Prefix); !ok {
			return true
		}
	} else if loc, err := a.encapSource(); err == nil {
		// Should the embed go away (a re-advertisement without the Source
		// Address, a withdrawn T2ST anchor) while the source locator is
		// missing, the downlink is rewritten with this (mupEncapSource).
		st.locatorSrc = loc
	}
	if st.installedSID == composed && st.installedSrc == src && st.headendVRF == vrfID {
		// Already programmed with this SID and source, in this VRF: a
		// failure of a change that went away again is over.
		st.failure.clear()
		return true
	}
	entry, err := buildHeadendEntryFrom(src, composed, false)
	if err != nil {
		st.failure.log(a.logger, "build MUP T1ST headend entry", err,
			zap.String("ue_prefix", r.Prefix))
		return true
	}

	uePrefix, _ := netip.ParsePrefix(r.Prefix) // validated in applyMUPT1ST
	// An imported route: it yields to a local prefix of the VRF on the same
	// prefix, as the VPN routes do (createHeadend). The gates do not.
	entry.Flags |= bpf.HeadendFlagYieldsLocal
	createHeadend, _ := a.mupT1STHeadendFns(uePrefix)
	if err := createHeadend(vrfID, r.Prefix, entry, owner); err != nil {
		st.failure.log(a.logger, "install MUP T1ST headend", err,
			zap.Uint32("vrf_id", vrfID), zap.String("ue_prefix", r.Prefix))
		return a.mupFailed()
	}
	st.failure.clear()
	a.mupSlots.holdT1ST(slot, owner, key)
	a.adoptRetainedMUPT1STLocked(vrfID, r.Prefix, owner)
	// The entry is this session's again: an earlier failed removal of the
	// same key must not delete it later.
	delete(a.mupT1STStale, mupT1STEntry{vrf: vrfID, prefix: slot.prefix, owner: owner})
	if st.installedSID != "" && st.headendVRF != vrfID {
		// The session moved to another VRF: the new entry is in place, so
		// the old one goes. A failed removal is retried by the tracked pass.
		a.removeMUPT1STEntry(mupT1STEntry{vrf: st.headendVRF, prefix: r.Prefix, owner: owner})
	}
	st.installedSID = composed
	st.installedSrc = entry.SrcAddr
	st.headendVRF = vrfID
	if !embedded {
		st.locatorSrc = src
	}
	a.logger.Info("MUP T1ST downlink installed",
		zap.Uint32("vrf_id", vrfID), zap.String("ue_prefix", r.Prefix), zap.String("endpoint", r.Endpoint),
		zap.Uint32("teid", r.TEID), zap.Uint8("qfi", r.QFI), zap.String("sid", composed),
		zap.Uint8("args_offset", offset), zap.String("src", netip.AddrFrom16(entry.SrcAddr).String()))
	return true
}

// composeMUPT1ST resolves a downlink session's interwork SID and composes
// Args.Mob.Session onto it at the offset the SID's layout gives. ok=false
// means no headend may be installed: the SID is unresolved (the session is
// deferred), its layout was rejected, or the composition failed. A headend
// installed from an earlier SID is then removed, so the data plane never
// keeps an entry the current routes no longer back.
func (a *Applier) composeMUPT1ST(st *mupSessionState, endpoint netip.Addr) (string, uint8, bool) {
	r := &st.route
	base, layout := a.resolveInterworkSID(st, endpoint)
	if base == "" {
		// No write is wanted now. A failed removal has its own note.
		st.failure.clear()
		if st.installedSID != "" {
			a.uninstallMUPT1ST(st)
		}
		// Log the deferral only on the transition into it, not on every unrelated
		// ISD/DSD event that re-reconciles this still-deferred session.
		if !st.deferLogged {
			a.logger.Info("MUP T1ST downlink deferred (no interwork SID yet)",
				zap.String("ue_prefix", r.Prefix), zap.String("endpoint", r.Endpoint))
			st.deferLogged = true
		}
		return "", 0, false
	}
	st.deferLogged = false
	if layout.err != nil {
		st.failure.clear()
		// The rejection was logged when the route that carries the SID was
		// received (logMUPISDArgsLayout / mupT1STOwnLayout), not here on
		// every reconcile.
		if st.installedSID != "" {
			a.uninstallMUPT1ST(st)
		}
		return "", 0, false
	}

	args := mupComposition{base: base, endpoint: endpoint, teid: r.TEID, offset: layout.offset, qfi: r.QFI, rqi: r.RQI}
	if args == st.composition {
		return st.composedSID, layout.offset, true
	}
	// GTP6 args carry only TEID+QFI (the gNB IPv6 lives in the End.M.GTP6.E aux);
	// GTP4 args also carry the gNB IPv4 destination.
	var composed string
	var err error
	if endpoint.Is6() {
		composed, err = bpf.ComposeGTP6ArgsSID(base, layout.offset, r.TEID, r.QFI, r.RQI)
	} else {
		composed, err = bpf.ComposeGTP4ArgsSID(base, layout.offset, r.Endpoint, r.TEID, r.QFI, r.RQI)
	}
	if err != nil {
		st.failure.log(a.logger, "compose MUP T1ST interwork SID", err,
			zap.String("ue_prefix", r.Prefix), zap.String("sid", base),
			zap.String("endpoint", r.Endpoint))
		if st.installedSID != "" {
			a.uninstallMUPT1ST(st)
		}
		return "", 0, false
	}
	st.composition, st.composedSID = args, composed
	return composed, layout.offset, true
}

// mupGTP4SrcPrefixForRD returns the GTP4 downlink source prefix of the unique
// VRF binding whose RD is rd. ok=false when no (or an ambiguous) binding
// matches, or the binding carries no prefix — BindingByRD's refuse-to-guess
// rule means a duplicated RD silently disables the embed for that RD until
// the operator resolves the ambiguity.
func (a *Applier) mupGTP4SrcPrefixForRD(rd string) (netip.Prefix, bool) {
	b, ok := a.vrfBindings.BindingByRD(rd)
	if !ok || !b.MupGTP4SourcePrefix.IsValid() {
		return netip.Prefix{}, false
	}
	return b.MupGTP4SourcePrefix, true
}

// mupGTP4DownlinkSrc synthesizes the outer IPv6 source for a GTP4 downlink
// session per RFC 9433 §6.6: the source prefix of the session RD's VRF
// binding with the session's UPF IPv4 anchor embedded immediately after the
// prefix bits, so the peer GW's End.M.GTP4.E extracts it as the GTP-U outer
// IPv4 source (v4src_position = prefix length). The anchor is the T1ST's own
// IPv4 Source Address when it carries a usable one (draft-ietf-bess-mup-safi-01
// §3.3.9 makes it the source of the SRv6 header; §3.1.5.3, written for the
// Source Address TLV, lets an IPv4 source be placed in a configured IPv6
// prefix). Otherwise it is the IPv4 endpoint of a same-RD T2ST whose TEID
// prefix covers this session's TEID, which finds the UPF only where the
// controller's T2ST TEIDs cover the downlink's (the gNB assigns the downlink
// TEID, the UPF the uplink one). An IPv6 Source Address is not used. ok=false (the caller keeps the
// plain locator-derived encap source) when no binding carries a prefix for
// the RD, the session is not GTP4, or no anchor is known yet; a later T2ST
// or binding mutation re-reconciles the session (see applyMUPT2ST and
// ReconcileMUPGTP4SrcForRD).
func (a *Applier) mupGTP4DownlinkSrc(r *bgp.MUPRoute, endpoint netip.Addr) ([16]byte, bool) {
	var zero [16]byte
	if !endpoint.Is4() {
		return zero, false
	}
	pfx, ok := a.mupGTP4SrcPrefixForRD(r.RD)
	if !ok {
		return zero, false
	}
	anchor, ok := mupT1STSourceV4(r)
	if !ok {
		anchor, ok = a.mupT2STAnchor(r.RD, r.TEID)
	}
	if !ok {
		return zero, false
	}
	return embedV4AfterPrefix(pfx, anchor), true
}

// mupT1STSourceV4 returns a T1ST's Source Address when it is an IPv4 global
// unicast address (private ones included), the only kind a UPF sends GTP-U
// from: not unspecified, loopback, link-local, multicast or broadcast.
func mupT1STSourceV4(r *bgp.MUPRoute) (netip.Addr, bool) {
	src, err := netip.ParseAddr(r.Source)
	if err != nil || !src.Is4() || !src.IsGlobalUnicast() {
		return netip.Addr{}, false
	}
	return src, true
}

// embedV4AfterPrefix places the 32 bits of v4 immediately after the prefix
// bits of p (everything past them is zero): the RFC 9433 §6.6
// [Source UPF Prefix][IPv4 SA][padding] IPv6 source-address layout.
func embedV4AfterPrefix(p netip.Prefix, v4 netip.Addr) [16]byte {
	out := p.Masked().Addr().As16()
	v4b := v4.As4()
	off := p.Bits()
	for i := range 32 {
		if (v4b[i/8]>>(7-i%8))&1 == 1 {
			pos := off + i
			out[pos/8] |= 1 << (7 - pos%8)
		}
	}
	return out
}

// uninstallMUPT1ST removes a downlink session's headend entry and marks it
// uninstalled. A failed removal is kept apart from the session
// (mupT1STStale) and retried by the tracked pass, so the session can be
// forgotten on a withdraw while its entry is still being removed.
func (a *Applier) uninstallMUPT1ST(st *mupSessionState) {
	r := &st.route
	a.removeMUPT1STEntry(mupT1STEntry{vrf: st.headendVRF, prefix: r.Prefix, owner: bpf.OwnerBGPMUP(a.localASN, r.RD)})
	st.installedSID = ""
	st.installedSrc = [16]byte{}
}

// mupSessionOwner is the owner of the entries the session writes.
func (a *Applier) mupSessionOwner(st *mupSessionState) bpf.OwnerTag {
	if st.owner == "" {
		st.owner = bpf.OwnerBGPMUP(a.localASN, st.route.RD)
	}
	return st.owner
}

// mupSessionUEPrefix is a downlink session's UE prefix as the entry is
// keyed (canonicalPrefix).
func mupSessionUEPrefix(st *mupSessionState) string {
	if st.uePrefix == "" {
		st.uePrefix = canonicalPrefix(st.route.Prefix)
	}
	return st.uePrefix
}

// mupT1STEntry is one downlink headend entry the applier wrote.
type mupT1STEntry struct {
	vrf    uint32
	prefix string
	owner  bpf.OwnerTag
}

// removeMUPT1STEntry deletes one downlink entry, and records it for the
// tracked pass when the delete fails. It reports whether it is gone.
func (a *Applier) removeMUPT1STEntry(e mupT1STEntry) bool {
	// Recorded on the canonical prefix, as the entry is keyed, so that a
	// session writing the entry under another spelling cancels the removal.
	e.prefix = canonicalPrefix(e.prefix)
	uePrefix, err := netip.ParsePrefix(e.prefix)
	if err != nil {
		delete(a.mupT1STStale, e)
		a.mupSlots.releaseT1ST(mupT1STSlot{vrf: e.vrf, prefix: e.prefix}, e.owner)
		return true
	}
	_, deleteHeadend := a.mupT1STHeadendFns(uePrefix)
	// An entry another owner holds now is not this session's to remove.
	if err := deleteHeadend(e.vrf, e.prefix, e.owner); err != nil && !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
		n := a.mupT1STStale[e]
		n.log(a.logger, "withdraw MUP T1ST headend; retrying", err,
			zap.Uint32("vrf_id", e.vrf), zap.String("ue_prefix", e.prefix))
		a.mupT1STStale[e] = n
		a.mupFailed()
		return false
	}
	delete(a.mupT1STStale, e)
	a.adoptRetainedMUPT1STLocked(e.vrf, e.prefix, e.owner)
	a.mupSlots.releaseT1ST(mupT1STSlot{vrf: e.vrf, prefix: e.prefix}, e.owner)
	return true
}

// retryMUPT1STStale removes again the downlink entries whose removal failed.
// It returns how many are still left. Callers hold mupMu.
func (a *Applier) retryMUPT1STStale() int {
	left := 0
	for e := range a.mupT1STStale {
		if !a.removeMUPT1STEntry(e) {
			left++
		}
	}
	return left
}

// mupEncapSource resolves the encapsulation source for one session
// reconcile. Without the source locator, a session written earlier with the
// locator's address keeps it, so a changed SID is still written (deleting
// the locator logs that once); one never written is logged once and waits
// for ReconcileTracked. key / value name the session in that log.
func (a *Applier) mupEncapSource(st *mupSessionState, key, value string) ([16]byte, bool) {
	src, err := a.encapSource()
	if err != nil {
		// An entry already written changes with a source it can carry: the
		// locator's it was written with or saw last, else the one it holds
		// (a downlink that only ever had the GTP4 embed).
		if st.installedSID != "" && st.locatorSrc != ([16]byte{}) {
			return st.locatorSrc, true
		}
		if st.installedSID != "" && st.installedSrc != ([16]byte{}) {
			return st.installedSrc, true
		}
		st.failure.clear()
		if !st.awaitingSource {
			// Also a session that has only the entry the earlier run
			// wrote for it (mupEarlierRunSID).
			st.awaitingSource = true
			a.logger.Warn("MUP session not written until the source locator is registered",
				zap.String(key, value), zap.Error(err))
		}
		return src, false
	}
	st.awaitingSource = false
	return src, true
}

// mupT1STHeadendFns selects the headend map writers for the UE prefix's family.
func (a *Applier) mupT1STHeadendFns(uePrefix netip.Prefix) (headendCreateFn, headendDeleteFn) {
	if uePrefix.Addr().Is6() {
		return a.headend.CreateHeadendV6In, a.headend.DeleteHeadendV6In
	}
	return a.headend.CreateHeadendV4In, a.headend.DeleteHeadendV4In
}

// headendCreateFn / headendDeleteFn are the headend map writers (v4 or v6) the
// downlink headend and the uplink gate are installed through, selected by the
// relevant address family. The first argument is the VRF.
type (
	headendCreateFn func(uint32, string, *bpf.HeadendEntry, bpf.OwnerTag) error
	headendDeleteFn func(uint32, string, bpf.OwnerTag) error
)

// mupHeadendVRF is the VRF of the headend map a MUP session whose route
// resolved to instance writes: the downlink entry of a T1ST and the gate of
// a T2ST. It is the session's own VRF, where the packets it serves (DN
// traffic toward the UE, GTP-U from the access side) are looked up.
func (a *Applier) mupHeadendVRF(instance uint32) uint32 { return instance }

// mupT2STDataPlane bundles the family-specific data-plane selectors for an
// uplink session: the F-TEID map writers, the gate behavior/prefix, and the gate
// map writers. GTP4 vs GTP6 is the endpoint's address family.
type mupT2STDataPlane struct {
	uplinkCreate func(uint32, string, uint32, uint8, *bpf.HeadendEntry, bpf.OwnerTag) error
	uplinkDelete func(uint32, string, uint32, uint8, bpf.OwnerTag) error
	gateMode     uint8
	createGate   headendCreateFn
	deleteGate   headendDeleteFn
	gatePrefix   string
}

func (a *Applier) mupT2STDataPlane(endpoint netip.Addr, endpointStr string) mupT2STDataPlane {
	if endpoint.Is6() {
		return mupT2STDataPlane{
			uplinkCreate: a.createMUPUplinkOwned,
			uplinkDelete: a.mupUplink.DeleteMupUplinkV6Owned,
			gateMode:     uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID),
			createGate:   a.headend.CreateHeadendV6In,
			deleteGate:   a.headend.DeleteHeadendV6In,
			gatePrefix:   endpointStr + "/128",
		}
	}
	return mupT2STDataPlane{
		uplinkCreate: a.createMUPUplinkOwned,
		uplinkDelete: a.mupUplink.DeleteMupUplinkV4Owned,
		gateMode:     uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID),
		createGate:   a.headend.CreateHeadendV4In,
		deleteGate:   a.headend.DeleteHeadendV4In,
		gatePrefix:   endpointStr + "/32",
	}
}

// applyMUPT2ST records (or withdraws) one path of an uplink session, then
// reconciles its data-plane install against the current DSD table. fam scopes
// the uplink instance resolution: the session installs under the instance of
// the binding whose import RTs matched it (0 = default). As for a T1ST, the
// session is the route of the path that comes first, and goes with its last
// path.
func (a *Applier) applyMUPT2ST(fam bgp.Family, r *bgp.MUPRoute, o mupPathOrigin, withdraw bool) {
	key := mupT2STKeyOf(r)
	if withdraw {
		st, ok := a.mupT2ST[key]
		if !ok || st.withdrawn {
			return
		}
		found, empty := dropMUPPath(&st.mupSessionPath, &st.others, o.source)
		if !found {
			return
		}
		if !empty {
			// Another path's route takes over; the key, and so the
			// anchor it gives a downlink, stay, unless the session is
			// LLGR_STALE now.
			moved := a.refileMUPT2STAnchor(key, st)
			a.reconcileMUPT2STGroup(mupFTEIDOf(key))
			a.reconcileMUPT1STGroupsOf(moved)
			return
		}
		// A withdrawn session is no anchor any more (mupT2STAnchor), also
		// while the removal of its entry fails and is retried: the
		// downlinks it anchored are written again either way.
		moved := a.withdrawMUPT2ST(key, st)
		if (st.installedSID == "" && !st.gateHeld) || a.uninstallMUPT2ST(st) {
			a.forgetMUPT2ST(key)
		}
		a.reconcileMUPT1STGroupsOf(moved)
		return
	}
	endpoint, err := netip.ParseAddr(r.Endpoint)
	if err != nil || endpoint.IsUnspecified() {
		// The unspecified address names no UPF: the data plane keys no uplink
		// on it, and it is no anchor for the GTP4 source embed.
		a.logger.Error("unusable MUP T2ST endpoint", zap.String("endpoint", r.Endpoint), zap.Error(err))
		return
	}
	if r.SRv6SID != "" && !isUsableSRv6SID(r.SRv6SID) {
		// An unusable own Prefix-SID (e.g. an all-zero "::") is normalized
		// to the empty fallback: resolution then goes through discovery
		// alone, and a session no discovery covers is torn down by the
		// reconcile instead of being (re-)installed toward the bad SID.
		a.logger.Warn("MUP session route has an unusable own SRv6 SID; treating as absent",
			zap.String("rd", r.RD), zap.String("sid", r.SRv6SID))
		rr := *r
		rr.SRv6SID = ""
		r = &rr
	}
	p := mupSessionPath{mupPathOrigin: o, endpoint: endpoint, route: *r}
	// The session is updated in place on a re-advertise so installedSID (and
	// the gate reference it implies) is preserved; reconcile no-ops when the
	// resolved SID is unchanged, so a BGP refresh never re-acquires the gate.
	// Only a session that arrives, or comes back, or turns LLGR_STALE or
	// fresh, changes the anchors of the RD's downlinks: the key is the
	// anchor, and another path of the same key changes nothing else there.
	var moved []mupT1STKey
	st, ok := a.mupT2ST[key]
	switch {
	case !ok && len(a.mupT2ST) >= maxMUPSessions:
		a.capacity.refuseMUP(&a.capacity.t2st, fam)
		a.logger.Warn("MUP T2ST table full; dropping route",
			zap.Int("max", maxMUPSessions), zap.String("rd", r.RD), zap.String("endpoint", r.Endpoint))
		return
	case !ok:
		st = &mupSessionState{mupSessionPath: p}
		a.mupT2ST[key] = st
		moved = a.trackMUPT2ST(key)
	case st.withdrawn:
		// Every earlier path is gone, and the session was kept only to
		// remove its entry: p is its one path now.
		st.mupSessionPath, st.others = p, nil
		st.withdrawn = false
		moved = a.addMUPT2STAnchor(key, st)
	case !a.putMUPSessionPath(st, p, "T2ST"):
		return
	default:
		moved = a.refileMUPT2STAnchor(key, st)
	}
	st.fam = fam
	// A re-advertise can land on a different vrf_id when the bindings moved
	// underneath it. The session key {rd, endpoint, teid, teidLen} is the
	// F-TEID key minus the vrf_id, so an installed entry can move without
	// touching the shared gate; a failed move keeps the session on its old
	// vrf_id until the next reconcile.
	// An installed session moves with its group (reconcileMUPT2STGroup), so
	// that it does not take an entry ahead of a lower RD moving there too.
	if vrfID, _ := a.mupVRFForRoute(fam, &st.route); st.installedSID == "" {
		st.instance = vrfID
	}
	a.reconcileMUPT2STGroup(mupFTEIDOf(key))
	a.reconcileMUPT1STGroupsOf(moved)
}

// withdrawMUPT2ST marks a session whose every path is gone. It is kept
// only until its entry and gate reference are removed, and is no anchor
// from now on: it returns the downlinks whose anchor that changes.
func (a *Applier) withdrawMUPT2ST(key mupT2STKey, st *mupSessionState) []mupT1STKey {
	st.withdrawn = true
	return a.dropMUPT2STAnchor(key, st)
}

// rekeyMUPT2ST moves an installed uplink session's F-TEID entry to a new
// instance. Put-new-then-delete-old, so the F-TEID entry never disappears
// for the instance it lives in; a failed Put keeps the session fully on its
// old instance (retried by the next reconcile).
//
// The gate follows the session when the new instance's gate is in another
// VRF (mupHeadendVRF): the new gate is taken before the new F-TEID entry is
// written, and the old one released after the old entry is gone. When both
// instances share the gate's VRF it is left alone, so the endpoint's last
// session moving does not delete and recreate it -- a window where GTP-U
// passes unprocessed.
//
// When another RD's session holds the F-TEID in the new instance, the
// session leaves the old one and waits there instead (standbyMUPT2ST).
//
// It reports false when a write failed and the session stayed where it was.
func (a *Applier) rekeyMUPT2ST(st *mupSessionState, inst uint32) bool {
	r := &st.route
	endpoint := st.endpoint
	dp := a.mupT2STDataPlane(endpoint, r.Endpoint)
	owner := bpf.OwnerBGPMUP(a.localASN, r.RD)
	fteid := newMUPFTEID(endpoint, r.TEID, r.TEIDLen)
	key := mupT2STKeyOf(r)
	if holder, blocked := a.mupSlots.t2stBlocked(mupT2STSlot{instance: inst, fteid: fteid}, owner, key); blocked {
		if !a.uninstallMUPT2ST(st) {
			return false
		}
		st.instance = inst
		a.logMUPStandby(st, "T2ST uplink", holder,
			zap.String("endpoint", r.Endpoint), zap.Uint32("teid", r.TEID), zap.Uint32("vrf_id", inst))
		return true
	}
	if st.installedSID == mupEarlierRunSID {
		// The earlier run's entry the session took over carries an SID it
		// does not know, so it cannot be moved: it goes, and the session
		// writes its own in the new instance.
		if !a.uninstallMUPT2ST(st) {
			return false
		}
		st.instance = inst
		return true
	}
	// The entry moves as it is written; a new source is the reconcile's job.
	entry, err := buildHeadendEntryFrom(st.installedSrc, st.installedSID, false)
	if err != nil {
		st.failure.log(a.logger, "re-key MUP T2ST uplink entry (keeping old instance)", err,
			zap.String("endpoint", r.Endpoint), zap.Uint32("teid", r.TEID))
		return true
	}
	entry.ArgsOffset = bpf.MupArgsOffsetNone
	gateOwner := bpf.OwnerBGPMUPGate(a.localASN)
	newGate := a.mupHeadendVRF(inst)
	moveGate := st.gateHeld && newGate != st.gateVRF
	if moveGate {
		if err := a.acquireMUPGate(newGate, dp.gatePrefix, dp.gateMode, gateOwner, dp.createGate); err != nil {
			st.failure.log(a.logger, "re-key MUP T2ST gate (keeping old instance)", err,
				zap.String("endpoint", r.Endpoint), zap.Uint32("vrf_id", newGate))
			return a.mupFailed()
		}
	}
	if err := dp.uplinkCreate(inst, r.Endpoint, r.TEID, r.TEIDLen, entry, owner); err != nil {
		st.failure.log(a.logger, "re-key MUP T2ST uplink entry (keeping old instance)", err,
			zap.String("endpoint", r.Endpoint), zap.Uint32("teid", r.TEID),
			zap.Uint32("instance", inst))
		if moveGate && !a.releaseMUPGate(newGate, dp.gatePrefix, gateOwner, dp.deleteGate) {
			a.oweMUPGateRelease(mupGateKey{vrf: newGate, prefix: dp.gatePrefix})
		}
		return a.mupFailed()
	}
	st.failure.clear()
	a.mupSlots.holdT2ST(mupT2STSlot{instance: inst, fteid: fteid}, owner, key)
	a.adoptRetainedMUPT2STLocked(inst, endpoint, r.TEID, r.TEIDLen, owner)
	if err := dp.uplinkDelete(st.instance, r.Endpoint, r.TEID, r.TEIDLen, owner); err != nil {
		// The startup-style cleanup keeps the old instance's gate while the
		// old entry is still there.
		a.rememberMUPOwnedCleanup(mupRecoveryKey{st.instance, endpoint, maskMUPTEID(r.TEID, r.TEIDLen), r.TEIDLen, owner}, err)
	} else {
		a.adoptRetainedMUPT2STLocked(st.instance, endpoint, r.TEID, r.TEIDLen, owner)
	}
	// The old entry is no session's any more, removed or not: a session of
	// another RD that waits for it tries to write it, and while the cleanup
	// has not removed it that refused write is the failure that keeps the
	// tracked pass, which runs the cleanup, coming.
	a.mupSlots.releaseT2ST(mupT2STSlot{instance: st.instance, fteid: fteid}, owner)
	// The session has moved; a release still owed is reported as a failed
	// write so the tracked pass runs again to pay it.
	moved := true
	if moveGate {
		if !a.releaseMUPGate(st.gateVRF, dp.gatePrefix, gateOwner, dp.deleteGate) {
			a.oweMUPGateRelease(mupGateKey{vrf: st.gateVRF, prefix: dp.gatePrefix})
			moved = false
		}
		st.gateVRF = newGate
	}
	old := st.instance
	st.instance = inst
	a.logger.Info("MUP T2ST uplink re-keyed",
		zap.String("endpoint", r.Endpoint), zap.Uint32("teid", r.TEID),
		zap.Uint32("from_vrf_id", old), zap.Uint32("vrf_id", inst))
	return moved
}

// mupVRFForRoute resolves the VRF a MUP session belongs to: the id of the
// VRF named by the binding whose import RTs match the route for fam, the
// lowest VRF name when several do (a session is placed in one VRF only).
// accepted reports whether the session may be installed at all: it may when
// a binding matches, when no binding declares fam (default-allow) or when
// bgp.global.mup_default_allow is set; the last two place a session no
// binding matches in the global VRF (id 0). The {ifindex,vlan} -> vrf_id
// ingress side is owned by vrf.Manager (programmed from the VRF's ACs), so
// this only resolves the install-side id; the two agree because they
// reference the same VRF.
func (a *Applier) mupVRFForRoute(fam bgp.Family, r *bgp.MUPRoute) (id uint32, accepted bool) {
	vrfName, _, ok := a.vrfBindings.MatchImportForFamily(r.RTs, fam)
	if !ok {
		return vrf.GlobalVRFID, a.mupDefaultAllow || a.vrfBindings.EmptyForFamily(fam)
	}
	id, _ = a.vrfBindings.VRF().IDForName(vrfName)
	return id, true
}

// ReconcileMUPUplinkInstances moves every tracked MUP session to the VRF its
// route resolves to after a VRF binding mutation (an RT change can move a
// session to a different VRF, or an unbind back to the global VRF): a T2ST's
// F-TEID entry and gate are re-keyed, a T1ST's downlink entry is written in
// the new VRF and removed from the old one. A session no binding accepts any
// more (its family is declared and no import RT matches it, without
// mup_default_allow) is removed, as an UPDATE with such RTs would be; a later
// binding that imports it again brings it back through the MUP loc-rib
// replay. It does NOT touch ingress_vrf_map — that is owned by vrf.Manager
// and programmed from the VRFs' ACs (VrfService), independent of which
// binding a route matches. Safe to call from RPC goroutines (mupMu).
func (a *Applier) ReconcileMUPUplinkInstances() {
	a.mupMu.Lock()
	defer a.mupMu.Unlock()
	defer a.flushTrackedFailure(&a.mupWriteFailed)
	release := a.vrfBindings.VRF().HoldIDs()
	defer release()
	defer a.settleMUPSlotsLocked()
	a.retryMUPOwnedCleanup()
	// Sessions no binding accepts go first, so that the entries they free
	// are free when the others move. A session that lost only some of its
	// paths is written again with the path that comes first now.
	moved := make(map[mupFTEID]struct{})
	for key, st := range a.mupT2ST {
		if st.withdrawn {
			continue
		}
		dropped, empty := a.dropUnacceptedMUPPaths(st, "T2ST")
		if !empty {
			if dropped {
				moved[mupFTEIDOf(key)] = struct{}{}
			}
			continue
		}
		a.logger.Warn("MUP session no longer matches a VRF import RT; removing it",
			zap.String("type", "T2ST"), zap.String("rd", st.route.RD),
			zap.String("endpoint", st.route.Endpoint), zap.Strings("rts", st.route.RTs))
		// Every downlink is evaluated below, those it anchored too.
		a.withdrawMUPT2ST(key, st)
		if (st.installedSID == "" && !st.gateHeld) || a.uninstallMUPT2ST(st) {
			a.forgetMUPT2ST(key)
		}
	}
	// Then the groups of the sessions whose VRF changed, each in order, so
	// that of two sessions moving into the same F-TEID entry the same one
	// gets it (see mupSlotTable). A session with nothing in the data plane
	// adopts the new vrf_id: a binding change cannot make a deferred
	// session's SID resolvable (resolution is RT-scoped between routes),
	// but one that waited for another session's entry may find the entry
	// free in its new VRF.
	for key, st := range a.mupT2ST {
		id, _ := a.mupVRFForRoute(st.fam, &st.route)
		if st.withdrawn || id == st.instance {
			continue
		}
		if st.installedSID == "" {
			st.instance = id
		}
		moved[mupFTEIDOf(key)] = struct{}{}
	}
	for g := range moved {
		a.reconcileMUPT2STGroup(g) // a failed move is retried by reconcileMUPT2ST
	}
	for key, st := range a.mupT1ST {
		if _, empty := a.dropUnacceptedMUPPaths(st, "T1ST"); empty {
			a.logger.Warn("MUP session no longer matches a VRF import RT; removing it",
				zap.String("type", "T1ST"), zap.String("rd", st.route.RD),
				zap.String("ue_prefix", st.route.Prefix), zap.Strings("rts", st.route.RTs))
			a.removeMUPT1ST(key)
		}
	}
	// Writes each downlink in the session's current VRF and removes it
	// from the one it was in.
	a.reconcileAllMUPT1STLocked()
}

// dropUnacceptedMUPPaths drops the paths of a session no binding accepts
// any more, as an UPDATE with their RTs would, and reports whether it
// dropped any and whether none is left; the session's route is then the
// last one dropped.
func (a *Applier) dropUnacceptedMUPPaths(st *mupSessionState, typ string) (dropped, empty bool) {
	paths, empty := keepMUPPaths(&st.mupSessionPath, &st.others, func(p mupSessionPath) bool {
		_, accepted := a.mupVRFForRoute(st.fam, &p.route)
		return accepted
	})
	if !empty {
		for _, p := range paths {
			a.logger.Info("MUP path no longer matches a VRF import RT; dropping it",
				zap.String("type", typ), zap.String("rd", p.route.RD),
				zap.Stringer("source", p.source), zap.Strings("rts", p.route.RTs))
		}
	}
	return len(paths) > 0, empty
}

// reconcileMUPT1STOfRDLocked re-reconciles rd's downlink sessions, each with
// its group, so that one does not take a free entry ahead of a lower RD's
// session waiting for it (see mupSlotTable).
func (a *Applier) reconcileMUPT1STOfRDLocked(rd string) {
	x := a.mupRD(rd, false)
	if x == nil {
		return
	}
	a.reconcileMUPT1STGroupsOf(slices.Collect(maps.Keys(x.t1st)))
}

// ReconcileMUPGTP4SrcForRD re-reconciles every installed T1ST downlink under
// rd after the binding that owns rd changed at runtime (VrfBgpService bind /
// update / unbind): a new or changed GTP4 source prefix re-embeds the outer
// source, a removed prefix (or removed binding) reverts the install to the
// plain locator-derived encap source. Unlike the T2ST-driven internal path
// it does NOT gate on a prefix being present — the revert case is exactly a
// missing prefix. reconcileMUPT1ST no-ops on an unchanged {SID, source}, so
// a spurious call is cheap. Safe to call from RPC goroutines (mupMu).
func (a *Applier) ReconcileMUPGTP4SrcForRD(rd string) {
	a.mupMu.Lock()
	defer a.mupMu.Unlock()
	defer a.flushTrackedFailure(&a.mupWriteFailed)
	defer a.settleMUPSlotsLocked()
	a.reconcileMUPT1STOfRDLocked(rd)
}

// reconcileMUPT2ST (re)programs one uplink session: it resolves the direct SID,
// installs the F-TEID entry (matching {endpoint, TEID-prefix}) and the per-
// endpoint H.M.GTP{4,6}.D_TEID gate (reference counted). An unresolvable SID
// tears the session down and waits for its DSD; a changed SID re-Puts the F-TEID
// entry without touching the gate. It reports false when a data-plane write
// or delete failed, which a later reconcile can fix.
func (a *Applier) reconcileMUPT2ST(key mupT2STKey, fresh mupFreshOwners) (success bool) {
	st, ok := a.mupT2ST[key]
	if !ok {
		return true
	}
	defer func() {
		if !success {
			a.mupSlots.recordFailure(st)
		}
	}()
	if st.withdrawn {
		if (st.installedSID == "" && !st.gateHeld) || a.uninstallMUPT2ST(st) {
			a.forgetMUPT2ST(key)
			return true
		}
		return a.mupFailed()
	}
	// Every change of the session's route is followed by this evaluation:
	// one that turned it LLGR_STALE or fresh (a binding change that drops
	// only its fresh paths) moves it among the anchors.
	a.reconcileMUPT1STGroupsOf(a.refileMUPT2STAnchor(key, st))
	r := &st.route
	endpoint := st.endpoint
	dp := a.mupT2STDataPlane(endpoint, r.Endpoint)
	gateOwner := bpf.OwnerBGPMUPGate(a.localASN)
	sid := a.resolveDirectSID(r)
	if sid == "" {
		return a.deferMUPT2STNoSID(st)
	}
	st.deferLogged = false
	if !a.syncMUPT2STVRF(st, dp, gateOwner) {
		return false
	}

	if standby, ok := a.standbyMUPT2ST(key, st, fresh); standby {
		return ok
	}
	src, ok := a.mupEncapSource(st, "endpoint", r.Endpoint)
	if !ok {
		// Waiting for the source locator is not a failed write. A gate
		// kept from a failed release, with no uplink entry, goes meanwhile.
		if st.installedSID == "" && st.gateHeld {
			if !a.releaseMUPGate(st.gateVRF, dp.gatePrefix, gateOwner, dp.deleteGate) {
				return a.mupFailed()
			}
			st.gateHeld = false
		}
		return true
	}
	if st.installedSID == sid && st.installedSrc == src {
		// Already programmed with this direct SID and source: a failure of
		// a change that went away again is over.
		st.failure.clear()
		return true
	}

	// The direct SID is a plain End.DT4/DT6 target: H.Encaps toward it with no
	// Args.Mob.Session patch (MupArgsOffsetNone), so the TEID stays only the
	// lookup key.
	entry, err := buildHeadendEntryFrom(src, sid, false)
	if err != nil {
		st.failure.log(a.logger, "build MUP T2ST uplink entry", err,
			zap.String("endpoint", r.Endpoint))
		return true
	}
	entry.ArgsOffset = bpf.MupArgsOffsetNone

	if !a.programMUPT2STUplink(st, dp, gateOwner, entry) {
		return false
	}
	st.installedSID = sid
	st.installedSrc = src
	st.locatorSrc = src
	a.logger.Info("MUP T2ST uplink installed",
		zap.String("endpoint", r.Endpoint), zap.Uint32("teid", r.TEID),
		zap.Uint8("teid_len", r.TEIDLen), zap.String("sid", sid),
		zap.Uint32("vrf_id", st.instance))
	return true
}

func (a *Applier) deferMUPT2STNoSID(st *mupSessionState) bool {
	if (st.installedSID != "" || st.gateHeld) && !a.uninstallMUPT2ST(st) {
		// The uplink entry or the gate is still in the data plane, and
		// forwards towards the SID that no longer resolves. The state is kept,
		// so the next reconcile retries the removal.
		return a.mupFailed()
	}
	st.failure.clear()
	// Log the deferral only on the transition into it (see reconcileMUPT1ST).
	st.heldBy = ""
	if !st.deferLogged {
		a.logger.Info("MUP T2ST uplink deferred (no direct SID yet)",
			zap.String("endpoint", st.route.Endpoint), zap.Uint32("teid", st.route.TEID))
		st.deferLogged = true
	}
	return true
}

// standbyMUPT2ST reports whether another RD's session holds the F-TEID entry
// the session would write in its instance, or a fresh session takes it from
// this LLGR_STALE one, and leaves the session waiting
// without the entry or a gate reference if so. ok is false when giving up a
// gate reference kept from a failed write failed.
func (a *Applier) standbyMUPT2ST(key mupT2STKey, st *mupSessionState, fresh mupFreshOwners) (standby, ok bool) {
	// A session installed in its instance (syncMUPT2STVRF moved it) holds
	// the entry itself: nobody else writes an entry that is held. It gives
	// it up only to a fresh session when it is LLGR_STALE.
	var holder bpf.OwnerTag
	blocked := false
	r := &st.route
	if st.installedSID == "" {
		endpoint := st.endpoint
		slot := mupT2STSlot{instance: st.instance, fteid: newMUPFTEID(endpoint, r.TEID, r.TEIDLen)}
		holder, blocked = a.mupSlots.t2stBlocked(slot, a.mupSessionOwner(st), key)
	}
	if !blocked && st.llgrStale {
		holder, blocked = fresh[st.instance]
	}
	if !blocked {
		st.heldBy = ""
		return false, true
	}
	if (st.installedSID != "" || st.gateHeld) && !a.uninstallMUPT2ST(st) {
		return true, false
	}
	a.logMUPStandby(st, "T2ST uplink", holder,
		zap.String("endpoint", r.Endpoint), zap.Uint32("teid", r.TEID), zap.Uint32("vrf_id", st.instance))
	return true, true
}

func (a *Applier) syncMUPT2STVRF(st *mupSessionState, dp mupT2STDataPlane, gateOwner bpf.OwnerTag) bool {
	// A move to another VRF that failed earlier is retried here, so the
	// tracked pass converges on the VRF the bindings name. It runs only once
	// the SID resolves: an unresolvable session is removed from where it is,
	// above, whether or not it could move.
	if id, accepted := a.mupVRFForRoute(st.fam, &st.route); accepted && id != st.instance {
		if st.installedSID != "" {
			if !a.rekeyMUPT2ST(st, id) {
				return false
			}
		} else {
			st.instance = id
		}
	}
	// A gate kept after a failed rollback may be in the VRF the session was in
	// before: the session's gate is the one of its current VRF.
	if st.installedSID == "" && st.gateHeld && st.gateVRF != a.mupHeadendVRF(st.instance) {
		if !a.releaseMUPGate(st.gateVRF, dp.gatePrefix, gateOwner, dp.deleteGate) {
			return a.mupFailed()
		}
		st.gateHeld = false
	}
	return true
}

func (a *Applier) programMUPT2STUplink(st *mupSessionState, dp mupT2STDataPlane, gateOwner bpf.OwnerTag, entry *bpf.HeadendEntry) bool {
	r := &st.route
	endpoint := st.endpoint
	owner := bpf.OwnerBGPMUP(a.localASN, r.RD)
	if st.installedSID != "" {
		// SID changed (a different DSD now resolves) or the source did (the
		// source locator moved): re-Put the F-TEID entry. The gate already
		// exists and its ref-count is unchanged.
		if err := dp.uplinkCreate(st.instance, r.Endpoint, r.TEID, r.TEIDLen, entry, owner); err != nil {
			st.failure.log(a.logger, "re-Put MUP T2ST uplink entry", err,
				zap.String("endpoint", r.Endpoint), zap.Uint32("teid", r.TEID))
			return a.mupFailed()
		}
		st.failure.clear()
		a.mupSlots.holdT2ST(mupT2STSlot{instance: st.instance, fteid: newMUPFTEID(endpoint, r.TEID, r.TEIDLen)}, owner, mupT2STKeyOf(r))
		a.adoptRetainedMUPT2STLocked(st.instance, endpoint, r.TEID, r.TEIDLen, owner)
		return true
	}
	// New session. Install the gate first: without it the data plane never
	// parses GTP-U for this endpoint, so the F-TEID entry would be dead. Roll
	// the gate back if the F-TEID write fails so a failed install leaks no gate.
	if !st.gateHeld {
		gateVRF := a.mupHeadendVRF(st.instance)
		if err := a.acquireMUPGate(gateVRF, dp.gatePrefix, dp.gateMode, gateOwner, dp.createGate); err != nil {
			st.failure.log(a.logger, "install MUP T2ST gate", err,
				zap.Uint32("vrf_id", gateVRF), zap.String("endpoint", r.Endpoint))
			return a.mupFailed()
		}
		st.gateHeld, st.gateVRF = true, gateVRF
	}
	if err := dp.uplinkCreate(st.instance, r.Endpoint, r.TEID, r.TEIDLen, entry, owner); err != nil {
		st.failure.log(a.logger, "install MUP T2ST uplink entry", err,
			zap.String("endpoint", r.Endpoint), zap.Uint32("teid", r.TEID))
		if a.releaseMUPGate(st.gateVRF, dp.gatePrefix, gateOwner, dp.deleteGate) {
			st.gateHeld = false
		}
		return a.mupFailed()
	}
	st.failure.clear()
	a.mupSlots.holdT2ST(mupT2STSlot{instance: st.instance, fteid: newMUPFTEID(endpoint, r.TEID, r.TEIDLen)}, owner, mupT2STKeyOf(r))
	a.adoptRetainedMUPT2STLocked(st.instance, endpoint, r.TEID, r.TEIDLen, owner)
	return true
}

// uninstallMUPT2ST removes an uplink session's F-TEID entry and releases its
// endpoint gate reference. A failure retains the state and dependency for
// retry; an entry another owner holds counts as removed.
func (a *Applier) uninstallMUPT2ST(st *mupSessionState) bool {
	r := &st.route
	endpoint := st.endpoint
	dp := a.mupT2STDataPlane(endpoint, r.Endpoint)
	if st.installedSID != "" {
		// An entry another owner holds now is not this session's to remove
		// (as for a downlink, removeMUPT1STEntry).
		err := dp.uplinkDelete(st.instance, r.Endpoint, r.TEID, r.TEIDLen, bpf.OwnerBGPMUP(a.localASN, r.RD))
		if err != nil && !errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			st.failure.log(a.logger, "withdraw MUP T2ST uplink entry; retaining gate", err,
				zap.String("endpoint", r.Endpoint), zap.Uint32("teid", r.TEID))
			return a.mupFailed()
		}
		st.failure.clear()
		a.adoptRetainedMUPT2STLocked(st.instance, endpoint, r.TEID, r.TEIDLen, bpf.OwnerBGPMUP(a.localASN, r.RD))
		a.mupSlots.releaseT2ST(mupT2STSlot{instance: st.instance, fteid: newMUPFTEID(endpoint, r.TEID, r.TEIDLen)},
			bpf.OwnerBGPMUP(a.localASN, r.RD))
		// A gate-only cleanup failure must not make a later reconcile believe
		// this SID is still programmed and skip recreating the deleted uplink.
		st.installedSID = ""
		st.installedSrc = [16]byte{}
	}
	if st.gateHeld {
		if !a.releaseMUPGate(st.gateVRF, dp.gatePrefix, bpf.OwnerBGPMUPGate(a.localASN), dp.deleteGate) {
			return a.mupFailed()
		}
		st.gateHeld = false
	}
	return true
}

// mupGateKey names one endpoint gate: the gate prefix in one VRF.
type mupGateKey struct {
	vrf    uint32
	prefix string
}

// sharedMUPGate is the gate reference count the built-in applier shares with
// control-plane plugins (headend.Reconciler).
type sharedMUPGate interface {
	SetGateReferences(headend.Family, uint32, string, uint8, bpf.OwnerTag, int) error
}

func gateFamily(gatePrefix string) (headend.Family, uint8) {
	if strings.Contains(gatePrefix, ":") {
		return headend.AFv6, uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID)
	}
	return headend.AFv4, uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID)
}

// acquireMUPGate ensures the H.M.GTP{4,6}.D_TEID gate for endpoint exists in
// vrfID and bumps its reference count. The gate's segment list is unused (the
// behavior resolves the real SID from mup_uplink_v{4,6}_map), so a bare
// mode-only headend entry suffices.
func (a *Applier) acquireMUPGate(vrfID uint32, gatePrefix string, mode uint8, owner bpf.OwnerTag, create headendCreateFn) error {
	key := mupGateKey{vrf: vrfID, prefix: gatePrefix}
	if shared, ok := a.headend.(sharedMUPGate); ok {
		af, _ := gateFamily(gatePrefix)
		n := a.mupGateRefs[key] + 1
		if err := shared.SetGateReferences(af, vrfID, gatePrefix, mode, owner, n); err != nil {
			return err
		}
		a.mupGateRefs[key] = n
		a.mupGateSettled(key, mupGateRelease)
		return nil
	}
	if a.mupGateRefs[key] > 0 {
		a.mupGateRefs[key]++
		return nil
	}
	gate := &bpf.HeadendEntry{Mode: mode}
	if err := create(vrfID, gatePrefix, gate, owner); err != nil {
		return err
	}
	a.mupGateRefs[key] = 1
	a.mupGateSettled(key, mupGateRelease)
	return nil
}

// releaseMUPGate drops one reference to endpoint's gate in vrfID and removes
// it when the last uplink session on that endpoint is gone.
func (a *Applier) releaseMUPGate(vrfID uint32, gatePrefix string, owner bpf.OwnerTag, del headendDeleteFn) bool {
	key := mupGateKey{vrf: vrfID, prefix: gatePrefix}
	if shared, ok := a.headend.(sharedMUPGate); ok {
		af, mode := gateFamily(gatePrefix)
		n := max(a.mupGateRefs[key]-1, 0)
		if err := shared.SetGateReferences(af, vrfID, gatePrefix, mode, owner, n); err != nil {
			a.logMUPGateFailure(key, mupGateRelease, "remove MUP gate", err)
			return false
		}
		a.mupGateSettled(key, mupGateRelease)
		if n == 0 {
			delete(a.mupGateRefs, key)
		} else {
			a.mupGateRefs[key] = n
		}
		return true
	}
	n := a.mupGateRefs[key]
	if n <= 1 {
		if err := del(vrfID, gatePrefix, owner); err != nil {
			a.logMUPGateFailure(key, mupGateRelease, "remove MUP T2ST gate", err)
			return false
		}
		a.mupGateSettled(key, mupGateRelease)
		delete(a.mupGateRefs, key)
		return true
	}
	a.mupGateRefs[key] = n - 1
	return true
}

// mupGateOp names what was done to a gate when it failed, so that each is
// logged once while it keeps failing.
type mupGateOp uint8

const (
	mupGateRelease mupGateOp = iota
	mupGateHoldRetained
	mupGateReleaseRetained
	mupGateHoldRecovery
	mupGateReleaseRecovery
)

type mupGateFailureKey struct {
	gate mupGateKey
	op   mupGateOp
}

// logMUPGateFailure logs a failed write or release of a gate at Error the
// first time and when its error changes, and at Debug while it keeps failing
// the same way at each tracked pass. Caller holds mupMu.
func (a *Applier) logMUPGateFailure(gk mupGateKey, op mupGateOp, msg string, err error) {
	if a.mupGateFailures == nil {
		a.mupGateFailures = make(map[mupGateFailureKey]failureNote)
	}
	k := mupGateFailureKey{gate: gk, op: op}
	note := a.mupGateFailures[k]
	note.log(a.logger, msg, err, zap.Uint32("vrf_id", gk.vrf), zap.String("gate", gk.prefix))
	a.mupGateFailures[k] = note
}

// mupGateSettled records that op succeeded on gk, so that its next failure
// is logged. Caller holds mupMu.
func (a *Applier) mupGateSettled(gk mupGateKey, op mupGateOp) {
	delete(a.mupGateFailures, mupGateFailureKey{gate: gk, op: op})
}

// oweMUPGateRelease records a gate reference a moved session no longer
// holds but could not release; the tracked pass releases it.
func (a *Applier) oweMUPGateRelease(key mupGateKey) {
	a.mupGateDebt[key]++
	a.mupFailed()
}

// payMUPGateDebt releases the gate references oweMUPGateRelease recorded.
// It returns how many are still owed. Callers hold mupMu.
func (a *Applier) payMUPGateDebt() int {
	left := 0
	gateOwner := bpf.OwnerBGPMUPGate(a.localASN)
	for key, n := range a.mupGateDebt {
		ep := strings.SplitN(key.prefix, "/", 2)[0]
		addr, err := netip.ParseAddr(ep)
		if err != nil {
			delete(a.mupGateDebt, key)
			continue
		}
		dp := a.mupT2STDataPlane(addr, ep)
		for n > 0 && a.releaseMUPGate(key.vrf, key.prefix, gateOwner, dp.deleteGate) {
			n--
		}
		if n == 0 {
			delete(a.mupGateDebt, key)
		} else {
			a.mupGateDebt[key] = n
			left += n
		}
	}
	return left
}
