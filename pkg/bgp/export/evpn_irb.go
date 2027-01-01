package export

import (
	"context"
	"errors"
	"maps"
	"net"
	"net/netip"
	"slices"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
)

var (
	_ netlinkwatch.NeighSink     = (*EVPNExporter)(nil)
	_ netlinkwatch.MACReconciler = (*EVPNExporter)(nil)
)

// BDIRBExportConfig configures EVPN IRB RT2 MAC+IP origination for one bridge
// domain. In Symmetric mode (Asymmetric=false), L3Info MUST be resolved via
// Exporter.EnsureIRBL3SIDs outside EVPNExporter.mu so EVPNExporter.mu and
// Exporter.mu never nest. In Asymmetric mode (Asymmetric=true), local SVI
// neighbors originate L2-only RT2 MAC+IP routes without L3 SIDs or L3 RTs.
type BDIRBExportConfig struct {
	L3VRFName  string
	RouterMAC  string
	L3Info     L3IRBExportInfo
	Asymmetric bool
}

func cloneBDIRBConfig(cfg *BDIRBExportConfig) *BDIRBExportConfig {
	if cfg == nil {
		return nil
	}
	cp := *cfg
	cp.L3Info.L3ExportRTs = slices.Clone(cfg.L3Info.L3ExportRTs)
	return &cp
}

func irbConfigEqual(a, b *BDIRBExportConfig) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.L3VRFName == b.L3VRFName &&
		a.RouterMAC == b.RouterMAC &&
		a.Asymmetric == b.Asymmetric &&
		a.L3Info.Ready == b.L3Info.Ready &&
		a.L3Info.V4SID == b.L3Info.V4SID &&
		a.L3Info.V6SID == b.L3Info.V6SID &&
		a.L3Info.DT46SID == b.L3Info.DT46SID &&
		a.L3Info.Structure == b.L3Info.Structure &&
		a.L3Info.legacy == b.L3Info.legacy &&
		a.L3Info.LocBehavior == b.L3Info.LocBehavior &&
		sameStringSet(a.L3Info.L3ExportRTs, b.L3Info.L3ExportRTs)
}

func irbExportReady(cfg *BDIRBExportConfig) bool {
	return cfg != nil && (cfg.Asymmetric || cfg.L3Info.Ready)
}

// SetBDIRB sets or updates the Symmetric IRB export configuration for bdID and
// reconciles Dual-TLV RT2 host advertisements. Passing nil or Ready=false
// withdraws active Dual-TLV RT2 host routes while retaining localHosts for
// when the L3 VRF becomes ready.
func (e *EVPNExporter) SetBDIRB(bdID uint16, cfg *BDIRBExportConfig) {
	cloned := cloneBDIRBConfig(cfg)
	e.mu.Lock()
	defer e.mu.Unlock()
	prev := e.irbCfg[bdID]
	changed := !irbConfigEqual(prev, cloned)
	if cloned == nil {
		delete(e.irbCfg, bdID)
	} else {
		e.irbCfg[bdID] = cloned
	}
	st, ok := e.bds[bdID]
	if !ok {
		return
	}
	if cloned == nil {
		st.forgetHosts()
		e.withdrawAllHostsLocked(bdID, st)
		e.refillMACsLocked(bdID, st)
		return
	}
	if !irbExportReady(cloned) {
		e.withdrawAllHostsLocked(bdID, st)
		e.refillMACsLocked(bdID, st)
		return
	}
	freed := e.reconcileHostsLocked(bdID, st, changed)
	e.refillIfRoomLocked(bdID, st, freed)
}

// ClearBDIRB disables Symmetric IRB export for bdID, forgets cached local
// hosts (the paired SVI is unregistered from NeighWatcher so deletes will not
// arrive while detached), and withdraws every Dual-TLV RT2 host route
// originated for it.
func (e *EVPNExporter) ClearBDIRB(bdID uint16) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.irbCfg, bdID)
	st, ok := e.bds[bdID]
	if !ok {
		return
	}
	st.forgetHosts()
	e.withdrawAllHostsLocked(bdID, st)
	e.refillMACsLocked(bdID, st)
}

func (st *bdState) forgetHosts() {
	clear(st.localHosts)
	clear(st.hostsByMAC)
	maps.DeleteFunc(st.refused, func(k bgp.EVPNMACKey, _ struct{}) bool { return k.IPAddr != "" })
	// A failed withdrawal can leave the old SID advertised when the
	// neighbour returns. Retire its retry only with the publication.
	maps.DeleteFunc(st.retryIRB, func(k bgp.EVPNMACKey, _ bool) bool {
		_, held := st.advertisedHosts[k]
		return !held
	})
}

// OnLocalNeigh implements netlinkwatch.NeighSink: a local host ARP/ND binding
// learned (added=true) or removed (added=false) on an IRB SVI bridge.
func (e *EVPNExporter) OnLocalNeigh(bdID uint16, mac net.HardwareAddr, ip netip.Addr, added bool) {
	ip = ip.Unmap()
	if len(mac) != 6 || !ip.IsValid() {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.bds[bdID]
	if !ok {
		return
	}
	key := bgp.EVPNMACKey{
		RD:          st.binding.RD,
		EthernetTag: 0,
		MAC:         mac.String(),
		IPAddr:      ip.String(),
	}
	if added {
		st.localHosts[key] = struct{}{}
		addHostOfMAC(st.hostsByMAC, key)
		before := st.rt2Count()
		_ = e.advertiseLocked(bdID, st, key, &rt2Pass{})
		if st.rt2Count() < before {
			e.refillAllRT2Locked(bdID, st)
		}
		return
	}
	delete(st.localHosts, key)
	removeHostOfMAC(st.hostsByMAC, key)
	st.waitingHosts.remove(key)
	delete(st.refused, key)
	if _, adv := st.advertisedHosts[key]; !adv {
		delete(st.retryIRB, key)
		return
	}
	if err := e.withdrawHostLocked(bdID, st, key); err != nil {
		return
	}
	e.refillAllRT2Locked(bdID, st)
}

// addHostOfMAC and removeHostOfMAC keep byMAC, the hosts of localHosts by
// their MAC, in step with localHosts.
func addHostOfMAC(byMAC map[string]map[bgp.EVPNMACKey]struct{}, key bgp.EVPNMACKey) {
	hosts, ok := byMAC[key.MAC]
	if !ok {
		hosts = make(map[bgp.EVPNMACKey]struct{})
		byMAC[key.MAC] = hosts
	}
	hosts[key] = struct{}{}
}

func removeHostOfMAC(byMAC map[string]map[bgp.EVPNMACKey]struct{}, key bgp.EVPNMACKey) {
	hosts := byMAC[key.MAC]
	delete(hosts, key)
	if len(hosts) == 0 {
		delete(byMAC, key.MAC)
	}
}

// A full reconciliation can add and withdraw routes in the same pass.
// A host checked before a later withdrawal can now use the freed slot.
func (e *EVPNExporter) refillIfRoomLocked(bdID uint16, st *bdState, freed bool) {
	// A guarded IRB retry can withdraw an old route even in domains
	// without automatic routes. Preserve ordinary refill timing otherwise.
	if !freed && !e.usesSegmentsLocked(bdID, st) {
		return
	}
	if e.bdRT2RoomLocked(st) && (st.waitingHosts.Len() != 0 || st.waiting.Len() != 0) {
		e.refillAllRT2Locked(bdID, st)
	}
}

func (e *EVPNExporter) refillAllRT2Locked(bdID uint16, st *bdState) {
	e.refillHostsLocked(bdID, st)
	e.refillMACsLocked(bdID, st)
}

func (e *EVPNExporter) refillHostsLocked(bdID uint16, st *bdState) {
	cfg := e.irbCfg[bdID]
	if !irbExportReady(cfg) {
		return
	}
	room := func() bool { return e.bdRT2RoomLocked(st) }
	var pass rt2Pass
	advertise := func(key bgp.EVPNMACKey) bool { return e.advertiseLocked(bdID, st, key, &pass) != nil }
	if refillWaiting(st.waitingHosts, room, advertise) {
		return
	}
	if st.waitingHosts.Len() > 0 {
		e.warnMACLimitLocked(bdID, st)
	}
}

func (e *EVPNExporter) pruneStaleHostsLocked(bdID uint16, st *bdState) []bgp.EVPNMACKey {
	cfg := e.irbCfg[bdID]
	var held []bgp.EVPNMACKey
	for _, key := range slices.SortedFunc(maps.Keys(st.advertisedHosts), compareMACKeys) {
		if st.isLocal(key) && irbExportReady(cfg) && hostEligibleForIRB(key.IPAddr, cfg) {
			if row, _ := e.fdbRowLocked(bdID, st, key.MAC); row != rowRemote {
				held = append(held, key)
				continue
			}
		}
		_ = e.withdrawHostLocked(bdID, st, key)
	}
	return held
}

func (e *EVPNExporter) reconcileHostsLocked(bdID uint16, st *bdState, forceReAdvertise bool) bool {
	cfg := e.irbCfg[bdID]
	if !irbExportReady(cfg) {
		e.withdrawAllHostsLocked(bdID, st)
		return false
	}
	_ = e.pruneStaleHostsLocked(bdID, st)
	return e.reconcileKeysLocked(bdID, st, st.localHosts, forceReAdvertise)
}

func (e *EVPNExporter) withdrawAllHostsLocked(bdID uint16, st *bdState) {
	st.waitingHosts = newWaitingSet(compareMACKeys)
	for _, key := range slices.SortedFunc(maps.Keys(st.advertisedHosts), compareMACKeys) {
		_ = e.withdrawHostLocked(bdID, st, key)
	}
}

func selectIRBL3SID(ip netip.Addr, info L3IRBExportInfo) (netip.Addr, uint16, bool) {
	isReplace := info.LocBehavior == locator.BehaviorReplaceCSID
	if info.DT46SID.IsValid() {
		if isReplace {
			return info.DT46SID, bgp.BehaviorEndDT46ReplaceCSID, true
		}
		return info.DT46SID, srv6BehaviorEndDT46, true
	}
	if ip.Is4() {
		if !info.V4SID.IsValid() {
			return netip.Addr{}, 0, false
		}
		if isReplace {
			return info.V4SID, bgp.BehaviorEndDT4ReplaceCSID, true
		}
		return info.V4SID, 0, true
	}
	if !info.V6SID.IsValid() {
		return netip.Addr{}, 0, false
	}
	if isReplace {
		return info.V6SID, bgp.BehaviorEndDT6ReplaceCSID, true
	}
	return info.V6SID, 0, true
}

func hostEligibleForIRB(ipStr string, cfg *BDIRBExportConfig) bool {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false
	}
	if cfg.Asymmetric {
		return true
	}
	_, _, ok := selectIRBL3SID(ip.Unmap(), cfg.L3Info)
	return ok
}

func (e *EVPNExporter) buildIRBHostRouteLocked(st *bdState, cfg *BDIRBExportConfig, key bgp.EVPNMACKey, ip netip.Addr) (bgp.EVPNRoute, bool) {
	r := bgp.EVPNRoute{
		Type:             bgp.EVPNRouteTypeMACIP,
		RD:               st.binding.RD,
		RTs:              st.binding.ExportRTsForFamily(bgp.FamilyEVPN),
		EthernetTag:      0,
		MAC:              key.MAC,
		IPAddr:           ip.String(),
		SRv6SID:          st.sidStr,
		SIDStructure:     e.keys.structure(st.sid, st.structure),
		EndpointBehavior: evpnL2BehaviorForLocator(st.locBehavior, bgp.BehaviorEndDT2UReplaceCSID),
		NextHop:          e.nextHop,
		RemoteSrc:        st.remoteSrc,
	}
	if cfg.Asymmetric {
		return r, true
	}
	l3SID, l3Beh, ok := selectIRBL3SID(ip, cfg.L3Info)
	if !ok {
		return bgp.EVPNRoute{}, false
	}
	r.L3RTs = slices.Clone(cfg.L3Info.L3ExportRTs)
	r.L3SRv6SID = l3SID.String()
	r.L3SIDStructure = cfg.L3Info.Structure
	if slices.Contains(cfg.L3Info.legacy[:], l3SID) {
		r.L3SIDStructure.ArgumentLen = 0
	}
	r.L3EndpointBehavior = l3Beh
	r.RouterMAC = cfg.RouterMAC
	return r, true
}

// unclaimedPusher lets a neighbour without a learned row advertise
// without taking the MAC from another segment. A peer or policy refusal
// returns bgp.ErrMACElsewhere.
type unclaimedPusher interface {
	PushUnclaimedMAC(bgp.EVPNRoute) error
}

// A rejected IRB replacement can outlive the claim. Keep checking
// policy on retries, but never use the departed row to take over.
func (e *EVPNExporter) pushHostLocked(bdID uint16, key bgp.EVPNMACKey, r bgp.EVPNRoute, d *hostDecision, was, origin rt2Origin, alreadyAdv bool) (rt2Origin, error) {
	push, ok := e.evpn.(unclaimedPusher)
	unclaimed := origin.restored || d.yield && !alreadyAdv
	if !ok || !unclaimed {
		return e.pushMACLocked(bdID, key, r, d, was, origin)
	}
	if origin.restored {
		e.bds[bdID].retryIRB[key] = true
	}
	err := e.pushUnclaimedLocked(bdID, push, key, r)
	if err == nil && d.refreshed != nil {
		d.refreshed[key] = true
	}
	return origin, err
}

// All domains share the exporter producer. A different domain that
// tracks this NLRI must keep its publication.
func (e *EVPNExporter) pushUnclaimedLocked(bdID uint16, push unclaimedPusher, key bgp.EVPNMACKey, r bgp.EVPNRoute) error {
	for bd := range e.bdsByRD[vpnid.Canonical(key.RD)] {
		if bd == bdID {
			continue
		}
		st := e.bds[bd]
		other := key
		other.RD = st.binding.RD
		if _, held := st.advertisedHosts[other]; held {
			return bgp.ErrMACElsewhere
		}
	}
	// A rejected IRB change may still have its old route. A guarded
	// restore removes that route even when it refuses the new one.
	// Withdraw it here so the cap counts exactly the routes we keep.
	st := e.bds[bdID]
	if _, held := st.advertisedHosts[key]; held {
		if err := e.withdrawHostLocked(bdID, st, key); err != nil {
			return err
		}
	}
	err := push.PushUnclaimedMAC(r)
	if err != nil && st.retryIRB[key] && !st.unsettled[key.MAC] {
		// After withdrawal there is no advertised key for the
		// periodic pass to visit. Retry transient errors there too.
		st.unsettled[key.MAC] = false
	}
	return err
}

// A neighbour can outlive its learned row. Losing the claim alone
// never calls for rewriting an ordinary route with sequence zero.
func (was rt2Origin) matchesHost(origin rt2Origin, segment bool) bool {
	if was == origin {
		return true
	}
	return !segment && was.esi == (esiID{}) && origin == (rt2Origin{})
}

// putHostLocked makes the MAC+IP RT2 key of a neighbour follow decision d.
// While fdb_map holds a remote entry for the MAC, the host is at another PE:
// the data plane learned the MAC from a frame through the core, or a received
// RT2 that wins over the MAC wrote it. The host's MAC+IP RT2 draws the MAC's
// traffic to this PE as the MAC-only RT2 would, and the neighbour can stay
// reachable through the remote entry, so the RT2 is not advertised then. One
// that is advertised already goes at once if the host was on a segment with
// the option, and with the next periodic pass or reconcile if it was not. The
// caller holds e.mu.
func (e *EVPNExporter) putHostLocked(bdID uint16, st *bdState, key bgp.EVPNMACKey, d *hostDecision, force bool) error {
	cfg := e.irbCfg[bdID]
	if !irbExportReady(cfg) {
		return nil
	}
	was, alreadyAdv := st.advertisedHosts[key]
	retry := st.retryIRB[key]
	origin := was
	_, onSegment := st.onSegment[key.MAC]
	switch {
	case d.advertise:
		force = force || retry
		var current bool
		origin, current = e.originOfLocked(bdID, key, d)
		if !current {
			// An earlier sibling can have observed the old claim
			// without publishing this address's new IRB attributes.
			if force && alreadyAdv {
				st.retryIRB[key] = true
			}
			return nil
		}
		// The applier releases the old sequence after the FDB pass.
		// Keep the remembered ESI but ignore that departed claim.
		if !d.row.local() && (retry || was.restored) {
			origin.seq, origin.restored = 0, true
		}
	case !alreadyAdv:
		return nil
	case d.row != rowRemote || onSegment:
		return e.withdrawHostLocked(bdID, st, key)
	case force && was.esi == (esiID{}):
		// An IRB change can follow a failed withdrawal. The old
		// takeover no longer applies to this remote row.
		origin = rt2Origin{}
	}
	if alreadyAdv && !force && was.matchesHost(origin, d.segment) {
		return nil
	}
	ip, err := netip.ParseAddr(key.IPAddr)
	if err != nil {
		return nil
	}
	ip = ip.Unmap()
	r, ok := e.buildIRBHostRouteLocked(st, cfg, key, ip)
	if !ok {
		return nil
	}
	if !alreadyAdv && !e.bdRT2RoomLocked(st) {
		st.waitingHosts.add(key)
		e.warnMACLimitLocked(bdID, st)
		return nil
	}
	r.ESI, r.MobilitySeq = origin.esi, origin.seq
	r.AutoESIRoutes = origin.esi != (esiID{})
	if e.reservedMACLocked(key, d.guarded(origin.seq)) {
		return nil
	}
	origin, err = e.pushHostLocked(bdID, key, r, d, was, origin, alreadyAdv)
	if errors.Is(err, bgp.ErrMACElsewhere) {
		st.unsettled[key.MAC] = true
		return nil
	}
	if err != nil {
		// A guarded replacement can leave the old SID and targets
		// live. Retry even if the ESI and sequence still match.
		if force && alreadyAdv && d.row == rowLearned && origin.seq > 0 {
			st.retryIRB[key] = true
		}
		e.logPushErrorLocked(st, key, "advertise RT2 MAC+IP for local IRB host", err,
			zap.Uint16("bd_id", bdID), zap.String("mac", r.MAC), zap.String("ip", r.IPAddr))
		return err
	}
	st.advertisedHosts[key] = origin
	delete(st.retryIRB, key)
	st.waitingHosts.remove(key)
	delete(st.refused, key)
	e.logger.Info("auto-advertised local IRB host as EVPN RT2 MAC+IP",
		zap.Uint16("bd_id", bdID), zap.String("mac", r.MAC), zap.String("ip", r.IPAddr),
		zap.String("l2_sid", r.SRv6SID), zap.String("l3_sid", r.L3SRv6SID), zap.Bool("asymmetric", cfg.Asymmetric))
	return nil
}

func (e *EVPNExporter) withdrawHostLocked(bdID uint16, st *bdState, key bgp.EVPNMACKey) error {
	if err := e.evpn.WithdrawEVPNMac(context.Background(), key); err != nil {
		e.logger.Error("withdraw Dual-TLV RT2 for local IRB host",
			zap.Uint16("bd_id", bdID), zap.String("mac", key.MAC), zap.String("ip", key.IPAddr), zap.Error(err))
		return err
	}
	delete(st.advertisedHosts, key)
	if !st.isLocal(key) {
		delete(st.retryIRB, key)
	}
	st.atLimit = false
	return nil
}
