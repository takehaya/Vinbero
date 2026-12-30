package export

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/netresource"
)

type esiID = [bpf.ESILen]byte
type rt2Origin struct {
	esi esiID
	seq uint32
}

type adSpeaker interface {
	PushEVPNEthernetAD(context.Context, bgp.EVPNRoute) error
	WithdrawEVPNEthernetAD(context.Context, bgp.EVPNADKey) error
}

type adDF interface {
	RT4Sent(esiID)
	RT4Failed(esiID) error
}

type circuit struct {
	bd  uint16
	esi esiID
	up  bool
}

type adSegment struct {
	// covered identifies the live services whose per-ES route was installed.
	// Keep sent independently while dependent MACs are being rewritten.
	covered   map[uint16]bool
	rewriting bool
	pending   map[bgp.EVPNADKey]bool
	rt4Err    error
	rd        string
	source    netip.Addr
	rfc       bool
	sent      map[bgp.EVPNADKey]bgp.EVPNRoute
}

// All indexes share the exporter's lock. A segment or BD can arrive last.
// Keep down circuits too, so a stale learn cannot re-advertise a lost port.
type adState struct {
	aliasRefs map[string]int
	heldSIDs  map[string]recordPolicy
	deferDF   bool
	bootAD    map[bgp.EVPNADKey]bool
	bootMAC   map[bgp.EVPNMACKey]bool
	ports     map[uint32]map[uint16]circuit
	portBD    map[uint32]map[uint16]int
	byBD      map[uint16]map[esiID]int
	byES      map[esiID]map[uint16]int
	enabled   map[uint16]int
	retiring  map[esiID]*adSegment
	live      map[esiID]map[uint16]int
	segments  map[esiID]*adSegment
	retry     map[esiID]error
}

// DeferAutoDF lets automatic segments publish RT4 before FDB replay
// without spending the RFC 7432 wait before neighbors can respond.
func (e *EVPNExporter) DeferAutoDF() func() {
	if e == nil {
		return func() {}
	}
	e.mu.Lock()
	e.ad.deferDF = true
	e.mu.Unlock()
	return func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.ad.deferDF = false
		if df, ok := e.mobility.(adDF); ok {
			for id, s := range e.ad.segments {
				if s.rfc && e.es[id].rfc && s.rt4Err == nil {
					df.RT4Sent(id)
				}
			}
		}
	}
}

// ReserveSegmentRoutes keeps boot replay from taking saved operator keys.
// Restore publishes them at the usual point, after service SID installation.
func (e *EVPNExporter) ReserveSegmentRoutes(saved *netresource.ManagedBgpRoutes) func() {
	if e == nil || saved == nil || len(saved.EvpnAd)+len(saved.EvpnMac) == 0 {
		return func() {}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ad.bootAD = map[bgp.EVPNADKey]bool{}
	e.ad.bootMAC = map[bgp.EVPNMACKey]bool{}
	for _, r := range saved.EvpnAd {
		id, err := bpf.ParseValidESI(r.ESI)
		if err == nil {
			e.ad.bootAD[bgp.EVPNADKey{RD: vpnid.Canonical(r.RD), ESI: id, EthernetTag: r.EthernetTag}] = true
		}
	}
	for _, r := range saved.EvpnMac {
		mac, err := net.ParseMAC(r.MAC)
		if err != nil {
			continue
		}
		ip := r.IPAddr
		if a, err := netip.ParseAddr(ip); err == nil {
			ip = a.Unmap().String()
		}
		e.ad.bootMAC[bgp.EVPNMACKey{RD: vpnid.Canonical(r.RD), EthernetTag: r.EthernetTag, MAC: mac.String(), IPAddr: ip}] = true
	}
	return func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		hadMAC := len(e.ad.bootMAC) != 0
		e.ad.bootAD, e.ad.bootMAC = nil, nil
		e.retryADLocked()
		if hadMAC {
			for bd, st := range e.bds {
				if !st.draining {
					e.reconcileMACsLocked(bd, st)
				}
			}
		}
	}
}

func (e *EVPNExporter) reservedMACLocked(st *bdState, key bgp.EVPNMACKey) bool {
	if len(e.ad.bootMAC) == 0 {
		return false
	}
	if _, tracked := st.learnedOn[key]; !tracked {
		return false
	}
	key.RD = vpnid.Canonical(key.RD)
	return e.ad.bootMAC[key]
}

func newADState() adState {
	return adState{
		aliasRefs: map[string]int{},
		heldSIDs:  map[string]recordPolicy{},
		ports:     make(map[uint32]map[uint16]circuit),
		portBD:    make(map[uint32]map[uint16]int),
		byBD:      make(map[uint16]map[esiID]int),
		byES:      make(map[esiID]map[uint16]int),
		enabled:   make(map[uint16]int),
		retiring:  make(map[esiID]*adSegment),
		live:      make(map[esiID]map[uint16]int),
		segments:  make(map[esiID]*adSegment),
		retry:     make(map[esiID]error),
	}
}

func countAC[K, V comparable](idx map[K]map[V]int, k K, v V, delta int) {
	if idx[k] == nil {
		idx[k] = make(map[V]int)
	}
	idx[k][v] += delta
	if idx[k][v] == 0 {
		delete(idx[k], v)
	}
	if len(idx[k]) == 0 {
		delete(idx, k)
	}
}

func (a *adState) index(c circuit, delta int) {
	if c.esi == (esiID{}) {
		return
	}
	countAC(a.byBD, c.bd, c.esi, delta)
	countAC(a.byES, c.esi, c.bd, delta)
	if a.segments[c.esi] != nil {
		a.adjust(c.bd, delta)
	}
	if c.up {
		countAC(a.live, c.esi, c.bd, delta)
	}
}

// enabled avoids consulting the FDB for every MAC in unrelated BDs.
func (a *adState) adjust(bd uint16, n int) {
	a.enabled[bd] += n
	if a.enabled[bd] == 0 {
		delete(a.enabled, bd)
	}
}

// CircuitChanged receives committed headend changes. An empty ESI with BD zero deletes the AC.
// Point-to-point circuits have BD zero and keep their segment route.
func (e *EVPNExporter) CircuitChanged(port uint32, vid, bd uint16, id esiID, up bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.ad.ports[port][vid]
	next := circuit{bd, id, up}
	if old == next {
		return
	}
	if old.bd != 0 {
		countAC(e.ad.portBD, port, old.bd, -1)
	}
	if bd != 0 {
		countAC(e.ad.portBD, port, bd, 1)
	}
	e.ad.index(next, 1)
	e.ad.index(old, -1)
	if bd == 0 && id == (esiID{}) {
		delete(e.ad.ports[port], vid)
		if len(e.ad.ports[port]) == 0 {
			delete(e.ad.ports, port)
		}
	} else {
		if e.ad.ports[port] == nil {
			e.ad.ports[port] = make(map[uint16]circuit)
		}
		e.ad.ports[port][vid] = next
	}
	e.circuitsChangedLocked(map[esiID]bool{old.esi: true, id: true}, map[uint16]bool{old.bd: true, bd: true})
}

// CircuitPortChanged processes every VLAN on a link in one transition.
func (e *EVPNExporter) CircuitPortChanged(port uint32, up bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	ids, bds := map[esiID]bool{}, map[uint16]bool{}
	for vid, c := range e.ad.ports[port] {
		if c.up == up {
			continue
		}
		next := c
		next.up = up
		e.ad.index(next, 1)
		e.ad.index(c, -1)
		e.ad.ports[port][vid] = next
		ids[c.esi], bds[c.bd] = true, true
	}
	e.circuitsChangedLocked(ids, bds)
}

func (e *EVPNExporter) circuitsChangedLocked(ids map[esiID]bool, bds map[uint16]bool) {
	for id := range ids {
		e.syncADLocked(id)
	}
	// A change on an untagged or single-homed AC can resolve ambiguity too.
	for bd := range bds {
		if st := e.bds[bd]; st != nil && (e.ad.enabled[bd] > 0 || len(st.learnedOn) > 0) {
			e.reconcileMACsLocked(bd, st)
		}
	}
}

// StartSegmentInputs replays circuits before enabling bridge domains.
// A failed optional replay is retried before the first opt-in.
func (e *EVPNExporter) StartSegmentInputs(required bool, circuits func() error) error {
	e.inputMu.Lock()
	defer e.inputMu.Unlock()
	e.startCircuits = circuits
	return e.startInputsLocked(required)
}

func (e *EVPNExporter) startInputsLocked(required bool) error {
	if e.startCircuits == nil {
		return nil
	}
	if err := e.startCircuits(); err != nil {
		if required {
			return fmt.Errorf("read EVPN circuits: %w", err)
		}
		e.logger.Warn("starting without automatic ESI routes", zap.Error(err))
		return nil
	}
	e.startCircuits = nil
	return nil
}

// CheckAutoESI rejects conflicts before the server commits the segment.
// Later conflicts (including those at replay) use the retry path instead.
func (e *EVPNExporter) CheckAutoESI(id esiID, rd string) error {
	e.inputMu.Lock()
	err := e.startInputsLocked(true)
	e.inputMu.Unlock()
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	rd = vpnid.Canonical(rd)
	seen := map[string]bool{}
	union := map[string]bool{}
	var macs []bgp.EVPNMACKey
	for bd := range e.ad.byES[id] {
		st := e.bds[bd]
		if st == nil || st.draining {
			continue
		}
		k := vpnid.Canonical(st.binding.RD)
		if seen[k] {
			return fmt.Errorf("two EVIs on the segment use RD %s", k)
		}
		seen[k] = true
		for _, rt := range st.binding.ExportRTsForFamily(bgp.FamilyEVPN) {
			union[vpnid.Canonical(rt)] = true
		}
		if len(union) > maxESRouteTargets {
			return fmt.Errorf("per-ES RT1 exceeds %d route targets", maxESRouteTargets)
		}
		for key := range st.refused {
			ac, _, static := e.learnedLocationLocked(bd, key.MAC)
			if !static && e.ad.ports[ac.Ifindex][ac.VlanId].esi == id {
				macs = append(macs, key)
			}
		}
	}
	if owner, ok := e.evpn.(interface {
		CheckSegmentKeys(esiID, string, []string, []bgp.EVPNMACKey) error
	}); ok {
		return owner.CheckSegmentKeys(id, rd, slices.Collect(maps.Keys(seen)), macs)
	}
	return nil
}

// AutoESIError describes the last failed publication until it recovers.
func (e *EVPNExporter) AutoESIError(id esiID) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var reasons []string
	if s := e.ad.segments[id]; s != nil {
		if nh, err := netip.ParseAddr(e.nextHop); err != nil || nh != s.source {
			reasons = append(reasons, fmt.Sprintf("bgp.global.next_hop (%s) differs from --local-pe (%s), shared hosts may be treated as moves", e.nextHop, s.source))
		}
	}
	if err := e.ad.retry[id]; err != nil {
		reasons = append(reasons, strings.ReplaceAll(err.Error(), "\n", ", "))
	} else if len(e.ad.live[id]) == 0 && e.ad.byES[id][0] == 0 {
		reasons = append(reasons, "no running circuit")
	}
	return strings.Join(reasons, ", ")
}

func (e *EVPNExporter) configureADLocked(id esiID, rd string, src netip.Addr, rfc bool) error {
	if _, ok := e.evpn.(adSpeaker); !ok || id == (esiID{}) {
		return errors.New("automatic RT1 requires an A-D speaker and a nonzero ESI")
	}
	s := e.ad.segments[id]
	if s == nil {
		for bd, n := range e.ad.byES[id] {
			e.ad.adjust(bd, n)
		}
		if old := e.ad.retiring[id]; old != nil {
			s = old
			s.rewriting = false
			delete(e.ad.retiring, id)
		} else {
			s = &adSegment{sent: make(map[bgp.EVPNADKey]bgp.EVPNRoute)}
		}
		e.ad.segments[id] = s
	}
	s.rd, s.source, s.rfc = rd, src, rfc
	e.syncADLocked(id)
	e.refreshSegmentLocked(id)
	if rfc {
		return e.ad.segments[id].rt4Err
	}
	return nil
}

func (e *EVPNExporter) refreshSegmentLocked(id esiID) {
	for bd := range e.ad.byES[id] {
		if st := e.bds[bd]; st != nil && !st.draining {
			e.reconcileMACsLocked(bd, st)
		}
	}
}

// A live opt-out stops selecting the ESI before retiring coverage.
// Failed RT2 replacements leave their old origins in the advertised sets.
func (e *EVPNExporter) stopADLocked(id esiID) {
	if s := e.ad.segments[id]; s != nil {
		for bd, n := range e.ad.byES[id] {
			e.ad.adjust(bd, -n)
		}
		delete(e.ad.segments, id)
		delete(e.ad.retry, id)
		s.covered = nil
		s.rewriting = true
		e.ad.retiring[id] = s
	}
	_ = e.finishADLocked(id)
}

func (e *EVPNExporter) rewritePendingLocked(id esiID) bool {
	e.refreshSegmentLocked(id)
	for bd := range e.ad.live[id] {
		st := e.bds[bd]
		if st == nil || st.draining {
			continue
		}
		for _, set := range []map[bgp.EVPNMACKey]rt2Origin{st.advertised, st.advertisedHosts} {
			for _, origin := range set {
				if origin.esi == id {
					return true
				}
			}
		}
	}
	return false
}

func (e *EVPNExporter) retireADLocked(id esiID, s *adSegment) {
	if err := e.withdrawADLocked(s, nil); err != nil {
		e.ad.retiring[id] = s
	}
	delete(e.ad.retry, id)
}

func (e *EVPNExporter) removeADLocked(id esiID) {
	if s := e.ad.segments[id]; s != nil {
		e.retireADLocked(id, s)
		for bd, n := range e.ad.byES[id] {
			e.ad.adjust(bd, -n)
		}
		delete(e.ad.segments, id)
	}
}

func (e *EVPNExporter) syncBDADLocked(bd uint16, enable bool) {
	// During replacement the old state still owns its SIDs until withdrawal.
	st := e.bds[bd]
	st.draining = !enable
	for id := range e.ad.byBD[bd] {
		e.syncADLocked(id)
	}
}

// A segment can disappear or be replaced while its withdrawal fails.
// Finish the old withdrawals before reusing a key in the same producer.
func (e *EVPNExporter) finishADLocked(id esiID) error {
	if s := e.ad.retiring[id]; s != nil {
		if s.rewriting {
			if e.rewritePendingLocked(id) {
				return errors.Join(errors.New("RT2 rewrite pending"), e.pruneLostLocked(id, s))
			}
			s.rewriting = false
		}
		if err := e.withdrawADLocked(s, nil); err != nil {
			return err
		}
		delete(e.ad.retiring, id)
	}
	return nil
}

func (e *EVPNExporter) retryADLocked() {
	for id := range e.ad.retiring {
		if e.ad.segments[id] == nil {
			_ = e.finishADLocked(id)
		}
	}
	for id := range e.ad.retry {
		e.syncADLocked(id)
	}
}

func (e *EVPNExporter) syncADLocked(id esiID) {
	s := e.ad.segments[id]
	if s == nil {
		_ = e.finishADLocked(id)
		return
	}
	// A failure (such as an oversized RT union) and its recovery can
	// affect existing domains other than the one that changed.
	retrying := e.ad.retry[id] != nil
	old := s.covered
	err := e.publishADLocked(id, s)
	if err == nil {
		delete(e.ad.retry, id)
	} else {
		e.ad.retry[id] = err
		if !retrying {
			e.logger.Warn("advertise Ethernet Segment routes, will retry", zap.String("esi", bpf.FormatESI(id)), zap.Error(err))
		}
	}
	if !maps.Equal(old, s.covered) {
		e.refreshSegmentLocked(id)
	}
}

func (e *EVPNExporter) publishADLocked(id esiID, s *adSegment) error {
	df, _ := e.mobility.(adDF)
	s.rt4Err = nil
	if len(e.ad.live[id]) == 0 && e.ad.byES[id][0] == 0 {
		s.covered = nil
		err := e.withdrawADLocked(s, nil)
		e.disableESLocked(id)
		if df != nil && s.rfc {
			err = errors.Join(err, df.RT4Failed(id))
		}
		return err
	}
	if prev, ok := e.es[id]; !ok || prev.rd != s.rd || prev.localPE != s.source || prev.rfc != s.rfc {
		if err := e.pushRT4Locked(id, s.rd, s.source, s.rfc); err != nil {
			s.rt4Err = err
			if _, ok := e.es[id]; !ok {
				s.covered = nil
			}
			err = errors.Join(err, e.pruneLostLocked(id, s))
			if df != nil && s.rfc {
				err = errors.Join(err, df.RT4Failed(id))
			}
			return err
		}
	}
	if df != nil && s.rfc && !e.ad.deferDF {
		df.RT4Sent(id)
	}
	return e.updateCoverageLocked(id, s)
}

// Lost circuits take precedence over any pending live rewrite.
func (e *EVPNExporter) pruneLostLocked(id esiID, s *adSegment) error {
	keep := map[bgp.EVPNADKey]bgp.EVPNRoute{}
	for bd := range e.ad.live[id] {
		if st := e.bds[bd]; st != nil && !st.draining {
			k := bgp.EVPNADKey{RD: vpnid.Canonical(st.binding.RD), ESI: id}
			keep[k] = s.sent[k]
		}
	}
	if len(keep) > 0 {
		for k, r := range s.sent {
			if r.IsPerES() {
				keep[k] = r
			}
		}
	}
	return e.withdrawADLocked(s, keep)
}

// Publish the replacement before retiring the old RD. A failed per-EVI
// route costs aliasing, but direct forwarding still has per-ES coverage.
func (e *EVPNExporter) updateCoverageLocked(id esiID, s *adSegment) error {
	want, err := e.desiredADLocked(id, s)
	if err != nil {
		s.covered = nil
		if e.rewritePendingLocked(id) {
			return errors.Join(err, e.pruneLostLocked(id, s))
		}
		return errors.Join(err, e.withdrawADLocked(s, nil))
	}
	if len(want) == 0 {
		s.covered = nil
		return e.withdrawADLocked(s, nil)
	}
	if err := e.retryDeletesLocked(s); err != nil {
		s.covered = e.coveredBDsLocked(id, s)
		return errors.Join(err, e.pruneLostLocked(id, s))
	}
	perES := bgp.EVPNADKey{RD: s.rd, ESI: id, EthernetTag: bgp.EVPNMaxEthernetTag}
	err = e.advertiseADLocked(s, perES, want[perES])
	s.covered = e.coveredBDsLocked(id, s)
	if err != nil {
		return errors.Join(err, e.pruneLostLocked(id, s))
	}
	var errs []error
	for k, r := range want {
		if k != perES {
			errs = append(errs, e.advertiseADLocked(s, k, r))
		}
	}
	return errors.Join(append(errs, e.withdrawADLocked(s, want))...)
}

func (e *EVPNExporter) coveredBDsLocked(id esiID, s *adSegment) map[uint16]bool {
	targets := map[string]bool{}
	for k, r := range s.sent {
		if r.IsPerES() && !s.pending[k] {
			for _, rt := range r.RTs {
				targets[vpnid.Canonical(rt)] = true
			}
		}
	}
	covered := map[uint16]bool{}
	for bd := range e.ad.live[id] {
		st := e.bds[bd]
		if st == nil || st.draining {
			continue
		}
		rts := st.binding.ExportRTsForFamily(bgp.FamilyEVPN)
		if len(rts) > 0 && !slices.ContainsFunc(rts, func(rt string) bool { return !targets[vpnid.Canonical(rt)] }) {
			covered[bd] = true
		}
	}
	return covered
}

func (e *EVPNExporter) retryDeletesLocked(s *adSegment) error {
	if len(s.pending) == 0 {
		return nil
	}
	keep := maps.Clone(s.sent)
	for k := range s.pending {
		delete(keep, k)
	}
	return e.withdrawADLocked(s, keep)
}

// RFC 7432 §8.2.1.1 requires all EVI targets across the per-ES routes.
// Keep one NLRI and allow 2 KiB for its targets in a 4096-byte UPDATE.
const maxESRouteTargets = 256

func (e *EVPNExporter) desiredADLocked(id esiID, s *adSegment) (map[bgp.EVPNADKey]bgp.EVPNRoute, error) {
	want := make(map[bgp.EVPNADKey]bgp.EVPNRoute)
	union := map[string]bool{}
	for bd := range e.ad.live[id] {
		st := e.bds[bd]
		if st == nil || st.draining {
			continue
		}
		rd := vpnid.Canonical(st.binding.RD)
		key := bgp.EVPNADKey{RD: rd, ESI: id}
		if _, dup := want[key]; dup {
			return nil, fmt.Errorf("two EVIs on the segment use RD %s", rd)
		}
		rts := st.binding.ExportRTsForFamily(bgp.FamilyEVPN)
		for _, rt := range rts {
			union[vpnid.Canonical(rt)] = true
			if len(union) > maxESRouteTargets {
				return nil, fmt.Errorf("per-ES RT1 exceeds %d route targets", maxESRouteTargets)
			}
		}
		want[key] = bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetAD, ESI: id, RD: rd, RTs: rts, NextHop: e.nextHop,
			AutoESIRoutes: true, SRv6SID: st.sidStr, SIDStructure: e.keys.structure(st.sid, st.structure),
			EndpointBehavior: evpnL2BehaviorForLocator(st.locBehavior, bgp.BehaviorEndDT2UReplaceCSID)}
	}
	if len(want) > 0 {
		key := bgp.EVPNADKey{RD: s.rd, ESI: id, EthernetTag: bgp.EVPNMaxEthernetTag}
		want[key] = bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetAD, ESI: id, RD: s.rd, RTs: slices.Sorted(maps.Keys(union)), NextHop: e.nextHop,
			AutoESIRoutes: true, EthernetTag: key.EthernetTag, SRv6SID: "::"}
	}
	return want, nil
}

func (e *EVPNExporter) advertiseADLocked(s *adSegment, k bgp.EVPNADKey, r bgp.EVPNRoute) error {
	if old, ok := s.sent[k]; ok && reflect.DeepEqual(old, r) {
		return nil
	}
	if e.ad.bootAD[k] {
		return fmt.Errorf("operator RT1 on RD %s: %w", k.RD, bgp.ErrAdvertisedByAnotherProducer)
	}
	if err := e.evpn.(adSpeaker).PushEVPNEthernetAD(context.Background(), r); err != nil {
		if errors.Is(err, bgp.ErrSegmentPolicy) {
			e.forgetADLocked(s, k)
		}
		return fmt.Errorf("RT1 RD %s tag %d: %w", k.RD, k.EthernetTag, err)
	}
	if !r.IsPerES() {
		e.ad.aliasRefs[r.SRv6SID]++
	}
	e.forgetADLocked(s, k)
	s.sent[k] = r
	return nil
}

// A service SID may be exported by several segments. Keep a failed
// retirement pinned until the last path is replaced or withdrawn.
func (e *EVPNExporter) forgetADLocked(s *adSegment, k bgp.EVPNADKey) {
	r, ok := s.sent[k]
	delete(s.sent, k)
	if !ok || r.IsPerES() {
		return
	}
	sid := r.SRv6SID
	e.ad.aliasRefs[sid]--
	if e.ad.aliasRefs[sid] != 0 {
		return
	}
	delete(e.ad.aliasRefs, sid)
	if policy, held := e.ad.heldSIDs[sid]; held {
		delete(e.ad.heldSIDs, sid)
		_ = e.removeL2SID(netip.MustParseAddr(sid), policy)
	}
}

func (e *EVPNExporter) withdrawADLocked(s *adSegment, want map[bgp.EVPNADKey]bgp.EVPNRoute) error {
	var errs []error
	// The per-ES withdrawal invalidates every alias before individual EVIs go.
	for _, perES := range []bool{true, false} {
		for k, r := range s.sent {
			if _, keep := want[k]; keep || r.IsPerES() != perES {
				continue
			}
			if err := e.evpn.(adSpeaker).WithdrawEVPNEthernetAD(context.Background(), k); err != nil {
				if s.pending == nil {
					s.pending = map[bgp.EVPNADKey]bool{}
				}
				s.pending[k] = true
				errs = append(errs, err)
				continue
			}
			e.forgetADLocked(s, k)
			delete(s.pending, k)
		}
	}
	return errors.Join(errs...)
}

func (e *EVPNExporter) originLocked(bd uint16, st *bdState, key bgp.EVPNMACKey) (rt2Origin, bool) {
	id, ok := e.learnedESLocked(bd, st, key)
	return e.segmentOriginLocked(bd, key, id), ok
}

func (e *EVPNExporter) segmentOriginLocked(bd uint16, key bgp.EVPNMACKey, id esiID) rt2Origin {
	var o rt2Origin
	s := e.ad.segments[id]
	if s != nil && s.covered[bd] {
		o.esi = id
	}
	if key.IPAddr == "" || s != nil {
		o.seq = e.localMACSeqLocked(bd, key)
	}
	return o
}

// An SVI neighbour can outlive its FDB row. Keep the last circuit's
// segment while it is up in this BD, withdraw on loss or detach, and let
// a new learn or static pin supersede it. Opt-out and loss of A-D coverage
// still select ESI zero in segmentOriginLocked. Ageing alone is not a move.
func (e *EVPNExporter) learnedESLocked(bd uint16, st *bdState, key bgp.EVPNMACKey) (esiID, bool) {
	prev, tracked := st.learnedOn[key]
	k, remote, static := e.learnedLocationLocked(bd, key.MAC)
	if remote {
		delete(st.learnedOn, key)
		return esiID{}, false
	}
	if !tracked && e.ad.enabled[bd] == 0 {
		return e.learnedESOptOutLocked()
	}
	if tracked && k.Ifindex == 0 {
		k = prev
	}
	portOnly := static && k.Ifindex == prev.Ifindex && k.VlanId == 0
	if tracked && (k == prev || portOnly) {
		if id, ok, handled := e.learnedESLastCircuitLocked(st, key, bd, k, prev, portOnly); handled {
			return id, ok
		}
	}
	if static && k.VlanId == 0 {
		return e.learnedESStaticPortLocked(st, key, k, prev, bd)
	}
	ac, found := e.ad.ports[k.Ifindex][k.VlanId]
	ambiguous := k.VlanId == 0 && e.ad.portBD[k.Ifindex][bd] > 1
	if e.learnedESUnresolvedLocked(st, key, bd, k, prev, portOnly, static, found, ac, ambiguous) {
		return esiID{}, true
	}
	if e.ad.segments[ac.esi] == nil {
		// Keep the last circuit through opt-out so a later link loss
		// still withdraws the host until it moves or is deleted.
		if prev != k {
			delete(st.learnedOn, key)
		}
		return esiID{}, true
	}
	if st.learnedOn == nil {
		st.learnedOn = make(map[bgp.EVPNMACKey]bpf.HeadendL2Key)
	}
	st.learnedOn[key] = k
	return ac.esi, ac.up
}

func (e *EVPNExporter) learnedESOptOutLocked() (esiID, bool) {
	// With automatic ESI disabled, preserve ordinary static and dynamic FDB
	// publication even when the port is not managed by an A-D circuit.
	return esiID{}, true
}

func (e *EVPNExporter) learnedESLastCircuitLocked(st *bdState, key bgp.EVPNMACKey, bd uint16, k, prev bpf.HeadendL2Key, portOnly bool) (esiID, bool, bool) {
	last := e.ad.ports[prev.Ifindex][prev.VlanId]
	if last.up && last.bd == bd {
		return esiID{}, false, false
	}
	// A port-only pin can still use a different tagged circuit.
	if portOnly && e.livePortInBDLocked(k.Ifindex, bd) {
		delete(st.learnedOn, key)
		return esiID{}, true, true
	}
	return esiID{}, false, true
}

func (e *EVPNExporter) learnedESStaticPortLocked(st *bdState, key bgp.EVPNMACKey, k, prev bpf.HeadendL2Key, bd uint16) (esiID, bool) {
	if !e.livePortInBDLocked(k.Ifindex, bd) {
		return esiID{}, false
	}
	// Keep the remembered tagged circuit until a later link/removal event
	// reconciles it. A different live circuit on the same port makes the
	// static pin an explicit zero-ESI move, so its old memory can be dropped.
	if prev.VlanId != 0 && !e.liveOtherCircuitInBDLocked(k.Ifindex, bd, prev.VlanId) {
		return esiID{}, true
	}
	delete(st.learnedOn, key)
	return esiID{}, true
}

func (e *EVPNExporter) learnedESUnresolvedLocked(st *bdState, key bgp.EVPNMACKey, bd uint16, k, prev bpf.HeadendL2Key, portOnly, static, found bool, ac circuit, ambiguous bool) bool {
	if !static && found && ac.bd == bd && !ambiguous {
		return false
	}
	if k != prev && (static || !portOnly) {
		delete(st.learnedOn, key)
	}
	if !st.warnedAC {
		e.logger.Warn("cannot identify the learned circuit, advertising ESI zero", zap.Uint16("bd_id", bd))
		st.warnedAC = true
	}
	return true
}

func (e *EVPNExporter) livePortInBDLocked(port uint32, bd uint16) bool {
	for _, c := range e.ad.ports[port] {
		if c.up && c.bd == bd {
			return true
		}
	}
	return false
}

func (e *EVPNExporter) liveOtherCircuitInBDLocked(port uint32, bd, exceptVLAN uint16) bool {
	for vlan, c := range e.ad.ports[port] {
		if vlan != exceptVLAN && c.up && c.bd == bd {
			return true
		}
	}
	return false
}

func (e *EVPNExporter) learnedLocationLocked(bd uint16, mac string) (location bpf.HeadendL2Key, remote, static bool) {
	r, ok := e.sidOps.(fdbEntryReader)
	if !ok {
		return bpf.HeadendL2Key{}, false, false
	}
	hw, err := net.ParseMAC(mac)
	if err != nil {
		return bpf.HeadendL2Key{}, false, false
	}
	f, err := r.GetFdb(bd, hw)
	if err != nil || f == nil {
		return bpf.HeadendL2Key{}, false, false
	}
	if f.IsRemote != 0 || f.Oif == 0 {
		return bpf.HeadendL2Key{}, f.IsRemote != 0, false
	}
	return bpf.HeadendL2Key{Ifindex: f.Oif, VlanId: f.PeerIndex}, false, f.IsStatic != 0
}
