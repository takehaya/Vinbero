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
	esi      esiID
	restored bool // IRB retry after the learn expired, independent of its claim
	seq      uint32
}

type adSpeaker interface {
	PushEVPNEthernetAD(context.Context, bgp.EVPNRoute) error
	WithdrawEVPNEthernetAD(context.Context, bgp.EVPNADKey) error
}

type adDF interface {
	LegacyRT4Changed(esiID, netip.Addr)
	RT4SentFrom(esiID, netip.Addr, bool)
	RT4Lost(esiID) (bool, error)
}

type circuit struct {
	bd      uint16
	esi     esiID
	up      bool
	unknown bool
}

type adSegment struct {
	warnedSource bool
	// covered identifies the live services whose per-ES route was installed.
	// Keep sent independently while dependent MACs are being rewritten.
	covered   map[uint16]bool
	rewriting bool
	pending   map[bgp.EVPNADKey]bool
	rd        string
	sent      map[bgp.EVPNADKey]bgp.EVPNRoute
}

// All indexes share the exporter's lock. A segment or BD can arrive last.
// Keep down circuits too, so a stale learn cannot re-advertise a lost port.
type adState struct {
	bridge    map[esiID]bridgeCount
	aliasRefs map[string]int
	heldSIDs  map[string]recordPolicy
	deferDF   bool
	bootAD    map[bgp.EVPNADKey]bool
	bootMAC   map[bgp.EVPNMACKey]bool
	ports     map[uint32]map[uint16]circuit
	portBD    map[uint32]map[uint16][]uint16 // VLANs of the port's circuits in a BD
	byBD      map[uint16]map[esiID]int
	byES      map[esiID]map[uint16]int
	enabled   map[uint16]int
	retiring  map[esiID]*adSegment
	live      map[esiID]map[uint16]int
	segments  map[esiID]*adSegment
	retry     map[esiID]error
}

// DeferAutoDF lets segments publish RT4 before FDB replay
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
			for id, adv := range e.es {
				if adv.rfc && e.rt4Adds[id] == nil {
					df.RT4SentFrom(id, adv.localPE, false)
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

func (e *EVPNExporter) reservedMACLocked(key bgp.EVPNMACKey, guarded bool) bool {
	if len(e.ad.bootMAC) == 0 {
		return false
	}
	// Until the first complete snapshot, a learn on an automatic segment
	// can look like an ordinary learn. Protect saved keys through replay.
	if !guarded && !(e.unreadable && len(e.ad.segments) > 0) {
		return false
	}
	key.RD = vpnid.Canonical(key.RD)
	return e.ad.bootMAC[key]
}

func newADState() adState {
	return adState{
		bridge:    make(map[esiID]bridgeCount),
		aliasRefs: map[string]int{},
		heldSIDs:  map[string]recordPolicy{},
		ports:     make(map[uint32]map[uint16]circuit),
		portBD:    make(map[uint32]map[uint16][]uint16),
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

// portCircuit records or removes circuit {port, vid} of domain bd.
func (a *adState) portCircuit(port uint32, vid, bd uint16, add bool) {
	if bd == 0 {
		return
	}
	bds := a.portBD[port]
	if add {
		if bds == nil {
			bds = make(map[uint16][]uint16)
			a.portBD[port] = bds
		}
		bds[bd] = append(bds[bd], vid)
		return
	}
	bds[bd] = slices.DeleteFunc(bds[bd], func(v uint16) bool { return v == vid })
	if len(bds[bd]) == 0 {
		delete(bds, bd)
	}
	if len(bds) == 0 {
		delete(a.portBD, port)
	}
}

func (a *adState) index(c circuit, delta int) {
	if c.esi == (esiID{}) {
		return
	}
	a.countBridge(c, delta)
	countAC(a.byBD, c.bd, c.esi, delta)
	countAC(a.byES, c.esi, c.bd, delta)
	if a.segments[c.esi] != nil {
		a.adjust(c.bd, delta)
	}
	if c.up {
		countAC(a.live, c.esi, c.bd, delta)
	}
}

// enabled counts the circuits of a BD on segments with the option.
func (a *adState) adjust(bd uint16, n int) {
	a.enabled[bd] += n
	if a.enabled[bd] == 0 {
		delete(a.enabled, bd)
	}
}

// CircuitChanged receives committed headend changes. An empty ESI with BD zero deletes the AC.
// A point-to-point circuit has BD zero and does not carry bridge traffic.
func (e *EVPNExporter) CircuitChanged(port uint32, vid, bd uint16, id esiID, up bool) {
	e.circuitChanged(port, vid, circuit{bd: bd, esi: id, up: up})
}

// CircuitUnknown preserves the caller's fallback for A-D and host routes
// while suspending RT4 tracking until the next notification or dump.
func (e *EVPNExporter) CircuitUnknown(port uint32, vid, bd uint16, id esiID, up bool) {
	e.circuitChanged(port, vid, circuit{bd: bd, esi: id, up: up, unknown: true})
}

func (e *EVPNExporter) circuitChanged(port uint32, vid uint16, next circuit) {
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.ad.ports[port][vid]
	bd, id := next.bd, next.esi
	if old == next {
		return
	}
	if old.bd != bd {
		e.ad.portCircuit(port, vid, old.bd, false)
		e.ad.portCircuit(port, vid, bd, true)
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
		if c.up == up && !c.unknown {
			continue
		}
		next := c
		next.up, next.unknown = up, false
		e.ad.index(next, 1)
		e.ad.index(c, -1)
		e.ad.ports[port][vid] = next
		ids[c.esi], bds[c.bd] = true, true
	}
	e.circuitsChangedLocked(ids, bds)
}

func (e *EVPNExporter) circuitsChangedLocked(ids map[esiID]bool, bds map[uint16]bool) {
	// During a retry of the boot snapshot, only update indexes. Reconcile
	// once the whole replay succeeds, after the last extension read.
	if e.unreadable {
		return
	}
	for id := range ids {
		e.syncLinkLocked(id)
	}
	// A change on an untagged or single-homed AC can resolve ambiguity too.
	for bd := range bds {
		if st := e.bds[bd]; st != nil && e.usesSegmentsLocked(bd, st) {
			e.reconcileMACsLocked(bd, st)
		}
	}
}

// StartSegmentInputs replays circuits before enabling bridge domains.
// Retry a failed optional replay in the background and before opt-in.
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
		e.mu.Lock()
		if !e.unreadable {
			e.logger.Warn("circuit list unreadable, retrying", zap.Error(err))
		}
		e.unreadable = true
		e.mu.Unlock()
		return nil
	}
	e.startCircuits = nil
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.unreadable {
		e.unreadable = false
		// A full replay restored evidence for every configured segment.
		for id := range e.links {
			e.syncADLocked(id)
		}
		// MACs learned before the snapshot had no known circuit. Recheck
		// them even when a down AC leaves A-D coverage empty throughout.
		for bd := range e.ad.enabled {
			if st := e.bds[bd]; st != nil && !st.draining {
				e.reconcileMACsLocked(bd, st)
			}
		}
	}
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
			// Its next decision puts the host on the segment.
			f, at, _ := e.rt2FactsLocked(bd, st, key.MAC)
			if c, _, _ := e.circuitLocked(bd, at); f.row != rowRemote && c.esi == id {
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

// Peers identify a crossing frame by its outer source and our RT4 next
// hop. The next hop of RT1 and RT2 can be a separate loopback.
func (e *EVPNExporter) segmentSourceWarningLocked(id esiID, s *adSegment) string {
	if e.srcLocator == "" {
		return ""
	}
	src, ok := e.locators.Get(e.srcLocator)
	local := e.links[id].want.localPE
	if !ok || src.Prefix.Masked().Addr() == local {
		s.warnedSource = false
		return ""
	}
	msg := fmt.Sprintf("--local-pe (%s) differs from the base of bgp.global.source_locator (%s). Peers cannot identify crossing frames from this segment", local, src.Prefix.Masked().Addr())
	if !s.warnedSource {
		e.logger.Warn(msg, zap.String("esi", bpf.FormatESI(id)))
		s.warnedSource = true
	}
	return msg
}

// AutoESIError reports source mismatches and publication failures until they recover.
func (e *EVPNExporter) AutoESIError(id esiID) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var reasons []string
	if s := e.ad.segments[id]; s != nil {
		if msg := e.segmentSourceWarningLocked(id, s); msg != "" {
			reasons = append(reasons, msg)
		}
	}
	if err := e.ad.retry[id]; err != nil {
		reasons = append(reasons, strings.ReplaceAll(err.Error(), "\n", ", "))
	} else if _, ok := e.es[id]; !ok && e.ad.segments[id] != nil {
		reasons = append(reasons, "no running circuit")
	}
	return strings.Join(reasons, ", ")
}

func (e *EVPNExporter) configureADLocked(id esiID, rd string, rfc bool) error {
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
	s.rd = rd
	e.syncActiveADLocked(id, s, true)
	e.refreshSegmentLocked(id)
	if rfc {
		return e.rt4Adds[id]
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
		s.warnedSource = false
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
		s.warnedSource = false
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
		if e.rt4Adds[id] == nil {
			e.syncADLocked(id)
		}
	}
}

func (e *EVPNExporter) syncADLocked(id esiID) {
	s := e.ad.segments[id]
	if s == nil {
		_ = e.finishADLocked(id)
		if e.links[id] != nil {
			_, _ = e.reconcileRT4Locked(id, false)
		}
		return
	}
	e.syncActiveADLocked(id, s, false)
}

func (e *EVPNExporter) syncActiveADLocked(id esiID, s *adSegment, configured bool) {
	e.segmentSourceWarningLocked(id, s)
	// A failure (such as an oversized RT union) and its recovery can
	// affect existing domains other than the one that changed.
	retrying := e.ad.retry[id] != nil
	old := s.covered
	err := e.publishADLocked(id, s, configured)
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

func (e *EVPNExporter) publishADLocked(id esiID, s *adSegment, configured bool) error {
	published, err := e.reconcileRT4Locked(id, configured)
	if !published {
		return err
	}
	if err != nil {
		return errors.Join(err, e.pruneLostLocked(id, s))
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
