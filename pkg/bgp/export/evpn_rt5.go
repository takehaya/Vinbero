package export

import (
	"cmp"
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
)

const (
	endpointActionDT46         = uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46)
	srv6BehaviorEndDT46 uint16 = 20 // RFC 8986 §10.2.1 End.DT46
)

// EVPNPrefixAdvertiser is the subset of bgp.EVPNController the L3 exporter
// drives for EVPN Route Type 5 (IP Prefix) auto-advertisement.
type EVPNPrefixAdvertiser interface {
	PushEVPNIPPrefix(ctx context.Context, r bgp.EVPNRoute) error
	WithdrawEVPNIPPrefix(ctx context.Context, key bgp.EVPNIPPrefixKey) error
}

// pendingEVPNRT5Withdrawal records an EVPN RT5 route whose withdrawal failed
// during DisableVRF or Close, so the retry timer retries it.
type pendingEVPNRT5Withdrawal struct {
	vrf string
	key bgp.EVPNIPPrefixKey
}

// SetEVPNPrefixAdvertiser wires the EVPN RT5 advertiser used for VRFs with
// evpn_rt5.enabled. Call before Start.
func (e *Exporter) SetEVPNPrefixAdvertiser(adv EVPNPrefixAdvertiser) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.evpnRT5 = adv
}

func (e *Exporter) buildEVPNRT5Route(st *vrfState, prefix netip.Prefix) (bgp.EVPNRoute, bgp.EVPNIPPrefixKey) {
	addr := prefix.Addr().Unmap()
	norm := netip.PrefixFrom(addr, prefix.Bits()).Masked()
	sid := st.v6SID
	if addr.Is4() {
		sid = st.v4SID
	}
	var beh uint16
	if st.binding.EVPNRT5.UseDT46 && st.dt46SID.IsValid() {
		sid = st.dt46SID
		beh = srv6BehaviorEndDT46
	}
	r := bgp.EVPNRoute{
		Type:               bgp.EVPNRouteTypeIPPrefix,
		RD:                 st.binding.RD,
		RTs:                st.binding.ExportRTsForFamily(bgp.FamilyEVPN),
		EthernetTag:        0,
		Prefix:             norm.String(),
		L3SRv6SID:          sid.String(),
		L3EndpointBehavior: beh,
		NextHop:            e.nextHop,
		RouterMAC:          st.binding.EVPNRT5.RouterMAC,
	}
	if loc, ok := e.locators.Get(st.binding.DefaultLocator); ok {
		r.L3SIDStructure = bgp.SIDStructure{
			LocatorBlockLen: loc.BlockLen,
			LocatorNodeLen:  loc.NodeLen,
			FunctionLen:     loc.FunctionLen,
		}
		if loc.Behavior == locator.BehaviorReplaceCSID {
			r.L3EndpointBehavior = replaceCSIDRT5Behavior(st.binding.EVPNRT5.UseDT46 && st.dt46SID.IsValid(), addr.Is4())
		}
	}
	key := bgp.EVPNIPPrefixKey{RD: r.RD, EthernetTag: r.EthernetTag, Prefix: r.Prefix}
	return r, key
}

func replaceCSIDRT5Behavior(useDT46, is4 bool) uint16 {
	if useDT46 {
		return bgp.BehaviorEndDT46ReplaceCSID
	}
	if is4 {
		return bgp.BehaviorEndDT4ReplaceCSID
	}
	return bgp.BehaviorEndDT6ReplaceCSID
}

// checkEVPNRT5ExportRTs reports whether EVPN RT5 is enabled and has export RTs
// for prefix, logging once if EVPN RT5 is enabled without EVPN export RTs.
func (e *Exporter) checkEVPNRT5ExportRTs(st *vrfState, prefix netip.Prefix) bool {
	if !st.binding.EVPNRT5.Enabled || e.evpnRT5 == nil {
		return false
	}
	r, _ := e.buildEVPNRT5Route(st, prefix)
	if len(r.RTs) == 0 {
		e.logger.Warn("VRF prefix has no EVPN export RTs; skip EVPN RT5 auto-advertise",
			zap.String("vrf", st.binding.VRFName), zap.String("prefix", r.Prefix))
		return false
	}
	return true
}

func canonicalPrefixKey(raw string) string {
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		return netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()).Masked().String()
	}
	return raw
}

func (st *vrfState) incPrefixRef(normPrefix string) {
	key := canonicalPrefixKey(normPrefix)
	if st.prefixRefs == nil {
		st.prefixRefs = make(map[string]int)
	}
	st.prefixRefs[key]++
}

func (st *vrfState) decPrefixRef(normPrefix string) {
	if st.prefixRefs == nil {
		return
	}
	key := canonicalPrefixKey(normPrefix)
	if n := st.prefixRefs[key]; n <= 1 {
		delete(st.prefixRefs, key)
	} else {
		st.prefixRefs[key] = n - 1
	}
}

func (st *vrfState) prefixCapReached(normPrefix string) bool {
	if st.binding.MaxPrefixes == 0 {
		return false
	}
	if st.prefixRefs[canonicalPrefixKey(normPrefix)] > 0 {
		return false
	}
	return uint32(len(st.prefixRefs)) >= st.binding.MaxPrefixes
}

func (st *vrfState) hasPrefixRoom() bool {
	return st.binding.MaxPrefixes == 0 || uint32(len(st.prefixRefs)) < st.binding.MaxPrefixes
}

func (e *Exporter) advertiseEVPNRT5Locked(st *vrfState, p netip.Prefix) (failed bool) {
	if !st.binding.EVPNRT5.Enabled || e.evpnRT5 == nil {
		return false
	}
	r, key := e.buildEVPNRT5Route(st, p)
	if len(r.RTs) == 0 {
		return false
	}
	if _, dup := st.evpnRT5Advertised[key]; dup {
		return false
	}
	if st.prefixCapReached(r.Prefix) {
		st.waiting[p] = struct{}{}
		if !st.atLimit {
			e.logger.Warn("VRF prefix limit reached; capping EVPN RT5 auto-advertise",
				zap.String("vrf", st.binding.VRFName),
				zap.Uint32("max", st.binding.MaxPrefixes))
			st.atLimit = true
		}
		return false
	}
	if err := e.evpnRT5.PushEVPNIPPrefix(context.Background(), r); err != nil {
		logAdvertiseError(e.logger, st.evpnRT5Refused, p, "advertise VRF-local prefix as EVPN RT5", err,
			zap.String("vrf", st.binding.VRFName), zap.String("prefix", r.Prefix))
		return true
	}
	e.deletePendingEVPNRT5WithdrawLocked(key)
	st.evpnRT5Advertised[key] = struct{}{}
	st.incPrefixRef(r.Prefix)
	delete(st.waiting, p)
	delete(st.evpnRT5Refused, p)
	e.logger.Info("auto-advertised VRF-local prefix as EVPN RT5",
		zap.String("vrf", st.binding.VRFName), zap.String("prefix", r.Prefix),
		zap.String("sid", r.L3SRv6SID))
	return false
}

func (e *Exporter) withdrawOneEVPNRT5Locked(st *vrfState, key bgp.EVPNIPPrefixKey) error {
	if _, ok := st.evpnRT5Advertised[key]; !ok {
		return nil
	}
	if err := e.evpnRT5.WithdrawEVPNIPPrefix(context.Background(), key); err != nil {
		e.logger.Error("withdraw VRF-local EVPN RT5 prefix",
			zap.String("vrf", st.binding.VRFName), zap.String("prefix", key.Prefix), zap.Error(err))
		return err
	}
	delete(st.evpnRT5Advertised, key)
	st.decPrefixRef(key.Prefix)
	e.deletePendingEVPNRT5WithdrawLocked(key)
	if st.hasPrefixRoom() {
		st.atLimit = false
	}
	return nil
}

func (e *Exporter) withdrawUnwantedEVPNRT5Locked(st *vrfState) (failed bool) {
	if !st.binding.EVPNRT5.Enabled || e.evpnRT5 == nil || len(st.evpnRT5Advertised) == 0 {
		return false
	}
	wanted := make(map[bgp.EVPNIPPrefixKey]struct{}, len(st.local))
	for p := range st.local {
		if r, key := e.buildEVPNRT5Route(st, p); len(r.RTs) > 0 {
			wanted[key] = struct{}{}
		}
	}
	for _, key := range slices.SortedFunc(maps.Keys(st.evpnRT5Advertised), compareEVPNIPPrefixKeys) {
		if _, keep := wanted[key]; keep {
			continue
		}
		if err := e.withdrawOneEVPNRT5Locked(st, key); err != nil {
			failed = true
		}
	}
	return failed
}

func (e *Exporter) withdrawAllEVPNRT5Locked(st *vrfState) {
	if e.evpnRT5 == nil || len(st.evpnRT5Advertised) == 0 {
		return
	}
	keys := slices.Collect(maps.Keys(st.evpnRT5Advertised))
	for i, err := range e.withdrawEVPNRT5s(keys) {
		key := keys[i]
		if err != nil {
			e.logger.Warn("withdraw EVPN RT5 on disable",
				zap.String("vrf", st.binding.VRFName), zap.String("prefix", key.Prefix), zap.Error(err))
			e.addPendingEVPNRT5WithdrawLocked(key, st.binding.VRFName)
			continue
		}
		e.deletePendingEVPNRT5WithdrawLocked(key)
	}
}

// withdrawEVPNRT5s withdraws the RT5s of keys and returns one error per key,
// in the order of keys. An advertiser that can withdraw several in one call
// (bgp.EVPNIPPrefixBatchWithdrawer, as the gobgp session does) gets them all
// at once, as withdrawRoutes does for VPN routes.
func (e *Exporter) withdrawEVPNRT5s(keys []bgp.EVPNIPPrefixKey) []error {
	if bw, ok := e.evpnRT5.(bgp.EVPNIPPrefixBatchWithdrawer); ok {
		if errs := bw.WithdrawEVPNIPPrefixes(context.Background(), keys); len(errs) == len(keys) {
			return errs
		}
	}
	errs := make([]error, len(keys))
	for i, key := range keys {
		errs[i] = e.evpnRT5.WithdrawEVPNIPPrefix(context.Background(), key)
	}
	return errs
}

func (e *Exporter) canonicalEVPNIPPrefixKey(key bgp.EVPNIPPrefixKey) bgp.EVPNIPPrefixKey {
	key.RD = e.canonicalRD(key.RD)
	key.Prefix = canonicalPrefixKey(key.Prefix)
	return key
}

func (e *Exporter) addPendingEVPNRT5WithdrawLocked(key bgp.EVPNIPPrefixKey, vrfName string) {
	e.pendingEVPNRT5Withdraw[e.canonicalEVPNIPPrefixKey(key)] = pendingEVPNRT5Withdrawal{
		vrf: vrfName,
		key: key,
	}
	e.scheduleRetryLocked()
}

func (e *Exporter) deletePendingEVPNRT5WithdrawLocked(key bgp.EVPNIPPrefixKey) {
	if len(e.pendingEVPNRT5Withdraw) == 0 {
		return
	}
	wire := e.canonicalEVPNIPPrefixKey(key)
	if _, ok := e.pendingEVPNRT5Withdraw[wire]; !ok {
		return
	}
	delete(e.pendingEVPNRT5Withdraw, wire)
	e.scheduleRetryLocked()
}

func (e *Exporter) retryPendingEVPNRT5WithdrawsLocked() {
	if e.evpnRT5 == nil || len(e.pendingEVPNRT5Withdraw) == 0 {
		return
	}
	for _, wire := range slices.SortedFunc(maps.Keys(e.pendingEVPNRT5Withdraw), compareEVPNIPPrefixKeys) {
		meta := e.pendingEVPNRT5Withdraw[wire]
		if err := e.evpnRT5.WithdrawEVPNIPPrefix(context.Background(), meta.key); err != nil {
			e.logger.Error("retry pending EVPN RT5 withdraw",
				zap.String("vrf", meta.vrf), zap.String("prefix", meta.key.Prefix),
				zap.String("rd", meta.key.RD), zap.Error(err))
			continue
		}
		delete(e.pendingEVPNRT5Withdraw, wire)
	}
	e.scheduleRetryLocked()
}

func compareEVPNIPPrefixKeys(a, b bgp.EVPNIPPrefixKey) int {
	return cmp.Or(
		strings.Compare(a.RD, b.RD),
		cmp.Compare(a.EthernetTag, b.EthernetTag),
		strings.Compare(a.Prefix, b.Prefix),
	)
}
