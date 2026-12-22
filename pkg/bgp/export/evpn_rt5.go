package export

import (
	"context"
	"net/netip"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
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
	}
	key := bgp.EVPNIPPrefixKey{RD: r.RD, EthernetTag: r.EthernetTag, Prefix: r.Prefix}
	return r, key
}

func (e *Exporter) applyEVPNRT5RouteLocked(st *vrfState, prefix netip.Prefix, added bool) (advertised bool) {
	if !st.binding.EVPNRT5.Enabled || e.evpnRT5 == nil {
		return false
	}
	r, key := e.buildEVPNRT5Route(st, prefix)
	if added && len(r.RTs) == 0 {
		e.logger.Warn("VRF prefix has no EVPN export RTs; skip EVPN RT5 auto-advertise",
			zap.String("vrf", st.binding.VRFName), zap.String("prefix", r.Prefix))
		return false
	}
	if added {
		e.advertiseEVPNRT5Locked(st, r, key)
		return true
	}
	e.withdrawOneEVPNRT5Locked(st, key)
	return false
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

func (e *Exporter) advertiseEVPNRT5Locked(st *vrfState, r bgp.EVPNRoute, key bgp.EVPNIPPrefixKey) {
	if _, dup := st.evpnRT5Advertised[key]; dup {
		return
	}
	if st.prefixCapReached(r.Prefix) {
		if !st.atLimit {
			e.logger.Warn("VRF prefix limit reached; capping EVPN RT5 auto-advertise",
				zap.String("vrf", st.binding.VRFName),
				zap.Uint32("max", st.binding.MaxPrefixes))
			st.atLimit = true
		}
		return
	}
	if err := e.evpnRT5.PushEVPNIPPrefix(context.Background(), r); err != nil {
		e.logger.Error("advertise VRF-local prefix as EVPN RT5",
			zap.String("vrf", st.binding.VRFName), zap.String("prefix", r.Prefix), zap.Error(err))
		return
	}
	st.evpnRT5Advertised[key] = struct{}{}
	st.incPrefixRef(r.Prefix)
	e.logger.Info("auto-advertised VRF-local prefix as EVPN RT5",
		zap.String("vrf", st.binding.VRFName), zap.String("prefix", r.Prefix),
		zap.String("sid", r.L3SRv6SID))
}

func (e *Exporter) withdrawOneEVPNRT5Locked(st *vrfState, key bgp.EVPNIPPrefixKey) {
	if _, ok := st.evpnRT5Advertised[key]; !ok {
		return
	}
	if err := e.evpnRT5.WithdrawEVPNIPPrefix(context.Background(), key); err != nil {
		e.logger.Error("withdraw VRF-local EVPN RT5 prefix",
			zap.String("vrf", st.binding.VRFName), zap.String("prefix", key.Prefix), zap.Error(err))
		return
	}
	delete(st.evpnRT5Advertised, key)
	st.decPrefixRef(key.Prefix)
	st.atLimit = false
}

func (e *Exporter) withdrawAllEVPNRT5Locked(st *vrfState) {
	if e.evpnRT5 == nil || len(st.evpnRT5Advertised) == 0 {
		return
	}
	for key := range st.evpnRT5Advertised {
		if err := e.evpnRT5.WithdrawEVPNIPPrefix(context.Background(), key); err != nil {
			e.logger.Warn("withdraw EVPN RT5 on disable",
				zap.String("vrf", st.binding.VRFName), zap.String("prefix", key.Prefix), zap.Error(err))
		}
	}
}
