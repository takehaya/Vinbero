package netresource

import (
	"cmp"
	"fmt"
	"slices"
)

// ManagedSrPolicySegmentMeta is one segment's persisted SRv6 Endpoint Behavior
// and SID Structure metadata in a ManagedSrPolicy or ManagedBgpSrPolicy.
type ManagedSrPolicySegmentMeta struct {
	EndpointBehavior uint16 `json:"endpoint_behavior,omitempty"`
	BlockLen         uint8  `json:"block_len,omitempty"`
	NodeLen          uint8  `json:"node_len,omitempty"`
	FuncLen          uint8  `json:"func_len,omitempty"`
	ArgLen           uint8  `json:"arg_len,omitempty"`
}

func (m *ManagedSrPolicySegmentMeta) UnmarshalJSON(data []byte) error {
	type plain ManagedSrPolicySegmentMeta
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("segment_meta: %w (a newer vinberod may have written it)", err)
	}
	*m = ManagedSrPolicySegmentMeta(v)
	return nil
}

type ManagedPolicyList struct {
	Segments    []string                     `json:"segments"`
	Weight      uint32                       `json:"weight"`
	SegmentMeta []ManagedSrPolicySegmentMeta `json:"segment_meta,omitempty"`
}

// ManagedSrPolicy is one operator-defined local SR Policy (SrPolicyService).
type ManagedSrPolicy struct {
	Lists       []ManagedPolicyList          `json:"lists,omitempty"`
	Color       uint32                       `json:"color"`
	Endpoint    string                       `json:"endpoint"`
	Preference  uint32                       `json:"preference,omitempty"`
	Segments    []string                     `json:"segments"`
	SegmentMeta []ManagedSrPolicySegmentMeta `json:"segment_meta,omitempty"`
	Advertise   bool                         `json:"advertise,omitempty"`
	// RouteTargets are the BGP Identifiers of the headends the advertisement
	// is for. A record without them, as an earlier release wrote, is
	// advertised with NO_ADVERTISE.
	RouteTargets []string `json:"route_targets,omitempty"`
}

func (p *ManagedSrPolicy) UnmarshalJSON(data []byte) error {
	type plain ManagedSrPolicy
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_sr_policies: %w (a newer vinberod may have written it)", err)
	}
	*p = ManagedSrPolicy(v)
	return nil
}

// ManagedMupRoute is one locally-originated MUP route (MupService or
// BgpAdvertiseMup).
type ManagedMupRoute struct {
	RouteType    string   `json:"route_type"`
	RD           string   `json:"rd"`
	RouteTargets []string `json:"route_targets,omitempty"`
	Prefix       string   `json:"prefix,omitempty"`
	Address      string   `json:"address,omitempty"`
	TEID         uint32   `json:"teid,omitempty"`
	TEIDLen      uint32   `json:"teid_len,omitempty"`
	QFI          uint32   `json:"qfi,omitempty"`
	RQI          uint32   `json:"rqi,omitempty"`
	Endpoint     string   `json:"endpoint,omitempty"`
	Source       string   `json:"source,omitempty"`
	SegmentID2   uint32   `json:"segment_id2,omitempty"`
	SegmentID4   uint32   `json:"segment_id4,omitempty"`
	SRv6SID      string   `json:"srv6_sid,omitempty"`
	NextHop      string   `json:"next_hop,omitempty"`
	// RouteTargetsFrom says where the route's route targets come from:
	// "request" (RouteTargets holds them) or "binding" (they follow the VRF
	// binding of the RD, and RouteTargets is empty). Empty in a record of an
	// earlier version, which saved either kind in RouteTargets.
	RouteTargetsFrom string `json:"route_targets_from,omitempty"`
}

func (r *ManagedMupRoute) UnmarshalJSON(data []byte) error {
	type plain ManagedMupRoute
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_mup_routes: %w (a newer vinberod may have written it)", err)
	}
	*r = ManagedMupRoute(v)
	return nil
}

// ManagedBgpRoutes groups explicit operator BGP advertisements
// (BgpRouteService) by route type.
type ManagedBgpRoutes struct {
	VPN        []ManagedBgpVpnRoute     `json:"vpn,omitempty"`
	Unicast    []ManagedBgpUnicastRoute `json:"unicast,omitempty"`
	SrPolicy   []ManagedBgpSrPolicy     `json:"sr_policy,omitempty"`
	EvpnMac    []ManagedBgpEvpnMac      `json:"evpn_mac,omitempty"`
	EvpnImet   []ManagedBgpEvpnImet     `json:"evpn_imet,omitempty"`
	EvpnEs     []ManagedBgpEvpnEs       `json:"evpn_es,omitempty"`
	EvpnAd     []ManagedBgpEvpnAd       `json:"evpn_ad,omitempty"`
	EvpnPrefix []ManagedBgpEvpnPrefix   `json:"evpn_prefix,omitempty"`
	Mup        []ManagedMupRoute        `json:"mup,omitempty"`
}

func (r *ManagedBgpRoutes) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpRoutes
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_routes: %w (a newer vinberod may have written it)", err)
	}
	*r = ManagedBgpRoutes(v)
	return nil
}

// Empty reports whether r is nil or holds no saved advertisements.
func (r *ManagedBgpRoutes) Empty() bool {
	if r == nil {
		return true
	}
	return len(r.VPN) == 0 && len(r.Unicast) == 0 && len(r.SrPolicy) == 0 &&
		len(r.EvpnMac) == 0 && len(r.EvpnImet) == 0 && len(r.EvpnEs) == 0 &&
		len(r.EvpnAd) == 0 && len(r.EvpnPrefix) == 0 && len(r.Mup) == 0
}

type ManagedBgpVpnRoute struct {
	Family       string   `json:"family"`
	Prefix       string   `json:"prefix"`
	RD           string   `json:"rd"`
	RouteTargets []string `json:"route_targets,omitempty"`
	SRv6SID      string   `json:"srv6_sid"`
	NextHop      string   `json:"next_hop"`
	Color        uint32   `json:"color,omitempty"`
}

func (r *ManagedBgpVpnRoute) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpVpnRoute
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_routes.vpn: %w (a newer vinberod may have written it)", err)
	}
	*r = ManagedBgpVpnRoute(v)
	return nil
}

type ManagedBgpUnicastRoute struct {
	Prefix  string `json:"prefix"`
	NextHop string `json:"next_hop"`
}

func (r *ManagedBgpUnicastRoute) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpUnicastRoute
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_routes.unicast: %w (a newer vinberod may have written it)", err)
	}
	*r = ManagedBgpUnicastRoute(v)
	return nil
}

type ManagedBgpSrPolicy struct {
	Color         uint32                       `json:"color"`
	Endpoint      string                       `json:"endpoint"`
	Distinguisher uint32                       `json:"distinguisher,omitempty"`
	Preference    uint32                       `json:"preference,omitempty"`
	Segments      []string                     `json:"segments"`
	SegmentMeta   []ManagedSrPolicySegmentMeta `json:"segment_meta,omitempty"`
	NextHop       string                       `json:"next_hop"`
	// RouteTargets: as in ManagedSrPolicy.
	RouteTargets []string `json:"route_targets,omitempty"`
}

func (r *ManagedBgpSrPolicy) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpSrPolicy
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_routes.sr_policy: %w (a newer vinberod may have written it)", err)
	}
	*r = ManagedBgpSrPolicy(v)
	return nil
}

type ManagedBgpEvpnMac struct {
	RD                 string   `json:"rd"`
	RouteTargets       []string `json:"route_targets,omitempty"`
	ESI                string   `json:"esi,omitempty"`
	EthernetTag        uint32   `json:"ethernet_tag,omitempty"`
	MAC                string   `json:"mac"`
	IPAddr             string   `json:"ip_addr,omitempty"`
	SID                string   `json:"sid"`
	L3SID              string   `json:"l3_sid,omitempty"`
	L3RouteTargets     []string `json:"l3_route_targets,omitempty"`
	RouterMAC          string   `json:"router_mac,omitempty"`
	L3EndpointBehavior uint16   `json:"l3_endpoint_behavior,omitempty"`
	NextHop            string   `json:"next_hop"`
}

func (r *ManagedBgpEvpnMac) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpEvpnMac
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_routes.evpn_mac: %w (a newer vinberod may have written it)", err)
	}
	*r = ManagedBgpEvpnMac(v)
	return nil
}

type ManagedBgpEvpnImet struct {
	RD           string   `json:"rd"`
	RouteTargets []string `json:"route_targets,omitempty"`
	EthernetTag  uint32   `json:"ethernet_tag,omitempty"`
	SID          string   `json:"sid"`
	NextHop      string   `json:"next_hop"`
}

func (r *ManagedBgpEvpnImet) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpEvpnImet
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_routes.evpn_imet: %w (a newer vinberod may have written it)", err)
	}
	*r = ManagedBgpEvpnImet(v)
	return nil
}

type ManagedBgpEvpnEs struct {
	RD         string `json:"rd"`
	ESI        string `json:"esi"`
	EsImportRT string `json:"es_import_rt"`
	NextHop    string `json:"next_hop"`
}

func (r *ManagedBgpEvpnEs) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpEvpnEs
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_routes.evpn_es: %w (a newer vinberod may have written it)", err)
	}
	*r = ManagedBgpEvpnEs(v)
	return nil
}

type ManagedBgpEvpnAd struct {
	RD           string   `json:"rd"`
	RouteTargets []string `json:"route_targets,omitempty"`
	ESI          string   `json:"esi"`
	EthernetTag  uint32   `json:"ethernet_tag,omitempty"`
	SID          string   `json:"sid,omitempty"`
	NextHop      string   `json:"next_hop"`
	SingleActive bool     `json:"single_active,omitempty"`
}

func (r *ManagedBgpEvpnAd) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpEvpnAd
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_routes.evpn_ad: %w (a newer vinberod may have written it)", err)
	}
	*r = ManagedBgpEvpnAd(v)
	return nil
}

type ManagedBgpEvpnPrefix struct {
	RD               string   `json:"rd"`
	RouteTargets     []string `json:"route_targets,omitempty"`
	ESI              string   `json:"esi,omitempty"`
	EthernetTag      uint32   `json:"ethernet_tag,omitempty"`
	Prefix           string   `json:"prefix"`
	GWIPAddr         string   `json:"gw_ip_addr,omitempty"`
	SID              string   `json:"sid,omitempty"`
	NextHop          string   `json:"next_hop"`
	Color            uint32   `json:"color,omitempty"`
	RouterMAC        string   `json:"router_mac,omitempty"`
	EndpointBehavior uint16   `json:"endpoint_behavior,omitempty"`
}

func (r *ManagedBgpEvpnPrefix) UnmarshalJSON(data []byte) error {
	type plain ManagedBgpEvpnPrefix
	var v plain
	if err := decodeStrict(data, &v); err != nil {
		return fmt.Errorf("runtime_bgp_routes.evpn_prefix: %w (a newer vinberod may have written it)", err)
	}
	*r = ManagedBgpEvpnPrefix(v)
	return nil
}

// RuntimeSrPolicies returns a deep copy of saved local SR Policies.
func (m *ResourceManager) RuntimeSrPolicies() []ManagedSrPolicy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneSrPolicies(m.state.RuntimeSrPolicies)
}

// SaveRuntimeSrPolicies records local SR Policies in deterministic order and
// writes the state file atomically, reverting on write failure.
func (m *ResourceManager) SaveRuntimeSrPolicies(policies []ManagedSrPolicy) error {
	c := cloneSrPolicies(policies)
	slices.SortFunc(c, compareSrPolicy)
	if len(c) == 0 {
		c = nil
	}
	return saveReverting(m, func(s *ManagedState) *[]ManagedSrPolicy { return &s.RuntimeSrPolicies }, c, "local SR policies")
}

// RuntimeMupRoutes returns a deep copy of saved local MUP routes.
func (m *ResourceManager) RuntimeMupRoutes() []ManagedMupRoute {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneMupRoutes(m.state.RuntimeMupRoutes)
}

// SaveRuntimeMupRoutes records local MUP routes in deterministic order and
// writes the state file atomically, reverting on write failure.
func (m *ResourceManager) SaveRuntimeMupRoutes(routes []ManagedMupRoute) error {
	c := cloneMupRoutes(routes)
	slices.SortFunc(c, compareMupRoute)
	if len(c) == 0 {
		c = nil
	}
	return saveReverting(m, func(s *ManagedState) *[]ManagedMupRoute { return &s.RuntimeMupRoutes }, c, "MUP routes")
}

// RuntimeBgpRoutes returns a deep copy of saved operator BGP advertisements,
// or nil when none are saved.
func (m *ResourceManager) RuntimeBgpRoutes() *ManagedBgpRoutes {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneBgpRoutes(m.state.RuntimeBgpRoutes)
}

// SaveRuntimeBgpRoutes records operator BGP advertisements in deterministic
// order and writes the state file atomically, reverting on write failure.
func (m *ResourceManager) SaveRuntimeBgpRoutes(routes *ManagedBgpRoutes) error {
	c := normalizeBgpRoutes(routes)
	return saveReverting(m, func(s *ManagedState) **ManagedBgpRoutes { return &s.RuntimeBgpRoutes }, c, "BGP routes")
}

func cloneSrPolicies(in []ManagedSrPolicy) []ManagedSrPolicy {
	if len(in) == 0 {
		return nil
	}
	out := make([]ManagedSrPolicy, len(in))
	for i, p := range in {
		p.Lists = slices.Clone(p.Lists)
		for j, l := range p.Lists {
			p.Lists[j].Segments = slices.Clone(l.Segments)
			p.Lists[j].SegmentMeta = slices.Clone(l.SegmentMeta)
		}
		p.Segments = slices.Clone(p.Segments)
		p.SegmentMeta = slices.Clone(p.SegmentMeta)
		p.RouteTargets = slices.Clone(p.RouteTargets)
		out[i] = p
	}
	return out
}

func cloneMupRoutes(in []ManagedMupRoute) []ManagedMupRoute {
	if len(in) == 0 {
		return nil
	}
	out := make([]ManagedMupRoute, len(in))
	for i, r := range in {
		r.RouteTargets = slices.Clone(r.RouteTargets)
		out[i] = r
	}
	return out
}

func cloneBgpRoutes(in *ManagedBgpRoutes) *ManagedBgpRoutes {
	if in == nil || in.Empty() {
		return nil
	}
	out := &ManagedBgpRoutes{
		Unicast: slices.Clone(in.Unicast),
		EvpnEs:  slices.Clone(in.EvpnEs),
		Mup:     cloneMupRoutes(in.Mup),
	}
	if len(in.VPN) > 0 {
		out.VPN = make([]ManagedBgpVpnRoute, len(in.VPN))
		for i, r := range in.VPN {
			r.RouteTargets = slices.Clone(r.RouteTargets)
			out.VPN[i] = r
		}
	}
	if len(in.SrPolicy) > 0 {
		out.SrPolicy = make([]ManagedBgpSrPolicy, len(in.SrPolicy))
		for i, r := range in.SrPolicy {
			r.Segments = slices.Clone(r.Segments)
			r.SegmentMeta = slices.Clone(r.SegmentMeta)
			r.RouteTargets = slices.Clone(r.RouteTargets)
			out.SrPolicy[i] = r
		}
	}
	if len(in.EvpnMac) > 0 {
		out.EvpnMac = make([]ManagedBgpEvpnMac, len(in.EvpnMac))
		for i, r := range in.EvpnMac {
			r.RouteTargets = slices.Clone(r.RouteTargets)
			r.L3RouteTargets = slices.Clone(r.L3RouteTargets)
			out.EvpnMac[i] = r
		}
	}
	if len(in.EvpnImet) > 0 {
		out.EvpnImet = make([]ManagedBgpEvpnImet, len(in.EvpnImet))
		for i, r := range in.EvpnImet {
			r.RouteTargets = slices.Clone(r.RouteTargets)
			out.EvpnImet[i] = r
		}
	}
	if len(in.EvpnAd) > 0 {
		out.EvpnAd = make([]ManagedBgpEvpnAd, len(in.EvpnAd))
		for i, r := range in.EvpnAd {
			r.RouteTargets = slices.Clone(r.RouteTargets)
			out.EvpnAd[i] = r
		}
	}
	if len(in.EvpnPrefix) > 0 {
		out.EvpnPrefix = make([]ManagedBgpEvpnPrefix, len(in.EvpnPrefix))
		for i, r := range in.EvpnPrefix {
			r.RouteTargets = slices.Clone(r.RouteTargets)
			out.EvpnPrefix[i] = r
		}
	}
	return out
}

func normalizeBgpRoutes(in *ManagedBgpRoutes) *ManagedBgpRoutes {
	c := cloneBgpRoutes(in)
	if c == nil {
		return nil
	}
	slices.SortFunc(c.VPN, func(a, b ManagedBgpVpnRoute) int {
		return cmp.Or(cmp.Compare(a.Family, b.Family), cmp.Compare(a.RD, b.RD), cmp.Compare(a.Prefix, b.Prefix))
	})
	slices.SortFunc(c.Unicast, func(a, b ManagedBgpUnicastRoute) int {
		return cmp.Compare(a.Prefix, b.Prefix)
	})
	slices.SortFunc(c.SrPolicy, func(a, b ManagedBgpSrPolicy) int {
		return cmp.Or(cmp.Compare(a.Color, b.Color), cmp.Compare(a.Endpoint, b.Endpoint), cmp.Compare(a.Distinguisher, b.Distinguisher))
	})
	slices.SortFunc(c.EvpnMac, func(a, b ManagedBgpEvpnMac) int {
		return cmp.Or(
			cmp.Compare(a.RD, b.RD),
			cmp.Compare(a.EthernetTag, b.EthernetTag),
			cmp.Compare(a.MAC, b.MAC),
			cmp.Compare(a.IPAddr, b.IPAddr),
		)
	})
	slices.SortFunc(c.EvpnImet, func(a, b ManagedBgpEvpnImet) int {
		return cmp.Or(cmp.Compare(a.RD, b.RD), cmp.Compare(a.EthernetTag, b.EthernetTag))
	})
	slices.SortFunc(c.EvpnEs, func(a, b ManagedBgpEvpnEs) int {
		return cmp.Or(cmp.Compare(a.RD, b.RD), cmp.Compare(a.ESI, b.ESI))
	})
	slices.SortFunc(c.EvpnAd, func(a, b ManagedBgpEvpnAd) int {
		return cmp.Or(cmp.Compare(a.RD, b.RD), cmp.Compare(a.ESI, b.ESI), cmp.Compare(a.EthernetTag, b.EthernetTag))
	})
	slices.SortFunc(c.EvpnPrefix, func(a, b ManagedBgpEvpnPrefix) int {
		return cmp.Or(cmp.Compare(a.RD, b.RD), cmp.Compare(a.EthernetTag, b.EthernetTag), cmp.Compare(a.Prefix, b.Prefix))
	})
	slices.SortFunc(c.Mup, compareMupRoute)
	return c
}

func compareSrPolicy(a, b ManagedSrPolicy) int {
	return cmp.Or(cmp.Compare(a.Color, b.Color), cmp.Compare(a.Endpoint, b.Endpoint))
}

func compareMupRoute(a, b ManagedMupRoute) int {
	return cmp.Or(
		cmp.Compare(a.RouteType, b.RouteType),
		cmp.Compare(a.RD, b.RD),
		cmp.Compare(a.Prefix, b.Prefix),
		cmp.Compare(a.Address, b.Address),
		cmp.Compare(a.Endpoint, b.Endpoint),
		cmp.Compare(a.TEID, b.TEID),
		cmp.Compare(a.TEIDLen, b.TEIDLen),
	)
}
